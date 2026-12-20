{
  Blaise AST & Semantic Style Linter (Layer 3 Coding Style Enforcement)
  Enforces CODING_STYLE.md rules that require AST / symbol / type information:
    LINT-001: Legacy Delphi types (Integer, Real, AnsiString, etc.)
    LINT-002: Uses layer inversion (gui -> ui/flat/db, ui -> flat/db, db -> flat/ui2d)
    LINT-003: Naming conventions (T/E/I/P types, F private/protected fields, On* events)
    LINT-004: Public instance fields on component/control classes (prefer property)
    LINT-005: Missing [Weak] on known back-reference class fields
    LINT-006: Destructor hygiene (missing inherited Destroy or FOn* := nil cleanup)
    LINT-007: Visual/layout property writing directly to F-field instead of Set* setter
    LINT-008: Oversized routine (> GLintMaxRoutineLines, default 180 lines)
    LINT-009: Naming details (P* pointers, A* params, UPPER_SNAKE_CASE consts)
    LINT-010: Direct2D BeginPaint/EndPaint try..finally guard discipline
    LINT-011: Observer/tween Destroy cleanup (UnsubscribeControl / FTween.Stop)
    LINT-012: Hot-loop incremental SetLength(+1) reallocation
    LINT-013: 0-based string hazard (for 1 to Length(S) or S[Length(S)])
    LINT-014: Unowned local .Create() without try..finally protection
    LINT-015: Class visibility section order or duplicate uses entries
}
unit uLint;

interface

uses
  Classes, SysUtils, StrUtils, contnrs, Streams, uAST, uSymbolTable;

type
  TLintWarning = class
  public
    RuleId:   string;
    Message:  string;
    Line:     Int;
    Col:      Int;
    UnitName: string;
  end;

procedure SetLintMaxRoutineLines(AMax: Int);
procedure LintUnit(AUnit: TUnit; AOut: TObjectList);
procedure LintProgram(AProg: TProgram; AOut: TObjectList);
procedure FilterLintWarnings(AWarnings: TObjectList; const ASourceFile, ADisableCsv: string);
procedure WriteLintReportFile(const APath, ASourceFile, AUnitName: string;
  AWarnings: TObjectList);

implementation

var
  GLintMaxRoutineLines: Int = 180;

procedure SetLintMaxRoutineLines(AMax: Int);
begin
  if AMax > 0 then GLintMaxRoutineLines := AMax
  else GLintMaxRoutineLines := 180;
end;

function LintStartsWithCI(const AStr, APrefix: string): Boolean;
var
  LP: Int;
begin
  LP := Length(APrefix);
  if Length(AStr) < LP then Exit(False);
  Result := SameText(Copy(AStr, 0, LP), APrefix);
end;

function LintEndsWithCI(const AStr, ASuffix: string): Boolean;
var
  LS, LT: Int;
begin
  LS := Length(AStr);
  LT := Length(ASuffix);
  if LS < LT then Exit(False);
  Result := SameText(Copy(AStr, LS - LT, LT), ASuffix);
end;

procedure AddWarn(AOut: TObjectList; const ARuleId, AMsg: string;
  ALine, ACol: Int; const AUnitName: string);
var
  W: TLintWarning;
begin
  if AOut = nil then Exit;
  W := TLintWarning.Create();
  W.RuleId := ARuleId;
  W.Message := AMsg;
  W.Line := ALine;
  W.Col := ACol;
  W.UnitName := AUnitName;
  AOut.Add(W);
end;

function LegacyTypeReplacement(const ATypeName: string): string;
begin
  if SameText(ATypeName, 'Integer') then Exit('Int32 or Int');
  if SameText(ATypeName, 'Cardinal') or SameText(ATypeName, 'DWORD') then Exit('UInt32');
  if SameText(ATypeName, 'LongInt') then Exit('Int32 or Int64');
  if SameText(ATypeName, 'LongWord') then Exit('UInt32');
  if SameText(ATypeName, 'Real') or SameText(ATypeName, 'Double') then Exit('Float64');
  if SameText(ATypeName, 'Single') then Exit('Float32');
  if SameText(ATypeName, 'AnsiString') or SameText(ATypeName, 'ShortString') then Exit('string');
  if SameText(ATypeName, 'LongBool') or SameText(ATypeName, 'ByteBool') then Exit('Boolean');
  Result := '';
end;

procedure CheckTypeNameRule(AOut: TObjectList; const ATypeName, AContext: string;
  ALine, ACol: Int; const AUnitName: string);
var
  Repl: string;
begin
  if ATypeName = '' then Exit;
  Repl := LegacyTypeReplacement(ATypeName);
  if Repl <> '' then
    AddWarn(AOut, 'LINT-001',
      'Legacy type ''' + ATypeName + ''' in ' + AContext + '; use ''' + Repl + '''',
      ALine, ACol, AUnitName);
end;

function UnitLayerRank(const AUnitName: string): Int;
begin
  if LintStartsWithCI(AUnitName, 'gui.') or SameText(AUnitName, 'gui') then Exit(1);
  if LintStartsWithCI(AUnitName, 'ui.') then Exit(2);
  if LintStartsWithCI(AUnitName, 'db.') or SameText(AUnitName, 'db') then Exit(3);
  if LintStartsWithCI(AUnitName, 'flat.') or LintStartsWithCI(AUnitName, 'ui2d.') then Exit(4);
  Result := 0;
end;

procedure CheckUsesLayering(AOut: TObjectList; const ACurUnit: string; AList: TStringList);
var
  CurRank, DepRank, I: Int;
  Dep: string;
begin
  if AList = nil then Exit;
  CurRank := UnitLayerRank(ACurUnit);
  if (CurRank < 1) or (CurRank > 3) then Exit;
  for I := 0 to AList.Count - 1 do
  begin
    Dep := AList[I];
    DepRank := UnitLayerRank(Dep);
    if DepRank > CurRank then
      AddWarn(AOut, 'LINT-002',
        'Layer inversion: unit ''' + ACurUnit + ''' uses higher-layer unit ''' + Dep + '''',
        1, 1, ACurUnit);
  end;
end;

function IsBoxOrWrapperClass(const AClassName: string): Boolean;
begin
  Result :=
    LintEndsWithCI(AClassName, 'Ref') or
    LintEndsWithCI(AClassName, 'Slot') or
    LintEndsWithCI(AClassName, 'Item') or
    LintEndsWithCI(AClassName, 'Entry') or
    LintEndsWithCI(AClassName, 'Placement') or
    LintEndsWithCI(AClassName, 'Row') or
    SameText(AClassName, 'TUiThemeSub');
end;

function LooksLikeBackRefName(const AFieldName: string): Boolean;
begin
  Result :=
    SameText(AFieldName, 'FOwner') or
    LintStartsWithCI(AFieldName, 'FOwner') or
    SameText(AFieldName, 'FParent') or
    LintStartsWithCI(AFieldName, 'FParent') or
    LintStartsWithCI(AFieldName, 'FHost') or
    SameText(AFieldName, 'FGrid') or
    SameText(AFieldName, 'FNav') or
    SameText(AFieldName, 'FControl') or
    SameText(AFieldName, 'FDataSource') or
    SameText(AFieldName, 'FDataSet') or
    SameText(AFieldName, 'FComboBox') or
    SameText(AFieldName, 'FListBox');
end;

function IsClassTypeDesc(ADesc: TTypeDesc; const ATypeName: string): Boolean;
begin
  if ADesc <> nil then
    Exit(ADesc.Kind = tyClass);
  { Fallback if generic template unresolved: only T* names excluding well-known value types }
  if (Length(ATypeName) < 2) or (ATypeName[0] <> 'T') then Exit(False);
  if SameText(ATypeName, 'TColor') or SameText(ATypeName, 'TPoint') or
     SameText(ATypeName, 'TRect') or SameText(ATypeName, 'TUiEdges') or
     SameText(ATypeName, 'TUiTheme') or SameText(ATypeName, 'TUiThemeKind') or
     SameText(ATypeName, 'TDataSetState') or SameText(ATypeName, 'TFieldType') or
     SameText(ATypeName, 'TFlatVariant') or SameText(ATypeName, 'TFlatIcon') then
    Exit(False);
  Result := True;
end;

function IsVisualLayoutPropName(const AName: string): Boolean;
begin
  Result :=
    SameText(AName, 'Radius') or SameText(AName, 'Padding') or
    SameText(AName, 'Gap') or SameText(AName, 'GapX') or SameText(AName, 'GapY') or
    SameText(AName, 'Variant') or SameText(AName, 'Icon') or
    SameText(AName, 'Caption') or SameText(AName, 'Color') or
    SameText(AName, 'Checked') or SameText(AName, 'Position') or
    SameText(AName, 'Title') or SameText(AName, 'Subtitle');
end;

function ClassHasVisualHooks(C: TClassTypeDef): Boolean;
var
  I: Int;
  M: TMethodDecl;
begin
  if LintStartsWithCI(C.ParentName, 'TD2D') or
     SameText(C.ParentName, 'TWinControl') or
     SameText(C.ParentName, 'TControl') or
     SameText(C.ParentName, 'TPanel') or
     SameText(C.ParentName, 'TUiLayoutContainer') or
     SameText(C.ParentName, 'TLayoutContainer') then
    Exit(True);
  for I := 0 to C.Methods.Count - 1 do
  begin
    M := TMethodDecl(C.Methods.Items[I]);
    if SameText(M.Name, 'DoPaint') or SameText(M.Name, 'Realign') then
      Exit(True);
  end;
  Result := False;
end;

function VisibilityOrderRank(AV: TMemberVisibility): Int;
begin
  case AV of
    mvStrictPrivate:   Exit(0);
    mvPrivate:         Exit(1);
    mvStrictProtected: Exit(2);
    mvProtected:       Exit(3);
    mvPublic:          Exit(4);
    mvPublished:       Exit(5);
  end;
  Result := 4;
end;

function IsUpperSnakeCase(const AStr: string): Boolean;
var
  I: Int;
  Ch: Byte;
begin
  if Length(AStr) = 0 then Exit(False);
  for I := 0 to Length(AStr) - 1 do
  begin
    Ch := Byte(AStr[I]);
    if (Ch >= Ord('a')) and (Ch <= Ord('z')) then Exit(False);
  end;
  Result := True;
end;

function StringListContainsCI(AList: TStringList; const ATarget: string): Boolean;
var
  I: Int;
begin
  if AList = nil then Exit(False);
  for I := 0 to AList.Count - 1 do
    if SameText(AList[I], ATarget) then Exit(True);
  Result := False;
end;

function FindDestroyImpl(ABlock: TBlock; const AClassName: string): TMethodDecl;
var
  I: Int;
  M: TMethodDecl;
begin
  if ABlock = nil then Exit(nil);
  for I := 0 to ABlock.ProcDecls.Count - 1 do
  begin
    M := TMethodDecl(ABlock.ProcDecls.Items[I]);
    if (M <> nil) and SameText(M.OwnerTypeName, AClassName) and
       SameText(M.Name, 'Destroy') then
      Exit(M);
  end;
  Result := nil;
end;

procedure CheckUsesDuplicates(AOut: TObjectList; const ACurUnit: string;
  APrimary, ASecondary: TStringList);
var
  Seen: TStringList;
  I: Int;
  U: string;
begin
  Seen := TStringList.Create();
  try
    if APrimary <> nil then
      for I := 0 to APrimary.Count - 1 do
      begin
        U := APrimary[I];
        if StringListContainsCI(Seen, U) then
          AddWarn(AOut, 'LINT-015',
            'Duplicate unit ''' + U + ''' in interface uses clause',
            1, 1, ACurUnit)
        else
          Seen.Add(U);
      end;
    if ASecondary <> nil then
      for I := 0 to ASecondary.Count - 1 do
      begin
        U := ASecondary[I];
        if StringListContainsCI(Seen, U) then
          AddWarn(AOut, 'LINT-015',
            'Duplicate unit ''' + U + ''' in implementation uses clause',
            1, 1, ACurUnit)
        else
          Seen.Add(U);
      end;
  finally
    Seen.Free();
  end;
end;

type
  TRoutineScanCtx = record
    MinLine: Int;
    MaxLine: Int;
    HasInheritedDestroy: Boolean;
    HasSubscribeControl: Boolean;
    HasUnsubscribeControl: Boolean;
    HasTweenStop: Boolean;
    HasBeginPaint: Boolean;
    HasEndPaintInFinally: Boolean;
    HasAnyTryFinally: Boolean;
    NilAssigned: TStringList;
    OutWarns: TObjectList;
    RoutineName: string;
    UnitName: string;
  end;

function ExprContainsLengthCall(AExpr: TASTExpr): Boolean;
begin
  if AExpr = nil then Exit(False);
  if AExpr is TFuncCallExpr then
    Exit(SameText(TFuncCallExpr(AExpr).Name, 'Length'));
  if AExpr is TBinaryExpr then
    Exit(ExprContainsLengthCall(TBinaryExpr(AExpr).Left) or
         ExprContainsLengthCall(TBinaryExpr(AExpr).Right));
  Result := False;
end;

procedure ScanExprStats(AExpr: TASTExpr; var ACtx: TRoutineScanCtx;
  AInTryBody, AInFinallyBody: Boolean);
var
  I: Int;
  FC: TFuncCallExpr;
  MC: TMethodCallExpr;
  SS: TStringSubscriptExpr;
  Bin: TBinaryExpr;
begin
  if AExpr = nil then Exit;
  if AExpr is TMethodCallExpr then
  begin
    MC := TMethodCallExpr(AExpr);
    if SameText(MC.Name, 'BeginPaint') then
    begin
      ACtx.HasBeginPaint := True;
      if AInTryBody and (ACtx.OutWarns <> nil) then
        AddWarn(ACtx.OutWarns, 'LINT-010',
          'D2D BeginPaint() in "' + ACtx.RoutineName + '" should be checked before try..finally',
          MC.Line, MC.Col, ACtx.UnitName);
    end
    else if SameText(MC.Name, 'EndPaint') and AInFinallyBody then
      ACtx.HasEndPaintInFinally := True
    else if SameText(MC.Name, 'SubscribeControl') then
      ACtx.HasSubscribeControl := True
    else if SameText(MC.Name, 'UnsubscribeControl') then
      ACtx.HasUnsubscribeControl := True
    else if SameText(MC.Name, 'Stop') then
      ACtx.HasTweenStop := True;
    if MC.Args <> nil then
      for I := 0 to MC.Args.Count - 1 do
        ScanExprStats(TASTExpr(MC.Args.Items[I]), ACtx, AInTryBody, AInFinallyBody);
  end
  else if AExpr is TFuncCallExpr then
  begin
    FC := TFuncCallExpr(AExpr);
    if FC.Args <> nil then
      for I := 0 to FC.Args.Count - 1 do
        ScanExprStats(TASTExpr(FC.Args.Items[I]), ACtx, AInTryBody, AInFinallyBody);
  end
  else if AExpr is TStringSubscriptExpr then
  begin
    SS := TStringSubscriptExpr(AExpr);
    if (SS.IndexExpr is TFuncCallExpr) and
       SameText(TFuncCallExpr(SS.IndexExpr).Name, 'Length') and
       (ACtx.OutWarns <> nil) then
      AddWarn(ACtx.OutWarns, 'LINT-013',
        '0-based string index Length(S) in "' + ACtx.RoutineName + '" accesses past end of string',
        SS.Line, SS.Col, ACtx.UnitName);
    ScanExprStats(SS.StrExpr, ACtx, AInTryBody, AInFinallyBody);
    ScanExprStats(SS.IndexExpr, ACtx, AInTryBody, AInFinallyBody);
  end
  else if AExpr is TBinaryExpr then
  begin
    Bin := TBinaryExpr(AExpr);
    ScanExprStats(Bin.Left, ACtx, AInTryBody, AInFinallyBody);
    ScanExprStats(Bin.Right, ACtx, AInTryBody, AInFinallyBody);
  end
  else if AExpr is TNotExpr then
    ScanExprStats(TNotExpr(AExpr).Expr, ACtx, AInTryBody, AInFinallyBody)
  else if AExpr is TNegExpr then
    ScanExprStats(TNegExpr(AExpr).Expr, ACtx, AInTryBody, AInFinallyBody);
end;

procedure ScanBlockCtx(ABlk: TBlock; var ACtx: TRoutineScanCtx;
  ALoopDepth: Int; AInTryBody, AInFinallyBody: Boolean); forward;

procedure ScanStmtCtx(AStmt: TASTStmt; var ACtx: TRoutineScanCtx;
  ALoopDepth: Int; AInTryBody, AInFinallyBody: Boolean);
var
  I: Int;
  C: TCompoundStmt;
  IfS: TIfStmt;
  R: TRepeatStmt;
  F: TForStmt;
  FI: TForInStmt;
  TF: TTryFinallyStmt;
  TE: TTryExceptStmt;
  CS: TCaseStmt;
  Asgn: TAssignment;
  FAsgn: TFieldAssignment;
  Inh: TInheritedCallStmt;
  Handler: TExceptHandlerClause;
  PC: TProcCall;
  MC: TMethodCallStmt;
  Bin: TBinaryExpr;
  Arg1: TASTExpr;
  EndCall: TFuncCallExpr;
begin
  if AStmt = nil then Exit;
  if AStmt.Line > 0 then
  begin
    if (ACtx.MinLine = 0) or (AStmt.Line < ACtx.MinLine) then ACtx.MinLine := AStmt.Line;
    if AStmt.Line > ACtx.MaxLine then ACtx.MaxLine := AStmt.Line;
  end;

  if AStmt is TCompoundStmt then
  begin
    C := TCompoundStmt(AStmt);
    for I := 0 to C.Stmts.Count - 1 do
      ScanStmtCtx(TASTStmt(C.Stmts.Items[I]), ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TIfStmt then
  begin
    IfS := TIfStmt(AStmt);
    ScanExprStats(IfS.Condition, ACtx, AInTryBody, AInFinallyBody);
    ScanStmtCtx(IfS.ThenStmt, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
    ScanStmtCtx(IfS.ElseStmt, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TWhileStmt then
  begin
    ScanExprStats(TWhileStmt(AStmt).Condition, ACtx, AInTryBody, AInFinallyBody);
    ScanStmtCtx(TWhileStmt(AStmt).Body, ACtx, ALoopDepth + 1, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TRepeatStmt then
  begin
    R := TRepeatStmt(AStmt);
    if R.Body <> nil then
      ScanStmtCtx(R.Body, ACtx, ALoopDepth + 1, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TForStmt then
  begin
    F := TForStmt(AStmt);
    if (not F.IsDownTo) and (F.StartExpr is TIntLiteral) and
       (TIntLiteral(F.StartExpr).Value = 1) and (F.EndExpr is TFuncCallExpr) then
    begin
      EndCall := TFuncCallExpr(F.EndExpr);
      if SameText(EndCall.Name, 'Length') and (EndCall.Args <> nil) and
         (EndCall.Args.Count = 1) and (TASTExpr(EndCall.Args.Items[0]).ResolvedType <> nil) and
         (TASTExpr(EndCall.Args.Items[0]).ResolvedType.Kind = tyString) and
         (ACtx.OutWarns <> nil) then
        AddWarn(ACtx.OutWarns, 'LINT-013',
          'For loop "1 to Length(S)" in "' + ACtx.RoutineName +
          '" on 0-based Blaise string; use "0 to Length(S) - 1"',
          F.Line, F.Col, ACtx.UnitName);
    end;
    ScanExprStats(F.StartExpr, ACtx, AInTryBody, AInFinallyBody);
    ScanExprStats(F.EndExpr, ACtx, AInTryBody, AInFinallyBody);
    if F.Body <> nil then
      ScanStmtCtx(F.Body, ACtx, ALoopDepth + 1, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TForInStmt then
  begin
    FI := TForInStmt(AStmt);
    ScanStmtCtx(FI.WalkBody(), ACtx, ALoopDepth + 1, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TTryFinallyStmt then
  begin
    TF := TTryFinallyStmt(AStmt);
    ACtx.HasAnyTryFinally := True;
    ScanStmtCtx(TF.TryBody, ACtx, ALoopDepth, True, False);
    ScanStmtCtx(TF.FinallyBody, ACtx, ALoopDepth, False, True);
  end
  else if AStmt is TTryExceptStmt then
  begin
    TE := TTryExceptStmt(AStmt);
    ScanStmtCtx(TE.TryBody, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
    ScanStmtCtx(TE.ExceptBody, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
    ScanStmtCtx(TE.ElseBody, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
    if TE.Handlers <> nil then
      for I := 0 to TE.Handlers.Count - 1 do
      begin
        Handler := TExceptHandlerClause(TE.Handlers.Items[I]);
        if Handler <> nil then
          ScanStmtCtx(Handler.Body, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
      end;
  end
  else if AStmt is TCaseStmt then
  begin
    CS := TCaseStmt(AStmt);
    for I := 0 to CS.Branches.Count - 1 do
      ScanStmtCtx(TCaseBranch(CS.Branches.Items[I]).Stmt, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
    ScanStmtCtx(CS.ElseStmt, ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TInheritedCallStmt then
  begin
    Inh := TInheritedCallStmt(AStmt);
    if (Inh.Name = '') or SameText(Inh.Name, 'Destroy') then
      ACtx.HasInheritedDestroy := True;
  end
  else if AStmt is TProcCall then
  begin
    PC := TProcCall(AStmt);
    if (ALoopDepth > 0) and SameText(PC.Name, 'SetLength') and
       (PC.Args <> nil) and (PC.Args.Count = 2) and
       (TASTExpr(PC.Args.Items[1]) is TBinaryExpr) and (ACtx.OutWarns <> nil) then
    begin
      Bin := TBinaryExpr(PC.Args.Items[1]);
      if (Bin.Op = boAdd) and
         (((Bin.Right is TIntLiteral) and (TIntLiteral(Bin.Right).Value = 1) and
           ExprContainsLengthCall(Bin.Left)) or
          ((Bin.Left is TIntLiteral) and (TIntLiteral(Bin.Left).Value = 1) and
           ExprContainsLengthCall(Bin.Right))) then
        AddWarn(ACtx.OutWarns, 'LINT-012',
          'Incremental SetLength(..., Length + 1) inside loop in "' + ACtx.RoutineName +
          '"; preallocate or double capacity',
          PC.Line, PC.Col, ACtx.UnitName);
    end;
    if PC.Args <> nil then
      for I := 0 to PC.Args.Count - 1 do
        ScanExprStats(TASTExpr(PC.Args.Items[I]), ACtx, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TMethodCallStmt then
  begin
    MC := TMethodCallStmt(AStmt);
    if SameText(MC.Name, 'BeginPaint') then
    begin
      ACtx.HasBeginPaint := True;
      if AInTryBody and (ACtx.OutWarns <> nil) then
        AddWarn(ACtx.OutWarns, 'LINT-010',
          'D2D BeginPaint() in "' + ACtx.RoutineName + '" should be checked before try..finally',
          MC.Line, MC.Col, ACtx.UnitName);
    end
    else if SameText(MC.Name, 'EndPaint') and AInFinallyBody then
      ACtx.HasEndPaintInFinally := True
    else if SameText(MC.Name, 'SubscribeControl') then
      ACtx.HasSubscribeControl := True
    else if SameText(MC.Name, 'UnsubscribeControl') then
      ACtx.HasUnsubscribeControl := True
    else if SameText(MC.Name, 'Stop') then
      ACtx.HasTweenStop := True;
    if MC.Args <> nil then
      for I := 0 to MC.Args.Count - 1 do
        ScanExprStats(TASTExpr(MC.Args.Items[I]), ACtx, AInTryBody, AInFinallyBody);
  end
  else if AStmt is TExprCallStmt then
    ScanExprStats(TExprCallStmt(AStmt).Call, ACtx, AInTryBody, AInFinallyBody)
  else if AStmt is TAssignment then
  begin
    Asgn := TAssignment(AStmt);
    ScanExprStats(Asgn.Expr, ACtx, AInTryBody, AInFinallyBody);
    if (Asgn.Expr is TNilLiteral) and (Asgn.Name <> '') and (ACtx.NilAssigned <> nil) then
      ACtx.NilAssigned.Add(Asgn.Name);
    if (not Asgn.IsSynthetic) and (not Asgn.IsGlobal) and
       (Asgn.ImplicitSelfField = nil) and
       (not SameText(Asgn.Name, 'Result')) and
       (Asgn.Expr is TMethodCallExpr) and
       SameText(TMethodCallExpr(Asgn.Expr).Name, 'Create') then
    begin
      if (TMethodCallExpr(Asgn.Expr).Args = nil) or
         (TMethodCallExpr(Asgn.Expr).Args.Count = 0) or
         ((TMethodCallExpr(Asgn.Expr).Args.Count = 1) and
          (TASTExpr(TMethodCallExpr(Asgn.Expr).Args.Items[0]) is TNilLiteral)) then
      begin
        Arg1 := Asgn.Expr;
        if (not ACtx.HasAnyTryFinally) and (not AInTryBody) and (ACtx.OutWarns <> nil) then
          AddWarn(ACtx.OutWarns, 'LINT-014',
            'Local "' + Asgn.Name + ' := ' + TMethodCallExpr(Arg1).ObjectName +
            '.Create(...)" in "' + ACtx.RoutineName + '" has no try..finally cleanup',
            Asgn.Line, Asgn.Col, ACtx.UnitName);
      end;
    end;
  end
  else if (AStmt is TFieldAssignment) and (ACtx.NilAssigned <> nil) then
  begin
    FAsgn := TFieldAssignment(AStmt);
    ScanExprStats(FAsgn.Expr, ACtx, AInTryBody, AInFinallyBody);
    if (FAsgn.Expr is TNilLiteral) and
       (SameText(FAsgn.RecordName, 'Self') or FAsgn.IsImplicitSelf) and
       (FAsgn.FieldName <> '') then
      ACtx.NilAssigned.Add(FAsgn.FieldName);
  end;
end;

procedure ScanBlockCtx(ABlk: TBlock; var ACtx: TRoutineScanCtx;
  ALoopDepth: Int; AInTryBody, AInFinallyBody: Boolean);
var
  I: Int;
begin
  if ABlk = nil then Exit;
  for I := 0 to ABlk.Stmts.Count - 1 do
    ScanStmtCtx(TASTStmt(ABlk.Stmts.Items[I]), ACtx, ALoopDepth, AInTryBody, AInFinallyBody);
end;

procedure LintMethodBody(ABody: TBlock; const ADisplayName: string;
  AFallbackLine, AFallbackCol: Int; AOut: TObjectList; const AUnitName: string;
  out AHasSubscribe: Boolean);
var
  J, ReportLn, WarnBefore: Int;
  VD: TVarDecl;
  Ctx: TRoutineScanCtx;
begin
  AHasSubscribe := False;
  if ABody = nil then Exit;
  for J := 0 to ABody.Decls.Count - 1 do
  begin
    VD := TVarDecl(ABody.Decls.Items[J]);
    if VD <> nil then
      CheckTypeNameRule(AOut, VD.TypeName, 'local variable in ' + ADisplayName,
        VD.Line, VD.Col, AUnitName);
  end;
  Ctx.MinLine := 0;
  Ctx.MaxLine := 0;
  Ctx.HasInheritedDestroy := False;
  Ctx.HasSubscribeControl := False;
  Ctx.HasUnsubscribeControl := False;
  Ctx.HasTweenStop := False;
  Ctx.HasBeginPaint := False;
  Ctx.HasEndPaintInFinally := False;
  Ctx.HasAnyTryFinally := False;
  Ctx.NilAssigned := nil;
  Ctx.OutWarns := AOut;
  Ctx.RoutineName := ADisplayName;
  Ctx.UnitName := AUnitName;
  WarnBefore := AOut.Count;
  ScanBlockCtx(ABody, Ctx, 0, False, False);
  AHasSubscribe := Ctx.HasSubscribeControl;
  if Ctx.HasAnyTryFinally and (Ctx.OutWarns <> nil) then
  begin
    { Filter out tentative LINT-014 emitted for statements occurring before a later try..finally in same block }
    for J := Ctx.OutWarns.Count - 1 downto WarnBefore do
      if SameText(TLintWarning(Ctx.OutWarns.Items[J]).RuleId, 'LINT-014') then
        Ctx.OutWarns.Delete(J);
  end;
  if Ctx.HasBeginPaint and (not Ctx.HasEndPaintInFinally) then
    AddWarn(AOut, 'LINT-010',
      'Routine "' + ADisplayName + '" calls BeginPaint() without EndPaint() inside finally',
      AFallbackLine, AFallbackCol, AUnitName);
  if (Ctx.MinLine > 0) and (Ctx.MaxLine > Ctx.MinLine) and
     (Ctx.MaxLine - Ctx.MinLine > GLintMaxRoutineLines) then
  begin
    ReportLn := Ctx.MinLine;
    if ReportLn <= 0 then ReportLn := AFallbackLine;
    AddWarn(AOut, 'LINT-008',
      'Routine "' + ADisplayName + '" spans ' + IntToStr(Ctx.MaxLine - Ctx.MinLine) +
      ' lines (recommended <= ' + IntToStr(GLintMaxRoutineLines) + '); consider splitting helpers',
      ReportLn, AFallbackCol, AUnitName);
  end;
end;

procedure LintMethodSignature(M: TMethodDecl; AOut: TObjectList; const AUnitName: string);
var
  I: Int;
  P: TMethodParam;
begin
  if M = nil then Exit;
  CheckTypeNameRule(AOut, M.ReturnTypeName, 'return type of "' + M.Name + '"',
    M.Line, M.Col, AUnitName);
  if M.Params <> nil then
    for I := 0 to M.Params.Count - 1 do
    begin
      P := TMethodParam(M.Params.Items[I]);
      if P = nil then Continue;
      CheckTypeNameRule(AOut, P.TypeName, 'parameter "' + P.ParamName + '"',
        P.Line, P.Col, AUnitName);
      if (not M.IsExternal) and (Length(P.ParamName) > 1) and
         (not SameText(P.ParamName, 'Sender')) and (P.ParamName[0] <> 'A') then
        AddWarn(AOut, 'LINT-009',
          'Parameter "' + P.ParamName + '" in "' + M.Name + '" should start with "A"',
          P.Line, P.Col, AUnitName);
    end;
end;

procedure LintClassDef(TD: TTypeDecl; C: TClassTypeDef; AImplBlock: TBlock;
  AOut: TObjectList; const AUnitName: string);
var
  I, J, ReportLn, ReportCol, PrevVisRank, CurVisRank: Int;
  FD: TFieldDecl;
  PR: TPropertyDecl;
  M, DestroyDecl, DestroyImpl: TMethodDecl;
  DestroyBody: TBlock;
  FName, EvListNote: string;
  HasStructMembers, HasVisual, ClassSubscribes, HasTweenField, MethodSub: Boolean;
  EventFields, NilAssigned: TStringList;
  DCtx: TRoutineScanCtx;
begin
  if (C = nil) or C.IsForward then Exit;

  if (Length(TD.Name) > 0) and (TD.Name[0] <> 'T') and (TD.Name[0] <> 'E') then
    AddWarn(AOut, 'LINT-003',
      'Class "' + TD.Name + '" should use prefix "T" (or "E" for exceptions)',
      TD.Line, TD.Col, AUnitName);

  HasStructMembers := (C.Methods.Count > 0) or (C.Properties.Count > 0);
  HasVisual := ClassHasVisualHooks(C);
  ClassSubscribes := False;
  HasTweenField := False;
  PrevVisRank := -1;
  EventFields := TStringList.Create();
  try
    for I := 0 to C.Fields.Count - 1 do
    begin
      FD := TFieldDecl(C.Fields.Items[I]);
      if FD = nil then Continue;
      CurVisRank := VisibilityOrderRank(FD.Visibility);
      if (PrevVisRank >= 0) and (CurVisRank < PrevVisRank) then
        AddWarn(AOut, 'LINT-015',
          'Class "' + TD.Name + '" declares fields out of visibility order (prefer private -> protected -> public)',
          FD.Line, FD.Col, AUnitName);
      if CurVisRank > PrevVisRank then PrevVisRank := CurVisRank;

      CheckTypeNameRule(AOut, FD.TypeName, 'field in ' + TD.Name,
        FD.Line, FD.Col, AUnitName);
      if SameText(FD.TypeName, 'TUiTween') then
        HasTweenField := True;
      for J := 0 to FD.Names.Count - 1 do
      begin
        FName := FD.Names[J];
        if SameText(FName, 'FTween') then
          HasTweenField := True;
        if (not FD.IsClassVar) and (FD.Visibility in [mvPrivate, mvProtected]) then
        begin
          if (Length(FName) = 0) or (FName[0] <> 'F') then
            AddWarn(AOut, 'LINT-003',
              'Private/protected field "' + TD.Name + '.' + FName + '" should start with "F"',
              FD.Line, FD.Col, AUnitName);
        end;
        if (not FD.IsClassVar) and HasStructMembers and (not IsBoxOrWrapperClass(TD.Name)) and
           (FD.Visibility in [mvPublic, mvPublished]) then
        begin
          AddWarn(AOut, 'LINT-004',
            'Public field "' + TD.Name + '.' + FName + '" exposes state; wrap in a property',
            FD.Line, FD.Col, AUnitName);
        end;
        if LooksLikeBackRefName(FName) and (not FD.IsWeak) and (not FD.IsUnretained) and
           IsClassTypeDesc(FD.ResolvedType, FD.TypeName) then
        begin
          AddWarn(AOut, 'LINT-005',
            'Back-reference field "' + TD.Name + '.' + FName + ': ' + FD.TypeName +
            '" should carry [Weak] to avoid ARC cycles',
            FD.Line, FD.Col, AUnitName);
        end;
        if LintStartsWithCI(FName, 'FOn') then
          EventFields.Add(FName);
      end;
    end;

    for I := 0 to C.Properties.Count - 1 do
    begin
      PR := TPropertyDecl(C.Properties.Items[I]);
      if PR = nil then Continue;
      CheckTypeNameRule(AOut, PR.TypeName, 'property "' + TD.Name + '.' + PR.Name + '"',
        PR.Line, PR.Col, AUnitName);
      if (LintEndsWithCI(PR.TypeName, 'Event') or LintEndsWithCI(PR.TypeName, 'Callback')) and
         (not LintStartsWithCI(PR.Name, 'On')) then
        AddWarn(AOut, 'LINT-003',
          'Event property "' + TD.Name + '.' + PR.Name + '" should start with "On"',
          PR.Line, PR.Col, AUnitName);
      if HasVisual and IsVisualLayoutPropName(PR.Name) and
         (Length(PR.WriteName) > 1) and (PR.WriteName[0] = 'F') then
        AddWarn(AOut, 'LINT-007',
          'Visual property "' + TD.Name + '.' + PR.Name + '" writes "' + PR.WriteName +
          '" directly; use a Set* setter with Invalidate/Realign',
          PR.Line, PR.Col, AUnitName);
    end;

    DestroyDecl := nil;
    PrevVisRank := -1;
    for I := 0 to C.Methods.Count - 1 do
    begin
      M := TMethodDecl(C.Methods.Items[I]);
      if M <> nil then
      begin
        CurVisRank := VisibilityOrderRank(M.Visibility);
        if (PrevVisRank >= 0) and (CurVisRank < PrevVisRank) then
          AddWarn(AOut, 'LINT-015',
            'Class "' + TD.Name + '" declares methods out of visibility order (prefer private -> protected -> public)',
            M.Line, M.Col, AUnitName);
        if CurVisRank > PrevVisRank then PrevVisRank := CurVisRank;
      end;
      LintMethodSignature(M, AOut, AUnitName);
      if (M <> nil) and (not M.IsExternal) and (not M.IsUnitSection) and (not M.IsAnonThunk) and
         (M.Body <> nil) then
      begin
        LintMethodBody(M.Body, TD.Name + '.' + M.Name, M.Line, M.Col, AOut, AUnitName, MethodSub);
        if MethodSub then ClassSubscribes := True;
      end;
      if (M <> nil) and SameText(M.Name, 'Destroy') and M.IsOverride then
        DestroyDecl := M;
    end;

    if ClassSubscribes and (DestroyDecl = nil) then
      AddWarn(AOut, 'LINT-011',
        'Class "' + TD.Name + '" calls SubscribeControl() without overriding Destroy to UnsubscribeControl()',
        TD.Line, TD.Col, AUnitName);

    if DestroyDecl <> nil then
    begin
      DestroyImpl := FindDestroyImpl(AImplBlock, TD.Name);
      DestroyBody := DestroyDecl.Body;
      if (DestroyBody = nil) and (DestroyImpl <> nil) then
        DestroyBody := DestroyImpl.Body;
      if DestroyBody <> nil then
      begin
        if DestroyImpl <> nil then
        begin
          ReportLn := DestroyImpl.Line;
          ReportCol := DestroyImpl.Col;
        end
        else
        begin
          ReportLn := DestroyDecl.Line;
          ReportCol := DestroyDecl.Col;
        end;
        NilAssigned := TStringList.Create();
        try
          DCtx.MinLine := 0;
          DCtx.MaxLine := ReportLn;
          DCtx.HasInheritedDestroy := False;
          DCtx.HasSubscribeControl := False;
          DCtx.HasUnsubscribeControl := False;
          DCtx.HasTweenStop := False;
          DCtx.HasBeginPaint := False;
          DCtx.HasEndPaintInFinally := False;
          DCtx.HasAnyTryFinally := False;
          DCtx.NilAssigned := NilAssigned;
          DCtx.OutWarns := nil;
          DCtx.RoutineName := TD.Name + '.Destroy';
          DCtx.UnitName := AUnitName;
          ScanBlockCtx(DestroyBody, DCtx, 0, False, False);
          if not DCtx.HasInheritedDestroy then
            AddWarn(AOut, 'LINT-006',
              'Destructor "' + TD.Name + '.Destroy" is missing inherited Destroy()',
              ReportLn, ReportCol, AUnitName);
          if ClassSubscribes and (not DCtx.HasUnsubscribeControl) then
            AddWarn(AOut, 'LINT-011',
              'Destructor "' + TD.Name + '.Destroy" must call UnsubscribeControl(Self)',
              ReportLn, ReportCol, AUnitName);
          if HasTweenField and (not DCtx.HasTweenStop) then
            AddWarn(AOut, 'LINT-011',
              'Destructor "' + TD.Name + '.Destroy" should stop active FTween animation before freeing',
              ReportLn, ReportCol, AUnitName);
          if EventFields.Count > 0 then
          begin
            EvListNote := '';
            for J := 0 to EventFields.Count - 1 do
              if not StringListContainsCI(NilAssigned, EventFields[J]) then
              begin
                if EvListNote <> '' then EvListNote := EvListNote + ', ';
                EvListNote := EvListNote + EventFields[J];
              end;
            if EvListNote <> '' then
              AddWarn(AOut, 'LINT-006',
                'Destructor "' + TD.Name + '.Destroy" does not clear event field(s): ' +
                EvListNote + ' := nil',
                ReportLn, ReportCol, AUnitName);
          end;
        finally
          NilAssigned.Free();
        end;
      end;
    end;
  finally
    EventFields.Free();
  end;
end;

procedure LintBlock(ABlock, AImplBlock: TBlock; AOut: TObjectList; const AUnitName: string);
var
  I, J: Int;
  TD: TTypeDecl;
  CD: TConstDecl;
  VD: TVarDecl;
  RD: TRecordTypeDef;
  FD: TFieldDecl;
  PR: TPropertyDecl;
  MD: TMethodDecl;
  UnusedSub: Boolean;
begin
  if ABlock = nil then Exit;

  if ABlock.ConstDecls <> nil then
    for I := 0 to ABlock.ConstDecls.Count - 1 do
    begin
      CD := TConstDecl(ABlock.ConstDecls.Items[I]);
      if (CD <> nil) and (Length(CD.Name) >= 3) and (not IsUpperSnakeCase(CD.Name)) then
        AddWarn(AOut, 'LINT-009',
          'Constant "' + CD.Name + '" should use UPPER_SNAKE_CASE',
          CD.Line, CD.Col, AUnitName);
    end;

  for I := 0 to ABlock.TypeDecls.Count - 1 do
  begin
    TD := TTypeDecl(ABlock.TypeDecls.Items[I]);
    if (TD = nil) or (TD.Def = nil) then Continue;
    if TD.Def is TClassTypeDef then
      LintClassDef(TD, TClassTypeDef(TD.Def), AImplBlock, AOut, AUnitName)
    else if TD.Def is TRecordTypeDef then
    begin
      if (Length(TD.Name) > 0) and (TD.Name[0] <> 'T') then
        AddWarn(AOut, 'LINT-003',
          'Record "' + TD.Name + '" should start with "T"',
          TD.Line, TD.Col, AUnitName);
      RD := TRecordTypeDef(TD.Def);
      for J := 0 to RD.Fields.Count - 1 do
      begin
        FD := TFieldDecl(RD.Fields.Items[J]);
        if FD <> nil then
          CheckTypeNameRule(AOut, FD.TypeName, 'record field in ' + TD.Name,
            FD.Line, FD.Col, AUnitName);
      end;
      for J := 0 to RD.Properties.Count - 1 do
      begin
        PR := TPropertyDecl(RD.Properties.Items[J]);
        if PR <> nil then
          CheckTypeNameRule(AOut, PR.TypeName, 'record property in ' + TD.Name,
            PR.Line, PR.Col, AUnitName);
      end;
    end
    else if TD.Def is TEnumTypeDef then
    begin
      if (Length(TD.Name) > 0) and (TD.Name[0] <> 'T') then
        AddWarn(AOut, 'LINT-003',
          'Enum "' + TD.Name + '" should start with "T"',
          TD.Line, TD.Col, AUnitName);
    end
    else if TD.Def is TInterfaceTypeDef then
    begin
      if (Length(TD.Name) > 0) and (TD.Name[0] <> 'I') then
        AddWarn(AOut, 'LINT-003',
          'Interface "' + TD.Name + '" should start with "I"',
          TD.Line, TD.Col, AUnitName);
    end
    else if TD.Def is TTypeAliasDef then
    begin
      CheckTypeNameRule(AOut, TTypeAliasDef(TD.Def).TypeName,
        'type alias "' + TD.Name + '"', TD.Line, TD.Col, AUnitName);
      if (Length(TTypeAliasDef(TD.Def).TypeName) > 0) and
         (TTypeAliasDef(TD.Def).TypeName[0] = '^') and
         (Length(TD.Name) > 0) and (TD.Name[0] <> 'P') then
        AddWarn(AOut, 'LINT-009',
          'Pointer type "' + TD.Name + '" should start with "P"',
          TD.Line, TD.Col, AUnitName);
    end;
  end;

  for I := 0 to ABlock.Decls.Count - 1 do
  begin
    VD := TVarDecl(ABlock.Decls.Items[I]);
    if VD <> nil then
      CheckTypeNameRule(AOut, VD.TypeName, 'variable declaration',
        VD.Line, VD.Col, AUnitName);
  end;

  for I := 0 to ABlock.ProcDecls.Count - 1 do
  begin
    MD := TMethodDecl(ABlock.ProcDecls.Items[I]);
    if MD = nil then Continue;
    if MD.OwnerTypeName = '' then
      LintMethodSignature(MD, AOut, AUnitName);
    if (not MD.IsExternal) and (not MD.IsUnitSection) and (not MD.IsAnonThunk) and
       (MD.Body <> nil) then
      LintMethodBody(MD.Body, MD.Name, MD.Line, MD.Col, AOut, AUnitName, UnusedSub);
  end;
end;

procedure LintUnit(AUnit: TUnit; AOut: TObjectList);
begin
  if (AUnit = nil) or (AOut = nil) then Exit;
  CheckUsesDuplicates(AOut, AUnit.Name, AUnit.UsedUnits, AUnit.ImplUsedUnits);
  CheckUsesLayering(AOut, AUnit.Name, AUnit.UsedUnits);
  CheckUsesLayering(AOut, AUnit.Name, AUnit.ImplUsedUnits);
  LintBlock(AUnit.IntfBlock, AUnit.ImplBlock, AOut, AUnit.Name);
  LintBlock(AUnit.ImplBlock, AUnit.ImplBlock, AOut, AUnit.Name);
end;

procedure LintProgram(AProg: TProgram; AOut: TObjectList);
begin
  if (AProg = nil) or (AOut = nil) then Exit;
  CheckUsesDuplicates(AOut, AProg.Name, AProg.UsedUnits, nil);
  LintBlock(AProg.Block, AProg.Block, AOut, AProg.Name);
end;

procedure AddRulesCsv(ATarget: TStringList; const ACsv: string);
var
  I, Start: Int;
  Tok: string;
begin
  if ATarget = nil then Exit;
  Start := 0;
  for I := 0 to Length(ACsv) do
  begin
    if (I = Length(ACsv)) or (ACsv[I] = ',') or (ACsv[I] = ';') or (ACsv[I] = ' ') then
    begin
      if I > Start then
      begin
        Tok := UpperCase(Trim(Copy(ACsv, Start, I - Start)));
        if (Tok <> '') and (not StringListContainsCI(ATarget, Tok)) then
          ATarget.Add(Tok);
      end;
      Start := I + 1;
    end;
  end;
end;

procedure RemoveRuleFromList(ATarget: TStringList; const ARule: string);
var
  I: Int;
begin
  if ATarget = nil then Exit;
  for I := ATarget.Count - 1 downto 0 do
    if SameText(ATarget[I], ARule) then
      ATarget.Delete(I);
end;

function ExtractLintDirectiveArg(const ALine, APrefix: string): string;
var
  P, Q, LenP: Int;
  Sub: string;
begin
  Result := '';
  P := Pos(APrefix, UpperCase(ALine));
  if P < 0 then Exit;
  LenP := Length(APrefix);
  Sub := Trim(Copy(ALine, P + LenP, Length(ALine) - (P + LenP)));
  Q := Pos('}', Sub);
  if Q >= 0 then
    Sub := Trim(Copy(Sub, 0, Q));
  Result := Sub;
end;

procedure FilterLintWarnings(AWarnings: TObjectList; const ASourceFile, ADisableCsv: string);
var
  GlobalOff, ActiveOff, Lines: TStringList;
  OffMask: array of string;
  NextMask: array of string;
  I, J, NLines, LineNo: Int;
  LnTrim, Arg: string;
  W: TLintWarning;
  DropIt: Boolean;
begin
  if (AWarnings = nil) or (AWarnings.Count = 0) then Exit;
  GlobalOff := TStringList.Create();
  ActiveOff := TStringList.Create();
  Lines := TStringList.Create();
  try
    AddRulesCsv(GlobalOff, ADisableCsv);
    if (ASourceFile <> '') and FileExists(ASourceFile) then
    begin
      Lines.LoadFromFile(ASourceFile);
      NLines := Lines.Count;
      SetLength(OffMask, NLines + 2);
      SetLength(NextMask, NLines + 2);
      for I := 0 to NLines - 1 do
      begin
        LnTrim := Trim(Lines[I]);
        Arg := ExtractLintDirectiveArg(LnTrim, '{$LINT OFF');
        if Arg <> '' then
          AddRulesCsv(ActiveOff, Arg)
        else if Pos('{$LINT OFF}', UpperCase(LnTrim)) >= 0 then
          AddRulesCsv(ActiveOff, 'ALL');

        Arg := ExtractLintDirectiveArg(LnTrim, '{$LINT ON');
        if Arg <> '' then
        begin
          if SameText(Arg, 'ALL') then ActiveOff.Clear()
          else RemoveRuleFromList(ActiveOff, Arg);
        end
        else if Pos('{$LINT ON}', UpperCase(LnTrim)) >= 0 then
          ActiveOff.Clear();

        OffMask[I + 1] := '';
        for J := 0 to ActiveOff.Count - 1 do
          OffMask[I + 1] := OffMask[I + 1] + ',' + ActiveOff[J];

        J := Pos('LINT-DISABLE-NEXT-LINE', UpperCase(LnTrim));
        if J >= 0 then
        begin
          Arg := Trim(Copy(LnTrim, J + 22, Length(LnTrim) - (J + 22)));
          if Arg = '' then Arg := 'ALL';
          if I + 2 <= NLines then
            NextMask[I + 2] := NextMask[I + 2] + ',' + UpperCase(Arg);
        end;
      end;
    end
    else
      NLines := 0;

    for I := AWarnings.Count - 1 downto 0 do
    begin
      W := TLintWarning(AWarnings.Items[I]);
      DropIt := StringListContainsCI(GlobalOff, 'ALL') or StringListContainsCI(GlobalOff, W.RuleId);
      if (not DropIt) and (NLines > 0) then
      begin
        LineNo := W.Line;
        if (LineNo >= 1) and (LineNo <= NLines) then
        begin
          if (Pos(',ALL', OffMask[LineNo]) >= 0) or
             (Pos(',' + UpperCase(W.RuleId), OffMask[LineNo]) >= 0) or
             (Pos(',ALL', NextMask[LineNo]) >= 0) or
             (Pos(',' + UpperCase(W.RuleId), NextMask[LineNo]) >= 0) then
            DropIt := True;
        end;
      end;
      if DropIt then
        AWarnings.Delete(I);
    end;
  finally
    Lines.Free();
    ActiveOff.Free();
    GlobalOff.Free();
  end;
end;

function LintJsonStr(const S: string): string;
var
  I: Int;
  B: Byte;
begin
  Result := '"';
  for I := 0 to Length(S) - 1 do
  begin
    B := Byte(S[I]);
    if B = 34 then Result := Result + '\"'
    else if B = 92 then Result := Result + '\\'
    else if B = 10 then Result := Result + '\n'
    else if B = 13 then Result := Result + '\r'
    else if B = 9 then Result := Result + '\t'
    else if B < 32 then Result := Result + ' '
    else Result := Result + Copy(S, I, 1);
  end;
  Result := Result + '"';
end;

procedure WriteLintReportFile(const APath, ASourceFile, AUnitName: string;
  AWarnings: TObjectList);
var
  SB: TStringBuilder;
  FS: TFileOutputStream;
  I: Int;
  W: TLintWarning;
  Txt: string;
  IsJson: Boolean;
begin
  if APath = '' then Exit;
  IsJson := LintEndsWithCI(APath, '.json');
  SB := TStringBuilder.Create();
  try
    if not IsJson then
    begin
      SB.Append('Blaise AST/Semantic Lint Report' + #10);
      SB.Append('Source: ' + ASourceFile + ' (Unit: ' + AUnitName + ')' + #10);
      SB.Append('Warnings: ' + IntToStr(AWarnings.Count) + #10);
      SB.Append('------------------------------------------------------------' + #10);
    end;
    for I := 0 to AWarnings.Count - 1 do
    begin
      W := TLintWarning(AWarnings.Items[I]);
      if IsJson then
      begin
        SB.Append('{"severity":"warning","kind":"lint","rule":' + LintJsonStr(W.RuleId) +
          ',"message":' + LintJsonStr('[' + W.RuleId + '] ' + W.Message) +
          ',"line":' + IntToStr(W.Line) + ',"col":' + IntToStr(W.Col) +
          ',"file":' + LintJsonStr(ASourceFile) +
          ',"unit":' + LintJsonStr(W.UnitName) + '}' + #10);
      end
      else
      begin
        SB.Append('[' + W.RuleId + '] line ' + IntToStr(W.Line) + ' col ' +
          IntToStr(W.Col) + ' (' + W.UnitName + '): ' + W.Message + #10);
      end;
    end;
    Txt := SB.ToString();
  finally
    SB.Free();
  end;

  FS := TFileOutputStream.Create(APath);
  try
    if Length(Txt) > 0 then
      FS.Write(PChar(Pointer(Txt)), Length(Txt));
    FS.Flush();
  finally
    FS.Close();
    FS.Free();
  end;
end;

end.
