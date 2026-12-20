{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

unit blaise.codegen.native.x86_64.opt;

{ Post-emission per-function basic-block and control-flow optimiser for the
  native x86-64 backend.

  Operates strictly within a single emitted function buffer (AT&T syntax,
  #10-separated lines) when OPDF debug info is off and the body contains no
  inline assembler or NoStackFrame contract.  Every pass is strictly local and
  preserves stack alignment, EFLAGS liveness, sub-register aliasing, and
  address-taken stack slots. }

interface

uses
  SysUtils, Classes, StrUtils, Generics.Collections, uStrCompat;

function OptimizeX86_64FunctionAsm(const AAsm: string; AOptLevel: Int = 2): string;

implementation

type
  TRedundantState = class
  public
    RegZero: array[0..15] of Boolean;
    RegAlias: array[0..15] of Int;
    RegSlot: array[0..15] of string;
    SlotNames: TStringList;
    SlotZero: TList<Boolean>;
    SlotReg: TList<Int>;
    SlotLastStore: TList<Int>;
    constructor Create;
    destructor Destroy; override;
    procedure Reset;
    procedure ClearSlots;
    function FindOrAddSlot(const ASlot: string): Int;
    procedure InvalidateReg(AReg: Int);
    procedure InvalidateSlot(const ASlot: string; AClearStore: Boolean);
  end;

function StartsWith(const S, APrefix: string): Boolean;
begin
  Result := StrHead(S, Length(APrefix)) = APrefix;
end;

function EndsWith(const S, ASuffix: string): Boolean;
begin
  if Length(S) < Length(ASuffix) then
    Result := False
  else
    Result := StrCopyTail(S, Length(S) - Length(ASuffix)) = ASuffix;
end;

function TrimCR(const S: string): string;
begin
  Result := S;
  if (Length(Result) > 0) and (StrAt(Result, Length(Result) - 1) = 13) then
    Result := StrHead(Result, Length(Result) - 1);
end;

procedure SplitLinesLF(const AText: string; ALines: TStringList);
var
  I, Start, L: Int;
begin
  ALines.Clear();
  Start := 0;
  L := Length(AText);
  for I := 0 to L - 1 do
  begin
    if StrAt(AText, I) = 10 then
    begin
      ALines.Add(TrimCR(StrCopyFrom(AText, Start, I - Start)));
      Start := I + 1;
    end;
  end;
  if Start < L then
    ALines.Add(TrimCR(StrCopyTail(AText, Start)));
end;

function JoinLinesLF(ALines: TStringList; const ARemoved: array of Boolean): string;
var
  SB: TStringBuilder;
  I: Int;
begin
  SB := TStringBuilder.Create();
  try
    for I := 0 to ALines.Count - 1 do
      if not ARemoved[I] then
        SB.AppendLine(ALines.Strings[I]);
    Result := SB.ToString();
  finally
    SB.Free();
  end;
end;

function IsLabelLine(const S: string): Boolean;
begin
  Result := (Length(S) > 1) and (StrAt(S, 0) <> 9) and
            (StrAt(S, Length(S) - 1) = 58); { ':' }
end;

function IsLocalLabelDef(const S: string): Boolean;
begin
  Result := StartsWith(S, '.L') and (Length(S) > 3) and
            (StrAt(S, Length(S) - 1) = 58) and (StrPos(' ', S) < 0);
end;

function IsDirectiveLine(const S: string): Boolean;
begin
  Result := (Length(S) > 0) and (StrAt(S, 0) = 46) and (not IsLabelLine(S));
end;

function RegIdAny(const AName: string): Int;
begin
  if (AName = '%rax') or (AName = '%eax') or (AName = '%ax') or (AName = '%al') or (AName = '%ah') then Exit(0);
  if (AName = '%rcx') or (AName = '%ecx') or (AName = '%cx') or (AName = '%cl') or (AName = '%ch') then Exit(1);
  if (AName = '%rdx') or (AName = '%edx') or (AName = '%dx') or (AName = '%dl') or (AName = '%dh') then Exit(2);
  if (AName = '%rbx') or (AName = '%ebx') or (AName = '%bx') or (AName = '%bl') or (AName = '%bh') then Exit(3);
  if (AName = '%rsp') or (AName = '%esp') or (AName = '%sp') or (AName = '%spl') then Exit(4);
  if (AName = '%rbp') or (AName = '%ebp') or (AName = '%bp') or (AName = '%bpl') then Exit(5);
  if (AName = '%rsi') or (AName = '%esi') or (AName = '%si') or (AName = '%sil') then Exit(6);
  if (AName = '%rdi') or (AName = '%edi') or (AName = '%di') or (AName = '%dil') then Exit(7);
  if (AName = '%r8')  or (AName = '%r8d')  or (AName = '%r8w')  or (AName = '%r8b')  then Exit(8);
  if (AName = '%r9')  or (AName = '%r9d')  or (AName = '%r9w')  or (AName = '%r9b')  then Exit(9);
  if (AName = '%r10') or (AName = '%r10d') or (AName = '%r10w') or (AName = '%r10b') then Exit(10);
  if (AName = '%r11') or (AName = '%r11d') or (AName = '%r11w') or (AName = '%r11b') then Exit(11);
  if (AName = '%r12') or (AName = '%r12d') or (AName = '%r12w') or (AName = '%r12b') then Exit(12);
  if (AName = '%r13') or (AName = '%r13d') or (AName = '%r13w') or (AName = '%r13b') then Exit(13);
  if (AName = '%r14') or (AName = '%r14d') or (AName = '%r14w') or (AName = '%r14b') then Exit(14);
  if (AName = '%r15') or (AName = '%r15d') or (AName = '%r15w') or (AName = '%r15b') then Exit(15);
  Result := -1;
end;

function RegId64(const AName: string): Int;
begin
  if AName = '%rax' then Exit(0);
  if AName = '%rcx' then Exit(1);
  if AName = '%rdx' then Exit(2);
  if AName = '%rbx' then Exit(3);
  if AName = '%rsi' then Exit(6);
  if AName = '%rdi' then Exit(7);
  if AName = '%r8'  then Exit(8);
  if AName = '%r9'  then Exit(9);
  if AName = '%r10' then Exit(10);
  if AName = '%r11' then Exit(11);
  if AName = '%r12' then Exit(12);
  if AName = '%r13' then Exit(13);
  if AName = '%r14' then Exit(14);
  if AName = '%r15' then Exit(15);
  Result := -1;
end;

function RegId32(const AName: string): Int;
begin
  if AName = '%eax'  then Exit(0);
  if AName = '%ecx'  then Exit(1);
  if AName = '%edx'  then Exit(2);
  if AName = '%ebx'  then Exit(3);
  if AName = '%esi'  then Exit(6);
  if AName = '%edi'  then Exit(7);
  if AName = '%r8d'  then Exit(8);
  if AName = '%r9d'  then Exit(9);
  if AName = '%r10d' then Exit(10);
  if AName = '%r11d' then Exit(11);
  if AName = '%r12d' then Exit(12);
  if AName = '%r13d' then Exit(13);
  if AName = '%r14d' then Exit(14);
  if AName = '%r15d' then Exit(15);
  Result := -1;
end;

function Reg64Of(AId: Int): string;
begin
  case AId of
    0: Result := '%rax';
    1: Result := '%rcx';
    2: Result := '%rdx';
    3: Result := '%rbx';
    6: Result := '%rsi';
    7: Result := '%rdi';
    8: Result := '%r8';
    9: Result := '%r9';
    10: Result := '%r10';
    11: Result := '%r11';
    12: Result := '%r12';
    13: Result := '%r13';
    14: Result := '%r14';
    15: Result := '%r15';
  else
    Result := '';
  end;
end;

function Reg32Of(AId: Int): string;
begin
  case AId of
    0: Result := '%eax';
    1: Result := '%ecx';
    2: Result := '%edx';
    3: Result := '%ebx';
    6: Result := '%esi';
    7: Result := '%edi';
    8: Result := '%r8d';
    9: Result := '%r9d';
    10: Result := '%r10d';
    11: Result := '%r11d';
    12: Result := '%r12d';
    13: Result := '%r13d';
    14: Result := '%r14d';
    15: Result := '%r15d';
  else
    Result := '';
  end;
end;

{ True only for plain negative %rbp stack slots like '-16(%rbp)'. }
function IsNegRbpSlot(const AOp: string): Boolean;
var
  P, I: Int;
begin
  Result := False;
  if (Length(AOp) < 8) or (StrAt(AOp, 0) <> 45) then Exit; { '-' }
  P := StrPos('(%rbp)', AOp);
  if (P < 2) or (P + 6 <> Length(AOp)) then Exit;
  for I := 1 to P - 1 do
    if (StrAt(AOp, I) < 48) or (StrAt(AOp, I) > 57) then Exit;
  Result := True;
end;

function SplitTwoOps(const ARest: string; out AOp1, AOp2: string): Boolean;
var
  P: Int;
begin
  P := StrPos(', ', ARest);
  if P <= 0 then
  begin
    AOp1 := '';
    AOp2 := '';
    Exit(False);
  end;
  AOp1 := StrHead(ARest, P);
  AOp2 := StrCopyTail(ARest, P + 2);
  Result := (StrPos(', ', AOp2) < 0);
end;

function IsPlainUncondJmp(const ALine: string; out ATarget: string): Boolean;
begin
  Result := False;
  ATarget := '';
  if StartsWith(ALine, #9'jmp .L') and (StrPos('*', ALine) < 0) and
     (StrPos('(', ALine) < 0) then
  begin
    ATarget := StrCopyTail(ALine, 5);
    Result := (Length(ATarget) > 2) and (StrPos(' ', ATarget) < 0);
  end;
end;

function InvertCondJmp(const AMnem: string): string;
begin
  if AMnem = 'je' then Exit('jne');
  if AMnem = 'jne' then Exit('je');
  if AMnem = 'jz' then Exit('jnz');
  if AMnem = 'jnz' then Exit('jz');
  if AMnem = 'jl' then Exit('jge');
  if AMnem = 'jge' then Exit('jl');
  if AMnem = 'jle' then Exit('jg');
  if AMnem = 'jg' then Exit('jle');
  if AMnem = 'jb' then Exit('jae');
  if AMnem = 'jae' then Exit('jb');
  if AMnem = 'jbe' then Exit('ja');
  if AMnem = 'ja' then Exit('jbe');
  if AMnem = 'js' then Exit('jns');
  if AMnem = 'jns' then Exit('js');
  if AMnem = 'jo' then Exit('jno');
  if AMnem = 'jno' then Exit('jo');
  if AMnem = 'jp' then Exit('jnp');
  if AMnem = 'jnp' then Exit('jp');
  Result := '';
end;

function IsSignedOrZeroCondJmp(const ALine: string): Boolean;
var
  M, T: string;
begin
  Result := IsCondJmpToLocal(ALine, M, T) and
    ((M = 'je') or (M = 'jne') or (M = 'jz') or (M = 'jnz') or
     (M = 'jl') or (M = 'jle') or (M = 'jg') or (M = 'jge') or
     (M = 'js') or (M = 'jns'));
end;

function IsIntImm(const AOp: string): Boolean;
var
  I, StartIdx: Int;
begin
  Result := False;
  if (Length(AOp) < 2) or (StrAt(AOp, 0) <> 36) then Exit; { '$' }
  StartIdx := 1;
  if StrAt(AOp, 1) = 45 then { '-' }
    StartIdx := 2;
  if StartIdx >= Length(AOp) then Exit;
  for I := StartIdx to Length(AOp) - 1 do
    if (StrAt(AOp, I) < 48) or (StrAt(AOp, I) > 57) then Exit;
  Result := True;
end;

function IsRspSlot(const AOp: string): Boolean;
var
  P, I: Int;
begin
  Result := False;
  P := StrPos('(%rsp)', AOp);
  if (P < 1) or (P + 6 <> Length(AOp)) then Exit;
  for I := 0 to P - 1 do
    if (StrAt(AOp, I) < 48) or (StrAt(AOp, I) > 57) then Exit;
  Result := True;
end;

function IsCondJmpToLocal(const ALine: string; out AMnemonic, ATarget: string): Boolean;
var
  Rest: string;
  Sp: Int;
begin
  Result := False;
  AMnemonic := '';
  ATarget := '';
  if (Length(ALine) < 6) or (StrAt(ALine, 0) <> 9) or (StrAt(ALine, 1) <> 106) then
    Exit; { must start with #9'j' }
  Rest := StrCopyTail(ALine, 1);
  Sp := StrPos(' ', Rest);
  if Sp <= 1 then Exit;
  AMnemonic := StrHead(Rest, Sp);
  if AMnemonic = 'jmp' then Exit;
  ATarget := StrCopyTail(Rest, Sp + 1);
  if StartsWith(ATarget, '.L') and (StrPos(' ', ATarget) < 0) and
     (StrPos('*', ATarget) < 0) and (StrPos('(', ATarget) < 0) then
    Result := True;
end;

function NextLiveIndex(ALines: TStringList; const ARemoved: array of Boolean;
  AFrom: Int): Int;
var
  I: Int;
begin
  for I := AFrom to ALines.Count - 1 do
    if (not ARemoved[I]) and (ALines.Strings[I] <> '') then
      Exit(I);
  Result := -1;
end;

function NextEffectiveLineIndex(ALines: TStringList;
  const ARemoved: array of Boolean; AFrom: Int; ARefLabels: TStringList): Int;
var
  Nxt: Int;
  Lbl: string;
begin
  Nxt := NextLiveIndex(ALines, ARemoved, AFrom);
  while (Nxt >= 0) and IsLocalLabelDef(ALines.Strings[Nxt]) do
  begin
    Lbl := StrHead(ALines.Strings[Nxt], Length(ALines.Strings[Nxt]) - 1);
    if (ARefLabels <> nil) and (ARefLabels.IndexOf(Lbl) >= 0) then
      Break;
    Nxt := NextLiveIndex(ALines, ARemoved, Nxt + 1);
  end;
  Result := Nxt;
end;

{ True when the instruction immediately following does NOT consume EFLAGS.
  Note: even at basic-block boundaries (jmp/callq/ret/leave/.Llabel), Blaise
  functions never preserve EFLAGS across labels or calls. }
function NextLineOverwritesOrIgnoresFlags(ALines: TStringList;
  const ARemoved: array of Boolean; AIdx: Int; ARefLabels: TStringList): Boolean;
var
  Nxt: Int;
  S: string;
begin
  Nxt := NextEffectiveLineIndex(ALines, ARemoved, AIdx + 1, ARefLabels);
  if Nxt < 0 then Exit(True);
  S := ALines.Strings[Nxt];
  if IsLabelLine(S) or IsDirectiveLine(S) then Exit(True);
  Result :=
    StartsWith(S, #9'mov') or StartsWith(S, #9'leaq ') or
    StartsWith(S, #9'pushq ') or StartsWith(S, #9'popq ') or
    StartsWith(S, #9'xor') or StartsWith(S, #9'cmp') or
    StartsWith(S, #9'test') or StartsWith(S, #9'callq ') or
    StartsWith(S, #9'jmp ') or (S = #9'ret') or (S = #9'leave');
end;

function IsArcFuncSym(const ASym: string; out AKind: Int; out AIsRelease: Boolean): Boolean;
begin
  Result := True;
  if ASym = '_StringAddRef' then begin AKind := 1; AIsRelease := False; Exit; end;
  if ASym = '_StringRelease' then begin AKind := 1; AIsRelease := True; Exit; end;
  if ASym = '_ClassAddRef' then begin AKind := 2; AIsRelease := False; Exit; end;
  if ASym = '_ClassRelease' then begin AKind := 2; AIsRelease := True; Exit; end;
  if ASym = '_DynArrayAddRef' then begin AKind := 3; AIsRelease := False; Exit; end;
  if ASym = '_DynArrayRelease' then begin AKind := 3; AIsRelease := True; Exit; end;
  AKind := 0;
  AIsRelease := False;
  Result := False;
end;

function IsStableOperandAcrossArcCall(const AOp: string;
  AAddrTaken: TStringList): Boolean;
var
  Rid: Int;
begin
  Rid := RegId64(AOp);
  if (Rid = 3) or (Rid = 12) or (Rid = 13) or (Rid = 14) or (Rid = 15) then
    Exit(True);
  Result := IsNegRbpSlot(AOp) and (AAddrTaken.IndexOf(AOp) < 0);
end;

{ ---- TRedundantState ---- }

constructor TRedundantState.Create;
begin
  inherited Create();
  Self.SlotNames := TStringList.Create();
  Self.SlotNames.CaseSensitive := True;
  Self.SlotZero := TList<Boolean>.Create();
  Self.SlotReg := TList<Int>.Create();
  Self.SlotLastStore := TList<Int>.Create();
  Self.Reset();
end;

destructor TRedundantState.Destroy;
begin
  Self.SlotLastStore.Free();
  Self.SlotReg.Free();
  Self.SlotZero.Free();
  Self.SlotNames.Free();
  inherited Destroy();
end;

procedure TRedundantState.Reset;
var
  I: Int;
begin
  for I := 0 to 15 do
  begin
    Self.RegZero[I] := False;
    Self.RegAlias[I] := -1;
    Self.RegSlot[I] := '';
  end;
  Self.SlotNames.Clear();
  Self.SlotZero.Clear();
  Self.SlotReg.Clear();
  Self.SlotLastStore.Clear();
end;

procedure TRedundantState.ClearSlots;
var
  I: Int;
begin
  Self.SlotNames.Clear();
  Self.SlotZero.Clear();
  Self.SlotReg.Clear();
  Self.SlotLastStore.Clear();
  for I := 0 to 15 do
    Self.RegSlot[I] := '';
end;

function TRedundantState.FindOrAddSlot(const ASlot: string): Int;
begin
  Result := Self.SlotNames.IndexOf(ASlot);
  if Result < 0 then
  begin
    Result := Self.SlotNames.Add(ASlot);
    Self.SlotZero.Add(False);
    Self.SlotReg.Add(-1);
    Self.SlotLastStore.Add(-1);
  end;
end;

procedure TRedundantState.InvalidateReg(AReg: Int);
var
  I: Int;
begin
  if (AReg < 0) or (AReg > 15) then Exit;
  Self.RegZero[AReg] := False;
  Self.RegAlias[AReg] := -1;
  Self.RegSlot[AReg] := '';
  for I := 0 to 15 do
    if Self.RegAlias[I] = AReg then
      Self.RegAlias[I] := -1;
  for I := 0 to Self.SlotReg.Count - 1 do
    if Self.SlotReg[I] = AReg then
      Self.SlotReg.SetItem(I, -1);
end;

procedure TRedundantState.InvalidateSlot(const ASlot: string; AClearStore: Boolean);
var
  Idx, I: Int;
begin
  Idx := Self.SlotNames.IndexOf(ASlot);
  if Idx >= 0 then
  begin
    Self.SlotZero.SetItem(Idx, False);
    Self.SlotReg.SetItem(Idx, -1);
    if AClearStore then
      Self.SlotLastStore.SetItem(Idx, -1);
  end;
  for I := 0 to 15 do
    if Self.RegSlot[I] = ASlot then
      Self.RegSlot[I] := '';
end;

{ Collect every negative %rbp offset whose address is taken via leaq. }
procedure CollectAddrTakenSlots(ALines: TStringList; AOut: TStringList);
var
  I, Cp: Int;
  S, Op1, Op2: string;
begin
  AOut.Clear();
  for I := 0 to ALines.Count - 1 do
  begin
    S := ALines.Strings[I];
    if StartsWith(S, #9'leaq ') then
    begin
      if SplitTwoOps(StrCopyTail(S, 6), Op1, Op2) and IsNegRbpSlot(Op1) then
        if AOut.IndexOf(Op1) < 0 then
          AOut.Add(Op1);
    end;
  end;
end;

{ If the line contains any negative %rbp slot (as operand), mark it read by
  clearing its pending dead-store index, and if AInvalidate is True, drop cached
  value for that slot too. }
procedure TouchLineRbpSlots(ALines: TStringList; AIdx: Int; AState: TRedundantState;
  AInvalidate: Boolean);
var
  I, Len, P, J: Int;
  S, Cand: string;
  SIdx: Int;
begin
  S := ALines.Strings[AIdx];
  P := StrPos('(%rbp)', S);
  if P < 0 then Exit;
  Len := Length(S);
  { Scan for all -N(%rbp) substrings in S without mutating offset base }
  I := 0;
  while I <= Len - 8 do
  begin
    if StrAt(S, I) = 45 then { '-' }
    begin
      J := I + 1;
      while (J < Len) and (StrAt(S, J) >= 48) and (StrAt(S, J) <= 57) do
        Inc(J);
      if (J > I + 1) and (J + 6 <= Len) and
         (StrCopyFrom(S, J, 6) = '(%rbp)') then
      begin
        Cand := StrCopyFrom(S, I, (J + 6) - I);
        if IsNegRbpSlot(Cand) then
        begin
          if AInvalidate then
            AState.InvalidateSlot(Cand, True)
          else
          begin
            SIdx := AState.SlotNames.IndexOf(Cand);
            if SIdx >= 0 then
              AState.SlotLastStore.SetItem(SIdx, -1);
          end;
        end;
        I := J + 6;
        Continue;
      end;
    end;
    Inc(I);
  end;
end;

procedure InvalidateDestRegInGenericLine(const ALine: string; AState: TRedundantState);
var
  Sp, Cp: Int;
  Rest, Op1, Op2: string;
  R: Int;
begin
  if (Length(ALine) < 2) or (StrAt(ALine, 0) <> 9) then Exit;
  Sp := StrPos(' ', ALine);
  if Sp < 0 then
  begin
    AState.Reset();
    Exit;
  end;
  Rest := StrCopyTail(ALine, Sp + 1);
  Cp := StrPos(', ', Rest);
  if Cp >= 0 then
  begin
    Op1 := StrHead(Rest, Cp);
    Op2 := StrCopyTail(Rest, Cp + 2);
    if (StrPos(', ', Op2) >= 0) or StartsWith(ALine, #9'xchg') then
    begin
      AState.Reset();
      Exit;
    end;
    if StartsWith(ALine, #9'cmp') or StartsWith(ALine, #9'test') or
       StartsWith(ALine, #9'ucomi') or StartsWith(ALine, #9'comi') then
      Exit; { read-only comparison, writes flags only }
    R := RegIdAny(Op2);
    if R >= 0 then
      AState.InvalidateReg(R)
    else if (StrPos('(%', Op2) >= 0) and (not IsNegRbpSlot(Op2)) then
      { Store to unknown pointer: may alias memory, reset slot caches }
      AState.ClearSlots()
    else if IsNegRbpSlot(Op2) then
      AState.InvalidateSlot(Op2, True);
  end
  else
  begin
    if StartsWith(ALine, #9'popq ') then
    begin
      R := RegIdAny(Rest);
      if R >= 0 then
        AState.InvalidateReg(R);
    end
    else if StartsWith(ALine, #9'pushq ') then
      { read-only on operand }
    else
      AState.Reset();
  end;
end;

{ Collect every '.L...' symbol referenced as a jump/branch/address operand
  inside the function body.  A local label NOT in this set (such as pure
  unwind/coverage marker labels .Ls/.Lc/.Le) has no incoming control flow,
  so basic-block optimisation passes straight through it — preserving
  byte-for-byte identical instructions with and without unwind tables. }
procedure CollectRefLocalLabels(ALines: TStringList; const ARemoved: array of Boolean;
  AOut: TStringList);
var
  I, P, J, Len: Int;
  S, Lbl: string;
begin
  AOut.Clear();
  for I := 0 to ALines.Count - 1 do
  begin
    if ARemoved[I] then Continue;
    S := ALines.Strings[I];
    if (S = '') or IsLabelLine(S) or IsDirectiveLine(S) then Continue;
    Len := Length(S);
    if StrPos('.L', S) >= 0 then
    begin
      J := 0;
      while J <= Len - 3 do
      begin
        if (StrAt(S, J) = 46) and (StrAt(S, J + 1) = 76) then
        begin
          P := J + 2;
          while (P < Len) and
                (((StrAt(S, P) >= 97) and (StrAt(S, P) <= 122)) or
                 ((StrAt(S, P) >= 65) and (StrAt(S, P) <= 90)) or
                 ((StrAt(S, P) >= 48) and (StrAt(S, P) <= 57)) or
                 (StrAt(S, P) = 95)) do
            Inc(P);
          if P > J + 2 then
          begin
            Lbl := StrCopyFrom(S, J, P - J);
            if AOut.IndexOf(Lbl) < 0 then
              AOut.Add(Lbl);
          end;
          J := P;
          Continue;
        end;
        Inc(J);
      end;
    end;
  end;
end;

procedure RunPass1ControlFlow(ALines: TStringList; var ARemoved: array of Boolean);
var
  I, J, K, Hops: Int;
  TrampSrc, TrampDst, RefLabels: TStringList;
  Lbl, Target, ElseTarget, Mnem, InvMnem, Cur: string;
  Idx, Nxt: Int;
  Dead, PrevEnded: Boolean;
begin
  { 1a. Build label -> unconditional-jump trampoline map }
  TrampSrc := TStringList.Create();
  TrampSrc.CaseSensitive := True;
  TrampDst := TStringList.Create();
  RefLabels := TStringList.Create();
  RefLabels.CaseSensitive := True;
  try
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      Cur := ALines.Strings[I];
      if IsLocalLabelDef(Cur) then
      begin
        Lbl := StrHead(Cur, Length(Cur) - 1);
        Nxt := NextLiveIndex(ALines, ARemoved, I + 1);
        if (Nxt >= 0) and IsPlainUncondJmp(ALines.Strings[Nxt], Target) and
           (Target <> Lbl) then
        begin
          TrampSrc.Add(Lbl);
          TrampDst.Add(Target);
        end;
      end;
    end;

    if TrampSrc.Count > 0 then
    begin
      for I := 0 to ALines.Count - 1 do
      begin
        if ARemoved[I] then Continue;
        Cur := ALines.Strings[I];
        if IsPlainUncondJmp(Cur, Target) then
        begin
          for Hops := 1 to 8 do
          begin
            Idx := TrampSrc.IndexOf(Target);
            if Idx < 0 then Break;
            Target := TrampDst.Strings[Idx];
          end;
          ALines.Strings[I] := #9'jmp ' + Target;
        end
        else if IsCondJmpToLocal(Cur, Mnem, Target) then
        begin
          for Hops := 1 to 8 do
          begin
            Idx := TrampSrc.IndexOf(Target);
            if Idx < 0 then Break;
            Target := TrampDst.Strings[Idx];
          end;
          ALines.Strings[I] := #9 + Mnem + ' ' + Target;
        end;
      end;
    end;

    { 1b. Remove unreachable instructions after unconditional jmp or ret FIRST }
    Dead := False;
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      Cur := ALines.Strings[I];
      if Cur = '' then Continue;
      if IsLabelLine(Cur) or IsDirectiveLine(Cur) then
      begin
        Dead := False;
        Continue;
      end;
      if Dead then
      begin
        ARemoved[I] := True;
        Continue;
      end;
      if IsPlainUncondJmp(Cur, Target) or (Cur = #9'ret') then
        Dead := True;
    end;

    { 1e. Conditional branch inversion:
          jcc .Lthen ; jmp .Lelse ; [.Lunw_*:] .Lthen: -> j!cc .Lelse }
    CollectRefLocalLabels(ALines, ARemoved, RefLabels);
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      if IsCondJmpToLocal(ALines.Strings[I], Mnem, Target) then
      begin
        InvMnem := InvertCondJmp(Mnem);
        if InvMnem = '' then Continue;
        J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, RefLabels);
        if (J >= 0) and IsPlainUncondJmp(ALines.Strings[J], ElseTarget) and
           (ElseTarget <> Target) then
        begin
          K := NextLiveIndex(ALines, ARemoved, J + 1);
          while (K >= 0) and IsLocalLabelDef(ALines.Strings[K]) and
                (ALines.Strings[K] <> (Target + ':')) and
                (RefLabels.IndexOf(StrHead(ALines.Strings[K], Length(ALines.Strings[K]) - 1)) < 0) do
            K := NextLiveIndex(ALines, ARemoved, K + 1);
          if (K >= 0) and (ALines.Strings[K] = (Target + ':')) then
          begin
            ALines.Strings[I] := #9 + InvMnem + ' ' + ElseTarget;
            ARemoved[J] := True;
          end;
        end;
      end;
    end;

    { 1d. Remove dead unreferenced local-label blocks (non-unwind) following jmp/ret }
    CollectRefLocalLabels(ALines, ARemoved, RefLabels);
    PrevEnded := False;
    Dead := False;
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      Cur := ALines.Strings[I];
      if Cur = '' then Continue;
      if IsDirectiveLine(Cur) then
      begin
        PrevEnded := False;
        Dead := False;
        Continue;
      end;
      if IsLabelLine(Cur) then
      begin
        if IsLocalLabelDef(Cur) and (not StartsWith(Cur, '.Lunw_')) and
           PrevEnded and
           (RefLabels.IndexOf(StrHead(Cur, Length(Cur) - 1)) < 0) then
        begin
          ARemoved[I] := True;
          Dead := True;
        end
        else if IsLocalLabelDef(Cur) and StartsWith(Cur, '.Lunw_') then
          { Keep unwind markers intact; Dead/PrevEnded unchanged }
        else
        begin
          PrevEnded := False;
          Dead := False;
        end;
        Continue;
      end;
      if Dead then
      begin
        ARemoved[I] := True;
        Continue;
      end;
      PrevEnded := IsPlainUncondJmp(Cur, Target) or (Cur = #9'ret');
    end;

    { 1c. Remove jmp .Lfoo immediately before .Lfoo: (skipping unreferenced .Lunw_*) }
    CollectRefLocalLabels(ALines, ARemoved, RefLabels);
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      if IsPlainUncondJmp(ALines.Strings[I], Target) then
      begin
        J := NextLiveIndex(ALines, ARemoved, I + 1);
        while (J >= 0) and IsLocalLabelDef(ALines.Strings[J]) and
              (ALines.Strings[J] <> (Target + ':')) and
              (RefLabels.IndexOf(StrHead(ALines.Strings[J], Length(ALines.Strings[J]) - 1)) < 0) do
          J := NextLiveIndex(ALines, ARemoved, J + 1);
        if (J >= 0) and (ALines.Strings[J] = (Target + ':')) then
          ARemoved[I] := True;
      end;
    end;
  finally
    RefLabels.Free();
    TrampDst.Free();
    TrampSrc.Free();
  end;
end;

procedure RunPass2BasicBlock(ALines: TStringList; var ARemoved: array of Boolean;
  AAddrTaken, ARefLabels: TStringList);
var
  State: TRedundantState;
  I, J, K, R1, R2, SIdx, Kind1, Kind2: Int;
  Line, Rest, Op1, Op2, Sym, NextLine, Rest2, Op2a, Op2b, Sym2: string;
  IsRel1, IsRel2, Handled: Boolean;
begin
  State := TRedundantState.Create();
  try
    for I := 0 to ALines.Count - 1 do
    begin
      if ARemoved[I] then Continue;
      Line := ALines.Strings[I];
      if Line = '' then Continue;
      if IsDirectiveLine(Line) then
      begin
        State.Reset();
        Continue;
      end;
      if IsLabelLine(Line) then
      begin
        if IsLocalLabelDef(Line) and
           (ARefLabels.IndexOf(StrHead(Line, Length(Line) - 1)) < 0) then
          Continue;
        State.Reset();
        Continue;
      end;

      { Immediate AddRef + Release pair cancellation on stable operand:
          movq <X>, %rdi ; callq _*AddRef ; movq <X>, %rdi ; callq _*Release
        Note: only fires when <X> is callee-saved GPR or non-addr-taken slot. }
      if StartsWith(Line, #9'movq ') and
         SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) and
         (Op2 = '%rdi') and IsStableOperandAcrossArcCall(Op1, AAddrTaken) then
      begin
        J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, ARefLabels);
        if (J >= 0) and StartsWith(ALines.Strings[J], #9'callq ') then
        begin
          Sym := StrCopyTail(ALines.Strings[J], 7);
          if IsArcFuncSym(Sym, Kind1, IsRel1) and (not IsRel1) then
          begin
            K := NextEffectiveLineIndex(ALines, ARemoved, J + 1, ARefLabels);
            if (K >= 0) and StartsWith(ALines.Strings[K], #9'movq ') and
               SplitTwoOps(StrCopyTail(ALines.Strings[K], 6), Op2a, Op2b) and
               (Op2a = Op1) and (Op2b = '%rdi') then
            begin
              R2 := NextEffectiveLineIndex(ALines, ARemoved, K + 1, ARefLabels);
              if (R2 >= 0) and StartsWith(ALines.Strings[R2], #9'callq ') then
              begin
                Sym2 := StrCopyTail(ALines.Strings[R2], 7);
                if IsArcFuncSym(Sym2, Kind2, IsRel2) and IsRel2 and
                   (Kind1 = Kind2) then
                begin
                  { Both AddRef and Release cancel completely! Check if %rdi load
                    at I is dead (safe if next live instr writes or ignores %rdi) }
                  ARemoved[J] := True;
                  ARemoved[K] := True;
                  ARemoved[R2] := True;
                  NextLine := '';
                  R1 := NextEffectiveLineIndex(ALines, ARemoved, R2 + 1, ARefLabels);
                  if R1 >= 0 then NextLine := ALines.Strings[R1];
                  if (R1 < 0) or IsLabelLine(NextLine) or
                     StartsWith(NextLine, #9'callq ') or
                     (NextLine = #9'ret') or (NextLine = #9'leave') or
                     (StartsWith(NextLine, #9'mov') and
                      SplitTwoOps(StrCopyTail(NextLine, 6), Op2a, Op2b) and
                      (Op2b = '%rdi') and (StrPos('%rdi', Op2a) < 0) and
                      (StrPos('%edi', Op2a) < 0)) then
                    ARemoved[I] := True
                  else
                  begin
                    { Keep movq Op1, %rdi updated cleanly in block state }
                    State.Reset();
                  end;
                  State.InvalidateReg(7);
                  Continue;
                end;
              end;
            end;
          end;
        end;
      end;

      { Call / control-flow boundaries }
      if StartsWith(Line, #9'callq ') then
      begin
        Sym := StrCopyTail(Line, 7);
        if IsArcFuncSym(Sym, Kind1, IsRel1) and State.RegZero[7] then
        begin
          { Calling _*AddRef(nil) or _*Release(nil) is a verified no-op! }
          ARemoved[I] := True;
          Continue;
        end;
        State.Reset();
        Continue;
      end;

      if StartsWith(Line, #9'jmp ') or
         ((StrAt(Line, 0) = 9) and (StrAt(Line, 1) = 106)) or
         (Line = #9'ret') or (Line = #9'leave') then
      begin
        State.Reset();
        Continue;
      end;

      Handled := False;

      { xorl %e, %e zeros 64-bit register R }
      if StartsWith(Line, #9'xorl ') and
         SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) and (Op1 = Op2) then
      begin
        R1 := RegId32(Op1);
        if R1 >= 0 then
        begin
          if State.RegZero[R1] and NextLineOverwritesOrIgnoresFlags(ALines, ARemoved, I, ARefLabels) then
            ARemoved[I] := True
          else
          begin
            State.InvalidateReg(R1);
            State.RegZero[R1] := True;
          end;
          Handled := True;
        end;
      end
      else if StartsWith(Line, #9'movl $0, ') then
      begin
        Op2 := StrCopyTail(Line, 10);
        R2 := RegId32(Op2);
        if R2 >= 0 then
        begin
          if State.RegZero[R2] then
            ARemoved[I] := True
          else
          begin
            State.InvalidateReg(R2);
            State.RegZero[R2] := True;
            if NextLineOverwritesOrIgnoresFlags(ALines, ARemoved, I, ARefLabels) then
              ALines.Strings[I] := #9'xorl ' + Reg32Of(R2) + ', ' + Reg32Of(R2);
          end;
          Handled := True;
        end;
      end
      else if StartsWith(Line, #9'addq ') and
              SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) and
              IsIntImm(Op1) then
      begin
        { Field-offset folding:
            addq $K, %r ; movX (%r), %r -> movX K(%r), %r }
        R1 := RegId64(Op2);
        if R1 >= 0 then
        begin
          J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, ARefLabels);
          if J >= 0 then
          begin
            NextLine := ALines.Strings[J];
            Op2a := ''; Op2b := '';
            Rest := '(' + Reg64Of(R1) + ')';
            if ((StartsWith(NextLine, #9'movq ') and
                 SplitTwoOps(StrCopyTail(NextLine, 6), Op2a, Op2b) and
                 (Op2a = Rest) and (Op2b = Reg64Of(R1))) or
                (StartsWith(NextLine, #9'movl ') and
                 SplitTwoOps(StrCopyTail(NextLine, 6), Op2a, Op2b) and
                 (Op2a = Rest) and (Op2b = Reg32Of(R1))) or
                (StartsWith(NextLine, #9'movslq ') and
                 SplitTwoOps(StrCopyTail(NextLine, 8), Op2a, Op2b) and
                 (Op2a = Rest) and (Op2b = Reg64Of(R1))) or
                (StartsWith(NextLine, #9'movzbl ') and
                 SplitTwoOps(StrCopyTail(NextLine, 8), Op2a, Op2b) and
                 (Op2a = Rest) and (Op2b = Reg32Of(R1)))) and
               NextLineOverwritesOrIgnoresFlags(ALines, ARemoved, J, ARefLabels) then
            begin
              Sym := StrCopyTail(Op1, 1); { strip leading '$' }
              K := StrPos('(', NextLine);
              ALines.Strings[J] := StrHead(NextLine, K) + Sym + StrCopyTail(NextLine, K);
              ARemoved[I] := True;
              State.InvalidateReg(R1);
              Handled := True;
            end;
          end;
        end;
      end
      else if StartsWith(Line, #9'cmpq $0, ') or StartsWith(Line, #9'cmpl $0, ') then
      begin
        J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, ARefLabels);
        if (J >= 0) and IsSignedOrZeroCondJmp(ALines.Strings[J]) then
        begin
          Op1 := StrCopyTail(Line, 10);
          if StartsWith(Line, #9'cmpq ') then
          begin
            if RegId64(Op1) >= 0 then
              ALines.Strings[I] := #9'testq ' + Op1 + ', ' + Op1;
          end
          else if RegId32(Op1) >= 0 then
            ALines.Strings[I] := #9'testl ' + Op1 + ', ' + Op1;
          Handled := True;
        end;
      end
      else if StartsWith(Line, #9'movq ') and
              SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) then
      begin
        { Win64 stack-staging forwarding:
            movq %r1, D(%rsp) ; movq D(%rsp), %r2 -> keep store, forward reload }
        R1 := RegId64(Op1);
        if (R1 >= 0) and IsRspSlot(Op2) then
        begin
          J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, ARefLabels);
          if (J >= 0) and StartsWith(ALines.Strings[J], #9'movq ') and
             SplitTwoOps(StrCopyTail(ALines.Strings[J], 6), Op2a, Op2b) and
             (Op2a = Op2) then
          begin
            R2 := RegId64(Op2b);
            if R2 >= 0 then
            begin
              if R1 = R2 then
                ARemoved[J] := True
              else
                ALines.Strings[J] := #9'movq ' + Reg64Of(R1) + ', ' + Reg64Of(R2);
            end;
          end;
        end;
        if Op1 = '$0' then
        begin
          R2 := RegId64(Op2);
          if R2 >= 0 then
          begin
            if State.RegZero[R2] then
              ARemoved[I] := True
            else
            begin
              State.InvalidateReg(R2);
              State.RegZero[R2] := True;
              if NextLineOverwritesOrIgnoresFlags(ALines, ARemoved, I, ARefLabels) then
                ALines.Strings[I] := #9'xorl ' + Reg32Of(R2) + ', ' + Reg32Of(R2);
            end;
            Handled := True;
          end
          else if IsNegRbpSlot(Op2) and (AAddrTaken.IndexOf(Op2) < 0) then
          begin
            SIdx := State.FindOrAddSlot(Op2);
            if State.SlotZero[SIdx] then
              ARemoved[I] := True
            else
            begin
              if State.SlotLastStore[SIdx] >= 0 then
                ARemoved[State.SlotLastStore[SIdx]] := True;
              State.InvalidateSlot(Op2, False);
              State.SlotZero.SetItem(SIdx, True);
              State.SlotLastStore.SetItem(SIdx, I);
            end;
            Handled := True;
          end;
        end
        else
        begin
          R1 := RegId64(Op1);
          R2 := RegId64(Op2);
          if (R1 >= 0) and (R2 >= 0) then
          begin
            { movq %r1, %r2 }
            if (R1 = R2) or (State.RegAlias[R2] = R1) or
               (State.RegZero[R1] and State.RegZero[R2]) or
               ((State.RegSlot[R1] <> '') and (State.RegSlot[R1] = State.RegSlot[R2])) then
              ARemoved[I] := True
            else
            begin
              Op2a := State.RegSlot[R1];
              IsRel1 := State.RegZero[R1];
              State.InvalidateReg(R2);
              State.RegAlias[R2] := R1;
              State.RegZero[R2] := IsRel1;
              State.RegSlot[R2] := Op2a;
            end;
            Handled := True;
          end
          else if IsNegRbpSlot(Op1) and (AAddrTaken.IndexOf(Op1) < 0) and (R2 >= 0) then
          begin
            { movq -N(%rbp), %r2 }
            SIdx := State.FindOrAddSlot(Op1);
            State.SlotLastStore.SetItem(SIdx, -1); { slot read }
            if (State.SlotReg[SIdx] = R2) or (State.RegSlot[R2] = Op1) then
              ARemoved[I] := True
            else if State.SlotZero[SIdx] then
            begin
              if State.RegZero[R2] then
                ARemoved[I] := True
              else
              begin
                if NextLineOverwritesOrIgnoresFlags(ALines, ARemoved, I, ARefLabels) then
                  ALines.Strings[I] := #9'xorl ' + Reg32Of(R2) + ', ' + Reg32Of(R2)
                else
                  ALines.Strings[I] := #9'movq $0, ' + Reg64Of(R2);
                State.InvalidateReg(R2);
                State.RegZero[R2] := True;
                State.RegSlot[R2] := Op1;
              end;
            end
            else if (State.SlotReg[SIdx] >= 0) and (Reg64Of(State.SlotReg[SIdx]) <> '') then
            begin
              R1 := State.SlotReg[SIdx];
              ALines.Strings[I] := #9'movq ' + Reg64Of(R1) + ', ' + Reg64Of(R2);
              State.InvalidateReg(R2);
              State.RegAlias[R2] := R1;
              State.RegSlot[R2] := Op1;
              State.RegZero[R2] := State.RegZero[R1];
            end
            else
            begin
              State.InvalidateReg(R2);
              State.RegSlot[R2] := Op1;
              State.SlotReg.SetItem(SIdx, R2);
            end;
            Handled := True;
          end
          else if (R1 >= 0) and IsNegRbpSlot(Op2) and (AAddrTaken.IndexOf(Op2) < 0) then
          begin
            { movq %r1, -N(%rbp) }
            SIdx := State.FindOrAddSlot(Op2);
            if (State.SlotReg[SIdx] = R1) or
               (State.RegZero[R1] and State.SlotZero[SIdx]) then
              ARemoved[I] := True
            else
            begin
              if State.SlotLastStore[SIdx] >= 0 then
                ARemoved[State.SlotLastStore[SIdx]] := True;
              IsRel1 := State.RegZero[R1];
              State.InvalidateSlot(Op2, False);
              State.SlotReg.SetItem(SIdx, R1);
              State.SlotZero.SetItem(SIdx, IsRel1);
              State.SlotLastStore.SetItem(SIdx, I);
              State.RegSlot[R1] := Op2;
            end;
            Handled := True;
          end;
        end;
      end;

      if not Handled then
      begin
        { Any other instruction: mark any referenced -N(%rbp) read/invalidated,
          and invalidate destination register aliases. }
        TouchLineRbpSlots(ALines, I, State, True);
        InvalidateDestRegInGenericLine(Line, State);
      end;
    end;
  finally
    State.Free();
  end;
end;

function TryParsePosInt32(const AOp: string; out AVal: Int64): Boolean;
var
  I, C: Int;
  V: Int64;
begin
  Result := False;
  AVal := 0;
  if (Length(AOp) < 2) or (StrAt(AOp, 0) <> 36) then Exit; { '$' }
  V := 0;
  for I := 1 to Length(AOp) - 1 do
  begin
    C := StrAt(AOp, I);
    if (C < 48) or (C > 57) then Exit;
    V := V * 10 + (C - 48);
    if V > 2147483647 then Exit;
  end;
  AVal := V;
  Result := True;
end;

function Pow2ShiftAmount(AVal: Int64): Int;
begin
  case AVal of
    2:   Result := 1;
    4:   Result := 2;
    8:   Result := 3;
    16:  Result := 4;
    32:  Result := 5;
    64:  Result := 6;
    128: Result := 7;
    256: Result := 8;
  else
    Result := -1;
  end;
end;

function FlagsDeadAfter(ALines: TStringList; const ARemoved: array of Boolean;
  AIdx: Int; ARefLabels: TStringList): Boolean;
var
  Cur, Step: Int;
  S: string;
begin
  Cur := AIdx;
  for Step := 1 to 6 do
  begin
    Cur := NextEffectiveLineIndex(ALines, ARemoved, Cur + 1, ARefLabels);
    if Cur < 0 then Exit(True);
    S := ALines.Strings[Cur];
    if IsLabelLine(S) or IsDirectiveLine(S) then Exit(True);
    if StartsWith(S, #9'cmp') or StartsWith(S, #9'test') or
       StartsWith(S, #9'xor') or StartsWith(S, #9'callq ') or
       StartsWith(S, #9'jmp ') or (S = #9'ret') or (S = #9'leave') then
      Exit(True);
    if StartsWith(S, #9'mov') or StartsWith(S, #9'leaq ') or
       StartsWith(S, #9'pushq ') or StartsWith(S, #9'popq ') then
      Continue;
    Exit(False);
  end;
  Result := False;
end;

procedure RunPass3Peephole(ALines: TStringList; var ARemoved: array of Boolean;
  ARefLabels: TStringList);
var
  I, J, R1, R2, Sh: Int;
  Line, Op1, Op2, Op2a, Op2b: string;
  Imm: Int64;
begin
  for I := 0 to ALines.Count - 1 do
  begin
    if ARemoved[I] then Continue;
    Line := ALines.Strings[I];
    if (Line = '') or IsLabelLine(Line) or IsDirectiveLine(Line) then Continue;

    { 3a. movq $0 / movl $0, %r -> xorl %r32, %r32 when flags are dead (else movl $0);
          and movq $K, %r64 (1 <= K <= 2147483647) -> movl $K, %r32. }
    if StartsWith(Line, #9'movq $0, ') then
    begin
      R2 := RegId64(StrCopyTail(Line, 10));
      if R2 >= 0 then
      begin
        if FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
          ALines.Strings[I] := #9'xorl ' + Reg32Of(R2) + ', ' + Reg32Of(R2)
        else
          ALines.Strings[I] := #9'movl $0, ' + Reg32Of(R2);
        Continue;
      end;
    end;
    if StartsWith(Line, #9'movl $0, ') then
    begin
      R2 := RegId32(StrCopyTail(Line, 10));
      if (R2 >= 0) and FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
      begin
        ALines.Strings[I] := #9'xorl ' + Reg32Of(R2) + ', ' + Reg32Of(R2);
        Continue;
      end;
    end;
    if StartsWith(Line, #9'movq $') and
       SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) and
       TryParsePosInt32(Op1, Imm) and (Imm > 0) then
    begin
      R2 := RegId64(Op2);
      if R2 >= 0 then
      begin
        ALines.Strings[I] := #9'movl ' + Op1 + ', ' + Reg32Of(R2);
        Continue;
      end;
    end;

    { 3b. imulq $2^k, %r64 -> shlq $k, %r64 when EFLAGS are dead afterwards. }
    if StartsWith(Line, #9'imulq $') and
       SplitTwoOps(StrCopyTail(Line, 7), Op1, Op2) and
       TryParsePosInt32(Op1, Imm) then
    begin
      R2 := RegId64(Op2);
      Sh := Pow2ShiftAmount(Imm);
      if (R2 >= 0) and (Sh > 0) and FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
      begin
        ALines.Strings[I] := #9'shlq $' + IntToStr(Sh) + ', ' + Reg64Of(R2);
        Continue;
      end;
    end;

    { 3c. Identity arithmetic with $0, and +/-$1 -> incq/decq when flags are dead. }
    if (StartsWith(Line, #9'addq $0, ') or StartsWith(Line, #9'subq $0, ') or
        StartsWith(Line, #9'orq $0, ')) and
       FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
    begin
      ARemoved[I] := True;
      Continue;
    end;
    if StartsWith(Line, #9'addq $1, ') and
       FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
    begin
      R2 := RegId64(StrCopyTail(Line, 10));
      if R2 >= 0 then
      begin
        ALines.Strings[I] := #9'incq ' + Reg64Of(R2);
        Continue;
      end;
    end;
    if StartsWith(Line, #9'subq $1, ') and
       FlagsDeadAfter(ALines, ARemoved, I, ARefLabels) then
    begin
      R2 := RegId64(StrCopyTail(Line, 10));
      if R2 >= 0 then
      begin
        ALines.Strings[I] := #9'decq ' + Reg64Of(R2);
        Continue;
      end;
    end;

    { 3d. Re-check cmp $0 -> test when followed by signed/zero conditional jump. }
    if StartsWith(Line, #9'cmpq $0, ') or StartsWith(Line, #9'cmpl $0, ') then
    begin
      J := NextEffectiveLineIndex(ALines, ARemoved, I + 1, ARefLabels);
      if (J >= 0) and IsSignedOrZeroCondJmp(ALines.Strings[J]) then
      begin
        Op1 := StrCopyTail(Line, 10);
        if StartsWith(Line, #9'cmpq ') and (RegId64(Op1) >= 0) then
          ALines.Strings[I] := #9'testq ' + Op1 + ', ' + Op1
        else if StartsWith(Line, #9'cmpl ') and (RegId32(Op1) >= 0) then
          ALines.Strings[I] := #9'testl ' + Op1 + ', ' + Op1;
        Continue;
      end;
    end;

    { 3e. Adjacent pushq %r1 ; popq %r2 (strictly contiguous live lines). }
    if StartsWith(Line, #9'pushq ') then
    begin
      Op1 := StrCopyTail(Line, 7);
      R1 := RegId64(Op1);
      if R1 >= 0 then
      begin
        J := NextLiveIndex(ALines, ARemoved, I + 1);
        if (J >= 0) and StartsWith(ALines.Strings[J], #9'popq ') then
        begin
          Op2 := StrCopyTail(ALines.Strings[J], 6);
          R2 := RegId64(Op2);
          if R2 >= 0 then
          begin
            if R1 = R2 then
            begin
              ARemoved[I] := True;
              ARemoved[J] := True;
            end
            else
            begin
              ARemoved[I] := True;
              ALines.Strings[J] := #9'movq ' + Reg64Of(R1) + ', ' + Reg64Of(R2);
            end;
            Continue;
          end;
        end;
      end;
    end;

    { 3f. Back-to-back movq %r1, %r2 ; movq %r2, %r1 -> remove second move. }
    if StartsWith(Line, #9'movq ') and
       SplitTwoOps(StrCopyTail(Line, 6), Op1, Op2) then
    begin
      R1 := RegId64(Op1);
      R2 := RegId64(Op2);
      if (R1 >= 0) and (R2 >= 0) then
      begin
        J := NextLiveIndex(ALines, ARemoved, I + 1);
        if (J >= 0) and StartsWith(ALines.Strings[J], #9'movq ') and
           SplitTwoOps(StrCopyTail(ALines.Strings[J], 6), Op2a, Op2b) and
           (Op2a = Op2) and (Op2b = Op1) then
        begin
          ARemoved[J] := True;
        end;
      end;
    end;
  end;
end;

function OptimizeX86_64FunctionAsm(const AAsm: string; AOptLevel: Int = 2): string;
var
  Lines, AddrTaken, RefLabels: TStringList;
  Removed: array of Boolean;
  I: Int;
begin
  if (AAsm = '') or (AOptLevel <= 0) then Exit(AAsm);
  Lines := TStringList.Create();
  AddrTaken := TStringList.Create();
  AddrTaken.CaseSensitive := True;
  RefLabels := TStringList.Create();
  RefLabels.CaseSensitive := True;
  try
    SplitLinesLF(AAsm, Lines);
    if Lines.Count = 0 then Exit(AAsm);
    SetLength(Removed, Lines.Count);
    for I := 0 to Lines.Count - 1 do
      Removed[I] := False;

    if AOptLevel >= 2 then
      CollectAddrTakenSlots(Lines, AddrTaken);
    RunPass1ControlFlow(Lines, Removed);
    if AOptLevel >= 2 then
    begin
      CollectRefLocalLabels(Lines, Removed, RefLabels);
      RunPass2BasicBlock(Lines, Removed, AddrTaken, RefLabels);
    end;
    if AOptLevel >= 3 then
    begin
      CollectRefLocalLabels(Lines, Removed, RefLabels);
      RunPass3Peephole(Lines, Removed, RefLabels);
      RunPass1ControlFlow(Lines, Removed);
    end;
    Result := JoinLinesLF(Lines, Removed);
  finally
    RefLabels.Free();
    AddrTaken.Free();
    Lines.Free();
  end;
end;

end.
