{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
  Modified 2026: Added -Os, --icon, --res, --rc, --frm, --rtl-lib, and WIN64_ONLY slim build.
}

program Blaise;

{ Blaise Compiler — main entry point.

  Usage:
    blaise --source Hello.pas --output hello
    blaise --source Hello.pas --emit-asm
    blaise --source Hello.pas --output hello --target linux-x86_64

  Backend-specific work (codegen construction, IR lowering, linking)
  is dispatched through the TBackendDriver registry
  (blaise.codegen.driver); this file owns the shared pipeline only.
  With --emit-asm, the generated assembly is written to stdout and no
  binary is produced.
}

uses
  SysUtils, Classes, contnrs, Generics.Collections,
  uLexer, uParser, uAST, uSymbolTable, uStrCompat, uSemantic, blaise.codegen,
  blaise.codegen.target,
  blaise.codegen.driver,
  blaise.codegen.native.driver,
  uUnitLoader, uDebugOPDF, uDebugFacts, uUnwindFacts, uUnitInterface, uSemanticExport, uSemanticImport,
  uUnitInterfaceIO, uIfaceObject, uASTDump, uLint,
  blaise.archive, blaise.frontend.opts, uConfig, uToolchain;

type
  { Alias so existing signatures (ParseArgs out param, locals) read
    unchanged.  The underlying enum lives in blaise.codegen.driver and
    is shared with every consumer of the driver registry. }
  TBackend = TBackendKind;

const
  Version = '0.17.0-SNAPSHOT';
  {$IFDEF WIN64_ONLY}
  CompilerName = 'Pascal (Windows x86-64, based on Blaise)';
  {$ELSE}
  CompilerName = 'Blaise';
  {$ENDIF}

{$IFDEF WIN64_ONLY}
function Win32SetConsoleOutputCP(ACodePage: UInt32): Int32; cdecl;
  external 'kernel32' name 'SetConsoleOutputCP';
{$ENDIF}

{ Build the --backend usage fragment from the registered drivers, with
  the default (bkNative) entry marked.  Keeps the flag parser and the usage
  text from drifting out of sync with the registry when a backend is
  added. }
function BackendUsageLine: string;
var
  Names: TStringList;
  I: Int;
  K: TBackendKind;
begin
  Result := '';
  Names := RegisteredBackendNames();
  try
    for I := 0 to Names.Count - 1 do
    begin
      if I > 0 then
        Result := Result + ' | ';
      Result := Result + Names.Strings[I];
      if ParseBackendName(Names.Strings[I], K) then
      begin
        if K = bkNative then
          Result := Result + ' (default)';
      end;
    end;
  finally
    Names.Free();
  end;
end;

procedure PrintVersion;
begin
  {$IFDEF WIN64_ONLY}
  Win32SetConsoleOutputCP(65001);
  WriteLn('Pascal Compiler (Windows x86-64) v', Version);
  WriteLn('Based on Blaise - Copyright (c) 2026 Graeme Geldenhuys (Apache-2.0)');
  WriteLn('Windows x64 SDK & Extensions - Nguyễn Đức Thịnh (dr.nguyenducthinh@gmail.com)');
  {$ELSE}
  WriteLn('Blaise Compiler v', Version);
  WriteLn('Copyright (c) 2026 Graeme Geldenhuys and contributors');
  {$ENDIF}
end;

procedure PrintUsage;
var
  DriverLines: TStringList;
  K: TBackendKind;
  D: TBackendDriver;
  I: Int;
begin
  PrintVersion();
  WriteLn('');
  WriteLn('Usage:');
  WriteLn('  blaise --source <file.pas> --output <binary>');
  WriteLn('  blaise --source <file.pas> --emit-asm');
  WriteLn('');
  WriteLn('Flags:');
  WriteLn(FormatFlagLine('--help | -h', 'Print this help, then stop'));
  WriteLn(FormatFlagLine('--version', 'Print the compiler version, then stop'));
  WriteLn(FormatFlagLine('--source <path>', 'Pascal source file'));
  WriteLn(FormatFlagLine('--output <path>', 'Output binary path'));
  WriteLn(FormatFlagLine('--unit-path <dir>',
    'Add directory to unit search path (repeatable)'));
  WriteLn(FormatFlagLine('--print-unit-paths',
    'Print the unit search directories in search order, then stop'));
  WriteLn(FormatFlagLine('--lib-path <dir>',
    'Add directory to C-library search path (-Fl; repeatable)'));
  WriteLn(FormatFlagLine('--rtl-src <dir>',
    'RTL source directory (default: beside the binary; or $BLAISE_RTL_SRC).'));
  WriteLn(FormatFlagLine('',
    'Needed when the binary is moved away from its source tree.'));
  WriteLn(FormatFlagLine('--rtl-cache <dir>',
    'Where the compiled RTL is cached (default: beside the binary;'));
  WriteLn(FormatFlagLine('',
    'or $BLAISE_RTL_CACHE; ~/.cache/blaise/rtl when that is read-only).'));
  WriteLn(FormatFlagLine('--rtl-lib <dir>',
    'Precompiled RTL .a directory (source-free builds; default: ../lib).'));
  WriteLn(FormatFlagLine('--define <sym> | -d <sym>',
    'Define a conditional-compilation symbol (repeatable)'));
  WriteLn(FormatFlagLine('--backend <id>', BackendUsageLine()));
  WriteLn(FormatFlagLine('--target <os>-<cpu>',
    'Cross-compile target (default: ' + TargetName(HostTarget()) + ', the host).'));
  WriteLn(FormatFlagLine('', 'linux-x86_64, linux-i386, linux-arm64, freebsd-x86_64,'));
  WriteLn(FormatFlagLine('', 'windows-x86_64, macos-arm64'));
  WriteLn(FormatFlagLine('--emit-asm',
    'Print the generated assembly to stdout and exit'));
  { Backend-private flags: each registered driver contributes its own
    lines (already column-formatted via FormatFlagLine) so this block does
    not hard-code per-backend flags like --assembler. }
  DriverLines := TStringList.Create();
  try
    for K := Low(TBackendKind) to High(TBackendKind) do
    begin
      D := GetDriver(K);
      if D <> nil then
        D.DescribeOptions(DriverLines);
    end;
    for I := 0 to DriverLines.Count - 1 do
      WriteLn(DriverLines.Strings[I]);
  finally
    DriverLines.Free();
  end;
  WriteLn(FormatFlagLine('--emit-iface <dir>',
    'Write each unit''s TUnitInterface as <dir>/<unit>.bif'));
  WriteLn(FormatFlagLine('--skip-dep-codegen',
    'Omit dep unit bodies from emitted IR (separate-compilation path)'));
  WriteLn(FormatFlagLine('--no-incremental',
    'Disable per-unit .o emission; build a single whole-program object'));
  WriteLn(FormatFlagLine('--static',
    'Force the freestanding, libc-free static binary (error when the'));
  WriteLn(FormatFlagLine('',
    'program binds external C libraries). Default is AUTO: freestanding'));
  WriteLn(FormatFlagLine('',
    'unless C libraries/symbols are bound, then dynamic+libc with a note.'));
  WriteLn(FormatFlagLine('--dynamic',
    'Force the dynamic libc-linked binary (suppresses the auto decision)'));
  WriteLn(FormatFlagLine('--strip',
    'Omit ELF .symtab/.strtab sections from the linked executable'));
  WriteLn(FormatFlagLine('--minimal-startup',
    'Windows: omit VEH fault handler and console codepage startup'));
  WriteLn(FormatFlagLine('--gui',
    'Windows: emit PE GUI subsystem executable (no console window)'));
  WriteLn(FormatFlagLine('--manifest <file>',
    'Windows: embed custom Win32 application manifest (.rsrc)'));
  WriteLn(FormatFlagLine('--icon <file.ico>',
    'Windows: embed Win32 application icon (.rsrc RT_ICON / RT_GROUP_ICON)'));
  WriteLn(FormatFlagLine('--res <file.res>',
    'Windows: merge compiled Win32 .res resources into PE .rsrc (repeatable)'));
  WriteLn(FormatFlagLine('--rc <file.rc>',
    'Windows: compile .rc script with rcc.exe and merge into PE .rsrc (repeatable)'));
  WriteLn(FormatFlagLine('--frm <file.frm>',
    'Compile .frm UI form file via frm2pas.exe before compiling (repeatable)'));
  WriteLn(FormatFlagLine('-O0 / -O1 / -O2 / -O3',
    'Optimization level (-O0=none, -O1=basic, -O2=default, -O3=aggressive)'));
  WriteLn(FormatFlagLine('-Os / -Oz',
    'Optimize binary size (-Os=--minimal-startup --strip --no-unwind-tables, -Oz=smallest)'));
  WriteLn(FormatFlagLine('--no-icf',
    'Disable Safe Identical Code Folding (ICF) in the internal linker'));
  WriteLn(FormatFlagLine('--emit-lib <file.a>',
    'Package compiled unit .o objects (with .blaise.iface) as a static .a'));
  WriteLn(FormatFlagLine('--lib <file.a>',
    'Resolve units and link against a static .a archive (repeatable)'));
  WriteLn(FormatFlagLine('--shared',
    'Emit a shared library (.dll on Windows; uses internal PE linker)'));
  WriteLn(FormatFlagLine('--unit-cache <dir>',
    'Where per-unit .o files are written (default: alongside output)'));
  WriteLn(FormatFlagLine('-j, --jobs <N>',
    'Max parallel unit compile threads (default: auto, capped at 8)'));
  WriteLn(FormatFlagLine('--check',
    'Parse and analyse only: report problems, generate no code (no --output)'));
  WriteLn(FormatFlagLine('--lint',
    'Run AST/semantic coding-style linter after analysis (console or JSON)'));
  WriteLn(FormatFlagLine('--lint-strict',
    'Like --lint, but exit non-zero when lint warnings are found'));
  WriteLn(FormatFlagLine('--lint-out <file>',
    'Write lint report to <file> (.json emits JSON lines; else text report)'));
  WriteLn(FormatFlagLine('--lint-disable <csv>',
    'Disable comma-separated lint rules (e.g. LINT-004,LINT-008)'));
  WriteLn(FormatFlagLine('--lint-max-lines <N>',
    'Max routine body lines before LINT-008 warning (default: 180)'));
  WriteLn(FormatFlagLine('--diagnostics=json',
    'Errors and warnings as JSON objects on stdout, one per line'));
  WriteLn(FormatFlagLine('--emit-xref <file>',
    'Write each name use (members too) and its declaration (tab-separated)'));
  WriteLn(FormatFlagLine('--emit-tokens <file>',
    'Write the source''s tokens, as the parser sees them (tab-separated);'));
  WriteLn(FormatFlagLine('',
    'on its own, lex only'));
  WriteLn(FormatFlagLine('--dump-ast',
    'Print the resolved AST to stdout after semantic analysis'));
  WriteLn(FormatFlagLine('--debug',
    'Enable runtime memory leak reporting on exit'));
  WriteLn(FormatFlagLine('--warn-narrowing',
    'Warn on an implicit integer narrowing (a wider value stored into a'));
  WriteLn(FormatFlagLine('',
    'narrower integer keeps its low bits)'));
  WriteLn(FormatFlagLine('--debug-opdf',
    'Emit OPDF debug info (.opdf.s companion file); on macOS also sign'));
  WriteLn(FormatFlagLine('',
    'with get-task-allow (consent to debugging, as Xcode Debug builds)'));
  WriteLn(FormatFlagLine('--debug-pdb',
    'Windows: emit CodeView RSDS debug directory and minimal .pdb sidecar'));
  WriteLn(FormatFlagLine('--entitlements <plist>',
    'macOS: sign with the entitlements in this XML plist'));
  WriteLn('');
  WriteLn('Configuration:');
  WriteLn('  blaise.cfg (next to the binary, then ~/.blaise.cfg) can set, one');
  WriteLn('  per line: unit-path=<dir> (repeatable), lib=<file.a> (repeatable),');
  WriteLn('  rtl-src=<dir>, rtl-cache=<dir> and rtl-lib=<dir>.  Relative paths');
  WriteLn('  resolve against the config file''s directory; CLI flags override.');
  WriteLn('');
  WriteLn('Environment:');
  WriteLn('  BLAISE_BACKEND=<id>  selects the backend when --backend is not given');
  WriteLn('  (' + BackendUsageLine() + ').  An explicit --backend flag takes');
  WriteLn('  precedence; an unrecognised value warns and uses the default.');
end;

{ Populate the two caller-constructed opts objects from the command line.
  AFront carries front-end-only state (paths, separate-compilation flags,
  the EmitAsm output-mode policy flag, and the requested Backend
  kind that is the input to driver selection); AOpts carries the
  cross-cutting knobs a backend driver reads (Target, OPDFEnabled,
  DebugMode, UseInternalAsm).  Returns False (and writes a diagnostic) on a
  bad flag; the caller owns and frees both objects regardless. }
{ Apply each -d/--define symbol in ADefines to ALexer's conditional-compilation
  table.  No-op when ADefines is nil/empty.

  Thin wrapper over TLexer.ApplyDefines, which owns the OS/CPU-replacement rule
  (a cross --target's symbol must displace the host-seeded one).  Every site
  that lexes a unit must apply the SAME set — the unit-cache staleness hash
  discovers EMBED directives by lexing, so a divergent define set there
  silently drops a define-gated asset from the cache key. }
{ ------------------------------------------------------------------ }
{ Diagnostics (--diagnostics=json)                                    }
{ ------------------------------------------------------------------ }

var
  GDiagnosticsJson: Boolean;

function JsonText(const S: string): string;
var
  I: Int;
  B: Byte;
begin
  Result := '"';
  for I := 0 to Length(S) - 1 do
  begin
    B := S[I];
    if B = 34 then
      Result := Result + '\"'
    else if B = 92 then
      Result := Result + '\\'
    else if B = 10 then
      Result := Result + '\n'
    else if B = 13 then
      Result := Result + '\r'
    else if B = 9 then
      Result := Result + '\t'
    else if B < 32 then
      Result := Result + '\u00' + Copy('0123456789abcdef', B div 16, 1) + Copy('0123456789abcdef', B mod 16, 1)
    else
      Result := Result + Copy(S, I, 1);
  end;
  Result := Result + '"';
end;

{ "<text> at line N col M[ in W]" -> its parts; False when AMsg has no
  position. }
function SplitLocation(const AMsg: string; out AText: string; out ALine, ACol: Int;
  out AWhere: string): Boolean;
var
  I, At, P: Int;
  Rest, Num: string;
begin
  Result := False;
  AText := AMsg;
  ALine := 0;
  ACol := 0;
  AWhere := '';
  At := -1;
  for I := Length(AMsg) - 9 downto 0 do
    if Copy(AMsg, I, 9) = ' at line ' then
    begin
      At := I;
      Break;
    end;
  if At < 0 then
    Exit;
  Rest := Copy(AMsg, At + 9, Length(AMsg) - At - 9);
  P := Pos(' col ', Rest);
  if P < 0 then
    Exit;
  ALine := StrToIntDef(Copy(Rest, 0, P), 0);
  Rest := Copy(Rest, P + 5, Length(Rest) - P - 5);
  P := Pos(' in ', Rest);
  if P >= 0 then
  begin
    Num := Copy(Rest, 0, P);
    AWhere := Copy(Rest, P + 4, Length(Rest) - P - 4);
  end
  else
    Num := Rest;
  ACol := StrToIntDef(Trim(Num), 0);
  AText := Copy(AMsg, 0, At);
  Result := ALine > 0;
end;

procedure WriteDiagnosticJson(const ASeverity, AKind, AMsg: string);
var
  Text, Where, J: string;
  Line, Col: Int;
begin
  J := '{"severity":' + JsonText(ASeverity) + ',"kind":' + JsonText(AKind);
  if SplitLocation(AMsg, Text, Line, Col, Where) then
  begin
    J := J + ',"message":' + JsonText(Text) + ',"line":' + IntToStr(Line) + ',"col":' + IntToStr(Col);
    if Where <> '' then
    begin
      { A parse error names the file; analysis names the unit. }
      if AKind = 'parse' then
        J := J + ',"file":' + JsonText(Where)
      else
        J := J + ',"unit":' + JsonText(Where);
    end;
  end
  else
    J := J + ',"message":' + JsonText(AMsg);
  WriteLn(J + '}');
end;

procedure WriteLintJson(W: TLintWarning; const AFile: string);
var
  J: string;
begin
  J := '{"severity":"warning","kind":"lint","rule":' + JsonText(W.RuleId) +
       ',"message":' + JsonText('[' + W.RuleId + '] ' + W.Message) +
       ',"line":' + IntToStr(W.Line) + ',"col":' + IntToStr(W.Col);
  if AFile <> '' then
    J := J + ',"file":' + JsonText(AFile);
  if W.UnitName <> '' then
    J := J + ',"unit":' + JsonText(W.UnitName);
  WriteLn(J + '}');
end;

function EmitLintResults(AFront: TFrontEndOpts; ATopUnit: TUnit;
  AProg: TProgram; AIsUnitMode: Boolean): Int;
var
  Warns: TObjectList;
  I: Int;
  W: TLintWarning;
  UName, AbsSrc: string;
begin
  Result := 0;
  if (AFront = nil) or (not AFront.Lint) then Exit;
  Warns := TObjectList.Create(True);
  try
    SetLintMaxRoutineLines(AFront.LintMaxLines);
    if AIsUnitMode and (ATopUnit <> nil) then
    begin
      LintUnit(ATopUnit, Warns);
      UName := ATopUnit.Name;
    end
    else if AProg <> nil then
    begin
      LintProgram(AProg, Warns);
      UName := AProg.Name;
    end
    else
      UName := '';
    AbsSrc := ExpandFileName(AFront.SourceFile);
    FilterLintWarnings(Warns, AbsSrc, AFront.LintDisable);
    if AFront.LintOutFile <> '' then
      WriteLintReportFile(AFront.LintOutFile, AbsSrc, UName, Warns);
    for I := 0 to Warns.Count - 1 do
    begin
      W := TLintWarning(Warns.Items[I]);
      if GDiagnosticsJson then
        WriteLintJson(W, AbsSrc)
      else
        WriteLn(StdErr, 'Warning: [', W.RuleId, '] ', W.Message,
          ' at line ', W.Line, ' col ', W.Col, ' in ', W.UnitName);
    end;
    if (not GDiagnosticsJson) and ((Warns.Count > 0) or (AFront.LintOutFile <> '')) then
    begin
      WriteLn(StdErr, '[lint] ', Warns.Count, ' warning(s) in ', UName);
      if AFront.LintOutFile <> '' then
        WriteLn(StdErr, '[lint] report written: ', AFront.LintOutFile);
    end;
    Result := Warns.Count;
  finally
    Warns.Free();
  end;
end;

{ The warnings so far, as JSON (text mode printed them as they came). }
procedure ReportWarnings(ASemantic: TSemanticAnalyser);
var
  W: TStringList;
  I: Int;
  S: string;
begin
  if (not GDiagnosticsJson) or (ASemantic = nil) then
    Exit;
  W := ASemantic.GetWarnings();
  for I := 0 to W.Count - 1 do
  begin
    S := W[I];
    if Copy(S, 0, 9) = 'Warning: ' then
      S := Copy(S, 9, Length(S) - 9);
    WriteDiagnosticJson('warning', 'semantic', S);
  end;
end;

{ A fatal error: "<APrefix><AMsg>" on stderr, or the warnings so far and
  the error as JSON on stdout. }
procedure ReportFatal(const AKind, APrefix, AMsg: string; ASemantic: TSemanticAnalyser);
begin
  if not GDiagnosticsJson then
  begin
    WriteLn(StdErr, APrefix, AMsg);
    Exit;
  end;
  ReportWarnings(ASemantic);
  WriteDiagnosticJson('error', AKind, AMsg);
end;

procedure AddDefinesTo(ALexer: TLexer; ADefines: TStringList);
begin
  ALexer.ApplyDefines(ADefines);
end;

{ A token's value on one line: backslash, tab, CR and LF as \\, \t, \r, \n. }
function EscapeTokenValue(const AValue: string): string;
var
  I: Int;
begin
  Result := '';
  for I := 0 to Length(AValue) - 1 do
    case AValue[I] of
      92: Result := Result + '\\';
      9:  Result := Result + '\t';
      13: Result := Result + '\r';
      10: Result := Result + '\n';
    else
      Result := Result + Copy(AValue, I, 1);
    end;
end;

{ --emit-tokens: one line per token of ASource, as the parser receives
  them (conditional directives applied, inactive branches gone): line,
  column (1-based), kind and value (an identifier's text, a literal's
  value -- a string unescaped, then its line breaks, tabs and backslashes
  escaped).  Tokens an EMBED directive stands for sit at the directive. }
procedure WriteTokens(const ASource, AFileName: string; ADefines: TStringList; const APath: string);
var
  L: TLexer;
  T: TToken;
  Out_: TStringList;
begin
  L := TLexer.Create(ASource, AFileName);
  AddDefinesTo(L, ADefines);
  Out_ := TStringList.Create();
  try
    repeat
      T := L.Next();
      if T.Kind = tkEOF then
        Break;
      Out_.Add(IntToStr(T.Line) + #9 + IntToStr(T.Col) + #9 + TokenKindName(T.Kind) + #9 +
        EscapeTokenValue(T.Value));
    until False;
    Out_.SaveToFile(APath);
  finally
    Out_.Free();
  end;
end;

function ParseArgs(AFront: TFrontEndOpts; AOpts: TBackendOpts;
  APendingFlags, APendingArgs: TStringList): Boolean;
var
  I: Int;
  Arg, NextArg: string;
  EnvBackend: string;
begin
  Result := False;
  AFront.SourceFile     := '';
  AFront.OutputFile     := '';
  AFront.EmitAsm        := False;
  AFront.DumpAST        := False;
  AFront.Check          := False;
  AFront.Lint           := False;
  AFront.LintStrict     := False;
  AFront.LintOutFile    := '';
  AFront.LintDisable    := '';
  AFront.LintMaxLines   := 180;
  AFront.DiagnosticsJson := False;
  AFront.Backend        := bkNative;
  AFront.BackendExplicit := False;
  AFront.SkipDepCodegen := False;
  AFront.EmitIfaceDir   := '';
  AFront.EmitXrefFile   := '';
  AFront.Incremental    := True;   { default-on; --no-incremental opts out }
  AFront.UnitCacheDir   := '';
  AOpts.OPDFEnabled     := False;
  AOpts.DebugMode       := False;
  AOpts.OptLevel        := 2;
  AOpts.OptExplicit     := False;
  AOpts.Target          := HostTarget();
  AOpts.UseInternalAsm  := False;

  I := 1;
  while I <= ParamCount() do
  begin
    Arg := ParamStr(I);
    if (Arg = '--source') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.SourceFile := ParamStr(I);
    end
    else if (Arg = '--output') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.OutputFile := ParamStr(I);
    end
    else if (Arg = '--unit-path') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.SearchPaths.Add(ParamStr(I));
    end
    else if ((Arg = '--define') or (Arg = '-d')) and (I < ParamCount()) then
    begin
      { Define a conditional-compilation symbol (FPC -dSYM / Delphi -D).
        Visible to IFDEF directives in the program and every unit it compiles. }
      Inc(I);
      AFront.Defines.Add(ParamStr(I));
    end
    else if Arg = '--skip-dep-codegen' then
      { Omit dep unit bodies from the main codegen pass — every cross-
        unit call becomes an extern reference.  Caller is responsible
        for linking pre-built dep object files at link time. }
      AFront.SkipDepCodegen := True
    else if (Arg = '--emit-iface') and (I < ParamCount()) then
    begin
      { Write each compiled unit's TUnitInterface as <Dir>/<Unit>.bif
        for later use as a separate-compilation cache. }
      Inc(I);
      AFront.EmitIfaceDir := ParamStr(I);
    end
    else if (Arg = '--emit-tokens') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.EmitTokensFile := ParamStr(I);
    end
    else if (Arg = '--emit-xref') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.EmitXrefFile := ParamStr(I);
    end
    else if Arg = '--no-incremental' then
      { Incremental compilation is the default: each source-loaded dep
        is compiled to a stand-alone .o (with embedded iface) as a side
        effect of the program build, implying --skip-dep-codegen for the
        main IR (deps are not inlined; they're linked from the per-unit
        .o files instead) and letting the next compile auto-discover the
        .o's and skip parsing the .pas.  --no-incremental disables that
        and builds a single whole-program object instead. }
      AFront.Incremental := False
    else if (Arg = '--unit-cache') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.UnitCacheDir := ParamStr(I);
    end
    else if ((Arg = '--jobs') or (Arg = '-j')) and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.Jobs := StrToIntDef(ParamStr(I), -1);
      if AFront.Jobs <= 0 then
      begin
        WriteLn(StdErr, 'Error: --jobs expects a positive integer, got ''', ParamStr(I), '''');
        Exit;
      end;
    end
    else if (Pos('--jobs=', Arg) = 0) and (Length(Arg) > 7) then
    begin
      AFront.Jobs := StrToIntDef(Copy(Arg, 7, Length(Arg) - 7), -1);
      if AFront.Jobs <= 0 then
      begin
        WriteLn(StdErr, 'Error: --jobs= expects a positive integer, got ''', Copy(Arg, 7, Length(Arg) - 7), '''');
        Exit;
      end;
    end
    else if (Arg = '--rtl-src') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.RTLSrcDir := ParamStr(I);
    end
    else if (Arg = '--rtl-cache') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.RTLCacheDir := ParamStr(I);
    end
    else if (Arg = '--rtl-lib') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.RTLLibDir := ParamStr(I);
    end
    else if ((Arg = '--lib-path') or (Arg = '-Fl')) and (I < ParamCount()) then
    begin
      { Extra directory to search when the internal linker resolves a
        -l<name> to its SONAME (GH #188).  Searched ahead of the default
        system lib dirs.  FPC spells this -Fl. }
      Inc(I);
      if AOpts.LibPaths = nil then AOpts.LibPaths := TStringList.Create();
      AOpts.LibPaths.Add(ParamStr(I));
    end
    else if Arg = '--static' then
      AOpts.LinkMode := lmStatic
    else if Arg = '--dynamic' then
      AOpts.LinkMode := lmDynamic
    else if Arg = '--strip' then
      AOpts.Strip := True
    else if Arg = '--minimal-startup' then
      AOpts.MinimalStartup := True
    else if Arg = '--gui' then
      AOpts.GuiSubsystem := True
    else if (Arg = '--manifest') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.ManifestFile := ParamStr(I);
    end
    else if (Arg = '--icon') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.IconFile := ParamStr(I);
    end
    else if (Arg = '--res') and (I < ParamCount()) then
    begin
      Inc(I);
      if AOpts.ResFiles = nil then AOpts.ResFiles := TStringList.Create();
      AOpts.ResFiles.Add(ParamStr(I));
    end
    else if (Arg = '--rc') and (I < ParamCount()) then
    begin
      Inc(I);
      if AOpts.RcFiles = nil then AOpts.RcFiles := TStringList.Create();
      AOpts.RcFiles.Add(ParamStr(I));
    end
    else if (Arg = '--frm') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.FrmFiles.Add(ParamStr(I));
    end
    else if Arg = '--no-icf' then
      AOpts.NoIcf := True
    else if Arg = '-O0' then
    begin
      AOpts.OptLevel := 0;
      AOpts.OptExplicit := True;
      AOpts.NoIcf := True;
    end
    else if Arg = '-O1' then
    begin
      AOpts.OptLevel := 1;
      AOpts.OptExplicit := True;
    end
    else if Arg = '-O2' then
    begin
      AOpts.OptLevel := 2;
      AOpts.OptExplicit := True;
    end
    else if Arg = '-O3' then
    begin
      AOpts.OptLevel := 3;
      AOpts.OptExplicit := True;
    end
    else if Arg = '-Os' then
    begin
      AOpts.OptLevel := 4;
      AOpts.OptExplicit := True;
      AOpts.MinimalStartup := True;
      AOpts.Strip := True;
      GNoUnwindTables := True;
    end
    else if Arg = '-Oz' then
    begin
      AOpts.OptLevel := 5;
      AOpts.OptExplicit := True;
      AOpts.MinimalStartup := True;
      AOpts.Strip := True;
      GNoUnwindTables := True;
    end
    else if Arg = '--shared' then
      AOpts.SharedLib := True
    else if (Arg = '--emit-lib') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.EmitLibFile := ParamStr(I);
    end
    else if (Arg = '--lib') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.StaticLibs.Add(ParamStr(I));
    end
    else if Arg = '--emit-ir' then
    begin
      { Removed with the QBE backend: it printed QBE IR, which no longer
        exists.  Name the replacement rather than report an unknown flag. }
      WriteLn(StdErr, 'Error: --emit-ir was removed in Blaise v0.15.0 together',
        ' with the QBE backend; use --emit-asm to inspect the generated code');
      Exit;
    end
    else if Arg = '--emit-asm' then
      AFront.EmitAsm := True
    else if Arg = '--dump-ast' then
      AFront.DumpAST := True
    else if Arg = '--check' then
      AFront.Check := True
    else if Arg = '--lint' then
      AFront.Lint := True
    else if Arg = '--lint-strict' then
    begin
      AFront.Lint := True;
      AFront.LintStrict := True;
    end
    else if (Arg = '--lint-out') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.Lint := True;
      AFront.LintOutFile := ParamStr(I);
    end
    else if Copy(Arg, 0, 11) = '--lint-out=' then
    begin
      AFront.Lint := True;
      AFront.LintOutFile := Copy(Arg, 11, Length(Arg) - 11);
    end
    else if (Arg = '--lint-disable') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.LintDisable := ParamStr(I);
    end
    else if Copy(Arg, 0, 15) = '--lint-disable=' then
      AFront.LintDisable := Copy(Arg, 15, Length(Arg) - 15)
    else if (Arg = '--lint-max-lines') and (I < ParamCount()) then
    begin
      Inc(I);
      AFront.LintMaxLines := StrToIntDef(ParamStr(I), 180);
    end
    else if Copy(Arg, 0, 17) = '--lint-max-lines=' then
      AFront.LintMaxLines := StrToIntDef(Copy(Arg, 17, Length(Arg) - 17), 180)
    else if Arg = '--print-unit-paths' then
      AFront.PrintUnitPaths := True
    else if Arg = '--diagnostics=json' then
      AFront.DiagnosticsJson := True
    else if Arg = '--diagnostics=text' then
      AFront.DiagnosticsJson := False
    else if Arg = '--debug' then
      AOpts.DebugMode := True
    else if Arg = '--warn-narrowing' then
      GWarnNarrowing := True
    else if Arg = '--no-unwind-tables' then
      { undocumented diagnostic (unwind design D6): no exception unwind
        tables, for the .text identity test and the benchmark baseline }
      GNoUnwindTables := True
    else if Arg = '--debug-opdf' then
      AOpts.OPDFEnabled := True
    else if Arg = '--debug-pdb' then
      AOpts.DebugPdb := True
    else if (Arg = '--entitlements') and (I < ParamCount()) then
    begin
      Inc(I);
      AOpts.EntitlementsFile := ParamStr(I);
    end
    else if (Arg = '--backend') and (I < ParamCount()) then
    begin
      Inc(I);
      if SameText(ParamStr(I), 'qbe') then
      begin
        WriteLn(StdErr, 'Error: the QBE backend was removed in Blaise v0.15.0;',
          ' native code generation is the only backend');
        Exit;
      end;
      if not ParseBackendName(ParamStr(I), AFront.Backend) then
      begin
        WriteLn(StdErr, 'Error: --backend ', ParamStr(I),
          ' is not a registered backend (', BackendUsageLine(), ')');
        Exit;
      end;
      AFront.BackendExplicit := True;
    end
    else if (Arg = '--target') and (I < ParamCount()) then
    begin
      Inc(I);
      if not ParseTargetName(ParamStr(I), AOpts.Target) then
      begin
        WriteLn(StdErr, 'Error: unknown --target ''', ParamStr(I), '''');
        Exit;
      end;
      GTarget := AOpts.Target;
    end
    else if (Arg = '--help') or (Arg = '-h') then
    begin
      PrintUsage();
      Halt(0);
    end
    else if Arg = '--version' then
    begin
      PrintVersion();
      Halt(0);
    end
    else
    begin
      { Not a shared/front-end flag.  Defer it: the parser does not yet
        know which driver will be selected, nor whether the flag takes a
        value.  Append (flag, lookahead) where lookahead is the next token
        iff it exists and does not itself begin with '--' (so it is a
        plausible value, not the next flag).  The post-loop drain offers
        each pending flag to the resolved driver and only then decides
        whether the lookahead was consumed as a value or is a standalone
        unknown flag. }
      APendingFlags.Add(Arg);
      if (I < ParamCount()) then
      begin
        NextArg := ParamStr(I + 1);
        if (Length(NextArg) >= 2) and (Copy(NextArg, 0, 2) = '--') then
          APendingArgs.Add('')
        else
          APendingArgs.Add(NextArg);
      end
      else
        APendingArgs.Add('');
    end;
    Inc(I);
  end;

  { Backend selection precedence: an explicit --backend flag wins (it set
    BackendExplicit above); otherwise the BLAISE_BACKEND environment variable
    selects the backend; otherwise the compiled-in default (bkNative, set at the
    top of this routine) stands.  An unrecognised env value warns and falls back
    to the default rather than aborting — the variable is ambient and a hard
    error would be surprising in invocations that never meant to set a backend. }
  if not AFront.BackendExplicit then
  begin
    EnvBackend := GetEnvironmentVariable('BLAISE_BACKEND');
    if EnvBackend <> '' then
      if not ParseBackendName(EnvBackend, AFront.Backend) then
        WriteLn(StdErr, 'Warning: BLAISE_BACKEND=', EnvBackend,
          ' is not a registered backend (', BackendUsageLine(),
          '); using the default');
  end;

  if not AOpts.OptExplicit then
  begin
    if AOpts.OPDFEnabled then
      AOpts.OptLevel := 0
    {$IFDEF WIN64_ONLY}
    else if AOpts.DebugMode then
      AOpts.OptLevel := 1
    else
      AOpts.OptLevel := 2;
    {$ELSE}
    ;
    {$ENDIF}
  end;

  uSemantic.GOptimizeForSize := (AOpts.OptLevel = 5);

  if AFront.PrintUnitPaths then
    Exit(True);
  if AFront.SourceFile = '' then
  begin
    WriteLn(StdErr, 'Error: --source is required');
    Exit;
  end;
  if (not AFront.EmitAsm) and (not AFront.DumpAST) and (not AFront.Check) and
     (AFront.OutputFile = '') and (AFront.EmitTokensFile = '') and
     (AFront.EmitLibFile = '') then
  begin
    WriteLn(StdErr, 'Error: --output is required (or use --emit-asm / --dump-ast / --check / --emit-lib)');
    Exit;
  end;

  Result := True;
end;

procedure AddUniquePathItem(ADest: TStringList; const APath: string);
var
  I: Int;
  Full: string;
begin
  if (ADest = nil) or (APath = '') then Exit;
  Full := ExpandFileName(APath);
  for I := 0 to ADest.Count - 1 do
    if SameText(ExpandFileName(ADest.Strings[I]), Full) then Exit;
  ADest.Add(Full);
end;

procedure PreScanDirectives(const ASourceText, ASourceFile: string;
  ADefines, AOutResFiles, AOutFrmFiles: TStringList;
  out AOutIconFile, AOutAppType: string);
var
  Scan: TLexer;
  Tok: TToken;
  I: Int;
begin
  AOutIconFile := '';
  AOutAppType := '';
  Scan := TLexer.Create(ASourceText, ASourceFile);
  Scan.DiscoverEmbedsOnly := True;
  AddDefinesTo(Scan, ADefines);
  try
    repeat
      Tok := Scan.Next();
    until Tok.Kind = tkEOF;
    if AOutResFiles <> nil then
      for I := 0 to Scan.ResourceFiles.Count - 1 do
        AddUniquePathItem(AOutResFiles, Scan.ResourceFiles.Strings[I]);
    if AOutFrmFiles <> nil then
      for I := 0 to Scan.FormFiles.Count - 1 do
        AddUniquePathItem(AOutFrmFiles, Scan.FormFiles.Strings[I]);
    AOutIconFile := Scan.IconFile;
    AOutAppType := Scan.AppType;
  finally
    Scan.Free();
  end;
end;

function RunFrm2PasList(AFrmFiles: TStringList): string;
var
  I: Int;
  FrmTool, ToolErr: string;
  Args: TStringList;
begin
  Result := '';
  if (AFrmFiles = nil) or (AFrmFiles.Count = 0) then Exit;
  FrmTool := FindSiblingTool('frm2pas.exe');
  if FrmTool = '' then
    Exit('form compilation requires frm2pas.exe beside the compiler binary');
  for I := 0 to AFrmFiles.Count - 1 do
  begin
    if not FileExists(AFrmFiles.Strings[I]) then
      Exit('form file not found: ' + AFrmFiles.Strings[I]);
    Args := TStringList.Create();
    try
      Args.Add(AFrmFiles.Strings[I]);
      if RunProcess(FrmTool, Args, ToolErr) <> 0 then
        Exit('frm2pas.exe failed for ' + AFrmFiles.Strings[I] + ': ' + ToolErr);
    finally
      Args.Free();
    end;
  end;
end;

function UnitIconBaseStart(const AOutputFile: string): Int;
var
  S: string;
  I: Int;
  H: UInt32;
begin
  S := LowerCase(ExtractFileName(AOutputFile));
  H := 2166136261;
  for I := 0 to Length(S) - 1 do
    H := (H xor UInt32(OrdAt(S, I))) * 16777619;
  Result := 1001 + Int(H mod 200) * 100;
end;

{ Lower one unit's IR to a .o through the driver, then embed the .bif.
  Returns '' on success.  The .bif embedding is an object-format concern
  shared across backends, so it stays here rather than in the driver. }
function CompileUnitToObjectSafe(ADriver: TBackendDriver;
  const AIRFile, AOutputFile, ABifFile: string;
  AOpts: TBackendOpts; AResFiles: TStringList = nil): string;
var
  ResBytes: string;
begin
  { Mach-O has no post-hoc embedder: inserting a section into a finished Mach-O
    means shifting every file offset in the load commands.  It does not need one
    — we own the writer, so the bytes are handed to it BEFORE the object is
    serialised and the correct layout falls out by construction.  ELF keeps the
    post-hoc rewrite below, which is already proven there. }
  if AOpts.Target.CPU = cpuArm64 then
  begin
    Result := ADriver.LowerToObject(AIRFile, AOutputFile, AOpts,
      ReadBifBytes(ABifFile));
    Exit;
  end;

  Result := ADriver.LowerToObject(AIRFile, AOutputFile, AOpts, '');
  if Result <> '' then Exit;

  if (ABifFile <> '') and FileExists(ABifFile) then
    if not EmbedBifInObject(AOutputFile, ABifFile, ofELF) then
      Exit('Failed to embed .bif in ' + AOutputFile);

  if (AResFiles <> nil) and (AResFiles.Count > 0) then
  begin
    Result := CompileResListToBytes(AResFiles, AOutputFile,
      UnitIconBaseStart(AOutputFile), ResBytes);
    if Result <> '' then Exit;
    if (ResBytes <> '') and (not EmbedResBytesInObject(AOutputFile, ResBytes)) then
      Exit('Failed to embed .res in ' + AOutputFile);
  end;
end;

{ Unit-as-top-level: IR -> .o via the driver.  Stops at the object file
  so the caller can link multiple unit-objects + a program object
  together.  No RTL, no -lm/-lpthread -- those are link-time concerns.

  When ABifFile is non-empty, also embeds those bytes into the
  resulting .o via uElfObject into a non-loaded ELF section.  Keeps
  the on-disk .o + iface inseparable so the loader can read the
  iface straight out of the .o without a parallel filename. }
procedure CompileUnitToObject(ADriver: TBackendDriver;
  const AIRFile, AOutputFile, ABifFile: string; AOpts: TBackendOpts;
  AResFiles: TStringList = nil);
var
  Err: string;
begin
  Err := CompileUnitToObjectSafe(ADriver, AIRFile, AOutputFile, ABifFile, AOpts, AResFiles);
  if Err <> '' then
  begin
    WriteLn(StdErr, Err);
    Halt(1);
  end;
end;

type
  TCompileWorker = class(TThread)
    WorkUnit: TUnit;
    Iface: TUnitInterface;
    SymTable: TSymbolTable;
    OPath: string;
    Error: string;
    Driver: TBackendDriver;   { set by dispatcher; supplies CreateUnitCodeGen + lowering }
    Opts: TBackendOpts;       { shared read-only opts bag, set by dispatcher }
    AllUnits: TObjectList;         { TUnit siblings, includes WorkUnit itself }
    PrebuiltIfaces: TObjectList;   { TUnitInterface, may be nil }
    { Bounded pool mode: pull tasks from shared queue until exhausted or Error <> ''. }
    PoolUnits: TObjectList;
    PoolIfaces: TObjectList;
    PoolOPaths: TStringList;
    PoolNextIdx: PInt;
    PoolLock: TCriticalSection;
    procedure CompileUnit;
  protected
    procedure Execute; override;
  end;

function ResolveMaxCompileJobs(ARequested: Int): Int;
var
  EnvCpu: string;
  N: Int;
begin
  if ARequested > 0 then
  begin
    if ARequested > 32 then Exit(32);
    Exit(ARequested);
  end;
  EnvCpu := Trim(GetEnvironmentVariable('NUMBER_OF_PROCESSORS'));
  N := StrToIntDef(EnvCpu, 0);
  if N <= 0 then N := 4;
  if N > 8 then N := 8;
  Result := N;
end;

{ True for RTL-owned units (runtime.* / rtl.*): a lib they bind (e.g.
  runtime.thread's 'pthread') has a freestanding kernel-leaf replacement, so
  it must not force a dynamic link under the AUTO link mode.  The namespace
  is reserved for the RTL, so prefix matching is sufficient. }
function IsRTLOwnedUnit(const AName: string): Boolean;
begin
  Result := (StrPos('runtime.', LowerCase(AName)) = 0) or
            (StrPos('rtl.', LowerCase(AName)) = 0);
end;

{ Register every dependency whose body lives in its OWN object so $main calls
  its <Unit>_init (and main_exit its <Unit>_fini), in an order where a unit's
  dependencies are always initialised first.

  Three sets feed in, and they must be MERGED rather than concatenated:

    * Loader.LinkOnlyInitUnits — impl-only deps.  Nothing imports these, so no
      other path registers them; without this their <Unit>_init ships in the
      linked object and is never called.
    * Loader.PrebuiltIfaces    — cached (.bif/.o) deps.
    * AUnits                   — source-recompiled deps, when their codegen was
      skipped (incremental); each is compiled to its own object.

  Emitting them as three blocks is what broke: on an incremental rebuild a
  SOURCE unit can be a dependency of a CACHED one (edit a registry unit while
  its dependents stay cached), so "all cached, then all source" runs a
  dependent before its dependency.  Instead this walks the dependency graph:
  a unit is emitted only once every unit it uses — from EITHER the interface or
  the implementation section — has been emitted.  Anything left over (a true
  cycle, which has no correct order) keeps its original relative position. }
procedure RegisterDepInits(ACG: ICodeGen; ALoader: TUnitLoader;
                           AUnits: TObjectList; ASkipDepCodegen: Boolean);
var
  Names:   TStringList;   { every dep, in emission order — LOWERCASE keys, used
                            for dedup and dependency matching only }
  Emit:    TStringList;   { parallel: the name with its ORIGINAL casing, which
                            is what the <Unit>_init symbol actually uses }
  Deps:    TObjectList;   { parallel: TStringList of that dep's used units }
  HasInit: TStringList;   { parallel flags, '1'/'0' }
  HasFini: TStringList;
  Emitted: TStringList;
  I, J:    Int;
  Progress: Boolean;
  Ready:   Boolean;
  DepList: TStringList;
  U:       TUnit;
  Iface:   TUnitInterface;

  procedure AddEntry(const AName: string; AInit, AFini: Boolean;
                     AIfaceUses, AImplUses: TStringList);
  var
    K: Int;
    L: TStringList;
  begin
    if Names.IndexOf(LowerCase(AName)) >= 0 then Exit;
    Names.Add(LowerCase(AName));
    Emit.Add(AName);
    if AInit then HasInit.Add('1') else HasInit.Add('0');
    if AFini then HasFini.Add('1') else HasFini.Add('0');
    L := TStringList.Create();
    if AIfaceUses <> nil then
      for K := 0 to AIfaceUses.Count - 1 do
        L.Add(LowerCase(AIfaceUses.Strings[K]));
    if AImplUses <> nil then
      for K := 0 to AImplUses.Count - 1 do
        L.Add(LowerCase(AImplUses.Strings[K]));
    Deps.Add(L);
  end;

begin
  if ALoader = nil then Exit;
  Names   := TStringList.Create();
  Emit    := TStringList.Create();
  Deps    := TObjectList.Create(True);
  HasInit := TStringList.Create();
  HasFini := TStringList.Create();
  Emitted := TStringList.Create();
  try
    { Impl-only deps: the loader knows only the name + flags, not the uses
      lists (their ifaces are not retained), so they carry no dependencies
      here.  They are appended in loader order, which the collector already
      made dependency-ordered (it recurses before recording). }
    for I := 0 to ALoader.LinkOnlyInitUnits.Count - 1 do
      AddEntry(ALoader.LinkOnlyInitUnits.Strings[I], True,
               ALoader.LinkOnlyInitUnits.Objects[I] <> nil, nil, nil);

    for I := 0 to ALoader.PrebuiltIfaces.Count - 1 do
    begin
      Iface := TUnitInterface(ALoader.PrebuiltIfaces.Items[I]);
      AddEntry(Iface.Name, Iface.HasInitialization, Iface.HasFinalization,
               Iface.UsedUnits, Iface.ImplUsedUnits);
    end;

    if ASkipDepCodegen and (AUnits <> nil) then
      for I := 0 to AUnits.Count - 1 do
      begin
        U := TUnit(AUnits.Items[I]);
        AddEntry(U.Name, UnitNeedsInit(U),
                 UnitNeedsFini(U), U.UsedUnits, U.ImplUsedUnits);
      end;

    { Dependency-ordered sweep. }
    repeat
      Progress := False;
      for I := 0 to Names.Count - 1 do
      begin
        if Emitted.IndexOf(Names.Strings[I]) >= 0 then Continue;
        DepList := TStringList(Deps.Items[I]);
        Ready := True;
        for J := 0 to DepList.Count - 1 do
          { Block only on a dep that is itself in this set and not yet out. }
          if (Names.IndexOf(DepList.Strings[J]) >= 0) and
             (Emitted.IndexOf(DepList.Strings[J]) < 0) and
             (DepList.Strings[J] <> Names.Strings[I]) then
          begin
            Ready := False;
            break;
          end;
        if Ready then
        begin
          ACG.NoteDepInitUnit(Emit.Strings[I], HasInit.Strings[I] = '1');
          ACG.NoteDepFiniUnit(Emit.Strings[I], HasFini.Strings[I] = '1');
          Emitted.Add(Names.Strings[I]);
          Progress := True;
        end;
      end;
    until (not Progress) or (Emitted.Count = Names.Count);

    { Cycle: no ordering is correct, so keep the original relative order
      rather than dropping the units (which would lose their inits entirely). }
    for I := 0 to Names.Count - 1 do
      if Emitted.IndexOf(Names.Strings[I]) < 0 then
      begin
        ACG.NoteDepInitUnit(Emit.Strings[I], HasInit.Strings[I] = '1');
        ACG.NoteDepFiniUnit(Emit.Strings[I], HasFini.Strings[I] = '1');
      end;
  finally
    Names.Free();
    Emit.Free();
    Deps.Free();
    HasInit.Free();
    HasFini.Free();
    Emitted.Free();
  end;
end;

procedure TCompileWorker.Execute;
var
  WView: TSymbolTableView;
  Idx: Int;
begin
  { Every worker shares SymTable, and codegen re-points its DefineOwningUnit at
    the unit being emitted -- shared, those writes raced between workers (see
    TSymbolTableView).  Give this thread its own copy of that context. }
  WView := nil;
  if Self.SymTable <> nil then
    WView := Self.SymTable.EnterThreadView();
  try
    if Self.PoolUnits = nil then
      Self.CompileUnit()
    else
    begin
      while True do
      begin
        Self.PoolLock.Enter();
        try
          Idx := Self.PoolNextIdx^;
          if Idx < Self.PoolUnits.Count then
            Inc(Self.PoolNextIdx^);
        finally
          Self.PoolLock.Leave();
        end;
        if Idx >= Self.PoolUnits.Count then Break;
        Self.WorkUnit := TUnit(Self.PoolUnits.Items[Idx]);
        Self.Iface := TUnitInterface(Self.PoolIfaces.Items[Idx]);
        Self.OPath := Self.PoolOPaths.Strings[Idx];
        Self.CompileUnit();
        if Self.Error <> '' then Break;
      end;
    end;
  finally
    if WView <> nil then
      Self.SymTable.LeaveThreadView();
  end;
end;

procedure TCompileWorker.CompileUnit;
var
  WCG: ICodeGen;
  WIR: string;
  WIRFile: string;
  WBifFile: string;
  WSource: TStringList;
  WFacts: TDbgFacts;
  WOPDF: TOPDFEmitter;
  WI: Int;
begin
  Self.Error := '';
  try
    WCG := Self.Driver.CreateUnitCodeGen(Self.Opts);
    if WCG = nil then
    begin
      { The dispatcher only hands out drivers whose SupportsIncremental
        is True; a nil codegen here is a driver-contract violation. }
      Self.Error := Self.Driver.Name() +
        ' driver claims incremental support but CreateUnitCodeGen returned nil';
      Exit;
    end;
    WCG.SetSymbolTable(Self.SymTable);
    { Note every dependency compiled into its OWN object (all sibling units in
      this incremental build plus any cached prebuilt ifaces) so globals they
      own are emitted as external references, not re-defined here — mirrors the
      standalone unit-mode path's NoteDepInitUnit calls. }
    if Self.AllUnits <> nil then
      for WI := 0 to Self.AllUnits.Count - 1 do
        if TUnit(Self.AllUnits.Items[WI]) <> Self.WorkUnit then
          WCG.NoteDepInitUnit(TUnit(Self.AllUnits.Items[WI]).Name,
            UnitNeedsInit(TUnit(Self.AllUnits.Items[WI])));
    if Self.PrebuiltIfaces <> nil then
      for WI := 0 to Self.PrebuiltIfaces.Count - 1 do
        WCG.NoteDepInitUnit(
          TUnitInterface(Self.PrebuiltIfaces.Items[WI]).Name,
          TUnitInterface(Self.PrebuiltIfaces.Items[WI]).HasInitialization);
    WCG.AppendUnit(Self.WorkUnit);
    WIR := WCG.GetOutput();

    { Per-unit OPDF debug info: when --debug-opdf is on AND this worker's
      codegen produced exact debug facts (native backend), build a unit-mode
      OPDF emitter for THIS unit and append its self-contained .opdf section
      to the unit's IR.  At link time the linker concatenates every unit's
      and the program's .opdf section into one, so pdr can break inside any
      unit.  Mirrors the whole-program path in the main driver.

      A codegen that collects no facts (GetDebugFacts = nil) gets no per-unit
      OPDF: a per-unit .opdf.s sidecar is impractical in the incremental
      pipeline. }
    if Self.Opts.OPDFEnabled then
    begin
      WFacts := WCG.GetDebugFacts();
      if WFacts <> nil then
      begin
        WOPDF := TOPDFEmitter.CreateForUnit(Self.WorkUnit, Self.SymTable,
                                            Self.WorkUnit.SourceFile);
        try
          if Self.Opts.Target.CPU = cpuArm64 then
            WOPDF.TargetArch := 4;      { opdf_types archAArch64 }
          WOPDF.DarwinSymbols := Self.Opts.Target.OS = osMacOS;
          WOPDF.SetFacts(WFacts);
          WIR := WIR + LineEnding + WOPDF.GetOutput();
        finally
          WOPDF.Free();
        end;
      end;
    end;

    WCG := nil;  { release the ARC handle so codegen memory is freed before lowering }

    WIRFile := Self.OPath + Self.Driver.IRFileExt() + '.tmp';
    WSource := TStringList.Create();
    try
      WSource.Text := WIR;
      WSource.SaveToFile(WIRFile);
    finally
      WSource.Free();
    end;

    WBifFile := Self.OPath + '.bif.tmp';
    WriteUnitInterfaceToFile(Self.Iface, WBifFile);

    Self.Error := CompileUnitToObjectSafe(Self.Driver,
      WIRFile, Self.OPath, WBifFile, Self.Opts, Self.WorkUnit.ResourceFiles);

    DeleteFile(WIRFile);
    DeleteFile(WBifFile);
  except
    on E: Exception do
      { name the unit: a backend diagnostic carries only line/col, and with
        units compiled in parallel nothing else says which file it was }
      if Self.WorkUnit <> nil then
        Self.Error := 'Worker exception in ' + Self.WorkUnit.SourceFile +
          ': ' + Exception(E).Message
      else
        Self.Error := 'Worker exception: ' + Exception(E).Message;
  end;
end;

{ Position of the unit named AName in AList, or -1. }
function IndexOfUnit(AList: TObjectList; const AName: string): Int;
var
  I: Int;
begin
  for I := 0 to AList.Count - 1 do
    if SameText(TUnit(AList.Items[I]).Name, AName) then
      Exit(I);
  Result := -1;
end;

{ True when every unit of AUses that is in AList is marked in ADone.  A unit
  outside AList (a cached iface, the RTL) is already imported. }
function UsesReady(AUses: TStringList; AList: TObjectList;
                   ADone: TList<Boolean>): Boolean;
var
  I, Idx: Int;
begin
  Result := False;
  for I := 0 to AUses.Count - 1 do
  begin
    Idx := IndexOfUnit(AList, AUses.Strings[I]);
    if (Idx >= 0) and not ADone[Idx] then
      Exit;
  end;
  Result := True;
end;

{ True when AList can be analysed one whole unit at a time in list order:
  each unit comes after every unit it uses from EITHER section.  The loader's
  order breaks this only for an implementation-use cycle (GH #264): when A's
  implementation uses B and B's interface uses A, the loader puts B first
  (the back-edge to A is skipped), yet B's interface needs A's. }
function WholeUnitOrderValid(AList: TObjectList): Boolean;
var
  I, J, Idx: Int;
  U: TUnit;
begin
  Result := False;
  for I := 0 to AList.Count - 1 do
  begin
    U := TUnit(AList.Items[I]);
    for J := 0 to U.UsedUnits.Count - 1 do
    begin
      Idx := IndexOfUnit(AList, U.UsedUnits.Strings[J]);
      if Idx > I then Exit;
    end;
    for J := 0 to U.ImplUsedUnits.Count - 1 do
    begin
      Idx := IndexOfUnit(AList, U.ImplUsedUnits.Strings[J]);
      if Idx > I then Exit;
    end;
  end;
  Result := True;
end;

{ Analyse the source-loaded units of AList (the loader's units, plus the
  top-level unit last in unit-as-source mode) in phases, for an order
  WholeUnitOrderValid rejects.  A unit's interface is analysed once every
  unit its interface uses has had its interface analysed, and its
  implementation once every unit its implementation uses has; this is the
  order a Pascal compiler follows for an implementation-use cycle (GH #264).
  The scan restarts from the top after each phase, so units with no cycle
  are still analysed whole and in loader order.

  The interfaces are exported only once every unit is analysed (an iface
  carries implementation facts: inline bodies, forward-class completions),
  in the order the interfaces were analysed, so each export finds every unit
  its interface references among ADeps.  Until then each analysed interface
  is registered through a stub, so a later unit's lookups reach its symbols.
  The analyser keeps raw references to registered ifaces, and the top unit's
  stub is never replaced, so AStubs (owned by the caller) must outlive it.

  AUnitIfaces receives the loader's units' ifaces aligned with AUnits.  The
  top unit (ATop, nil for a program) is exported only as an ADeps entry for
  the units that use it back; the caller exports its own artefact. }
procedure AnalyseUnitsInPhases(ASemantic: TSemanticAnalyser; ALoader: TUnitLoader;
  AUnits: TObjectList; ATop: TUnit; AUnitIfaces: TObjectList;
  AStubs: TObjectList; const AEmitIfaceDir: string; AIncludeDocs: Boolean = False);
var
  All:       TObjectList;
  IntfDone:  TList<Boolean>;
  ImplDone:  TList<Boolean>;
  IntfOrder: TList<Int>;
  GenSrc:    TObjectList;       { owned TStringList per unit of All }
  ByIndex:   TObjectList;       { not owned: export per unit of All, or nil }
  Built:     TObjectList;       { not owned: ifaces exported so far }
  TopIface:  TUnitInterface;
  Stub:      TUnitInterface;
  Iface:     TUnitInterface;
  U:         TUnit;
  I, K:      Int;
  Progress:  Boolean;
begin
  All := TObjectList.Create(False);
  IntfDone := TList<Boolean>.Create();
  ImplDone := TList<Boolean>.Create();
  IntfOrder := TList<Int>.Create();
  GenSrc := TObjectList.Create(True);
  ByIndex := TObjectList.Create(False);
  Built := TObjectList.Create(False);
  TopIface := nil;
  try
    for I := 0 to AUnits.Count - 1 do
      All.Add(AUnits.Items[I]);
    if ATop <> nil then
      All.Add(ATop);
    for I := 0 to All.Count - 1 do
    begin
      IntfDone.Add(False);
      ImplDone.Add(False);
      GenSrc.Add(TStringList.Create());
      ByIndex.Add(nil);
    end;

    repeat
      Progress := False;
      for I := 0 to All.Count - 1 do
      begin
        U := TUnit(All.Items[I]);
        if (not IntfDone[I]) and UsesReady(U.UsedUnits, All, IntfDone) then
        begin
          ASemantic.AnalyseUnitInterface(U);
          TStringList(GenSrc.Items[I]).AddStrings(ASemantic.GenericSourceUnits());
          Stub := TUnitInterface.Create(U.Name);
          Stub.UsedUnits.AddStrings(U.UsedUnits);
          Stub.ImplUsedUnits.AddStrings(U.ImplUsedUnits);
          AStubs.Add(Stub);
          ASemantic.RegisterUnitIface(Stub);
          IntfDone[I] := True;
          IntfOrder.Add(I);
          Progress := True;
          Break;
        end;
        if IntfDone[I] and (not ImplDone[I])
           and UsesReady(U.ImplUsedUnits, All, IntfDone) then
        begin
          ASemantic.GenericSourceUnits().Clear();
          ASemantic.AnalyseUnitImplementation(U);
          TStringList(GenSrc.Items[I]).AddStrings(ASemantic.GenericSourceUnits());
          ImplDone[I] := True;
          Progress := True;
          Break;
        end;
      end;
    until not Progress;

    { The loader rejects a cycle of interface uses, so every unit is placed. }
    for I := 0 to All.Count - 1 do
      if not ImplDone[I] then
        raise ECircularDependency.Create(Format(
          'Circular unit dependency: ''%s''', [TUnit(All.Items[I]).Name]));

    for K := 0 to IntfOrder.Count - 1 do
    begin
      I := IntfOrder[K];
      U := TUnit(All.Items[I]);
      Iface := ExportUnitInterface(U, Built, ASemantic.GetSymbolTable(), AIncludeDocs);
      if U = ATop then
        TopIface := Iface
      else
      begin
        RecordGenericDepNames(Iface, TStringList(GenSrc.Items[I]));
        RecordPrebuiltDepHashes(Iface, ALoader.PrebuiltIfaces, Built);
        ASemantic.RegisterUnitIface(Iface);
        ByIndex.Items[I] := Iface;
      end;
      Built.Add(Iface);
    end;

    for I := 0 to AUnits.Count - 1 do
    begin
      AUnitIfaces.Add(ByIndex.Items[I]);
      if AEmitIfaceDir <> '' then
        WriteUnitInterfaceToFile(TUnitInterface(ByIndex.Items[I]),
          IncludeTrailingPathDelimiter(AEmitIfaceDir) +
            LowerCase(TUnit(AUnits.Items[I]).Name) + '.bif');
    end;
  finally
    TopIface.Free();
    Built.Free();
    ByIndex.Free();
    GenSrc.Free();
    IntfOrder.Free();
    ImplDone.Free();
    IntfDone.Free();
    All.Free();
  end;
end;

var
  SourceFile, OutputFile: string;
  SearchPaths: TStringList;
  ConfigPaths: TStringList;
  CfgRtlSrc:   string;
  CfgRtlCache: string;
  CfgRtlLib:   string;
  CfgLibs:     TStringList;
  ExplicitRtlLib: Boolean;
  DbgLibDir:   string;
  DbgCand:     string;
  RtlArchivePath: string;
  HaveLibDup:  Boolean;
  SrcDir:      string;
  EmitAsm:     Boolean;
  DumpAST:     Boolean;
  CheckOnly:   Boolean;
  OPDFEnabled: Boolean;
  DebugMode:   Boolean;
  Backend:     TBackend;
  Target:      TTargetDesc;
  OPDFAsmFile: string;
  SkipDepCodegen: Boolean;
  EmitIfaceDir: string;
  EmitXrefFile: string;
  Incremental:    Boolean;
  UnitCacheDir:   string;
  Source:   TStringList;
  Lexer:    TLexer;
  Parser:   TParser;
  Prog:     TProgram;
  TopUnit:  TUnit;            { non-nil when the source begins with 'unit',
                                in which case Prog stays nil and the
                                pipeline runs in unit-only mode. }
  TopAnalysed: Boolean;       { the top unit was analysed by AnalyseUnitsInPhases }
  PhaseList:  TObjectList;
  PhaseStubs: TObjectList;    { owned stub ifaces of AnalyseUnitsInPhases; the
                                analyser references them until exit }
  IsUnitMode: Boolean;        { mirrors TopUnit's non-nil status but
                                survives past TopUnit.Free() in the finally
                                block, so the post-codegen output dispatch
                                can pick CompileUnitToObject. }
  TopIfacePath: string;       { Temp .bif file produced for the top
                                unit, embedded into the output .o by
                                CompileUnitToObject and then deleted.
                                Empty when not in unit mode. }
  PrebuiltObjPaths: TStringList; { Auto-discovered dep .o files,
                                copied off the loader before its Free
                                so the link-step dispatch can still
                                see them. }
  Semantic:  TSemanticAnalyser;
  CG:        ICodeGen;
  ReqLibs:   TStringList;     { CG.GetRequiredLibs result, held in a local so the
                               .Count/.Strings access is not chained off the
                               method call (the stage-1 release compiler cannot
                               resolve a chained field access off a call result) }
  Driver:    TBackendDriver;  { resolved backend driver for top-program codegen }
  Opts:      TBackendOpts;    { flag bag passed through Driver.CreateCodeGen }
  Front:     TFrontEndOpts;   { front-end-only flag bag, populated by ParseArgs }
  ToolErr:   string;          { CheckToolchain result ('' on success) }
  ValidErr:  string;          { Driver.ValidateOptions result ('' on success) }
  RTLSrc:    string;          { RTL source dir added to the loader search path }
  PendingFlags: TStringList;  { deferred unknown flags (driver-private) }
  PendingArgs:  TStringList;  { lookahead token per pending flag ('' if none) }
  PendIdx:   Int;         { drain cursor over the pending lists }
  PendFlag:  string;
  WorkerDriver: TBackendDriver;  { driver for the incremental worker pool }
  OE:        TOPDFEmitter;
  Loader:   TUnitLoader;
  Units:    TObjectList;
  UnitIfaces: TObjectList;   { owned TUnitInterface, in dependency order
                               (leaves first).  Populated alongside the
                               existing AnalyseUnitForExport pass.
                               Phase 5 of the loader work: build the
                               cache during every real compile so
                               downstream phases (consumer migration)
                               can rely on it.  Currently the cache
                               isn't queried yet — building it surfaces
                               any ExportUnitInterface bugs against real
                               codebases. }
  I:        Int;
  J:        Int;
  TopObjPath, TopIconFile, TopAppType: string;
  LibObjs:   TStringList;
  TopResFiles, TopFrmFiles: TStringList;
  IR:       string;
  IRFile:   string;
  LinkErr:  string;      { Driver.LinkProgram result ('' on success) }
  UnitOPath:   string;   { per-dep .o output path in incremental mode }
  UnitODir:    string;   { directory the per-dep .o/.bif files are written to }
  Workers:  TObjectList; { TCompileWorker threads for bounded parallel incremental }
  Worker:   TCompileWorker;
  PoolOPaths: TStringList;
  PoolLock: TCriticalSection;
  PoolNextIdx, PoolCount: Int;

begin
  OPDFAsmFile    := '';
  TopUnit        := nil;
  IsUnitMode     := False;
  TopAnalysed    := False;
  PhaseStubs     := nil;

  { Parse the command line into the two opts objects.  ParseArgs populates
    both (front-end state into Front, cross-cutting backend knobs into
    Opts); the caller owns and frees them.  Built up front so the
    incremental worker dispatch and the top-program codegen construction
    read one shared Opts.  ARC-managed — released at program exit. }
  Front := TFrontEndOpts.Create();
  Opts := TBackendOpts.Create();
  PendingFlags := TStringList.Create();
  PendingArgs := TStringList.Create();
  if not ParseArgs(Front, Opts, PendingFlags, PendingArgs) then
  begin
    PrintUsage();
    Halt(1);
  end;

  { The OS conditional-compilation symbols follow the resolved --target (which
    defaults to the host).  Inject them into Front.Defines; AddDefinesTo then
    replaces the lexer's host-seeded OS symbols with these on every lexer (top
    program and, via the unit loader, each dependency unit).  So an IFDEF
    FREEBSD in compiled source reflects the TARGET, not this compiler's host,
    which is what makes cross-compiling blaise itself for FreeBSD bake
    HostTarget=FreeBSD into the result. }
  case Opts.Target.OS of
    osFreeBSD: Front.Defines.Add('FREEBSD');
    osWindows: Front.Defines.Add('WINDOWS');
    osMacOS:   Front.Defines.Add('DARWIN');
  else
    Front.Defines.Add('LINUX');
  end;
  if Opts.Target.OS <> osWindows then
    Front.Defines.Add('UNIX');
  { The CPU symbols follow the target too — they select the inline-asm
    bodies in the CPU-keyed RTL units (runtime.atomic/setjmp/utf8). }
  if Opts.Target.CPU = cpuArm64 then
  begin
    Front.Defines.Add('CPUARM64');
    Front.Defines.Add('CPUAARCH64');   { FPC's alias for the same CPU }
  end
  else
  begin
    Front.Defines.Add('CPUX86_64');
    Front.Defines.Add('CPUAMD64');
  end;

  { Publish the finished define set for the .bif writer.  A unit's source
    hash covers the files it embeds, and those are discovered by lexing — so
    the writer must resolve the same IFDEF branches the validator will, or a
    define-gated embed is silently left out of the cache key and editing that
    asset never invalidates the cached .o.  Set once, after the target's
    OS/CPU symbols are in, and before any unit is compiled. }
  SetActiveDefines(Front.Defines);

  { Seed the working locals from the opts objects.  Keeping the locals lets
    the (large) main body read them unchanged; the parser owns the objects.
    SearchPaths is the object's owned list (not copied) so config-path
    insertion below mutates the canonical list. }
  SourceFile     := Front.SourceFile;
  OutputFile     := Front.OutputFile;
  EmitAsm        := Front.EmitAsm;
  DumpAST        := Front.DumpAST;
  CheckOnly      := Front.Check;
  GDiagnosticsJson := Front.DiagnosticsJson;
  GQuietWarnings := Front.DiagnosticsJson;
  Backend        := Front.Backend;
  SearchPaths    := Front.SearchPaths;
  SkipDepCodegen := Front.SkipDepCodegen;
  EmitIfaceDir   := Front.EmitIfaceDir;
  EmitXrefFile   := Front.EmitXrefFile;
  Incremental    := Front.Incremental;
  UnitCacheDir   := Front.UnitCacheDir;
  OPDFEnabled    := Opts.OPDFEnabled;
  DebugMode      := Opts.DebugMode;
  Target         := Opts.Target;
  { An output name without an extension gets the target's executable one
    (or .dll when --shared targets Windows). }
  if (OutputFile <> '') and (ExtractFileExt(OutputFile) = '') then
  begin
    if Opts.SharedLib and (Target.OS = osWindows) then
      OutputFile := OutputFile + '.dll'
    else
      OutputFile := OutputFile + ExecutableExtension(Target);
  end;
  { UseInternalAsm is not seeded here: --assembler now flows through the
    driver's AcceptOption during the post-PickTopDriver drain, which writes
    Opts.UseInternalAsm.  Downstream link code reads Opts.UseInternalAsm
    directly. }

  ConfigPaths := TStringList.Create();
  CfgLibs := TStringList.Create();
  try
    { blaise.cfg supplies extra unit-paths, lib= archives, and rtl-* paths. }
    ExplicitRtlLib := (Opts.RTLLibDir <> '');
    CfgRtlSrc := Opts.RTLSrcDir;
    CfgRtlCache := Opts.RTLCacheDir;
    CfgRtlLib := Opts.RTLLibDir;
    DbgLibDir := '';
    LoadConfigPaths(ConfigPaths, CfgRtlSrc, CfgRtlCache, CfgRtlLib, DbgLibDir, CfgLibs);
    if Opts.RTLSrcDir = '' then
      Opts.RTLSrcDir := CfgRtlSrc;
    if Opts.RTLCacheDir = '' then
      Opts.RTLCacheDir := CfgRtlCache;
    if Opts.RTLLibDir = '' then
      Opts.RTLLibDir := CfgRtlLib;
    if (Opts.DebugMode or Opts.OPDFEnabled) and (not ExplicitRtlLib) then
    begin
      if DbgLibDir = '' then
        DbgLibDir := ExpandFileName(ExtractFilePath(ExpandFileName(ParamStr(0))) + '..\lib-debug')
      else
        DbgLibDir := ExpandFileName(DbgLibDir);
      if FileExists(DbgLibDir + '\librtl.a') then
      begin
        Opts.RTLLibDir := DbgLibDir;
        for I := 0 to CfgLibs.Count - 1 do
        begin
          DbgCand := DbgLibDir + '\' + ExtractFileName(CfgLibs.Strings[I]);
          if FileExists(DbgCand) then
            CfgLibs.Strings[I] := DbgCand;
        end;
      end;
    end;
    for I := 0 to ConfigPaths.Count - 1 do
      SearchPaths.Add(ConfigPaths.Strings[I]);
    for I := 0 to CfgLibs.Count - 1 do
    begin
      HaveLibDup := False;
      for J := 0 to Front.StaticLibs.Count - 1 do
        if SameText(ExpandFileName(Front.StaticLibs.Strings[J]),
                    ExpandFileName(CfgLibs.Strings[I])) then
        begin
          HaveLibDup := True;
          Break;
        end;
      if not HaveLibDup then
        Front.StaticLibs.Add(CfgLibs.Strings[I]);
    end;
  finally
    CfgLibs.Free();
    ConfigPaths.Free();
  end;

  if Opts.RTLLibDir <> '' then
  begin
    RtlArchivePath := IncludeTrailingPathDelimiter(ExpandFileName(Opts.RTLLibDir)) + 'librtl.a';
    if FileExists(RtlArchivePath) then
    begin
      HaveLibDup := False;
      for J := 0 to Front.StaticLibs.Count - 1 do
        if SameText(ExpandFileName(Front.StaticLibs.Strings[J]),
                    ExpandFileName(RtlArchivePath)) then
        begin
          HaveLibDup := True;
          Break;
        end;
      if not HaveLibDup then
        Front.StaticLibs.Add(RtlArchivePath);
    end;
  end;

  if Front.StaticLibs.Count > 0 then
  begin
    Opts.StaticLibs := TStringList.Create();
    Opts.StaticLibs.AddStrings(Front.StaticLibs);
  end;

  { The directory holding the --source file is an implicit search path, so
    `blaise --source test2.pas` finds `mydep.pas` sitting beside it without
    the user also passing `--unit-path .` — which surprised the reporter of
    GH #194, and matches no other Pascal compiler.

    It is added LAST, as a fallback.  Appending rather than inserting is
    load-bearing: an EXPLICIT --unit-path must outrank an implicit default,
    or a stray same-named unit next to the program silently shadows the one
    the user pointed at.  (Putting it first broke 11 tests that compile a
    program in a scratch directory holding an unrelated `ua.pas` while
    passing the real one via --unit-path.)  Only added when it names a real
    directory, and never duplicated if the user already passed it.

    It supplies pre-built .o files as well as source, exactly like an explicit
    --unit-path.  This directory is also where the compiler drops its own
    incremental per-unit objects, so a program's SECOND compile reads back the
    objects its FIRST compile wrote — which is the point of the incremental
    cache, and is guarded by
    TSepCompileTests.TestObjectBesideProgram_UsableWithoutSource. }
  SrcDir := '';
  if SourceFile <> '' then
    SrcDir := ExtractFilePath(ExpandFileName(SourceFile));
  if (SrcDir <> '') and DirectoryExists(SrcDir)
     and (SearchPaths.IndexOf(SrcDir) < 0) then
    SearchPaths.Add(SrcDir);

  if (UnitCacheDir <> '') and (SearchPaths.IndexOf(UnitCacheDir) < 0) then
    SearchPaths.Add(UnitCacheDir);

  { Always make the RTL source directory discoverable to the unit loader.  The
    RTL units (runtime.*, rtl.platform.*, system) live in the compiler's own
    source tree after the RTL-unification move; stdlib units such as `classes`
    explicitly `uses runtime.arc`, so a program that uses them needs the RTL
    source on the search path — without this the loader fails with
    "Unit 'runtime.arc' not found".  The driver already source-builds the RTL
    from this same directory at link time; here we add it for the front-end
    loader too.  Resolution mirrors EnsureRTLObjects: --rtl-src, then
    $BLAISE_RTL_SRC, then the binary/CWD-relative default. }
  RTLSrc := Opts.RTLSrcDir;
  if RTLSrc = '' then
    RTLSrc := GetEnvironmentVariable('BLAISE_RTL_SRC');
  if RTLSrc = '' then
    RTLSrc := RTLSourceDir();
  if (RTLSrc <> '') and DirectoryExists(RTLSrc)
     and (SearchPaths.IndexOf(RTLSrc) < 0) then
    SearchPaths.Add(RTLSrc);

  { --print-unit-paths: what an IDE needs to find a unit's source the way
    the loader does (blaise.cfg beside the binary and in ~, the RTL
    default), without reimplementing that lookup. }
  if Front.PrintUnitPaths then
  begin
    { Expanded, and each directory once (a config's relative path can name
      one a --unit-path already did). }
    ConfigPaths := TStringList.Create();
    for I := 0 to SearchPaths.Count - 1 do
      if ConfigPaths.IndexOf(ExcludeTrailingPathDelimiter(
        ExpandFileName(SearchPaths.Strings[I]))) < 0 then
        ConfigPaths.Add(ExcludeTrailingPathDelimiter(ExpandFileName(SearchPaths.Strings[I])));
    for I := 0 to ConfigPaths.Count - 1 do
      WriteLn(ConfigPaths.Strings[I]);
    Halt(0);
  end;

  { The .bif writer needs these to locate a generic dependency's source and
    hash it — that dependency is usually NOT beside the unit being written
    (a library in src/main/pascal consumed from src/test/pascal), so the
    source directory alone does not find it.  Set once, after the search
    paths are complete. }
  SetUnitSearchPaths(SearchPaths);

  { Resolve the top-program driver once.  All backend-selection policy
    lives in PickTopDriver; everything downstream dispatches through
    the driver. }
  Driver := PickTopDriver(Backend, EmitAsm);

  { Drain the deferred backend-private flags (Chain of Responsibility).
    Each pending flag is offered to the resolved driver.  When the driver
    consumes a VALUE (oaConsumedValue), the loop will also have appended
    that value token as its OWN pending entry (the parse loop did not yet
    know the flag took a value), so skip the next entry when it matches
    the consumed token.  An oaUnknown flag is a genuine unknown flag and
    fails with the historical message and exit code. }
  PendIdx := 0;
  while PendIdx < PendingFlags.Count do
  begin
    PendFlag := PendingFlags.Strings[PendIdx];
    case Driver.AcceptOption(PendFlag, PendingArgs.Strings[PendIdx], Opts) of
      oaConsumedValue:
        begin
          { The lookahead token was this flag's value.  If the next
            pending entry is that same token (appended standalone by the
            parse loop), skip it so it is not re-reported as unknown. }
          if (PendIdx + 1 < PendingFlags.Count) and
             (PendingArgs.Strings[PendIdx] <> '') and
             (PendingFlags.Strings[PendIdx + 1] = PendingArgs.Strings[PendIdx]) then
            Inc(PendIdx);
        end;
      oaConsumedFlag:
        ; { mine, no value taken }
      oaUnknown:
        begin
          WriteLn(StdErr, 'Unknown flag: ', PendFlag);
          Halt(1);
        end;
    end;
    Inc(PendIdx);
  end;

  { Post-parse validation with the resolved driver and opts visible
    (Template Method seam).  Runs UNCONDITIONALLY — these are flag-
    combination rules (e.g. a bad --assembler value, OPDF-vs-LLVM), not
    toolchain-reachability checks, so they must fire even in the
    stdout-only modes that skip the toolchain probe below. }
  ValidErr := Driver.ValidateOptions(Opts);
  if ValidErr <> '' then
  begin
    WriteLn(StdErr, 'Error: ', ValidErr);
    Halt(1);
  end;

  { Pre-flight the backend toolchain before the front-end runs, so a
    missing tool surfaces immediately rather than after a full parse +
    semantic pass.  Stdout-only modes (--emit-asm / --dump-ast) produce no binary and need no external tools — they must
    never be blocked by a toolchain probe. }
  if not (EmitAsm or DumpAST or CheckOnly) then
  begin
    ToolErr := Driver.CheckToolchain(Opts);
    if ToolErr <> '' then
    begin
      WriteLn(StdErr, ToolErr);
      Halt(1);
    end;
  end;

  if Front.FrmFiles.Count > 0 then
  begin
    ToolErr := RunFrm2PasList(Front.FrmFiles);
    if ToolErr <> '' then
    begin
      WriteLn(StdErr, 'Error: ', ToolErr);
      Halt(1);
    end;
  end;

  if not FileExists(SourceFile) then
  begin
    WriteLn(StdErr, 'Error: source file not found: ', SourceFile);
    Halt(1);
  end;

  Source := TStringList.Create();
  try
    Source.LoadFromFile(SourceFile);
  except
    on E: Exception do
    begin
      WriteLn(StdErr, 'Error reading source: ', Exception(E).Message);
      Halt(1);
    end;
  end;

  TopResFiles := TStringList.Create();
  TopFrmFiles := TStringList.Create();
  PreScanDirectives(Source.Text, SourceFile, Front.Defines, TopResFiles, TopFrmFiles,
    TopIconFile, TopAppType);
  if (TopAppType = 'GUI') and (not Opts.GuiSubsystem) then
    Opts.GuiSubsystem := True;
  if (TopIconFile <> '') and (Opts.IconFile = '') then
    Opts.IconFile := TopIconFile;
  ToolErr := RunFrm2PasList(TopFrmFiles);
  if ToolErr <> '' then
  begin
    WriteLn(StdErr, 'Error: ', ToolErr);
    Halt(1);
  end;

  Lexer      := nil;
  Parser     := nil;
  Prog       := nil;
  TopIfacePath := '';
  PrebuiltObjPaths := TStringList.Create();
  Semantic   := nil;
  { CG (ICodeGen) is zero-initialised by default; no explicit nil-assignment
    (stage-1 mis-compiles interface-global nil stores — see EmitAssign note). }
  Loader     := nil;
  Units      := nil;
  UnitIfaces := nil;
  try
    try
      if Front.EmitTokensFile <> '' then
      begin
        WriteTokens(Source.Text, SourceFile, Front.Defines, Front.EmitTokensFile);
        { On its own (no --check, --output or --emit-asm) it only lexes. }
        if (not EmitAsm) and (not DumpAST) and (not CheckOnly) and (OutputFile = '') then
          Halt(0);
      end;
      Lexer  := TLexer.Create(Source.Text, SourceFile);
      AddDefinesTo(Lexer, Front.Defines);
      Parser := TParser.Create(Lexer);
      IsUnitMode := Parser.IsUnitTopLevel();
      if IsUnitMode then
      begin
        TopUnit := Parser.ParseUnit();
        { The loader sets SourceFile on dependency units (uUnitLoader), but a
          unit compiled standalone via --source never had it set.  Without it
          the exported iface carries an empty SourceHash, so a later compile
          that depends on this unit cannot validate the cached .o and falls
          back to recompiling from source — which re-inlines the dependency
          body and causes duplicate-symbol link errors.  Set it from the
          --source path. }
        TopUnit.SourceFile := ExpandFileName(SourceFile);
      end
      else
        Prog := Parser.Parse();
    except
      on E: Exception do
      begin
        ReportFatal('parse', 'Parse error: ', Exception(E).Message, nil);
        Halt(1);
      end;
    end;

    try
      Semantic := TSemanticAnalyser.Create();
      if EmitXrefFile <> '' then
        Semantic.EnableXref();
      if (SearchPaths <> nil) then
      begin
        if IsUnitMode and ((TopUnit.UsedUnits.Count > 0) or (TopUnit.ImplUsedUnits.Count > 0)) then
        begin
          { Both uses clauses: a unit compiled as the top level needs its
            implementation's units as much as its interface's. }
          Loader := TUnitLoader.Create(SearchPaths, Front.Defines);
          for I := 0 to Front.StaticLibs.Count - 1 do
            Loader.AddStaticLib(Front.StaticLibs.Strings[I]);
          Units  := Loader.LoadAllForRoot(TopUnit);
        end
        else if (Prog <> nil) and (Prog.UsedUnits.Count > 0) then
        begin
          Loader := TUnitLoader.Create(SearchPaths, Front.Defines);
          for I := 0 to Front.StaticLibs.Count - 1 do
            Loader.AddStaticLib(Front.StaticLibs.Strings[I]);
          Units  := Loader.LoadAll(Prog.UsedUnits);
        end;
        if Units <> nil then
        begin
          UnitIfaces := TObjectList.Create(True);  { owns TUnitInterface }
          { Auto-discovered prebuilt ifaces: import each into the
            shared FTable before AnalyseUnitForExport runs on the
            source-loaded deps.  Order is dependency-leaf-first so
            cross-references resolve. }
          for I := 0 to Loader.PrebuiltIfaces.Count - 1 do
          begin
            ImportUnitInterface(
              TUnitInterface(Loader.PrebuiltIfaces.Items[I]),
              Semantic.GetSymbolTable(), Semantic);
            Semantic.RegisterUnitIface(
              TUnitInterface(Loader.PrebuiltIfaces.Items[I]));
          end;
          { An implementation-use cycle (GH #264) cannot be analysed one
            whole unit at a time; schedule its interface and implementation
            phases separately. }
          PhaseList := TObjectList.Create(False);
          for I := 0 to Units.Count - 1 do
            PhaseList.Add(Units.Items[I]);
          if IsUnitMode then
            PhaseList.Add(TopUnit);
          if not WholeUnitOrderValid(PhaseList) then
          begin
            PhaseStubs := TObjectList.Create(True);
            if IsUnitMode then
              AnalyseUnitsInPhases(Semantic, Loader, Units, TopUnit,
                UnitIfaces, PhaseStubs, EmitIfaceDir, DebugMode or OPDFEnabled)
            else
              AnalyseUnitsInPhases(Semantic, Loader, Units, nil,
                UnitIfaces, PhaseStubs, EmitIfaceDir, DebugMode or OPDFEnabled);
            TopAnalysed := IsUnitMode;
          end;
          PhaseList.Free();
          if PhaseStubs = nil then
          for I := 0 to Units.Count - 1 do
          begin
            Semantic.AnalyseUnitForExport(TUnit(Units.Items[I]));
            { Build the self-contained interface artifact for each dep.
              Each unit gets the previously-built ifaces as its ADeps
              so cross-unit type references resolve to qualified names. }
            UnitIfaces.Add(ExportUnitInterface(TUnit(Units.Items[I]),
                                               UnitIfaces,
                                               Semantic.GetSymbolTable(),
                                               DebugMode or OPDFEnabled));
            { Record which units this one monomorphised a generic from, so an
              incremental rebuild can spot a generic BODY edit — which leaves
              the declaring unit's interface, and so its hash, unchanged
              (BUG-20260918-generic-body-edit-skips-consumer-rebuild).  The
              hashes are filled in by the .bif writer, which already computes
              each unit's source hash. }
            RecordGenericDepNames(
              TUnitInterface(UnitIfaces.Items[UnitIfaces.Count - 1]),
              Semantic.GenericSourceUnits());
            { And the hash of every prebuilt object it was compiled against,
              which another build (another cache) may later rebuild. }
            RecordPrebuiltDepHashes(
              TUnitInterface(UnitIfaces.Items[UnitIfaces.Count - 1]),
              Loader.PrebuiltIfaces, UnitIfaces);
            Semantic.RegisterUnitIface(
              TUnitInterface(UnitIfaces.Items[UnitIfaces.Count - 1]));
            { Emit on-disk artifact when --emit-iface DIR was passed.
              Naming is <DIR>/<UnitName>.bif — flat directory, lower-
              cased unit name is intentional so case-insensitive
              filesystems behave.  Caller is responsible for ensuring
              DIR exists. }
            if EmitIfaceDir <> '' then
              WriteUnitInterfaceToFile(
                TUnitInterface(UnitIfaces.Items[I]),
                IncludeTrailingPathDelimiter(EmitIfaceDir) +
                  LowerCase(TUnit(Units.Items[I]).Name) + '.bif');
          end;
        end;
      end;
      if IsUnitMode then
      begin
        { Unit-as-top-level: same analysis pass deps go through, no
          program 'main' to wrap.  Sym tables and class layouts
          end up in Semantic's FTable just like for a regular dep. }
        Semantic.XrefSource := ExpandFileName(SourceFile);
        if not TopAnalysed then
          Semantic.AnalyseUnitForExport(TopUnit);
        { Always produce the iface — it's about to be embedded into
          the .o by CompileUnitToObject.  The dedicated --emit-iface
          DIR remains as a debug aid that also writes a loose .bif
          alongside the embedded copy. }
        { Build the iface path deterministically alongside the
          output so we don't depend on a SysUtils helper that may
          not be on the bootstrap binary's RTL.  The .bif.tmp
          extension keeps it out of the way of any .bif emitted
          by --emit-iface in the same dir. }
        if OutputFile <> '' then
          TopIfacePath := OutputFile + '.bif.tmp'
        else
          TopIfacePath := LowerCase(TopUnit.Name) + '.bif.tmp';
        { A check writes nothing. }
        if not CheckOnly then
          WriteUnitInterfaceToFile(
            ExportUnitInterface(TopUnit, UnitIfaces, Semantic.GetSymbolTable(),
              DebugMode or OPDFEnabled),
            TopIfacePath);
        if EmitIfaceDir <> '' then
          WriteUnitInterfaceToFile(
            ExportUnitInterface(TopUnit, UnitIfaces, Semantic.GetSymbolTable(),
              DebugMode or OPDFEnabled),
            IncludeTrailingPathDelimiter(EmitIfaceDir) +
              LowerCase(TopUnit.Name) + '.bif');
      end
      else
      begin
        Semantic.XrefSource := ExpandFileName(SourceFile);
        Semantic.Analyse(Prog);
        if (not Opts.SharedLib) and (Prog <> nil) and (Prog.SymbolTable <> nil) then
          Prog.SymbolTable.MarkClosedWorldLeafClasses(
            (not Incremental) and ((Loader = nil) or (Loader.PrebuiltIfaces.Count = 0)));
      end;
      if EmitXrefFile <> '' then
        Semantic.WriteXref(EmitXrefFile);

      if Front.Lint then
      begin
        if EmitLintResults(Front, TopUnit, Prog, IsUnitMode) > 0 then
          if Front.LintStrict then
          begin
            if not GDiagnosticsJson then
              WriteLn(StdErr, '[lint] strict mode failed');
            Halt(1);
          end;
      end;

      if DumpAST then
      begin
        if IsUnitMode then
          DumpUnit(TopUnit)
        else if Prog <> nil then
          DumpProgram(Prog);
        Halt(0);
      end;
      if CheckOnly then
      begin
        ReportWarnings(Semantic);
        Halt(0);
      end;
    except
      on E: ESemanticError do
      begin
        ReportFatal('semantic', 'Semantic error: ', Exception(E).Message, Semantic);
        Halt(1);
      end;
      on E: EUnitNotFound do
      begin
        ReportFatal('unit', 'Unit not found: ', Exception(E).Message, Semantic);
        Halt(1);
      end;
      on E: ECircularDependency do
      begin
        ReportFatal('unit', 'Circular dependency: ', Exception(E).Message, Semantic);
        Halt(1);
      end;
      on E: Exception do
      begin
        if Exception(E).ClassName = 'EParseError' then
          ReportFatal('parse', 'Compiler error [' + Exception(E).ClassName + ']: ',
            Exception(E).Message, Semantic)
        else
          ReportFatal('compiler', 'Compiler error [' + Exception(E).ClassName + ']: ',
            Exception(E).Message, Semantic);
        Halt(1);
      end;
    end;

    { Phase 6c-H: incremental mode -- compile each source-loaded dep
      to its own .o (with embedded iface) before the main codegen
      runs.  Sets SkipDepCodegen so the main IR doesn't redundantly
      inline dep bodies; the per-unit .o files feed the link step
      via PrebuiltObjPaths.  Side effect: filesystem gains an .o
      next to (or in --unit-cache) each dep's source.  Next compile
      will auto-discover these and skip parsing the .pas.

      Each unit is compiled in a separate worker thread for parallel
      codegen + assembly.  The symbol table is read-only at this point
      (semantic analysis is complete), so concurrent reads are safe. }
    if Incremental and (not EmitAsm) and (not DumpAST)
       and (Units <> nil) and (Units.Count > 0) then
    begin
      { The workers use the top-program backend; a driver selected here must
        support per-unit emission (TCompileWorker reports a contract
        violation otherwise). }
      WorkerDriver := GetDriver(Backend);
      Workers := TObjectList.Create(True);
      PoolOPaths := TStringList.Create();
      PoolLock := TCriticalSection.Create();
      try
        if UnitCacheDir <> '' then
        begin
          ForceDirectories(UnitCacheDir);
          UnitODir := IncludeTrailingPathDelimiter(UnitCacheDir)
        end
        else if ExtractFilePath(OutputFile) <> '' then
          UnitODir := IncludeTrailingPathDelimiter(ExtractFilePath(OutputFile))
        else if (Front.EmitLibFile <> '') and (ExtractFilePath(Front.EmitLibFile) <> '') then
          UnitODir := IncludeTrailingPathDelimiter(ExtractFilePath(Front.EmitLibFile))
        else
          UnitODir := '';
        for I := 0 to Units.Count - 1 do
        begin
          UnitOPath := UnitODir + LowerCase(TUnit(Units.Items[I]).Name) + '.o';
          PoolOPaths.Add(UnitOPath);
          PrebuiltObjPaths.Add(UnitOPath);
        end;
        PoolNextIdx := 0;
        PoolCount := ResolveMaxCompileJobs(Front.Jobs);
        if Units.Count < PoolCount then PoolCount := Units.Count;
        for I := 0 to PoolCount - 1 do
        begin
          Worker := TCompileWorker.Create(True);
          if Prog <> nil then
            Worker.SymTable := Prog.SymbolTable
          else
            Worker.SymTable := Semantic.GetSymbolTable();
          Worker.Driver := WorkerDriver;
          Worker.Opts := Opts;
          Worker.AllUnits := Units;
          if Loader <> nil then
            Worker.PrebuiltIfaces := Loader.PrebuiltIfaces
          else
            Worker.PrebuiltIfaces := nil;
          Worker.PoolUnits := Units;
          Worker.PoolIfaces := UnitIfaces;
          Worker.PoolOPaths := PoolOPaths;
          Worker.PoolNextIdx := @PoolNextIdx;
          Worker.PoolLock := PoolLock;
          Workers.Add(Worker);
        end;
        for I := 0 to Workers.Count - 1 do
          TCompileWorker(Workers.Items[I]).Start();
        for I := 0 to Workers.Count - 1 do
        begin
          TCompileWorker(Workers.Items[I]).WaitFor();
          if TCompileWorker(Workers.Items[I]).Error <> '' then
          begin
            WriteLn(StdErr, TCompileWorker(Workers.Items[I]).Error);
            Halt(1);
          end;
        end;
      finally
        Workers.Free();
        PoolOPaths.Free();
        PoolLock.Free();
      end;
      SkipDepCodegen := True;
    end;

    try
      { CG is an ICodeGen (ARC-managed) — no manual Free.  Backend
        selection policy lives in PickTopDriver (--emit-asm implies
        native); the per-backend construction details — class to
        instantiate, knobs to wire — live behind Driver.CreateCodeGen. }
      if IsUnitMode then
        CG := Driver.CreateUnitCodeGen(Opts)
      else
        CG := Driver.CreateCodeGen(Opts);
      if IsUnitMode then
      begin
        { Unit-as-top-level: emit just the unit's bodies, no program wrapping, no @main. }
        CG.SetSymbolTable(Semantic.GetSymbolTable());
        { Note every dependency whose body is NOT emitted into this object so the
          backend references its globals externally instead of re-defining them.
          Cached (prebuilt-iface) deps are always external; source deps are
          external only when SkipDepCodegen compiled them to their own objects.
          Without this, a standalone unit compile re-defines an imported unit's
          globals (e.g. GPlatformLayout), and linking the per-unit objects
          directly — rather than via an archive whose member selection hides the
          clash — fails with multiple-definition errors. }
        { Merged, dependency-ordered — see RegisterDepInits. }
        RegisterDepInits(CG, Loader, Units, SkipDepCodegen);
        if (Units <> nil) and not SkipDepCodegen then
          for I := 0 to Units.Count - 1 do
            CG.AppendUnit(TUnit(Units.Items[I]));
        CG.AppendUnit(TopUnit);
      end
      else if ((Units <> nil) and (Units.Count > 0)) or
              ((Loader <> nil) and (Loader.PrebuiltIfaces.Count > 0)) then
      begin
        CG.SetSymbolTable(Prog.SymbolTable);
        { Prebuilt (cached) ifaces are ALWAYS compiled into their own objects —
          their bodies are never appended here, regardless of SkipDepCodegen.
          So they must be noted as imported units unconditionally: the program
          startup must call each one's <Unit>_init (if it has an initialization
          section), and the backend must treat globals owned by these units as
          external references rather than re-defining them (otherwise the link
          step reports a multiple definition — the cached .o owns the symbol).

          Ordering: cached and source deps must be interleaved by DEPENDENCY,
          not emitted as two blocks.  An older comment here claimed "any source
          units depend on them, so their inits must run before the source deps'
          inits" — that is false in the incremental case where a SOURCE unit is
          a dependency of a CACHED one (edit reg.pas while its dependents stay
          cached: reg goes to source, they stay prebuilt).  Emitting all
          prebuilt inits first then ran a dependent before its dependency.
          RegisterDepInits merges both sets in dependency order instead. }
        if Loader <> nil then
          RegisterDepInits(CG, Loader, Units, SkipDepCodegen);
        if not SkipDepCodegen then
        begin
          { Source-loaded deps are compiled inline into this object — append
            their bodies; they are not imported, so do not note them. }
          if Units <> nil then
            for I := 0 to Units.Count - 1 do
              CG.AppendUnit(TUnit(Units.Items[I]));
        end;
        { The source-dep init/fini noting that used to live here is now done by
          RegisterDepInits above, merged in dependency order with the cached
          deps — see the comment there. }
        CG.AppendProgram(Prog);
      end
      else
      begin
        { Unit-less program: the backend still needs the symbol table for
          class symbol prefixes and OPDF Self typing; the analyser (the
          table's uses-chain provider) outlives codegen here. }
        CG.SetSymbolTable(Prog.SymbolTable);
        CG.Generate(Prog);
      end;
      IR := CG.GetOutput();
      { CG (ICodeGen) is released by ARC at program scope exit.  We avoid an
        explicit `CG := nil` here: an older stage-1 release binary
        mis-compiled an explicit nil-assignment to an interface-typed global
        (a bare single-slot store against an undefined $CG symbol), so the
        driver does not rely on it. }

      if OPDFEnabled then
      begin
        { A unit compiled standalone has no program node (Prog is nil), so it
          takes the unit-mode emitter the incremental workers use; the
          program-mode emitter dereferenced the nil program (GH #231). }
        if IsUnitMode then
          OE := TOPDFEmitter.CreateForUnit(TopUnit, Semantic.GetSymbolTable(),
                                           TopUnit.SourceFile)
        else
          OE := TOPDFEmitter.Create(Prog, SourceFile);
        try
          if Opts.Target.CPU = cpuArm64 then
            OE.TargetArch := 4;         { opdf_types archAArch64 }
          OE.DarwinSymbols := Opts.Target.OS = osMacOS;
          { Native backend: codegen collected exact debug facts (frame
            offsets, per-statement labels, function end labels).  Append the
            OPDF section to the SAME assembly text — local labels resolve in
            one object file, no symbol exports needed, and line records get
            statement granularity.  A codegen without facts keeps the
            separate .opdf.s with the approximate AST-walk records. }
          OE.SetFacts(CG.GetDebugFacts());
          if CG.GetDebugFacts() <> nil then
            IR := IR + LineEnding + OE.GetOutput()
          else
          begin
            OPDFAsmFile := ChangeFileExt(OutputFile, '.opdf.s');
            OE.EmitToFile(OPDFAsmFile);
          end;
        finally
          OE.Free();
        end;
      end;
    except
      on E: Exception do
      begin
        WriteLn(StdErr, 'Code generation error: ', Exception(E).Message);
        Halt(1);
      end;
    end;
  finally
    UnitIfaces.Free();  { must free before Units — TUnitInterface entries
                       hold cloned AST that points at nothing in Units,
                       but the destructor order is still cleaner first }
    { Capture the prebuilt object paths off the loader before
      Loader.Free wipes them — needed by the link-step dispatch
      below the finally block. }
    if Loader <> nil then
    begin
      for I := 0 to Loader.PrebuiltObjectPaths.Count - 1 do
        if Loader.PrebuiltObjectPaths.Strings[I] <> '' then
          PrebuiltObjPaths.Add(Loader.PrebuiltObjectPaths.Strings[I]);
      { Impl-only dependency objects: linked but not semantically imported. }
      for I := 0 to Loader.LinkOnlyObjects.Count - 1 do
        if (Loader.LinkOnlyObjects.Strings[I] <> '') and
           (PrebuiltObjPaths.IndexOf(Loader.LinkOnlyObjects.Strings[I]) < 0) then
          PrebuiltObjPaths.Add(Loader.LinkOnlyObjects.Strings[I]);
    end;
    { Capture link-library deps (-l<name>) off the program AST and every used
      unit's interface before Prog/Loader are freed below — the link step runs
      after this finally block.  Unioned into Opts.LinkLibs; the driver emits one
      -l<name> each.  These come from `external 'lib'` declarations; the backend
      additionally reports codegen-demanded libs (e.g. 'm' for libm math calls)
      via GetRequiredLibs, unioned in below. }
    if Opts.LinkLibs = nil then Opts.LinkLibs := TStringList.Create();
    if Opts.UserLinkLibs = nil then Opts.UserLinkLibs := TStringList.Create();
    { Backend-demanded libraries: libraries the generated code itself calls
      into, reported by the codegen (none today -- float math lowers to the
      pure-Pascal runtime.math). }
    if CG <> nil then
    begin
      ReqLibs := CG.GetRequiredLibs();
      if ReqLibs <> nil then
        for I := 0 to ReqLibs.Count - 1 do
        begin
          if Opts.LinkLibs.IndexOf(ReqLibs.Strings[I]) < 0 then
            Opts.LinkLibs.Add(ReqLibs.Strings[I]);
          { backend-demanded code has no freestanding alternative }
          if Opts.UserLinkLibs.IndexOf(ReqLibs.Strings[I]) < 0 then
            Opts.UserLinkLibs.Add(ReqLibs.Strings[I]);
        end;
    end;
    if (Prog <> nil) and (Prog.LinkLibs <> nil) then
      for I := 0 to Prog.LinkLibs.Count - 1 do
      begin
        if Opts.LinkLibs.IndexOf(TLinkLibDecl(Prog.LinkLibs.Items[I]).LibName) < 0 then
          Opts.LinkLibs.Add(TLinkLibDecl(Prog.LinkLibs.Items[I]).LibName);
        if Opts.UserLinkLibs.IndexOf(TLinkLibDecl(Prog.LinkLibs.Items[I]).LibName) < 0 then
          Opts.UserLinkLibs.Add(TLinkLibDecl(Prog.LinkLibs.Items[I]).LibName);
      end;
    if Loader <> nil then
      for I := 0 to Loader.PrebuiltIfaces.Count - 1 do
        for J := 0 to TUnitInterface(Loader.PrebuiltIfaces.Items[I]).LinkLibs.Count - 1 do
        begin
          if Opts.LinkLibs.IndexOf(
               TUnitInterface(Loader.PrebuiltIfaces.Items[I]).LinkLibs.Strings[J]) < 0 then
            Opts.LinkLibs.Add(
              TUnitInterface(Loader.PrebuiltIfaces.Items[I]).LinkLibs.Strings[J]);
          if (not IsRTLOwnedUnit(TUnitInterface(Loader.PrebuiltIfaces.Items[I]).Name)) and
             (Opts.UserLinkLibs.IndexOf(
               TUnitInterface(Loader.PrebuiltIfaces.Items[I]).LinkLibs.Strings[J]) < 0) then
            Opts.UserLinkLibs.Add(
              TUnitInterface(Loader.PrebuiltIfaces.Items[I]).LinkLibs.Strings[J]);
        end;
    { Impl-only dependencies taken from the cache are linked but never
      imported, so neither list above holds them: union the libraries their
      .bif records (BUG-20261128-link-only-dep-loses-link-libs). }
    if Loader <> nil then
      for I := 0 to Loader.LinkOnlyLibs.Count - 1 do
      begin
        if Opts.LinkLibs.IndexOf(Loader.LinkOnlyLibs.Strings[I]) < 0 then
          Opts.LinkLibs.Add(Loader.LinkOnlyLibs.Strings[I]);
        if (not IsRTLOwnedUnit(Loader.LinkOnlyLibOwners.Strings[I])) and
           (Opts.UserLinkLibs.IndexOf(Loader.LinkOnlyLibs.Strings[I]) < 0) then
          Opts.UserLinkLibs.Add(Loader.LinkOnlyLibs.Strings[I]);
      end;
    { Units compiled FROM SOURCE in this same invocation never land in
      PrebuiltIfaces (that list holds only cached-.bif ifaces), so their
      external 'lib' declarations must be unioned straight off the source
      TUnit.LinkLibs — otherwise a program that uses a from-source unit binding
      libssl links with no -lssl and fails with undefined references. }
    if Units <> nil then
      for I := 0 to Units.Count - 1 do
        if TUnit(Units.Items[I]).LinkLibs <> nil then
          for J := 0 to TUnit(Units.Items[I]).LinkLibs.Count - 1 do
          begin
            if Opts.LinkLibs.IndexOf(
                 TLinkLibDecl(TUnit(Units.Items[I]).LinkLibs.Items[J]).LibName) < 0 then
              Opts.LinkLibs.Add(
                TLinkLibDecl(TUnit(Units.Items[I]).LinkLibs.Items[J]).LibName);
            if (not IsRTLOwnedUnit(TUnit(Units.Items[I]).Name)) and
               (Opts.UserLinkLibs.IndexOf(
                 TLinkLibDecl(TUnit(Units.Items[I]).LinkLibs.Items[J]).LibName) < 0) then
              Opts.UserLinkLibs.Add(
                TLinkLibDecl(TUnit(Units.Items[I]).LinkLibs.Items[J]).LibName);
          end;
    Units.Free();
    Loader.Free();
    SearchPaths.Free();
    { CG is ICodeGen (ARC-managed) — released via assignment/scope, not Free. }
    Semantic.Free();
    Prog.Free();
    Parser.Free();
    Lexer.Free();
    Source.Free();
  end;

  { --emit-asm: write output to stdout and fall through to normal
    program exit so the main block's scope-exit ARC cleanup runs.  Calling
    Halt(0) here would lower to libc exit(), skipping every Pascal stack frame
    and leaving main's locals unreleased — defeating the leak tracker. }
  if EmitAsm then
    { Driver was picked to match the flag (see PickTopDriver), so IR
      already holds the text the user asked for. }
    Write(IR)
  else
  begin
    { Backend-neutral output dispatch: write the IR to a file with the
      driver's extension (.s for native — its IR IS the assembly), then lower + link through the driver.  OPDFAsmFile may
      have been bound to a sidecar path during the OPDF emit above, so
      refresh it onto Opts before the drivers read it. }
    Opts.OPDFAsmFile := OPDFAsmFile;
    if OutputFile <> '' then
      IRFile := ChangeFileExt(OutputFile, Driver.IRFileExt())
    else
      IRFile := ChangeFileExt(Front.EmitLibFile, Driver.IRFileExt());
    try
      Source := TStringList.Create();
      try
        Source.Text := IR;
        Source.SaveToFile(IRFile);
      finally
        Source.Free();
      end;
    except
      on E: Exception do
      begin
        WriteLn(StdErr, 'Error writing IR: ', Exception(E).Message);
        Halt(1);
      end;
    end;

    if Front.EmitLibFile <> '' then
    begin
      LibObjs := TStringList.Create();
      try
        for I := 0 to PrebuiltObjPaths.Count - 1 do
          LibObjs.Add(PrebuiltObjPaths.Strings[I]);
        if IsUnitMode then
        begin
          if UnitCacheDir <> '' then
          begin
            ForceDirectories(UnitCacheDir);
            TopObjPath := IncludeTrailingPathDelimiter(UnitCacheDir) +
              LowerCase(ChangeFileExt(ExtractFileName(SourceFile), '')) + '.o';
          end
          else if ExtractFilePath(Front.EmitLibFile) <> '' then
            TopObjPath := IncludeTrailingPathDelimiter(ExtractFilePath(Front.EmitLibFile)) +
              LowerCase(ChangeFileExt(ExtractFileName(SourceFile), '')) + '.o'
          else
            TopObjPath := LowerCase(ChangeFileExt(ExtractFileName(SourceFile), '')) + '.o';
          CompileUnitToObject(Driver, IRFile, TopObjPath, TopIfacePath, Opts, TopResFiles);
          if (TopIfacePath <> '') and FileExists(TopIfacePath) then
            DeleteFile(TopIfacePath);
          if LibObjs.IndexOf(TopObjPath) < 0 then
            LibObjs.Add(TopObjPath);
        end;
        WriteArchiveFile(Front.EmitLibFile, LibObjs);
      finally
        LibObjs.Free();
      end;
    end
    else if IsUnitMode and (not Opts.SharedLib) then
    begin
      CompileUnitToObject(Driver, IRFile, OutputFile, TopIfacePath, Opts, TopResFiles);
      if (TopIfacePath <> '') and FileExists(TopIfacePath) then
        DeleteFile(TopIfacePath);
    end
    else
    begin
      if (TopIfacePath <> '') and FileExists(TopIfacePath) then
        DeleteFile(TopIfacePath);
      if (TopResFiles <> nil) and (TopResFiles.Count > 0) then
        for I := 0 to TopResFiles.Count - 1 do
          if LowerCase(ExtractFileExt(TopResFiles.Strings[I])) = '.res' then
          begin
            if Opts.ResFiles = nil then Opts.ResFiles := TStringList.Create();
            AddUniquePathItem(Opts.ResFiles, TopResFiles.Strings[I]);
          end
          else if LowerCase(ExtractFileExt(TopResFiles.Strings[I])) = '.rc' then
          begin
            if Opts.RcFiles = nil then Opts.RcFiles := TStringList.Create();
            AddUniquePathItem(Opts.RcFiles, TopResFiles.Strings[I]);
          end;
      { Auto-discovered prebuilt dep object paths feed straight into the
        link line (also used by --shared for Windows DLL emission). }
      LinkErr := Driver.LinkProgram(IRFile, OutputFile, Opts, PrebuiltObjPaths);
      if LinkErr <> '' then
      begin
        WriteLn(StdErr, LinkErr);
        Halt(1);
      end;
    end;
    PrebuiltObjPaths.Free();
    DeleteFile(IRFile);
    if OPDFAsmFile <> '' then
      DeleteFile(OPDFAsmFile);
  end;
end.
