{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
  Modified 2026: Added rtl-lib= and lib= keys in blaise.cfg for source-free .a archives.
}

unit uConfig;

interface

uses
  Classes, SysUtils;

{ blaise.cfg beside the compiler binary (its real location: a symlink or a
  $PATH lookup leads back to the install directory), else ~/.blaise.cfg;
  '' when neither exists. }
function FindConfigFile: string;

{ Parse blaise.cfg lines.  Recognised keys (KEY=VALUE, '#' comments, blank lines
  ignored): `unit-path=<dir>` appends to APaths; `rtl-src=<dir>` sets ARtlSrc.
  A relative VALUE is resolved against ABaseDir (the config file's directory).
  ARtlSrc is only written when an rtl-src line is present (left unchanged
  otherwise), so a caller can pre-seed it and let the config override only if
  set. }
procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc: string); overload;

{ As above, and `rtl-cache=<dir>` sets ARtlCache (left unchanged when absent). }
procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache: string); overload;

{ Full parser supporting `rtl-lib=<dir>`, `debug-lib=<dir>` and repeatable `lib=<file.a>`. }
procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib, ADebugLib: string;
  ALibs: TStringList); overload;
procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib: string;
  ALibs: TStringList); overload;

{ Convenience overload for callers that only want unit-paths (ignores rtl-src). }
procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList); overload;

{ Load the resolved blaise.cfg: appends unit-path entries to APaths and returns
  any rtl-src via ARtlSrc and rtl-cache via ARtlCache (each unchanged if the
  file has none / no file). }
procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache: string); overload;

{ Full loader returning rtl-lib, debug-lib and repeatable lib= archive paths. }
procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib, ADebugLib: string;
  ALibs: TStringList); overload;
procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib: string;
  ALibs: TStringList); overload;

implementation

uses
  uToolchain,   { CompilerBinDir }
  uStrCompat;   { IsAbsolutePath }

function FindConfigFile: string;
var
  BinDir: string;
  Home:   string;
begin
  BinDir := IncludeTrailingPathDelimiter(CompilerBinDir());
  Result := BinDir + 'blaise.cfg';
  if FileExists(Result) then
    Exit;
  Home := GetEnvironmentVariable('HOME');
  if Home <> '' then
  begin
    Result := IncludeTrailingPathDelimiter(Home) + '.blaise.cfg';
    if FileExists(Result) then
      Exit;
  end;
  Result := '';
end;

{ Resolve a blaise.cfg path value.  An absolute path (leading '/') is used as
  is; a leading '~' or '~/' expands to $HOME (so a config can name paths under
  the user's home directory); anything else is relative and resolved against
  ABaseDir (the config file's own directory). }
function ResolveCfgPath(const AValue, ABaseDir: string): string;
var
  Home: string;
begin
  if Length(AValue) = 0 then
    Exit('');
  { Home expansion: '~' alone, or a '~/...' prefix. }
  if (Copy(AValue, 0, 1) = '~') and
     ((Length(AValue) = 1) or (Copy(AValue, 1, 1) = '/')) then
  begin
    Home := GetEnvironmentVariable('HOME');
    if Home <> '' then
    begin
      if Length(AValue) = 1 then
        Exit(Home);
      { drop the '~', keep the rest (which starts with '/') }
      Exit(IncludeTrailingPathDelimiter(Home) + Copy(AValue, 2, Length(AValue)));
    end;
    { No $HOME — leave '~' untouched rather than mis-resolving. }
    Exit(AValue);
  end;
  if IsAbsolutePath(AValue) then
    Exit(AValue);
  Result := IncludeTrailingPathDelimiter(ABaseDir) + AValue;
end;

procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib, ADebugLib: string;
  ALibs: TStringList);
var
  I:     Int;
  Line:  string;
  EqPos: Int;
  Key:   string;
  Value: string;
begin
  for I := 0 to ALines.Count - 1 do
  begin
    Line := Trim(ALines.Strings[I]);
    if Length(Line) = 0 then
      Continue;
    if Copy(Line, 0, 1) = '#' then
      Continue;
    EqPos := Pos('=', Line);
    if EqPos < 0 then
      Continue;
    Key   := Trim(Copy(Line, 0, EqPos));
    Value := Trim(Copy(Line, EqPos + 1, Length(Line)));
    if SameText(Key, 'unit-path') then
      APaths.Add(ResolveCfgPath(Value, ABaseDir))
    else if SameText(Key, 'rtl-src') then
      ARtlSrc := ResolveCfgPath(Value, ABaseDir)
    else if SameText(Key, 'rtl-cache') then
      ARtlCache := ResolveCfgPath(Value, ABaseDir)
    else if SameText(Key, 'rtl-lib') then
      ARtlLib := ResolveCfgPath(Value, ABaseDir)
    else if SameText(Key, 'debug-lib') then
      ADebugLib := ResolveCfgPath(Value, ABaseDir)
    else if SameText(Key, 'lib') then
    begin
      if ALibs <> nil then
        ALibs.Add(ResolveCfgPath(Value, ABaseDir));
    end
    else
      ; { silently skip unrecognised keys }
  end;
end;

procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib: string;
  ALibs: TStringList);
var
  IgnoredDebugLib: string;
begin
  IgnoredDebugLib := '';
  ParseConfigLines(ALines, ABaseDir, APaths, ARtlSrc, ARtlCache,
    ARtlLib, IgnoredDebugLib, ALibs);
end;

procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc, ARtlCache: string);
var
  IgnoredRtlLib: string;
begin
  IgnoredRtlLib := '';
  ParseConfigLines(ALines, ABaseDir, APaths, ARtlSrc, ARtlCache,
    IgnoredRtlLib, nil);
end;

procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList; var ARtlSrc: string);
var
  IgnoredRtlCache: string;
begin
  IgnoredRtlCache := '';
  ParseConfigLines(ALines, ABaseDir, APaths, ARtlSrc, IgnoredRtlCache);
end;

procedure ParseConfigLines(ALines: TStringList; const ABaseDir: string;
  APaths: TStringList);
var
  IgnoredRtlSrc: string;
begin
  IgnoredRtlSrc := '';
  ParseConfigLines(ALines, ABaseDir, APaths, IgnoredRtlSrc);
end;

procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib, ADebugLib: string;
  ALibs: TStringList);
var
  CfgFile: string;
  Lines:   TStringList;
  BaseDir: string;
begin
  CfgFile := FindConfigFile();
  if CfgFile = '' then
    Exit;
  Lines := TStringList.Create();
  try
    Lines.LoadFromFile(CfgFile);
    BaseDir := ExtractFilePath(CfgFile);
    ParseConfigLines(Lines, BaseDir, APaths, ARtlSrc, ARtlCache, ARtlLib, ADebugLib, ALibs);
  finally
    Lines.Free();
  end;
end;

procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache, ARtlLib: string;
  ALibs: TStringList);
var
  IgnoredDebugLib: string;
begin
  IgnoredDebugLib := '';
  LoadConfigPaths(APaths, ARtlSrc, ARtlCache, ARtlLib, IgnoredDebugLib, ALibs);
end;

procedure LoadConfigPaths(APaths: TStringList; var ARtlSrc, ARtlCache: string);
var
  IgnoredRtlLib: string;
begin
  IgnoredRtlLib := '';
  LoadConfigPaths(APaths, ARtlSrc, ARtlCache, IgnoredRtlLib, nil);
end;

end.
