{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}
unit rtl.platform.abi;
// Blaise RTL -- the flat platform ABI.
//
// The compiler emits calls to these underscore functions (_SysWriteStr,
// _FileExists, _TimeNow, ...), and stdlib units bind some of them through
// `external name`.  Each one delegates to the platform object GRtlPlatform, so
// none of them knows which OS it runs on: the same unit serves every target,
// and a new target supplies only its TRtlPlatform subclass.  They lived in
// rtl.platform.posix until the Windows target needed them without the POSIX
// adapter.
//
// The flat functions that are not plain delegations stay with their adapter:
// _SetArgs (it creates the adapter's platform object), _EnvVector and
// _PathStat (POSIX layouts), and _SysWritePChar.

interface

uses
  rtl.platform;

function  _ParamCount: Int32;
function  _ParamStr(Index: Int32): Pointer;

{ File operations }
function  _FileExists(const Path: string): Int32;
procedure _DeleteFile(const Path: string);
function  _RenameFile(const OldPath, NewPath: string): Int32;
function  _ReadFile(const Path: string): Pointer;
{ WriteFile and AppendFile fail loudly: a file that cannot be opened or
  written raises EInOutError through the hook SysUtils installs
  (_SetFileErrorHook), or, in a program without SysUtils, stops it with
  runtime error 101 (FPC's "disk write error").  They never return having
  written nothing in silence. }
procedure _WriteFile(const Path, Content: string);
procedure _AppendFile(const Path, Content: string);
{ AHook: procedure(const APath: string; ACode: Int32), never returning;
  called with the file and the OS error code (errno, or the Win32 error). }
procedure _SetFileErrorHook(AHook: Pointer);
function  _FileAge(const Path: string): Int64;

{ Directory operations }
function  _DirectoryExists(const Path: string): Int32;
{ Not a compiler builtin: stdlib's IO.Files imports it via `external name`. }
function  _PathKind(const Path: string; FollowLinks: Int32): Int32;
function  _ForceDirectories(const Path: string): Int32;
procedure _RemoveDir(const Path: string);
function  _GetCurrentDir: Pointer;
function  _SetCurrentDir(const Path: string): Int32;
function  _ListDir(const Path: string): Pointer;

{ OS utilities }
function  _GetTempDir: Pointer;
function  _GetTempFileName(const Dir, Prefix: string): Pointer;
function  _GetProcessID: Int32;
{ Not compiler builtins: the compiler's own units import them via
  `external name`. }
function  _ReadLink(const Path: string): string;
function  _MakeExecutable(const Path: string): Int32;
function  _RandomBytes(Buf: Pointer; Count: Int): Int32;
function  _GetEnvVar(const Name: string): Pointer;
procedure _Sleep(Ms: Int32);
procedure _Halt(Code: Int32);
function  _Exec(const Cmd: string): Int32;

{ Console I/O }
procedure _SysWriteStr(Fd: Int32; S: Pointer);
procedure _SysWriteInt(Fd: Int32; N: Int32);
procedure _SysWriteInt64(Fd: Int32; N: Int64);
procedure _SysWriteUInt64(Fd: Int32; N: UInt64);
procedure _SysWriteDouble(Fd: Int32; V: Float64);
procedure _SysWriteSingle(Fd: Int32; V: Float32);
procedure _SysWriteBool(Fd: Int32; B: Boolean);
procedure _SysWriteNewline(Fd: Int32);

{ File-descriptor primitives }
function  _FdOpenRead(Path: Pointer): Int32;
function  _FdOpenWrite(Path: Pointer): Int32;
function  _FdOpenAppend(Path: Pointer): Int32;
function  _FdRead(Fd: Int32; Buf: Pointer; Count: Int): Int;
function  _FdWrite(Fd: Int32; Buf: Pointer; Count: Int): Int;
function  _FdSeek(Fd: Int32; Offset: Int64; Origin: Int32): Int64;
function  _FdSize(Fd: Int32): Int64;
procedure _FdClose(Fd: Int32);

{ POSIX-shaped file-system calls (TRtlPlatform.Fs*).  Not compiler builtins:
  stdlib's IO.Files imports them via `external name`. }
function  _FsClose(Fd: Int32): Int32;
function  _FsUnlink(const Path: string): Int32;
function  _FsRmdir(const Path: string): Int32;
function  _FsMkdir(const Path: string; Mode: Int32): Int32;
function  _FsRename(const OldPath, NewPath: string): Int32;
function  _FsChmod(const Path: string; Mode: Int32): Int32;
function  _FsSymlink(const Target, LinkPath: string): Int32;
function  _FsReadlink(const Path: string; Buf: Pointer; Size: Int64): Int64;
function  _FsAccess(const Path: string; Mode: Int32): Int32;
function  _FsSetModified(const Path: string; Sec, NSec: Int64): Int32;
function  _FsIsHidden(const Path: string): Int32;
function  _FsMoveToTrash(const Path: string): Int32;
function  _IsTerminal(Fd: Int32): Int32;

{ Positioned and durable file I/O (TRtlPlatform.FsOpen and the rest).  Not
  compiler builtins: stdlib's IO.Channels imports them via `external name`.
  AWrite and ADataOnly are 0 or 1. }
function  _FsOpen(const Path: string; AWrite, ADisposition: Int32): Int32;
function  _FsPread(Fd: Int32; Buf: Pointer; Count, Offset: Int64): Int64;
function  _FsPwrite(Fd: Int32; Buf: Pointer; Count, Offset: Int64): Int64;
function  _FsFileSize(Fd: Int32): Int64;
function  _FsTruncate(Fd: Int32; Size: Int64): Int32;
function  _FsSync(Fd: Int32; ADataOnly: Int32): Int32;
function  _FsLock(Fd: Int32; AMode: Int32): Int32;
function  _FsSyncDir(const Path: string): Int32;

{ Child processes with three pipes (TRtlPlatform.Proc*).  Not compiler
  builtins: stdlib's IO.Process imports them via `external name`. }
function  _ProcSpawn(const Exe, Args, Env, Cwd: string; UseEnv: Int32;
  Fds, Child: Pointer): Int32;
function  _ProcWait(Child: Int64; Block: Int32; ExitCode: Pointer): Int32;
function  _ProcSignal(Child: Int64; Force: Int32): Int32;
function  _ProcPid(Child: Int64): Int32;
procedure _ProcRelease(Child: Int64);
function  _ProcPollRead(Fds: Pointer; Count, TimeoutMs: Int32;
  Ready: Pointer): Int32;

{ Date/Time }
function  _TimeNow: Int64;
function  _TimeLocalOffsetSecs: Int32;
procedure _TimeSplit(Nanos: Int64;
  out Year, Month, Day, Hour, Min, Sec, NSec: Int32);
function  _TimeJoin(Year, Month, Day, Hour, Min, Sec, NSec: Int32): Int64;
function  _TimeIsLeapYear(Year: Int32): Int32;
function  _TimeDaysInMonth(Year, Month: Int32): Int32;

{ Process management }
function  _ProcessCreate: Pointer;
procedure _ProcessSetExe(Proc: Pointer; ExeStr: Pointer);
procedure _ProcessAddArg(Proc: Pointer; ArgStr: Pointer);
procedure _ProcessExecute(Proc: Pointer);
function  _ProcessRunning(Proc: Pointer): Int32;
function  _ProcessReadOutput(Proc: Pointer): Pointer;
procedure _ProcessWaitOnExit(Proc: Pointer);
function  _ProcessExitCode(Proc: Pointer): Int32;
procedure _ProcessFree(Proc: Pointer);

{ Lazy teardown hooks registered only when threadvars or generic static slots are used }
procedure _SetThreadVarsFiniHook(AHook: Pointer);
procedure _RunThreadVarsFiniHook;
procedure _SetStaticSlotsFiniHook(AHook: Pointer);
procedure _RunStaticSlotsFiniHook;

implementation

{ Flat platform primitives provided by rtl.platform.windows / rtl.platform.posix }
function _Plat_FileExists(const APath: string): Boolean; external name '_Plat_FileExists';
procedure _Plat_DeleteFile(const APath: string); external name '_Plat_DeleteFile';
function _Plat_RenameFile(const AOldPath, ANewPath: string): Boolean; external name '_Plat_RenameFile';
function _Plat_ReadFile(const APath: string): string; external name '_Plat_ReadFile';
function _Plat_WriteFile(const APath, AContent: string): Int32; external name '_Plat_WriteFile';
function _Plat_AppendFile(const APath, AContent: string): Int32; external name '_Plat_AppendFile';
function _Plat_FileAge(const APath: string): Int64; external name '_Plat_FileAge';
function _Plat_DirectoryExists(const APath: string): Boolean; external name '_Plat_DirectoryExists';
function _Plat_PathKind(const APath: string; AFollowLinks: Boolean): Int32; external name '_Plat_PathKind';
function _Plat_ForceDirectories(const APath: string): Boolean; external name '_Plat_ForceDirectories';
function _Plat_RemoveDir(const APath: string): Boolean; external name '_Plat_RemoveDir';
function _Plat_GetCurrentDir: string; external name '_Plat_GetCurrentDir';
function _Plat_SetCurrentDir(const APath: string): Boolean; external name '_Plat_SetCurrentDir';
function _Plat_ListDir(const APath: string): string; external name '_Plat_ListDir';
function _Plat_GetTempDir: string; external name '_Plat_GetTempDir';
function _Plat_GetTempFileName(const ADir, APrefix: string): string; external name '_Plat_GetTempFileName';
function _Plat_GetProcessID: Int32; external name '_Plat_GetProcessID';
function _Plat_ReadLink(const APath: string): string; external name '_Plat_ReadLink';
function _Plat_MakeExecutable(const APath: string): Boolean; external name '_Plat_MakeExecutable';
function _Plat_RandomBytes(ABuf: Pointer; ACount: Int): Boolean; external name '_Plat_RandomBytes';
function _Plat_GetEnvVar(const AName: string): string; external name '_Plat_GetEnvVar';
procedure _Plat_Sleep(AMilliseconds: Int32); external name '_Plat_Sleep';
procedure _Plat_Halt(AExitCode: Int32); external name '_Plat_Halt';
function _Plat_Exec(const ACmd: string): Int32; external name '_Plat_Exec';
function _Plat_ParamCount: Int32; external name '_Plat_ParamCount';
function _Plat_ParamStr(AIndex: Int32): string; external name '_Plat_ParamStr';
procedure _Plat_SysWriteStr(Fd: Int32; S: Pointer); external name '_Plat_SysWriteStr';
procedure _Plat_SysWriteInt(Fd: Int32; N: Int32); external name '_Plat_SysWriteInt';
procedure _Plat_SysWriteInt64(Fd: Int32; N: Int64); external name '_Plat_SysWriteInt64';
procedure _Plat_SysWriteUInt64(Fd: Int32; N: UInt64); external name '_Plat_SysWriteUInt64';
procedure _Plat_SysWriteDouble(Fd: Int32; V: Float64); external name '_Plat_SysWriteDouble';
procedure _Plat_SysWriteSingle(Fd: Int32; V: Float32); external name '_Plat_SysWriteSingle';
procedure _Plat_SysWriteBool(Fd: Int32; B: Boolean); external name '_Plat_SysWriteBool';
procedure _Plat_SysWriteNewline(Fd: Int32); external name '_Plat_SysWriteNewline';
function _Plat_FdOpenRead(Path: Pointer): Int32; external name '_Plat_FdOpenRead';
function _Plat_FdOpenWrite(Path: Pointer): Int32; external name '_Plat_FdOpenWrite';
function _Plat_FdOpenAppend(Path: Pointer): Int32; external name '_Plat_FdOpenAppend';
function _Plat_FdRead(Fd: Int32; Buf: Pointer; Count: Int): Int; external name '_Plat_FdRead';
function _Plat_FdWrite(Fd: Int32; Buf: Pointer; Count: Int): Int; external name '_Plat_FdWrite';
function _Plat_FdSeek(Fd: Int32; Offset: Int64; Origin: Int32): Int64; external name '_Plat_FdSeek';
function _Plat_FdSize(Fd: Int32): Int64; external name '_Plat_FdSize';
procedure _Plat_FdClose(Fd: Int32); external name '_Plat_FdClose';
function _Plat_FsClose(Fd: Int32): Int32; external name '_Plat_FsClose';
function _Plat_FsUnlink(const APath: string): Int32; external name '_Plat_FsUnlink';
function _Plat_FsRmdir(const APath: string): Int32; external name '_Plat_FsRmdir';
function _Plat_FsMkdir(const APath: string; AMode: Int32): Int32; external name '_Plat_FsMkdir';
function _Plat_FsRename(const AOldPath, ANewPath: string): Int32; external name '_Plat_FsRename';
function _Plat_FsChmod(const APath: string; AMode: Int32): Int32; external name '_Plat_FsChmod';
function _Plat_FsSymlink(const ATarget, ALinkPath: string): Int32; external name '_Plat_FsSymlink';
function _Plat_FsReadlink(const APath: string; ABuf: Pointer; ASize: Int64): Int64; external name '_Plat_FsReadlink';
function _Plat_FsAccess(const APath: string; AMode: Int32): Int32; external name '_Plat_FsAccess';
function _Plat_FsSetModified(const APath: string; ASec, ANSec: Int64): Int32; external name '_Plat_FsSetModified';
function _Plat_FsIsHidden(const APath: string): Boolean; external name '_Plat_FsIsHidden';
function _Plat_FsMoveToTrash(const APath: string): Int32; external name '_Plat_FsMoveToTrash';
function _Plat_FsOpen(const APath: string; AWrite: Boolean; ADisposition: Int32): Int32; external name '_Plat_FsOpen';
function _Plat_FsPread(AFd: Int32; ABuf: Pointer; ACount, AOffset: Int64): Int64; external name '_Plat_FsPread';
function _Plat_FsPwrite(AFd: Int32; ABuf: Pointer; ACount, AOffset: Int64): Int64; external name '_Plat_FsPwrite';
function _Plat_FsFileSize(AFd: Int32): Int64; external name '_Plat_FsFileSize';
function _Plat_FsTruncate(AFd: Int32; ASize: Int64): Int32; external name '_Plat_FsTruncate';
function _Plat_FsSync(AFd: Int32; ADataOnly: Boolean): Int32; external name '_Plat_FsSync';
function _Plat_FsLock(AFd: Int32; AMode: Int32): Int32; external name '_Plat_FsLock';
function _Plat_FsSyncDir(const APath: string): Int32; external name '_Plat_FsSyncDir';
function _Plat_IsTerminal(AFd: Int32): Boolean; external name '_Plat_IsTerminal';
function _Plat_TimeNow: Int64; external name '_Plat_TimeNow';
function _Plat_TimeLocalOffsetSecs: Int32; external name '_Plat_TimeLocalOffsetSecs';
procedure _Plat_TimeSplit(Nanos: Int64; out Year, Month, Day, Hour, Min, Sec, NSec: Int32); external name '_Plat_TimeSplit';
function _Plat_TimeJoin(Year, Month, Day, Hour, Min, Sec, NSec: Int32): Int64; external name '_Plat_TimeJoin';
function _Plat_TimeIsLeapYear(Year: Int32): Int32; external name '_Plat_TimeIsLeapYear';
function _Plat_TimeDaysInMonth(Year, Month: Int32): Int32; external name '_Plat_TimeDaysInMonth';
function _Plat_ProcessCreate: Pointer; external name '_Plat_ProcessCreate';
procedure _Plat_ProcessSetExe(Proc: Pointer; ExeStr: Pointer); external name '_Plat_ProcessSetExe';
procedure _Plat_ProcessAddArg(Proc: Pointer; ArgStr: Pointer); external name '_Plat_ProcessAddArg';
procedure _Plat_ProcessExecute(Proc: Pointer); external name '_Plat_ProcessExecute';
function _Plat_ProcessRunning(Proc: Pointer): Int32; external name '_Plat_ProcessRunning';
function _Plat_ProcessReadOutput(Proc: Pointer): Pointer; external name '_Plat_ProcessReadOutput';
procedure _Plat_ProcessWaitOnExit(Proc: Pointer); external name '_Plat_ProcessWaitOnExit';
function _Plat_ProcessExitCode(Proc: Pointer): Int32; external name '_Plat_ProcessExitCode';
procedure _Plat_ProcessFree(Proc: Pointer); external name '_Plat_ProcessFree';
function _Plat_ProcSpawn(const AExe, AArgs, AEnv, ACwd: string; AUseEnv: Int32; AFds, AChild: Pointer): Int32; external name '_Plat_ProcSpawn';
function _Plat_ProcWait(AChild: Int64; ABlock: Int32; AExitCode: Pointer): Int32; external name '_Plat_ProcWait';
function _Plat_ProcSignal(AChild: Int64; AForce: Int32): Int32; external name '_Plat_ProcSignal';
function _Plat_ProcPid(AChild: Int64): Int32; external name '_Plat_ProcPid';
procedure _Plat_ProcRelease(AChild: Int64); external name '_Plat_ProcRelease';
function _Plat_ProcPollRead(AFds: Pointer; ACount, ATimeoutMs: Int32; AReady: Pointer): Int32; external name '_Plat_ProcPollRead';

{ runtime.arc.  A platform method returns its string owned (count 1), while
  the compiler takes the result of a string built-in as unowned (count 0)
  and retains it: handed on as it was, every ParamStr, ReadFile, GetEnvVar,
  ... result kept a reference nobody released. }
function _StringDisown(Ptr: Pointer): Pointer; external name '_StringDisown';

function _ParamCount: Int32;
begin
  Result := _Plat_ParamCount();
end;

function _ParamStr(Index: Int32): Pointer;
begin
  Result := Pointer(_Plat_ParamStr(Index));
end;

function _FileExists(const Path: string): Int32;
begin
  if _Plat_FileExists(Path) then Result := 1 else Result := 0;
end;

procedure _DeleteFile(const Path: string);
begin
  _Plat_DeleteFile(Path);
end;

function _RenameFile(const OldPath, NewPath: string): Int32;
begin
  if _Plat_RenameFile(OldPath, NewPath) then Result := 1 else Result := 0;
end;

function _ReadFile(const Path: string): Pointer;
begin
  Result := Pointer(_Plat_ReadFile(Path));
end;

type
  TFileErrorHook = procedure(APath: Pointer; ACode: Int32);

{ runtime.exc: a fatal runtime error, reported and exited with ACode }
procedure _RuntimeError(ACode: Int32; const AMsg: string); external name '_RuntimeError';

{ AValue in decimal }
function DecimalStr(AValue: Int64): string;
var
  V: Int64;
begin
  Result := '';
  V := AValue;
  if V < 0 then
    V := -V;
  repeat
    Result := Chr(48 + (V mod 10)) + Result;
    V := V div 10;
  until V = 0;
  if AValue < 0 then
    Result := '-' + Result;
end;

var
  { set once, by SysUtils' initialization; nil without SysUtils }
  GFileErrorHook: Pointer;

procedure _SetFileErrorHook(AHook: Pointer);
begin
  GFileErrorHook := AHook;
end;

{ APath could not be written (ACode the OS error): EInOutError through the
  hook, else runtime error 101.  Never returns. }
procedure FileWriteFailed(const APath: string; ACode: Int32);
var
  Hook: TFileErrorHook;
begin
  if GFileErrorHook <> nil then
  begin
    Hook := TFileErrorHook(GFileErrorHook);
    Hook(Pointer(APath), ACode);
  end;
  _RuntimeError(101, 'cannot write ' + APath + ' (OS error ' +
    DecimalStr(ACode) + ')');
end;

procedure _WriteFile(const Path, Content: string);
var
  Code: Int32;
begin
  Code := _Plat_WriteFile(Path, Content);
  if Code <> 0 then
    FileWriteFailed(Path, Code);
end;

procedure _AppendFile(const Path, Content: string);
var
  Code: Int32;
begin
  Code := _Plat_AppendFile(Path, Content);
  if Code <> 0 then
    FileWriteFailed(Path, Code);
end;

function _FileAge(const Path: string): Int64;
begin
  Result := _Plat_FileAge(Path);
end;

function _DirectoryExists(const Path: string): Int32;
begin
  if _Plat_DirectoryExists(Path) then Result := 1 else Result := 0;
end;

function _PathKind(const Path: string; FollowLinks: Int32): Int32;
begin
  Result := _Plat_PathKind(Path, FollowLinks <> 0);
end;

function _ForceDirectories(const Path: string): Int32;
begin
  if _Plat_ForceDirectories(Path) then Result := 1 else Result := 0;
end;

procedure _RemoveDir(const Path: string);
begin
  _Plat_RemoveDir(Path);
end;

function _GetCurrentDir: Pointer;
begin
  Result := Pointer(_Plat_GetCurrentDir());
end;

function _SetCurrentDir(const Path: string): Int32;
begin
  if _Plat_SetCurrentDir(Path) then Result := 1 else Result := 0;
end;

function _ListDir(const Path: string): Pointer;
begin
  Result := Pointer(_Plat_ListDir(Path));
end;

function _GetTempDir: Pointer;
begin
  Result := Pointer(_Plat_GetTempDir());
end;

function _GetTempFileName(const Dir, Prefix: string): Pointer;
begin
  Result := Pointer(_Plat_GetTempFileName(Dir, Prefix));
end;

function _GetProcessID: Int32;
begin
  Result := _Plat_GetProcessID();
end;

function _ReadLink(const Path: string): string;
begin
  Result := _Plat_ReadLink(Path);
end;

function _MakeExecutable(const Path: string): Int32;
begin
  if _Plat_MakeExecutable(Path) then Result := 1 else Result := 0;
end;

function _RandomBytes(Buf: Pointer; Count: Int): Int32;
begin
  if _Plat_RandomBytes(Buf, Count) then Result := 1 else Result := 0;
end;

function _GetEnvVar(const Name: string): Pointer;
begin
  Result := Pointer(_Plat_GetEnvVar(Name));
end;

procedure _Sleep(Ms: Int32);
begin
  _Plat_Sleep(Ms);
end;

procedure _Halt(Code: Int32);
begin
  _Plat_Halt(Code);
end;

function _Exec(const Cmd: string): Int32;
begin
  Result := _Plat_Exec(Cmd);
end;

procedure _SysWriteStr(Fd: Int32; S: Pointer);
begin
  _Plat_SysWriteStr(Fd, S);
end;

{ Write/WriteLn of a PChar: the bytes up to its NUL.  A PChar need not point
  into a Blaise string, so there is no length header in front of it to read
  (that is _SysWriteStr's contract). }
procedure _SysWriteInt(Fd: Int32; N: Int32);
begin
  _Plat_SysWriteInt(Fd, N);
end;

procedure _SysWriteInt64(Fd: Int32; N: Int64);
begin
  _Plat_SysWriteInt64(Fd, N);
end;

procedure _SysWriteUInt64(Fd: Int32; N: UInt64);
begin
  _Plat_SysWriteUInt64(Fd, N);
end;

procedure _SysWriteDouble(Fd: Int32; V: Float64);
begin
  _Plat_SysWriteDouble(Fd, V);
end;

procedure _SysWriteSingle(Fd: Int32; V: Float32);
begin
  _Plat_SysWriteSingle(Fd, V);
end;

procedure _SysWriteBool(Fd: Int32; B: Boolean);
begin
  _Plat_SysWriteBool(Fd, B);
end;

procedure _SysWriteNewline(Fd: Int32);
begin
  _Plat_SysWriteNewline(Fd);
end;

function _FdOpenRead(Path: Pointer): Int32;
begin
  Result := _Plat_FdOpenRead(Path);
end;

function _FdOpenWrite(Path: Pointer): Int32;
begin
  Result := _Plat_FdOpenWrite(Path);
end;

function _FdOpenAppend(Path: Pointer): Int32;
begin
  Result := _Plat_FdOpenAppend(Path);
end;

function _FdRead(Fd: Int32; Buf: Pointer; Count: Int): Int;
begin
  Result := _Plat_FdRead(Fd, Buf, Count);
end;

function _FdWrite(Fd: Int32; Buf: Pointer; Count: Int): Int;
begin
  Result := _Plat_FdWrite(Fd, Buf, Count);
end;

function _FdSeek(Fd: Int32; Offset: Int64; Origin: Int32): Int64;
begin
  Result := _Plat_FdSeek(Fd, Offset, Origin);
end;

function _FdSize(Fd: Int32): Int64;
begin
  Result := _Plat_FdSize(Fd);
end;

procedure _FdClose(Fd: Int32);
begin
  _Plat_FdClose(Fd);
end;

function _FsClose(Fd: Int32): Int32;
begin
  Result := _Plat_FsClose(Fd);
end;

function _FsUnlink(const Path: string): Int32;
begin
  Result := _Plat_FsUnlink(Path);
end;

function _FsRmdir(const Path: string): Int32;
begin
  Result := _Plat_FsRmdir(Path);
end;

function _FsMkdir(const Path: string; Mode: Int32): Int32;
begin
  Result := _Plat_FsMkdir(Path, Mode);
end;

function _FsRename(const OldPath, NewPath: string): Int32;
begin
  Result := _Plat_FsRename(OldPath, NewPath);
end;

function _FsChmod(const Path: string; Mode: Int32): Int32;
begin
  Result := _Plat_FsChmod(Path, Mode);
end;

function _FsSymlink(const Target, LinkPath: string): Int32;
begin
  Result := _Plat_FsSymlink(Target, LinkPath);
end;

function _FsReadlink(const Path: string; Buf: Pointer; Size: Int64): Int64;
begin
  Result := _Plat_FsReadlink(Path, Buf, Size);
end;

function _FsAccess(const Path: string; Mode: Int32): Int32;
begin
  Result := _Plat_FsAccess(Path, Mode);
end;

function _FsSetModified(const Path: string; Sec, NSec: Int64): Int32;
begin
  Result := _Plat_FsSetModified(Path, Sec, NSec);
end;

function _FsIsHidden(const Path: string): Int32;
begin
  if _Plat_FsIsHidden(Path) then Result := 1 else Result := 0;
end;

function _FsMoveToTrash(const Path: string): Int32;
begin
  Result := _Plat_FsMoveToTrash(Path);
end;

function _IsTerminal(Fd: Int32): Int32;
begin
  if _Plat_IsTerminal(Fd) then Result := 1 else Result := 0;
end;

function _FsOpen(const Path: string; AWrite, ADisposition: Int32): Int32;
begin
  Result := _Plat_FsOpen(Path, AWrite <> 0, ADisposition);
end;

function _FsPread(Fd: Int32; Buf: Pointer; Count, Offset: Int64): Int64;
begin
  Result := _Plat_FsPread(Fd, Buf, Count, Offset);
end;

function _FsPwrite(Fd: Int32; Buf: Pointer; Count, Offset: Int64): Int64;
begin
  Result := _Plat_FsPwrite(Fd, Buf, Count, Offset);
end;

function _FsFileSize(Fd: Int32): Int64;
begin
  Result := _Plat_FsFileSize(Fd);
end;

function _FsTruncate(Fd: Int32; Size: Int64): Int32;
begin
  Result := _Plat_FsTruncate(Fd, Size);
end;

function _FsSync(Fd: Int32; ADataOnly: Int32): Int32;
begin
  Result := _Plat_FsSync(Fd, ADataOnly <> 0);
end;

function _FsLock(Fd: Int32; AMode: Int32): Int32;
begin
  Result := _Plat_FsLock(Fd, AMode);
end;

function _FsSyncDir(const Path: string): Int32;
begin
  Result := _Plat_FsSyncDir(Path);
end;

function _ProcSpawn(const Exe, Args, Env, Cwd: string; UseEnv: Int32;
  Fds, Child: Pointer): Int32;
begin
  Result := _Plat_ProcSpawn(Exe, Args, Env, Cwd, UseEnv, Fds, Child);
end;

function _ProcWait(Child: Int64; Block: Int32; ExitCode: Pointer): Int32;
begin
  Result := _Plat_ProcWait(Child, Block, ExitCode);
end;

function _ProcSignal(Child: Int64; Force: Int32): Int32;
begin
  Result := _Plat_ProcSignal(Child, Force);
end;

function _ProcPid(Child: Int64): Int32;
begin
  Result := _Plat_ProcPid(Child);
end;

procedure _ProcRelease(Child: Int64);
begin
  _Plat_ProcRelease(Child);
end;

function _ProcPollRead(Fds: Pointer; Count, TimeoutMs: Int32;
  Ready: Pointer): Int32;
begin
  Result := _Plat_ProcPollRead(Fds, Count, TimeoutMs, Ready);
end;

function _TimeNow: Int64;
begin
  Result := _Plat_TimeNow();
end;

function _TimeLocalOffsetSecs: Int32;
begin
  Result := _Plat_TimeLocalOffsetSecs();
end;

procedure _TimeSplit(Nanos: Int64;
  out Year, Month, Day, Hour, Min, Sec, NSec: Int32);
begin
  _Plat_TimeSplit(Nanos, Year, Month, Day, Hour, Min, Sec, NSec);
end;

function _TimeJoin(Year, Month, Day, Hour, Min, Sec, NSec: Int32): Int64;
begin
  Result := _Plat_TimeJoin(Year, Month, Day, Hour, Min, Sec, NSec);
end;

function _TimeIsLeapYear(Year: Int32): Int32;
begin
  Result := _Plat_TimeIsLeapYear(Year);
end;

function _TimeDaysInMonth(Year, Month: Int32): Int32;
begin
  Result := _Plat_TimeDaysInMonth(Year, Month);
end;

function _ProcessCreate: Pointer;
begin
  Result := _Plat_ProcessCreate();
end;

procedure _ProcessSetExe(Proc: Pointer; ExeStr: Pointer);
begin
  _Plat_ProcessSetExe(Proc, ExeStr);
end;

procedure _ProcessAddArg(Proc: Pointer; ArgStr: Pointer);
begin
  _Plat_ProcessAddArg(Proc, ArgStr);
end;

procedure _ProcessExecute(Proc: Pointer);
begin
  _Plat_ProcessExecute(Proc);
end;

function _ProcessRunning(Proc: Pointer): Int32;
begin
  Result := _Plat_ProcessRunning(Proc);
end;

function _ProcessReadOutput(Proc: Pointer): Pointer;
begin
  Result := _Plat_ProcessReadOutput(Proc);
end;

procedure _ProcessWaitOnExit(Proc: Pointer);
begin
  _Plat_ProcessWaitOnExit(Proc);
end;

function _ProcessExitCode(Proc: Pointer): Int32;
begin
  Result := _Plat_ProcessExitCode(Proc);
end;

procedure _ProcessFree(Proc: Pointer);
begin
  _Plat_ProcessFree(Proc);
end;

type
  TFiniHookProc = procedure;

var
  GThreadVarsFiniHook: Pointer;
  GStaticSlotsFiniHook: Pointer;

procedure _SetThreadVarsFiniHook(AHook: Pointer);
begin
  GThreadVarsFiniHook := AHook;
end;

procedure _RunThreadVarsFiniHook;
var
  P: TFiniHookProc;
begin
  if GThreadVarsFiniHook <> nil then
  begin
    P := TFiniHookProc(GThreadVarsFiniHook);
    P();
  end;
end;

procedure _SetStaticSlotsFiniHook(AHook: Pointer);
begin
  GStaticSlotsFiniHook := AHook;
end;

procedure _RunStaticSlotsFiniHook;
var
  P: TFiniHookProc;
begin
  if GStaticSlotsFiniHook <> nil then
  begin
    P := TFiniHookProc(GStaticSlotsFiniHook);
    P();
  end;
end;

end.
