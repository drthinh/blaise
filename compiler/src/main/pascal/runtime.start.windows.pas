{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}
unit runtime.start.windows;
// The PE entry point (docs/windows-x86_64-backend-design.adoc,
// "runtime.start.windows").
//
// The loader calls _start the Win64 way with no arguments, so it is declared
// cdecl and gets a foreign entry.  It:
//
//   1. turns off the Windows Error Reporting dialog for this process, so a
//      crash ends the process instead of waiting for a click;
//   2. checks that the executable's TLS index is 0 -- the PE TLS model reaches
//      threadvars through slot 0 of the thread's TLS array;
//   3. sets the console code pages to UTF-8;
//   4. installs the fault handler (design decision D7): a fault in the
//      program's own code is reported on standard error and ends the process
//      with the exception code -- 0xC0000005 for an access violation -- the
//      Windows counterpart of exit code 139 for SIGSEGV;
//   5. splits the command line by the Windows quoting rules into UTF-8
//      argc/argv;
//   6. calls main(argc, argv) and exits through the at-exit list.

interface

procedure _start; cdecl;

implementation

function main(Argc: Int32; Argv: Pointer): Int32; external name 'main';
procedure _RunAtExitAndExit(Code: Int32); external name '_RunAtExitAndExit';
function _ExcGetTop: Pointer; external name '_ExcGetTop';
function _HasAccessViolationHook: Int32; external name '_HasAccessViolationHook';
function _TryEnterHwFault: Int32; external name '_TryEnterHwFault';
procedure _Raise_AccessViolation(ACode: UInt32; AAddr: UInt64);
  external name '_Raise_AccessViolation';
function _sys_write(Fd: Int32; Buf: Pointer; Count: Int64): Int64;
  external name 'write';

function SetConsoleOutputCP(ACodePage: UInt32): Int32;
  external 'kernel32' name 'SetConsoleOutputCP';
function SetConsoleCP(ACodePage: UInt32): Int32;
  external 'kernel32' name 'SetConsoleCP';
function SetErrorMode(AMode: UInt32): UInt32;
  external 'kernel32' name 'SetErrorMode';
function SetThreadStackGuarantee(ASize: Pointer): Int32;
  external 'kernel32' name 'SetThreadStackGuarantee';
function AddVectoredExceptionHandler(AFirst: UInt32; AHandler: Pointer): Pointer;
  external 'kernel32' name 'AddVectoredExceptionHandler';
function GetCurrentProcess: Pointer; external 'kernel32' name 'GetCurrentProcess';
function TerminateProcess(AProcess: Pointer; ACode: UInt32): Int32;
  external 'kernel32' name 'TerminateProcess';

const
  CP_UTF8 = 65001;
  SEM_FAILCRITICALERRORS = $0001;
  SEM_NOGPFAULTERRORBOX = $0002;
  SEM_NOOPENFILEERRORBOX = $8000;
  EXCEPTION_CONTINUE_EXECUTION = -1;
  EXCEPTION_CONTINUE_SEARCH = 0;
  { Stack kept back for the fault handler when the stack overflows. }
  HANDLER_STACK = 32768;

type
  PUInt32 = ^UInt32;
  PUInt64 = ^UInt64;
  PPointer = ^Pointer;

{ The executable's TLS index, which the loader writes into _tls_index. }
function TlsIndex: UInt32; assembler; nostackframe;
asm
    movl _tls_index(%rip), %eax
    ret
end;

{ The address the image was loaded at. }
function ImageBase: Pointer; assembler; nostackframe;
asm
    leaq __ImageBase(%rip), %rax
    ret
end;

{ The image's extent, from OptionalHeader.SizeOfImage. }
function ImageSize: UInt64;
var
  Base: Pointer;
  PeOff: UInt32;
begin
  Base := ImageBase();
  PeOff := PUInt32(Base + $3C)^;
  Result := PUInt32(Base + PeOff + 24 + 56)^;
end;

function WriteFaultName(ACode: UInt32): Boolean;
begin
  Result := True;
  case ACode of
    $C0000005: _sys_write(2, 'access violation', 16);
    $C00000FD: _sys_write(2, 'stack overflow', 14);
    $C0000094: _sys_write(2, 'integer division by zero', 24);
    $C0000095: _sys_write(2, 'integer overflow', 16);
    $C000001D: _sys_write(2, 'illegal instruction', 19);
    $C0000096: _sys_write(2, 'privileged instruction', 22);
    $C000008C: _sys_write(2, 'array bounds exceeded', 21);
  else
    Result := False;
  end;
end;

procedure _HardwareFaultTrampoline(ACode: UInt32; AAddr: UInt64); cdecl;
begin
  _Raise_AccessViolation(ACode, AAddr);
end;

{ The fault handler.  Windows calls it with an EXCEPTION_POINTERS, whose
  first field points at the EXCEPTION_RECORD: ExceptionCode at offset 0,
  ExceptionAddress at offset 16.  When a catchable hardware fault occurs
  inside an active try..except frame and SysUtils has installed its hook,
  redirect CONTEXT^.Rip to _HardwareFaultTrampoline so try..except can
  catch EAccessViolation / EDivByZero.  Otherwise uses only stack buffers
  (zero heap/ARC) and terminates with the exception code. }
function FaultHandler(AInfo: Pointer): Int32; cdecl;
var
  Rec, Ctx: Pointer;
  Code: UInt32;
  Addr, Base, OldRip, NewRsp: UInt64;
  InImage: Boolean;
  Buf: array[0..15] of Byte;
  I, D: Int;
begin
  Result := EXCEPTION_CONTINUE_SEARCH;
  Rec := PPointer(AInfo)^;
  Ctx := PPointer(AInfo + 8)^;
  Code := PUInt32(Rec)^;
  Addr := PUInt64(Rec + 16)^;
  Base := UInt64(ImageBase());
  InImage := (Addr >= Base) and (Addr < Base + ImageSize());

  case Code of
    $C0000005, $C0000094, $C0000095, $C000008C, $C000001D,
    $C000008D, $C000008E, $C000008F, $C0000090,
    $C0000091, $C0000092, $C0000093:
      if (Ctx <> nil) and
         (_ExcGetTop() <> nil) and
         (_HasAccessViolationHook() <> 0) and
         (InImage or (Addr = 0)) and
         (_TryEnterHwFault() <> 0) then
      begin
        if Addr <> 0 then
        begin
          OldRip := PUInt64(Ctx + $F8)^;
          NewRsp := ((PUInt64(Ctx + $98)^ - 16) and (not UInt64(15))) - 8;
          PUInt64(Pointer(NewRsp))^ := OldRip;
          PUInt64(Ctx + $98)^ := NewRsp;
        end;
        PUInt64(Ctx + $80)^ := UInt64(Code);
        PUInt64(Ctx + $88)^ := Addr;
        PUInt64(Ctx + $F8)^ := UInt64(Pointer(@_HardwareFaultTrampoline));
        Exit(EXCEPTION_CONTINUE_EXECUTION);
      end;
  end;

  if not InImage then Exit;
  case Code of
    $C0000005, $C00000FD, $C0000094, $C0000095,
    $C000001D, $C0000096, $C000008C: ;
  else
    Exit;
  end;
  _sys_write(2, 'Runtime error: ', 15);
  WriteFaultName(Code);
  Buf[0] := Ord(' ');
  Buf[1] := Ord('(');
  Buf[2] := Ord('0');
  Buf[3] := Ord('x');
  for I := 7 downto 0 do
  begin
    D := Int((Code shr (I * 4)) and $F);
    if D < 10 then
      Buf[4 + (7 - I)] := Byte(48 + D)
    else
      Buf[4 + (7 - I)] := Byte(55 + D);
  end;
  Buf[12] := Ord(')');
  Buf[13] := 13;
  Buf[14] := 10;
  _sys_write(2, @Buf[0], 15);
  TerminateProcess(GetCurrentProcess(), Code);
end;

procedure _start; cdecl;
var
  Guarantee: UInt32;
begin
  SetErrorMode(SEM_FAILCRITICALERRORS or SEM_NOGPFAULTERRORBOX or
    SEM_NOOPENFILEERRORBOX);
  if TlsIndex() <> 0 then
  begin
    _sys_write(2, 'Runtime error: the executable''s TLS index is not 0'#13#10, 52);
    TerminateProcess(GetCurrentProcess(), 3);
  end;
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);
  Guarantee := HANDLER_STACK;
  SetThreadStackGuarantee(@Guarantee);
  AddVectoredExceptionHandler(1, Pointer(@FaultHandler));
  _RunAtExitAndExit(main(0, nil));
end;

end.
