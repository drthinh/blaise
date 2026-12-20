{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

unit runtime.cstub;

// Freestanding C-library leaves the compiler and RTL emit calls to but which
// are not syscalls: memcpy / memmove / memset / memcmp / strlen.  In a libc-backed build
// these come from libc; in a --static build this unit supplies them so no libc
// is needed (docs/linux-syscall-migration.adoc).
//
// Architecture-neutral byte-at-a-time implementations.  Correctness over speed:
// these are the fallback for the freestanding build; if profiling shows the
// allocator/string paths need it, an SSE/AVX memcpy can replace the loop later
// (the inline-asm assembler already encodes the vector ops).
//
// Signatures match the C ABI the codegen assumes:
//   void* memcpy(void* dst, const void* src, size_t n)   - returns dst
//   void* memmove(void* dst, const void* src, size_t n)  - returns dst; overlap-safe
//   void* memset(void* dst, int c, size_t n)             - returns dst
//   int   memcmp(const void* a, const void* b, size_t n)
//   size_t strlen(const char* s)

interface

function memcpy(Dst, Src: Pointer; N: Int64): Pointer;
function memmove(Dst, Src: Pointer; N: Int64): Pointer;
function memset(Dst: Pointer; C: Int; N: Int64): Pointer;
function memcmp(A, B: Pointer; N: Int64): Int;
function strlen(S: PChar): Int64;

implementation

{ PChar indexing reads/writes a single byte as an Integer (see runtime.str), so
  these loops need no Char type (Blaise has none). }

type
  PUInt64 = ^UInt64;

{$IFNDEF CPUARM64}
procedure _SseCopy64(Dst, Src: Pointer; Blocks: Int64); assembler; nostackframe;
asm
.Lcopy64_loop:
  movdqu (%rsi), %xmm0
  movdqu 16(%rsi), %xmm1
  movdqu 32(%rsi), %xmm2
  movdqu 48(%rsi), %xmm3
  movdqu %xmm0, (%rdi)
  movdqu %xmm1, 16(%rdi)
  movdqu %xmm2, 32(%rdi)
  movdqu %xmm3, 48(%rdi)
  addq $64, %rsi
  addq $64, %rdi
  decq %rdx
  jnz .Lcopy64_loop
  ret
end;

procedure _SseFill64(Dst: Pointer; ByteVal: Int32; Blocks: Int64); assembler; nostackframe;
asm
  movd %esi, %xmm0
  punpcklbw %xmm0, %xmm0
  punpcklbw %xmm0, %xmm0
  pshufd $0, %xmm0, %xmm0
.Lfill64_loop:
  movdqu %xmm0, (%rdi)
  movdqu %xmm0, 16(%rdi)
  movdqu %xmm0, 32(%rdi)
  movdqu %xmm0, 48(%rdi)
  addq $64, %rdi
  decq %rdx
  jnz .Lfill64_loop
  ret
end;

function _SseCmpBlocks16(A, B: Pointer; Blocks: Int64): Int64; assembler; nostackframe;
asm
  xorq %rax, %rax
.Lcmp16_loop:
  movdqu (%rdi), %xmm0
  movdqu (%rsi), %xmm1
  pcmpeqb %xmm1, %xmm0
  pmovmskb %xmm0, %ecx
  cmpl $65535, %ecx
  jne .Lcmp16_diff
  addq $16, %rdi
  addq $16, %rsi
  addq $16, %rax
  decq %rdx
  jnz .Lcmp16_loop
.Lcmp16_diff:
  ret
end;

procedure _SseCopyBack64(DstEnd, SrcEnd: Pointer; Blocks: Int64); assembler; nostackframe;
asm
.Lcb64_loop:
  subq $64, %rsi
  subq $64, %rdi
  movdqu 48(%rsi), %xmm3
  movdqu 32(%rsi), %xmm2
  movdqu 16(%rsi), %xmm1
  movdqu (%rsi), %xmm0
  movdqu %xmm3, 48(%rdi)
  movdqu %xmm2, 32(%rdi)
  movdqu %xmm1, 16(%rdi)
  movdqu %xmm0, (%rdi)
  decq %rdx
  jnz .Lcb64_loop
  ret
end;

function _SseStrLen16(S: Pointer): Int64; assembler; nostackframe;
asm
  xorq %rax, %rax
.Lsl16_head:
  movq %rdi, %rcx
  andq $15, %rcx
  jz .Lsl16_aligned
  movzbl (%rdi), %ecx
  testl %ecx, %ecx
  jz .Lsl16_done
  incq %rdi
  incq %rax
  jmp .Lsl16_head
.Lsl16_aligned:
  pxor %xmm0, %xmm0
.Lsl16_loop:
  movdqa (%rdi), %xmm1
  pcmpeqb %xmm0, %xmm1
  pmovmskb %xmm1, %ecx
  testl %ecx, %ecx
  jnz .Lsl16_hit
  addq $16, %rdi
  addq $16, %rax
  jmp .Lsl16_loop
.Lsl16_hit:
  bsfl %ecx, %ecx
  addq %rcx, %rax
.Lsl16_done:
  ret
end;
{$ENDIF}

function memcpy(Dst, Src: Pointer; N: Int64): Pointer;
var
  D, S: PChar;
  I, Blk: Int64;
begin
  Result := Dst;
  if (N <= 0) or (Dst = Src) then Exit;
  D := PChar(Dst);
  S := PChar(Src);
  I := 0;
  {$IFNDEF CPUARM64}
  if N >= 64 then
  begin
    Blk := N shr 6;
    _SseCopy64(Dst, Src, Blk);
    I := Blk shl 6;
  end;
  {$ENDIF}
  while I + 32 <= N do
  begin
    PUInt64(D + I)^ := PUInt64(S + I)^;
    PUInt64(D + I + 8)^ := PUInt64(S + I + 8)^;
    PUInt64(D + I + 16)^ := PUInt64(S + I + 16)^;
    PUInt64(D + I + 24)^ := PUInt64(S + I + 24)^;
    I := I + 32;
  end;
  while I + 8 <= N do
  begin
    PUInt64(D + I)^ := PUInt64(S + I)^;
    I := I + 8;
  end;
  while I < N do
  begin
    D[I] := S[I];
    I := I + 1;
  end;
end;

{ Copies backwards when Dst lies above an overlapping Src, so no byte is
  overwritten before it has been read. }
function memmove(Dst, Src: Pointer; N: Int64): Pointer;
var
  D, S: PChar;
  I, Blk: Int64;
begin
  Result := Dst;
  if (N <= 0) or (Dst = Src) then Exit;
  if (UInt(Dst) <= UInt(Src)) or (UInt(Dst) >= UInt(Src) + UInt(N)) then
  begin
    memcpy(Dst, Src, N);
    Exit;
  end;
  D := PChar(Dst);
  S := PChar(Src);
  I := N;
  {$IFNDEF CPUARM64}
  if N >= 64 then
  begin
    Blk := N shr 6;
    _SseCopyBack64(Pointer(D + N), Pointer(S + N), Blk);
    I := N - (Blk shl 6);
  end;
  {$ENDIF}
  while I >= 8 do
  begin
    I := I - 8;
    PUInt64(D + I)^ := PUInt64(S + I)^;
  end;
  while I > 0 do
  begin
    I := I - 1;
    D[I] := S[I];
  end;
end;

function memset(Dst: Pointer; C: Int; N: Int64): Pointer;
var
  D: PChar;
  I, Blk: Int64;
  B: Int;
  Pat: UInt64;
begin
  Result := Dst;
  if N <= 0 then Exit;
  D := PChar(Dst);
  B := C and $FF;
  I := 0;
  {$IFNDEF CPUARM64}
  if N >= 64 then
  begin
    Blk := N shr 6;
    _SseFill64(Dst, B, Blk);
    I := Blk shl 6;
  end;
  {$ENDIF}
  if N - I >= 8 then
  begin
    Pat := UInt64(B);
    Pat := Pat or (Pat shl 8);
    Pat := Pat or (Pat shl 16);
    Pat := Pat or (Pat shl 32);
    while I + 32 <= N do
    begin
      PUInt64(D + I)^ := Pat;
      PUInt64(D + I + 8)^ := Pat;
      PUInt64(D + I + 16)^ := Pat;
      PUInt64(D + I + 24)^ := Pat;
      I := I + 32;
    end;
    while I + 8 <= N do
    begin
      PUInt64(D + I)^ := Pat;
      I := I + 8;
    end;
  end;
  while I < N do
  begin
    D[I] := B;
    I := I + 1;
  end;
end;

function memcmp(A, B: Pointer; N: Int64): Int;
var
  PA, PB: PChar;
  I, Blk: Int64;
  CA, CB: Int;
begin
  if (N <= 0) or (A = B) then Exit(0);
  PA := PChar(A);
  PB := PChar(B);
  I := 0;
  {$IFNDEF CPUARM64}
  if N >= 16 then
  begin
    Blk := N shr 4;
    I := _SseCmpBlocks16(A, B, Blk);
  end;
  {$ENDIF}
  while I + 8 <= N do
  begin
    if PUInt64(PA + I)^ <> PUInt64(PB + I)^ then
      Break;
    I := I + 8;
  end;
  while I < N do
  begin
    CA := PA[I] and $FF;
    CB := PB[I] and $FF;
    if CA <> CB then
    begin
      Result := CA - CB;
      Exit;
    end;
    I := I + 1;
  end;
  Result := 0;
end;

function strlen(S: PChar): Int64;
var
  I: Int64;
  W, M01, M80: UInt64;
begin
  if S = nil then Exit(0);
  {$IFNDEF CPUARM64}
  Result := _SseStrLen16(Pointer(S));
  Exit;
  {$ENDIF}
  I := 0;
  while ((UInt(S) + UInt(I)) and 7) <> 0 do
  begin
    if (S[I] and $FF) = 0 then Exit(I);
    I := I + 1;
  end;
  M01 := UInt64($01010101) or (UInt64($01010101) shl 32);
  M80 := M01 shl 7;
  while True do
  begin
    W := PUInt64(S + I)^;
    if (((W - M01) and (not W)) and M80) <> 0 then
      Break;
    I := I + 8;
  end;
  while (S[I] and $FF) <> 0 do
    I := I + 1;
  Result := I;
end;

end.
