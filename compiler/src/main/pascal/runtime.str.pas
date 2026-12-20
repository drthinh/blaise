{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

{
  Blaise RTL — string operation functions (Pascal port of blaise_str.c)

  String memory layout — data-pointer convention:

    Allocation:
      +--[4 bytes]--+--[4 bytes]--+--[4 bytes]--+--[N bytes]--+--[1 byte]--+
      | RefCount    | Length      | Capacity    | UTF-8 data  | NUL        |
      +-------------+-------------+-------------+-------------+------------+
      ^--- base (raw malloc result)             ^--- DATA POINTER (stored in var)

  The variable slot holds the DATA POINTER (pointing at the first character
  byte).  The 12-byte header lives immediately before it at negative offsets:

      data_ptr − 12  RefCount  (Integer, 4 bytes)
      data_ptr −  8  Length    (Integer, 4 bytes)
      data_ptr −  4  Capacity  (Integer, 4 bytes)
      data_ptr +  0  char data (Length bytes + NUL terminator)

  nil represents an empty / unassigned string.
  RefCount = -1 marks immortal (statically-allocated string literals).
}

unit runtime.str;

interface

{ ------------------------------------------------------------------ }
{ Libc bindings                                                        }
{ ------------------------------------------------------------------ }
procedure _libc_memcpy(Dst, Src: Pointer; N: Int64);                   external name 'memcpy';

{ blaise_mem bindings — link directly by symbol name.  We avoid
  'uses blaise_mem' because that would pull blaise_mem's implementation-
  section _libc_memcpy declaration into our namespace and conflict with
  the one above. }
function  _BlaiseGetMem(Size: Int64): Pointer;   external name '_BlaiseGetMem';
procedure _BlaiseFreeMem(Ptr: Pointer);          external name '_BlaiseFreeMem';
function  _BlaiseReallocMem(Ptr: Pointer; NewSize: Int64): Pointer;
  external name '_BlaiseReallocMem';

{ ARC primitive from blaise_arc — used by _StringUnique to drop the old
  reference when copy-on-write replaces a shared/immortal string. }
procedure _StringRelease(Ptr: Pointer);                external name '_StringRelease';
{ ... and the dynamic-array release, which runs the element hook on the last
  reference (SetLength drops a shared array's reference through it). }
procedure _DynArrayRelease(Ptr: Pointer);              external name '_DynArrayRelease';
procedure _LeakTrackDynArray(Ptr: Pointer; ANew: Int32); external name '_LeakTrackDynArray';
procedure _LeakTrackString(Ptr: Pointer; ANew: Int32); external name '_LeakTrackString';
procedure _StringAddRef(Ptr: Pointer);                 external name '_StringAddRef';
function  _StringConcat(S1, S2: Pointer): Pointer;     external name '_StringConcat';

{ blaise_float binding — used by Format()'s %f/%e/%g handling. }
function  _FormatFloatSpec(V: Float64; Spec: Int32; Prec: Int32): Pointer;
  external name '_FormatFloatSpec';

{ ------------------------------------------------------------------ }
{ String RTL public interface                                          }
{ ------------------------------------------------------------------ }
function  _StringLength(S: Pointer): Int64;
function  _StringPos(Sub, S: Pointer): Int64;
function  _StringPosEx(Sub, S: Pointer; StartPos: Int64): Int64;
function  _StringCopy(S: Pointer; From, Count: Int64): Pointer;
function  _StringUnique(S: Pointer): Pointer;
function  _StringDelete(S: Pointer; Idx, Count: Int64): Pointer;
function  _StringSetLength(S: Pointer; N: Int64): Pointer;
{ S := S + T, where ASlot is the address of S: in place when S is the
  slot's only reference, else a new string (the old one released). }
procedure _StringAppend(ASlot: Pointer; T: Pointer);
function  _StringUpperCase(S: Pointer): Pointer;
function  _StringLowerCase(S: Pointer): Pointer;
function  _StringTrim(S: Pointer): Pointer;
function  _StringSameText(S1, S2: Pointer): Int32;
function  _IntToStr(N: Int32): Pointer;
function  _Int64ToStr(N: Int64): Pointer;
function  _UInt64ToStr(N: UInt64): Pointer;
function  _StrToInt(S: Pointer): Int32;
function  _StrToInt64(S: Pointer): Int64;
{ The StrToInt / StrToInt64 built-ins.  A string that is not a whole
  integer in the type's range (see _ParseWholeInt) goes to the convert-error
  hook, which SysUtils installs to raise EConvertError; without it the
  result is _StrToInt's lenient one (the leading digits).  The compiler
  calls these whatever is in scope, so a unit's object does not depend on
  the program it was built for. }
function  _StrToIntChecked(S: Pointer): Int32;
function  _StrToInt64Checked(S: Pointer): Int64;
{ Read S as a whole integer: an optional sign, then decimal digits, or '$',
  '0x' or '0X' and hexadecimal digits, and nothing else.  The value must fit
  a signed integer of ABits bits (32 or 64), or with AUnsigned an unsigned
  64-bit one, which takes no '-'.  A decimal value must lie in the type's
  range.  A hexadecimal one may use every bit, the sign bit included, so
  $FFFFFFFF is -1 as an Int32, as in FPC and Delphi.  AValue receives the
  value as a 64-bit pattern, sign-extended from ABits. }
function  _ParseWholeInt(S: Pointer; ABits: Int32; AUnsigned: Boolean;
  out AValue: UInt64): Boolean;
procedure _SetConvertErrorHook(AHook: Pointer);
function  _OrdAt(S: Pointer; I: Int64): Int32;
function  _Chr(N: Int32): Pointer;
function  _UpCase(N: Int32): Pointer;
function  _StringCompare(S1, S2: Pointer): Int32;
function  _StringCompareText(S1, S2: Pointer): Int32;
function  _StringFromPChar(P: PChar): Pointer;

{ ------------------------------------------------------------------ }
{ UTF-8 codepoint decoding                                             }
{ ------------------------------------------------------------------ }

{ Decode one UTF-8 codepoint at byte position Idx in string S.
  Returns a packed Int64: low 21 bits = codepoint value (0..U+10FFFF),
  bits 32..33 = byte count consumed (1..4).
  Caller extracts: CodePoint = Result and $1FFFFF; Advance = Result shr 32. }
function _Utf8DecodeAt(S: Pointer; Idx: Int64): Int64;

{ ------------------------------------------------------------------ }
{ Dynamic array RTL                                                    }
{ ------------------------------------------------------------------ }

{ Dynamic array memory layout — data-pointer convention:
    [refcount:4][length:4][element 0][element 1]...
  The variable slot holds the DATA POINTER (element 0 address).
  nil represents an empty / unassigned array.
  Refcount = -1 marks immortal (statically-allocated).

  _DynArraySetLengthM(OldPtr, NewLen, ElemSize, Hook) → new data pointer;
  Hook retains / releases managed elements (nil for unmanaged ones).
  _DynArraySetLength(OldPtr, NewLen, ElemSize) → the same with no hook of
  its own (the old block's is kept) -- the entry older compilers call.
  _DynArrayLength(Ptr) → length (0 for nil).
  Refcount helpers (_DynArrayAddRef / _DynArrayRelease) and the element
  hooks live in runtime.arc alongside the other ARC primitives. }
function _DynArraySetLengthM(Ptr: Pointer; NewLen: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
function _DynArraySetLength(Ptr: Pointer; NewLen: Int64;
  ElemSize: Int32): Pointer;
function _DynArrayLength(Ptr: Pointer): Int64;

{ Copy / + / Delete / Insert on dynamic arrays (FPC semantics).  Each takes
  the element size and hook (nil for unmanaged elements) last, and builds a
  fresh rc=1 block whose copied elements are retained through the hook.
  _DynArrayCopy and _DynArrayConcat BORROW their operands and return a new
  reference (nil when empty).  _DynArrayDelete and _DynArrayInsert follow
  _DynArraySetLength: they CONSUME the holder's reference to Ptr and return
  the value to store back (Ptr itself when nothing changes), so a shared
  block is never modified for its other holders. }
function _DynArrayCopy(Src: Pointer; Index, Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
function _DynArrayConcat(A, B: Pointer; ElemSize: Int32;
  Hook: Pointer): Pointer;
{ A new rc=1 array of the Count elements stored at Src, which is not itself a
  dynamic array: the data of an array constant (ADR-0151). }
function _DynArrayFromElems(Src: Pointer; Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
function _DynArrayDelete(Ptr: Pointer; Index, Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
function _DynArrayInsert(Ptr, Src: Pointer; Index: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;

{ File-path manipulation — pure string operations, no OS calls }
function _ChangeFileExt(Path, Ext: Pointer): Pointer;
function _ExtractFileName(Path: Pointer): Pointer;
function _ExtractFilePath(Path: Pointer): Pointer;
function _ExtractFileDir(Path: Pointer): Pointer;
function _ExtractFileExt(Path: Pointer): Pointer;
function _IncludeTrailingPathDelimiter(Path: Pointer): Pointer;
function _ExcludeTrailingPathDelimiter(Path: Pointer): Pointer;

{ _StringFormatN — pure Pascal Format implementation.
  Args points to an array of 16-byte records: [Tag:Int64, Value:Int64].
    Tag=0 → integer (Value is the int).
    Tag=1 → string  (Value is the data pointer).
    Tag=2 → float   (Value is the IEEE-754 binary64 bit pattern).
  Specifier syntax: %[-][width][.prec]<conv>
    -      left-justify within the field width (default: right-justify).
    width  minimum field width; the rendered value is space-padded to it.
    .prec  precision — fraction digits for %f/%e, significant digits for %g.
  Conversions: d (integer), s (string), f/F/e/E/g/G (float), %% (literal %). }
function _StringFormatN(Fmt: Pointer; Args: Pointer; Count: Int32): Pointer;

{ _StringFormatVarRecs — Format() over a FORWARDED 'array of const' parameter
  (BUG-047).  VarRecs points to Count real 16-byte TVarRecs ([VType:Byte@0,
  VValue:Pointer@8], vt* discriminants).  This translates them into the
  reduced [Tag:Int64, Value:Int64] block _StringFormatN consumes (Tag 0=int,
  1=string/ptr, 2=raw binary64 bits) and calls it.  The temporary block is
  freed before return — no leak.  Used when the Format argument is a plain
  open-array reference rather than a bracket literal (the literal case boxes
  directly at the call site). }
function _StringFormatVarRecs(Fmt: Pointer; VarRecs: Pointer;
  Count: Int32): Pointer;

implementation

{ String and dynamic-array header layout.  Every RTL unit that reads or
  writes a header declares this same block (the RTL units cannot share a
  unit of constants: a new RTL unit is unknown to the previous compiler's
  BuildRTLUnitList), so a layout change edits each copy alike.  Offsets are
  from the data pointer. }
const
  { String: Capacity, pad, RefCount, Length; data 8-aligned }
  STR_HDR_SIZE = 24;
  STR_RC_OFS   = -12;  { Int32; -1 = immortal }
  STR_LEN_OFS  = -8;
  STR_CAP_OFS  = -24;
  { Dynamic array: pad, element hook, pad, RefCount, Length; elements stay
    16-aligned }
  DA_HDR_SIZE  = 32;
  DA_HOOK_OFS  = -24;
  DA_RC_OFS    = -12;  { Int32; -1 = immortal }
  DA_LEN_OFS   = -8;
type
  TStrLen = Int64;     { the width of a string header's Length and Capacity }
  PStrLen = ^TStrLen;
  TDaLen  = Int64;     { the width of a dynamic-array header's Length }
  PDaLen  = ^TDaLen;

procedure _libc_memset(Dst: Pointer; Val: Int32; N: Int64); external name 'memset';

{ ------------------------------------------------------------------ }
{ Memory helpers                                                        }
{ ------------------------------------------------------------------ }

procedure MemCopy(Dst, Src: Pointer; N: Int64);
begin
  if N > 0 then
    _libc_memcpy(Dst, Src, N);
end;

{ ------------------------------------------------------------------ }
{ Internal helpers                                                     }
{ ------------------------------------------------------------------ }

{ StrLen: Ptr is the DATA pointer; nil is the empty string }
function StrLen(Ptr: Pointer): Int64;
var
  P: PStrLen;
begin
  if Ptr = nil then
    Result := 0
  else
  begin
    P := Ptr + STR_LEN_OFS;
    Result := P^;
  end;
end;

{ StrData: data IS the pointer — identity for data-pointer convention }
function StrData(Ptr: Pointer): PChar;
begin
  Result := PChar(Ptr);
end;

{ Allocate a new Blaise string of exactly Len bytes plus NUL.
  RefCount = 0 (unowned); caller must call _StringAddRef.
  Returns DATA POINTER (= base + STR_HDR_SIZE). }
function StrAlloc(Len: Int64): Pointer;
var
  Base:   Pointer;
  RC:     ^Int32;
  LN, CP: PStrLen;
  NulPtr: PChar;
begin
  Base := _BlaiseGetMem(STR_HDR_SIZE + Len + 1);
  if Base = nil then
  begin
    Exit(nil);
  end;
  Result := Base + STR_HDR_SIZE;   { DATA POINTER }
  RC  := Result + STR_RC_OFS;
  RC^ := 0;
  LN  := Result + STR_LEN_OFS;
  LN^ := Len;
  CP  := Result + STR_CAP_OFS;
  CP^ := Len;
  NulPtr        := PChar(Result);
  NulPtr[Len]   := 0;          { NUL terminator at data+Len }
end;

{ ------------------------------------------------------------------ }
{ _StringLength                                                        }
{ ------------------------------------------------------------------ }

function _StringLength(S: Pointer): Int64;
begin
  Result := StrLen(S);
end;

{ ------------------------------------------------------------------ }
{ _StringPos(Sub, S) : Integer  — 0-based; -1 if not found           }
{ ------------------------------------------------------------------ }

{$IFNDEF CPUARM64}
function _SseFindByte16(P: Pointer; Blocks: Int64; B: Int32): Int64; assembler; nostackframe;
asm
  movd %edx, %xmm0
  punpcklbw %xmm0, %xmm0
  punpcklbw %xmm0, %xmm0
  pshufd $0, %xmm0, %xmm0
  xorq %rax, %rax
.Lfb16_loop:
  movdqu (%rdi), %xmm1
  pcmpeqb %xmm0, %xmm1
  pmovmskb %xmm1, %ecx
  testl %ecx, %ecx
  jnz .Lfb16_hit
  addq $16, %rdi
  addq $16, %rax
  decq %rsi
  jnz .Lfb16_loop
  movq $-1, %rax
  ret
.Lfb16_hit:
  bsfl %ecx, %ecx
  addq %rcx, %rax
  ret
end;

function _SseFindPair16(P: Pointer; Blocks: Int64; FirstB, LastB: Int32; LastOff: Int64): Int64;
  assembler; nostackframe;
asm
  movd %edx, %xmm0
  punpcklbw %xmm0, %xmm0
  punpcklbw %xmm0, %xmm0
  pshufd $0, %xmm0, %xmm0
  movd %ecx, %xmm1
  punpcklbw %xmm1, %xmm1
  punpcklbw %xmm1, %xmm1
  pshufd $0, %xmm1, %xmm1
  addq %rdi, %r8
  xorq %rax, %rax
.Lfp16_loop:
  movdqu (%rdi), %xmm2
  pcmpeqb %xmm0, %xmm2
  movdqu (%r8), %xmm3
  pcmpeqb %xmm1, %xmm3
  pand %xmm3, %xmm2
  pmovmskb %xmm2, %ecx
  testl %ecx, %ecx
  jnz .Lfp16_hit
  addq $16, %rdi
  addq $16, %r8
  addq $16, %rax
  decq %rsi
  jnz .Lfp16_loop
  movq $-1, %rax
  ret
.Lfp16_hit:
  bsfl %ecx, %ecx
  addq %rcx, %rax
  ret
end;

function _SseDiff16(P1, P2: Pointer; Blocks: Int64): Int64; assembler; nostackframe;
asm
  xorq %rax, %rax
.Lsd16_loop:
  movdqu (%rdi), %xmm0
  movdqu (%rsi), %xmm1
  pcmpeqb %xmm1, %xmm0
  pmovmskb %xmm0, %ecx
  xorl $0xFFFF, %ecx
  jnz .Lsd16_diff
  addq $16, %rdi
  addq $16, %rsi
  addq $16, %rax
  decq %rdx
  jnz .Lsd16_loop
  movq $-1, %rax
  ret
.Lsd16_diff:
  bsfl %ecx, %ecx
  addq %rcx, %rax
  ret
end;

function _SseAsciiSameText16(A, B: Pointer; Blocks: Int64): Int64; assembler; nostackframe;
asm
  movl $0x25252525, %eax
  movd %eax, %xmm3
  pshufd $0, %xmm3, %xmm3
  movl $0x65656565, %eax
  movd %eax, %xmm4
  pshufd $0, %xmm4, %xmm4
  movl $0x20202020, %eax
  movd %eax, %xmm5
  pshufd $0, %xmm5, %xmm5
  xorq %rax, %rax
.Lsst16_loop:
  movdqu (%rdi), %xmm0
  movdqu (%rsi), %xmm1
  movdqa %xmm0, %xmm2
  por %xmm1, %xmm2
  pmovmskb %xmm2, %ecx
  testl %ecx, %ecx
  jnz .Lsst16_done
  movdqa %xmm0, %xmm2
  paddb %xmm3, %xmm2
  pcmpgtb %xmm4, %xmm2
  pand %xmm5, %xmm2
  paddb %xmm2, %xmm0
  movdqa %xmm1, %xmm2
  paddb %xmm3, %xmm2
  pcmpgtb %xmm4, %xmm2
  pand %xmm5, %xmm2
  paddb %xmm2, %xmm1
  pcmpeqb %xmm1, %xmm0
  pmovmskb %xmm0, %ecx
  cmpl $65535, %ecx
  jne .Lsst16_done
  addq $16, %rdi
  addq $16, %rsi
  addq $16, %rax
  decq %rdx
  jnz .Lsst16_loop
.Lsst16_done:
  ret
end;
{$ENDIF}

function FindByteFast(P: PChar; Len: Int64; B: Int32): Int64;
var
  I, Blk, Pos16: Int64;
begin
  I := 0;
  {$IFNDEF CPUARM64}
  if Len >= 16 then
  begin
    Blk := Len shr 4;
    Pos16 := _SseFindByte16(Pointer(P), Blk, B);
    if Pos16 >= 0 then Exit(Pos16);
    I := Blk shl 4;
  end;
  {$ENDIF}
  while I < Len do
  begin
    if P[I] = B then Exit(I);
    Inc(I);
  end;
  Result := -1;
end;

function _StringPos(Sub, S: Pointer): Int64;
var
  SLen, SubLen, Limit: Int64;
  SData, SubData: PChar;
  I, J, Hit, Blk: Int64;
  FirstB, LastB: Int32;
  Match: Boolean;
begin
  SLen   := StrLen(S);
  SubLen := StrLen(Sub);
  if SubLen = 0 then
    Exit(0);
  if SubLen > SLen then
    Exit(-1);
  SData   := StrData(S);
  SubData := StrData(Sub);
  FirstB := SubData[0];
  Limit := SLen - SubLen;
  if SubLen = 1 then
    Exit(FindByteFast(SData, SLen, FirstB));
  LastB := SubData[SubLen - 1];
  I := 0;
  while I <= Limit do
  begin
    {$IFNDEF CPUARM64}
    if (Limit - I + 1) >= 16 then
    begin
      Blk := (Limit - I + 1) shr 4;
      Hit := _SseFindPair16(Pointer(SData + I), Blk, FirstB, LastB, SubLen - 1);
      if Hit < 0 then
      begin
        I := I + (Blk shl 4);
        Continue;
      end;
      I := I + Hit;
    end
    else
    {$ENDIF}
    begin
      Hit := FindByteFast(SData + I, Limit - I + 1, FirstB);
      if Hit < 0 then Exit(-1);
      I := I + Hit;
    end;
    if SData[I + SubLen - 1] = LastB then
    begin
      Match := True;
      J := 1;
      while J < SubLen - 1 do
      begin
        if SData[I + J] <> SubData[J] then
        begin
          Match := False;
          Break;
        end;
        Inc(J);
      end;
      if Match then
        Exit(I);
    end;
    Inc(I);
  end;
  Result := -1;
end;

{ ------------------------------------------------------------------ }
{ _StringPosEx(Sub, S, StartPos) — like _StringPos but starts from   }
{ the given 0-based position.  Returns -1 if not found.              }
{ ------------------------------------------------------------------ }

function _StringPosEx(Sub, S: Pointer; StartPos: Int64): Int64;
var
  SLen, SubLen, Limit: Int64;
  SData, SubData: PChar;
  I, J, Hit, Blk: Int64;
  FirstB, LastB: Int32;
  Match: Boolean;
begin
  SLen   := StrLen(S);
  SubLen := StrLen(Sub);
  if SubLen = 0 then
    Exit(0);
  if (SubLen > SLen) or (StartPos >= SLen) then
    Exit(-1);
  SData   := StrData(S);
  SubData := StrData(Sub);
  if StartPos < 0 then StartPos := 0;
  FirstB := SubData[0];
  Limit := SLen - SubLen;
  if SubLen = 1 then
  begin
    Hit := FindByteFast(SData + StartPos, Limit - StartPos + 1, FirstB);
    if Hit < 0 then Exit(-1);
    Exit(StartPos + Hit);
  end;
  LastB := SubData[SubLen - 1];
  I := StartPos;
  while I <= Limit do
  begin
    {$IFNDEF CPUARM64}
    if (Limit - I + 1) >= 16 then
    begin
      Blk := (Limit - I + 1) shr 4;
      Hit := _SseFindPair16(Pointer(SData + I), Blk, FirstB, LastB, SubLen - 1);
      if Hit < 0 then
      begin
        I := I + (Blk shl 4);
        Continue;
      end;
      I := I + Hit;
    end
    else
    {$ENDIF}
    begin
      Hit := FindByteFast(SData + I, Limit - I + 1, FirstB);
      if Hit < 0 then Exit(-1);
      I := I + Hit;
    end;
    if SData[I + SubLen - 1] = LastB then
    begin
      Match := True;
      J := 1;
      while J < SubLen - 1 do
      begin
        if SData[I + J] <> SubData[J] then
        begin
          Match := False;
          Break;
        end;
        Inc(J);
      end;
      if Match then
        Exit(I);
    end;
    Inc(I);
  end;
  Result := -1;
end;

{ ------------------------------------------------------------------ }
{ _StringCopy(S, From, Count) : string  — 0-based From               }
{ ------------------------------------------------------------------ }

function _StringCopy(S: Pointer; From, Count: Int64): Pointer;
var
  SLen:  Int64;
  Data:  PChar;
begin
  SLen := StrLen(S);
  if From < 0 then From := 0;
  if From >= SLen then
  begin
    Exit(StrAlloc(0));
  end;
  { Avoid signed overflow when Count is large (Copy(S, N, MaxInt) idiom) —
    compare Count against (SLen - From) instead of (From + Count) > SLen. }
  if (Count < 0) or (Count > SLen - From) then
    Count := SLen - From;
  Result := StrAlloc(Count);
  if (Result <> nil) and (Count > 0) then
  begin
    Data := StrData(S);
    MemCopy(StrData(Result), Data + From, Count);
  end;
end;

{ ------------------------------------------------------------------ }
{ _StringUnique(S) : string                                           }
{                                                                      }
{ Copy-on-write for in-place mutation (S[I] := ch).  Returns a string  }
{ the caller can write into safely, and which the caller's slot owns    }
{ with exactly one reference:                                          }
{   * S = nil                  → nil (the caller's index store faults,  }
{                                 same as any nil deref — not our bug). }
{   * RefCount = 1 (unique)    → S unchanged; already mutable & owned.  }
{   * RefCount = -1 (immortal) → fresh rc=1 heap copy.  Literals live   }
{     or RefCount > 1 (shared)   in read-only memory / are shared, so   }
{                                a mutation must not touch them.        }
{ When a copy is made the old S is released, so the slot that stores    }
{ the result still holds exactly one reference (no leak, no UAF).      }
{ Matches Delphi/FPC UniqueString semantics.                          }
{ ------------------------------------------------------------------ }

function _StringUnique(S: Pointer): Pointer;
var
  RC:   ^Int32;
  SLen: Int64;
begin
  if S = nil then Exit(nil);
  RC := Pointer(S) + STR_RC_OFS;
  if RC^ = 1 then Exit(S);          { already uniquely owned & mutable }

  { Immortal (-1) or shared (>1): make a private, writable rc=1 copy. }
  SLen   := StrLen(S);
  Result := StrAlloc(SLen);
  if (Result <> nil) and (SLen > 0) then
    MemCopy(StrData(Result), StrData(S), SLen);
  RC := Pointer(Result) + STR_RC_OFS;
  RC^ := 1;                         { the caller's slot owns this ref }
  _StringRelease(S);                { drop the old reference }
end;

{ ------------------------------------------------------------------ }
{ _StringDelete(S, Idx, Count) : string                                }
{                                                                      }
{ Returns a new string with Count characters removed starting at Idx   }
{ (0-based).  Out-of-range Idx or non-positive Count returns a copy of }
{ the input.  Caller owns the returned string (RefCount = 0); callers  }
{ that overwrite a var-string slot must release the old value first    }
{ and addref the result, exactly as for _StringCopy.                   }
{ ------------------------------------------------------------------ }

function _StringDelete(S: Pointer; Idx, Count: Int64): Pointer;
var
  SLen, RemoveCount, NewLen: Int64;
  Data, ResData: PChar;
begin
  SLen := StrLen(S);
  if (Idx < 0) or (Idx >= SLen) or (Count <= 0) then
  begin
    Result := StrAlloc(SLen);
    if (Result <> nil) and (SLen > 0) then
      MemCopy(StrData(Result), StrData(S), SLen);
    Exit;
  end;
  { compared as SLen - Idx so a huge Count (Delete(S, I, MaxInt)) is not
    truncated to 32 bits first }
  if Count > SLen - Idx then
    RemoveCount := SLen - Idx
  else
    RemoveCount := Count;
  NewLen := SLen - RemoveCount;
  Result := StrAlloc(NewLen);
  if Result = nil then Exit;
  Data    := StrData(S);
  ResData := StrData(Result);
  if Idx > 0 then
    MemCopy(ResData, Data, Idx);
  if NewLen - Idx > 0 then
    MemCopy(ResData + Idx, Data + Idx + RemoveCount, NewLen - Idx);
end;

{ ------------------------------------------------------------------ }
{ _StringAppend(@S, T)                                                 }
{                                                                      }
{ S := S + T for a string variable only its own slot can reach (the    }
{ backends call it for a plain local).  A uniquely owned S grows in    }
{ place: the allocator keeps headroom as a block grows, so an append   }
{ loop is linear -- _StringConcat copied the whole string every time.  }
{ A shared or immortal S is concatenated into a new string instead,    }
{ and the slot's reference moves to it.  T may be S itself.            }
{ ------------------------------------------------------------------ }

procedure _StringAppend(ASlot: Pointer; T: Pointer);
var
  Slot:    ^Pointer;
  S, NewS: Pointer;
  Src:     Pointer;
  Base:    Pointer;
  RC:      ^Int32;
  LN, CP:  PStrLen;
  SLen, TLen, NewLen, CapVal, NewCap: Int64;
  NulPtr:  PChar;
begin
  TLen := StrLen(T);
  if TLen = 0 then Exit;
  Slot := ASlot;
  S := Slot^;
  if S <> nil then
  begin
    RC := S + STR_RC_OFS;
    if RC^ = 1 then
    begin
      SLen := StrLen(S);
      NewLen := SLen + TLen;
      CP := S + STR_CAP_OFS;
      CapVal := CP^;
      if NewLen <= CapVal then
      begin
        MemCopy(S + SLen, T, TLen);
        LN := S + STR_LEN_OFS;
        LN^ := NewLen;
        NulPtr := PChar(S);
        NulPtr[NewLen] := 0;
        Exit;
      end;
      NewCap := NewLen;
      if (SLen >= 16) and (NewCap < SLen * 2) then
        NewCap := SLen * 2;
      Base := _BlaiseReallocMem(S - STR_HDR_SIZE, STR_HDR_SIZE + NewCap + 1);
      NewS := Base + STR_HDR_SIZE;
      if NewS <> S then
      begin
        _LeakTrackString(S, 0);
        _LeakTrackString(NewS, 1);
      end;
      { S + S: the tail is the string's own (moved) bytes }
      if T = S then
        Src := NewS
      else
        Src := T;
      MemCopy(NewS + SLen, Src, TLen);
      LN := NewS + STR_LEN_OFS;
      LN^ := NewLen;
      CP := NewS + STR_CAP_OFS;
      CP^ := NewCap;
      NulPtr := PChar(NewS);
      NulPtr[NewLen] := 0;
      Slot^ := NewS;
      Exit;
    end;
  end;
  NewS := _StringConcat(S, T);
  _StringAddRef(NewS);
  _StringRelease(S);
  Slot^ := NewS;
end;

{ ------------------------------------------------------------------ }
{ _StringSetLength(S, N) : string                                      }
{                                                                      }
{ Returns a new string of length N.  Truncates if N <= old length;     }
{ pads with NUL bytes if N is larger.  Caller owns the result.         }
{ ------------------------------------------------------------------ }

function _StringSetLength(S: Pointer; N: Int64): Pointer;
var
  OldLen, CopyLen: Int64;
  Data, ResData:      PChar;
begin
  if N < 0 then N := 0;
  Result := StrAlloc(N);
  if (Result = nil) or (N = 0) then Exit;
  if S = nil then OldLen := 0 else OldLen := StrLen(S);
  if OldLen < N then CopyLen := OldLen else CopyLen := N;
  ResData := StrData(Result);
  if CopyLen > 0 then
  begin
    Data := StrData(S);
    MemCopy(ResData, Data, CopyLen);
  end;
  if N > CopyLen then
    _libc_memset(ResData + CopyLen, 0, N - CopyLen);
end;

{ Unicode UTF-8 case folding helpers (ASCII, Latin-1/Ext-A/B, Vietnamese, Greek, Cyrillic).
  Mapped codepoints preserve UTF-8 byte length so in-place/exact-length transform works cleanly. }
function UnicodeUpperCP(CP: Int64): Int64;
begin
  if (CP >= 97) and (CP <= 122) then Exit(CP - 32);
  if ((CP >= $00E0) and (CP <= $00F6)) or ((CP >= $00F8) and (CP <= $00FE)) then
    Exit(CP - $20);
  if CP = $00FF then Exit($0178);
  if (CP >= $0100) and (CP <= $012F) and ((CP and 1) = 1) then Exit(CP - 1);
  if (CP >= $0132) and (CP <= $0137) and ((CP and 1) = 1) then Exit(CP - 1);
  if (CP >= $0139) and (CP <= $0148) and ((CP and 1) = 0) then Exit(CP - 1);
  if (CP >= $014A) and (CP <= $0177) and ((CP and 1) = 1) then Exit(CP - 1);
  if (CP >= $0179) and (CP <= $017E) and ((CP and 1) = 0) then Exit(CP - 1);
  if (CP = $01A1) or (CP = $01B0) then Exit(CP - 1);
  if ((CP >= $03B1) and (CP <= $03C1)) or ((CP >= $03C3) and (CP <= $03CB)) then
    Exit(CP - $20);
  if CP = $0451 then Exit($0401);
  if (CP >= $0430) and (CP <= $044F) then Exit(CP - $20);
  if (CP >= $1EA0) and (CP <= $1EF9) and ((CP and 1) = 1) then Exit(CP - 1);
  Result := CP;
end;

function UnicodeLowerCP(CP: Int64): Int64;
begin
  if (CP >= 65) and (CP <= 90) then Exit(CP + 32);
  if ((CP >= $00C0) and (CP <= $00D6)) or ((CP >= $00D8) and (CP <= $00DE)) then
    Exit(CP + $20);
  if CP = $0178 then Exit($00FF);
  if (CP >= $0100) and (CP <= $012F) and ((CP and 1) = 0) then Exit(CP + 1);
  if (CP >= $0132) and (CP <= $0137) and ((CP and 1) = 0) then Exit(CP + 1);
  if (CP >= $0139) and (CP <= $0148) and ((CP and 1) = 1) then Exit(CP + 1);
  if (CP >= $014A) and (CP <= $0177) and ((CP and 1) = 0) then Exit(CP + 1);
  if (CP >= $0179) and (CP <= $017E) and ((CP and 1) = 1) then Exit(CP + 1);
  if (CP = $01A0) or (CP = $01AF) then Exit(CP + 1);
  if ((CP >= $0391) and (CP <= $03A1)) or ((CP >= $03A3) and (CP <= $03AB)) then
    Exit(CP + $20);
  if CP = $0401 then Exit($0451);
  if (CP >= $0410) and (CP <= $042F) then Exit(CP + $20);
  if (CP >= $1EA0) and (CP <= $1EF9) and ((CP and 1) = 0) then Exit(CP + 1);
  Result := CP;
end;

function DecodeUtf8Step(P: PChar; Len: Int64; var I: Int64): Int64;
var
  B0, B1, B2: Int64;
begin
  B0 := P[I];
  if B0 < 128 then
  begin
    Inc(I);
    Exit(B0);
  end;
  if ((B0 and $E0) = $C0) and (I + 1 < Len) and ((P[I + 1] and $C0) = $80) then
  begin
    Result := ((B0 and $1F) shl 6) or (P[I + 1] and $3F);
    I := I + 2;
    Exit;
  end;
  if ((B0 and $F0) = $E0) and (I + 2 < Len) and
     ((P[I + 1] and $C0) = $80) and ((P[I + 2] and $C0) = $80) then
  begin
    B1 := P[I + 1] and $3F;
    B2 := P[I + 2] and $3F;
    Result := ((B0 and $0F) shl 12) or (B1 shl 6) or B2;
    I := I + 3;
    Exit;
  end;
  { 4-byte or invalid byte: pass through as unique marker or codepoint > $FFFF }
  if ((B0 and $F8) = $F0) and (I + 3 < Len) and
     ((P[I + 1] and $C0) = $80) and ((P[I + 2] and $C0) = $80) and ((P[I + 3] and $C0) = $80) then
  begin
    Result := ((B0 and $07) shl 18) or ((P[I + 1] and $3F) shl 12) or
              ((P[I + 2] and $3F) shl 6) or (P[I + 3] and $3F);
    I := I + 4;
    Exit;
  end;
  Inc(I);
  Result := B0;
end;

procedure EncodeUtf8Bytes(CP: Int64; Dst: PChar; StartIdx, RawBytes: Int64);
begin
  if RawBytes = 1 then
    Dst[StartIdx] := CP
  else if RawBytes = 2 then
  begin
    Dst[StartIdx]     := $C0 or ((CP shr 6) and $1F);
    Dst[StartIdx + 1] := $80 or (CP and $3F);
  end
  else
  begin
    Dst[StartIdx]     := $E0 or ((CP shr 12) and $0F);
    Dst[StartIdx + 1] := $80 or ((CP shr 6) and $3F);
    Dst[StartIdx + 2] := $80 or (CP and $3F);
  end;
end;

{ ------------------------------------------------------------------ }
{ _StringUpperCase                                                     }
{ ------------------------------------------------------------------ }

function _StringUpperCase(S: Pointer): Pointer;
var
  Len:      Int64;
  SrcData:  PChar;
  DstData:  PChar;
  I, C:     Int64;
  SIdx, CP: Int64;
begin
  Len    := StrLen(S);
  Result := StrAlloc(Len);
  if Result = nil then Exit;
  SrcData := StrData(S);
  DstData := StrData(Result);
  I := 0;
  while I < Len do
  begin
    C := SrcData[I];
    if C >= 128 then
    begin
      SIdx := I;
      CP := DecodeUtf8Step(SrcData, Len, I);
      if (I - SIdx <= 3) and (CP >= $80) and (CP <= $FFFF) then
        EncodeUtf8Bytes(UnicodeUpperCP(CP), DstData, SIdx, I - SIdx)
      else
        while SIdx < I do
        begin
          DstData[SIdx] := SrcData[SIdx];
          Inc(SIdx);
        end;
    end
    else
    begin
      if (C >= 97) and (C <= 122) then
        DstData[I] := C - 32
      else
        DstData[I] := C;
      Inc(I);
    end;
  end;
end;

{ ------------------------------------------------------------------ }
{ _StringLowerCase                                                     }
{ ------------------------------------------------------------------ }

function _StringLowerCase(S: Pointer): Pointer;
var
  Len:      Int64;
  SrcData:  PChar;
  DstData:  PChar;
  I, C:     Int64;
  SIdx, CP: Int64;
begin
  Len    := StrLen(S);
  Result := StrAlloc(Len);
  if Result = nil then Exit;
  SrcData := StrData(S);
  DstData := StrData(Result);
  I := 0;
  while I < Len do
  begin
    C := SrcData[I];
    if C >= 128 then
    begin
      SIdx := I;
      CP := DecodeUtf8Step(SrcData, Len, I);
      if (I - SIdx <= 3) and (CP >= $80) and (CP <= $FFFF) then
        EncodeUtf8Bytes(UnicodeLowerCP(CP), DstData, SIdx, I - SIdx)
      else
        while SIdx < I do
        begin
          DstData[SIdx] := SrcData[SIdx];
          Inc(SIdx);
        end;
    end
    else
    begin
      if (C >= 65) and (C <= 90) then
        DstData[I] := C + 32
      else
        DstData[I] := C;
      Inc(I);
    end;
  end;
end;

{ ------------------------------------------------------------------ }
{ _StringTrim                                                          }
{ ------------------------------------------------------------------ }

function _StringTrim(S: Pointer): Pointer;
var
  Len:    Int64;
  Data:   PChar;
  Lo, Hi: Int64;
  NewLen: Int64;
begin
  Len  := StrLen(S);
  Data := StrData(S);
  Lo := 0;
  while Lo < Len do
  begin
    if Data[Lo] > 32 then Break;
    Inc(Lo);
  end;
  Hi := Len - 1;
  while Hi >= Lo do
  begin
    if Data[Hi] > 32 then Break;
    Dec(Hi);
  end;
  if Hi >= Lo then
    NewLen := Hi - Lo + 1
  else
    NewLen := 0;
  Result := StrAlloc(NewLen);
  if (Result = nil) or (NewLen = 0) then Exit;
  MemCopy(StrData(Result), Data + Lo, NewLen);
end;

{ ------------------------------------------------------------------ }
{ _StringSameText                                                      }
{ ------------------------------------------------------------------ }

function _StringSameText(S1, S2: Pointer): Int32;
type
  PUInt64 = ^UInt64;
var
  Len1, Len2, I, I2, Blk: Int64;
  D1, D2:            PChar;
  C1, C2:            Int64;
  CP1, CP2:          Int64;
begin
  if S1 = S2 then
    Exit(1);
  Len1 := StrLen(S1);
  Len2 := StrLen(S2);
  if Len1 <> Len2 then
    Exit(0);
  if Len1 = 0 then
    Exit(1);
  D1 := StrData(S1);
  D2 := StrData(S2);
  I := 0;
  {$IFNDEF CPUARM64}
  if Len1 >= 16 then
  begin
    Blk := Len1 shr 4;
    I := _SseAsciiSameText16(Pointer(D1), Pointer(D2), Blk);
    if I = Len1 then Exit(1);
  end;
  {$ENDIF}
  while I + 8 <= Len1 do
  begin
    if (PUInt64(D1 + I)^ or PUInt64(D2 + I)^) and UInt64($8080808080808080) <> 0 then
      Break;
    if PUInt64(D1 + I)^ <> PUInt64(D2 + I)^ then
    begin
      if ((PUInt64(D1 + I)^ xor PUInt64(D2 + I)^) and UInt64($DFDFDFDFDFDFDFDF)) <> 0 then
        Exit(0);
      I2 := 0;
      while I2 < 8 do
      begin
        C1 := D1[I + I2];
        C2 := D2[I + I2];
        if C1 <> C2 then
        begin
          C1 := C1 or 32;
          if (C1 < 97) or (C1 > 122) then Exit(0);
        end;
        Inc(I2);
      end;
    end;
    I := I + 8;
  end;
  if I = Len1 then Exit(1);
  { Back up off any UTF-8 continuation byte if fast loop stopped mid-codepoint. }
  while (I > 0) and ((D1[I] and $C0) = $80) do
    Dec(I);
  I2 := I;
  while (I < Len1) and (I2 < Len2) do
  begin
    C1 := D1[I];
    C2 := D2[I2];
    if (C1 < 128) and (C2 < 128) then
    begin
      if C1 <> C2 then
      begin
        if (C1 >= 65) and (C1 <= 90) then C1 := C1 + 32;
        if (C2 >= 65) and (C2 <= 90) then C2 := C2 + 32;
        if C1 <> C2 then Exit(0);
      end;
      Inc(I);
      Inc(I2);
    end
    else
    begin
      CP1 := UnicodeLowerCP(DecodeUtf8Step(D1, Len1, I));
      CP2 := UnicodeLowerCP(DecodeUtf8Step(D2, Len2, I2));
      if CP1 <> CP2 then Exit(0);
    end;
  end;
  if (I <> Len1) or (I2 <> Len2) then Exit(0);
  Result := 1;
end;

{ ------------------------------------------------------------------ }
{ WriteDecimal — write N as decimal digits into Buf (no NUL).        }
{ Buf must have at least 21 bytes.  Returns character count.         }
{ ------------------------------------------------------------------ }

const
  DIGIT_PAIRS =
    '00010203040506070809' +
    '10111213141516171819' +
    '20212223242526272829' +
    '30313233343536373839' +
    '40414243444546474849' +
    '50515253545556575859' +
    '60616263646566676869' +
    '70717273747576777879' +
    '80818283848586878889' +
    '90919293949596979899';

function WriteDecimal(N: Int64; Buf: PChar): Int;
var
  IsNeg: Boolean;
  NegN:  Int64;
  Pos:   Int;
  Tmp:   array[0..21] of Byte;   { stack scratch — this is the hottest
                                   integer-to-text path; no heap traffic }
  TP, Pairs: PChar;
  I, J:  Int;
  PairIdx: Int;
begin
  TP    := PChar(@Tmp[0]);
  Pairs := PChar(Pointer(DIGIT_PAIRS));
  IsNeg := N < 0;
  if IsNeg then
    NegN := N
  else
    NegN := -N;
  if NegN = 0 then
  begin
    TP[0] := 48;  { '0' }
    Pos   := 1;
  end
  else
  begin
    Pos := 0;
    while NegN <= -100 do
    begin
      PairIdx := -Int32(NegN mod 100) * 2;
      TP[Pos]     := Pairs[PairIdx + 1];
      TP[Pos + 1] := Pairs[PairIdx];
      NegN        := NegN div 100;
      Pos         := Pos + 2;
    end;
    if NegN <= -10 then
    begin
      PairIdx := -Int32(NegN) * 2;
      TP[Pos]     := Pairs[PairIdx + 1];
      TP[Pos + 1] := Pairs[PairIdx];
      Pos         := Pos + 2;
    end
    else
    begin
      TP[Pos] := 48 - Int32(NegN);
      Inc(Pos);
    end;
  end;
  I := 0;
  if IsNeg then
  begin
    Buf[0] := 45;  { '-' }
    I := 1;
  end;
  J := Pos - 1;
  while J >= 0 do
  begin
    Buf[I] := TP[J];
    Inc(I);
    Dec(J);
  end;
  Result := I;
end;

{ ------------------------------------------------------------------ }
{ _IntToStr                                                            }
{ ------------------------------------------------------------------ }

function _IntToStr(N: Int32): Pointer;
var
  Buf:     array[0..21] of Byte;
  BP:      PChar;
  Written: Int;
begin
  BP      := PChar(@Buf[0]);
  Written := WriteDecimal(Int64(N), BP);
  Result  := StrAlloc(Written);
  if (Result <> nil) and (Written > 0) then
    MemCopy(StrData(Result), Pointer(BP), Written);
end;

{ ------------------------------------------------------------------ }
{ _Int64ToStr                                                          }
{ ------------------------------------------------------------------ }

function _Int64ToStr(N: Int64): Pointer;
var
  Buf:     array[0..21] of Byte;
  BP:      PChar;
  Written: Int;
begin
  BP      := PChar(@Buf[0]);
  Written := WriteDecimal(N, BP);
  Result  := StrAlloc(Written);
  if (Result <> nil) and (Written > 0) then
    MemCopy(StrData(Result), Pointer(BP), Written);
end;

{ Write a UInt64 value (passed as Int64 bit pattern during bootstrap) as
  decimal digits into Buf (no NUL).  Buf must have at least 21 bytes.
  Returns character count.  Distinct from WriteDecimal because the
  magnitude can exceed Int64 range. }
function WriteDecimalU(N: UInt64; Buf: PChar): Int;
var
  Pos:   Int;
  Tmp:   array[0..21] of Byte;
  TP, Pairs: PChar;
  I, J:  Int;
  PairIdx: Int;
begin
  TP    := PChar(@Tmp[0]);
  Pairs := PChar(Pointer(DIGIT_PAIRS));
  if N = UInt64(0) then
  begin
    TP[0] := 48;  { '0' }
    Pos   := 1;
  end
  else
  begin
    Pos := 0;
    while N >= UInt64(100) do
    begin
      PairIdx     := Int32(N mod UInt64(100)) * 2;
      TP[Pos]     := Pairs[PairIdx + 1];
      TP[Pos + 1] := Pairs[PairIdx];
      N           := N div UInt64(100);
      Pos         := Pos + 2;
    end;
    if N >= UInt64(10) then
    begin
      PairIdx     := Int32(N) * 2;
      TP[Pos]     := Pairs[PairIdx + 1];
      TP[Pos + 1] := Pairs[PairIdx];
      Pos         := Pos + 2;
    end
    else
    begin
      TP[Pos] := 48 + Int32(N);
      Inc(Pos);
    end;
  end;
  I := 0;
  J := Pos - 1;
  while J >= 0 do
  begin
    Buf[I] := TP[J];
    Inc(I);
    Dec(J);
  end;
  Result := I;
end;

function _UInt64ToStr(N: UInt64): Pointer;
var
  Buf:     array[0..21] of Byte;
  BP:      PChar;
  Written: Int;
begin
  BP      := PChar(@Buf[0]);
  Written := WriteDecimalU(N, BP);
  Result  := StrAlloc(Written);
  if (Result <> nil) and (Written > 0) then
    MemCopy(StrData(Result), Pointer(BP), Written);
end;

{ ------------------------------------------------------------------ }
{ _StrToInt / _StrToInt64                                             }
{ ------------------------------------------------------------------ }

function _StrToInt(S: Pointer): Int32;
var
  Data:  PChar;
  Neg:   Boolean;
  I, C:  Int;
  Value: Int64;
begin
  Data  := StrData(S);
  I     := 0;
  Neg   := False;
  if Data[0] = 45 then  { '-' }
  begin
    Neg := True;
    I   := 1;
  end
  else if Data[0] = 43 then  { '+' }
    I := 1;
  Value := 0;
  if Data[I] = 36 then  { '$' — hexadecimal }
  begin
    Inc(I);
    C := Data[I];
    while ((C >= 48) and (C <= 57))
       or ((C >= 65) and (C <= 70))
       or ((C >= 97) and (C <= 102)) do
    begin
      if C >= 97 then
        Value := Value * 16 + Int64(C - 87)   { 'a'..'f' → 10..15 }
      else if C >= 65 then
        Value := Value * 16 + Int64(C - 55)   { 'A'..'F' → 10..15 }
      else
        Value := Value * 16 + Int64(C - 48);  { '0'..'9' }
      Inc(I);
      C := Data[I];
    end;
  end
  else
  begin
    C := Data[I];
    while (C >= 48) and (C <= 57) do
    begin
      Value := Value * 10 + Int64(C - 48);
      Inc(I);
      C := Data[I];
    end;
  end;
  if Neg then
    Result := Int32(-Value)
  else
    Result := Int32(Value);
end;

function _StrToInt64(S: Pointer): Int64;
var
  Data:  PChar;
  Neg:   Boolean;
  I, C:  Int;
begin
  Data  := StrData(S);
  I     := 0;
  Neg   := False;
  if Data[0] = 45 then
  begin
    Neg := True;
    I   := 1;
  end
  else if Data[0] = 43 then
    I := 1;
  Result := 0;
  if Data[I] = 36 then  { '$' — hexadecimal }
  begin
    Inc(I);
    C := Data[I];
    while ((C >= 48) and (C <= 57))
       or ((C >= 65) and (C <= 70))
       or ((C >= 97) and (C <= 102)) do
    begin
      if C >= 97 then
        Result := Result * 16 + Int64(C - 87)
      else if C >= 65 then
        Result := Result * 16 + Int64(C - 55)
      else
        Result := Result * 16 + Int64(C - 48);
      Inc(I);
      C := Data[I];
    end;
  end
  else
  begin
    C := Data[I];
    while (C >= 48) and (C <= 57) do
    begin
      Result := Result * 10 + Int64(C - 48);
      Inc(I);
      C := Data[I];
    end;
  end;
  if Neg then
    Result := -Result;
end;

type
  { SysUtils' raising routine: S is the string StrToInt rejected }
  TConvertErrorHook = procedure(S: Pointer);

var
  { set once, by SysUtils' initialization; nil without SysUtils }
  GConvertErrorHook: Pointer;

procedure _SetConvertErrorHook(AHook: Pointer);
begin
  GConvertErrorHook := AHook;
end;

function _ParseWholeInt(S: Pointer; ABits: Int32; AUnsigned: Boolean;
  out AValue: UInt64): Boolean;
var
  Data: PChar;
  I, Len, C, D, Base: Int;
  Neg: Boolean;
  Mag, Limit, Mask: UInt64;
begin
  AValue := 0;
  Result := False;
  Len := Int(StrLen(S));
  if Len = 0 then
    Exit;
  Data := StrData(S);
  I := 0;
  Neg := False;
  C := Data[0];
  if C = 45 then  { '-' }
  begin
    if AUnsigned then
      Exit;
    Neg := True;
    I := 1;
  end
  else if C = 43 then  { '+' }
    I := 1;
  Base := 10;
  if (I < Len) and (Data[I] = 36) then  { '$' }
  begin
    Base := 16;
    Inc(I);
  end
  else if (I + 1 < Len) and (Data[I] = 48) and
          ((Data[I + 1] = 120) or (Data[I + 1] = 88)) then  { '0x', '0X' }
  begin
    Base := 16;
    Inc(I, 2);
  end;
  if I >= Len then
    Exit;
  { every bit of the type }
  if ABits >= 64 then
    Mask := UInt64($FFFFFFFFFFFFFFFF)
  else
    Mask := (UInt64(1) shl ABits) - UInt64(1);
  { the largest magnitude the type admits }
  if (Base = 16) or AUnsigned then
    Limit := Mask
  else if Neg then
    Limit := UInt64(1) shl (ABits - 1)
  else
    Limit := (UInt64(1) shl (ABits - 1)) - UInt64(1);
  Mag := 0;
  while I < Len do
  begin
    C := Data[I];
    if (C >= 48) and (C <= 57) then
      D := C - 48
    else if (Base = 16) and (C >= 65) and (C <= 70) then
      D := C - 55
    else if (Base = 16) and (C >= 97) and (C <= 102) then
      D := C - 87
    else
      Exit;
    if Mag > (Limit - UInt64(D)) div UInt64(Base) then
      Exit;
    Mag := Mag * UInt64(Base) + UInt64(D);
    Inc(I);
  end;
  { a hex pattern with the sign bit of a narrower type set is negative }
  if (Base = 16) and not AUnsigned and (ABits < 64) and
     (((Mag shr (ABits - 1)) and UInt64(1)) = UInt64(1)) then
    Mag := Mag or not Mask;
  if Neg then
    Mag := UInt64(0) - Mag;
  AValue := Mag;
  Result := True;
end;

{ Hand S to the convert-error hook, which raises }
procedure RaiseConvertError(S: Pointer);
var
  Hook: TConvertErrorHook;
begin
  if GConvertErrorHook <> nil then
  begin
    Hook := TConvertErrorHook(GConvertErrorHook);
    Hook(S);
  end;
end;

function _StrToIntChecked(S: Pointer): Int32;
var
  V: UInt64;
begin
  if _ParseWholeInt(S, 32, False, V) then
    Exit(Int32(V));
  RaiseConvertError(S);
  Result := _StrToInt(S);
end;

function _StrToInt64Checked(S: Pointer): Int64;
var
  V: UInt64;
begin
  if _ParseWholeInt(S, 64, False, V) then
    Exit(Int64(V));
  RaiseConvertError(S);
  Result := _StrToInt64(S);
end;

{ ------------------------------------------------------------------ }
{ _OrdAt                                                               }
{ ------------------------------------------------------------------ }

function _OrdAt(S: Pointer; I: Int64): Int32;
var
  Len:  Int64;
  Data: PChar;
begin
  Len  := StrLen(S);
  if (I < 0) or (I >= Len) then
  begin
    Exit(0);
  end;
  Data   := StrData(S);
  Result := Data[I];
end;

{ ------------------------------------------------------------------ }
{ _Chr                                                                 }
{ ------------------------------------------------------------------ }

function _Chr(N: Int32): Pointer;
var
  DP: PChar;
begin
  Result := StrAlloc(1);
  if Result = nil then Exit;
  DP    := StrData(Result);
  DP[0] := N;
end;

{ ------------------------------------------------------------------ }
{ _UpCase                                                              }
{ ------------------------------------------------------------------ }

function _UpCase(N: Int32): Pointer;
var
  C: Int;
begin
  C := N;
  if (C >= 97) and (C <= 122) then
    C := C - 32;
  Result := _Chr(C);
end;

{ ------------------------------------------------------------------ }
{ _StringCompare                                                       }
{ ------------------------------------------------------------------ }

function _StringCompare(S1, S2: Pointer): Int32;
var
  Len1, Len2, Len: Int64;
  D1, D2:          PChar;
  I, C1, C2:       Int64;
  Blk, Diff:       Int64;
begin
  if S1 = S2 then Exit(0);
  Len1 := StrLen(S1);
  Len2 := StrLen(S2);
  if Len1 < Len2 then Len := Len1 else Len := Len2;
  D1 := StrData(S1);
  D2 := StrData(S2);
  I := 0;
  {$IFNDEF CPUARM64}
  if Len >= 16 then
  begin
    Blk := Len shr 4;
    Diff := _SseDiff16(Pointer(D1), Pointer(D2), Blk);
    if Diff >= 0 then
      Exit(Int32(D1[Diff]) - Int32(D2[Diff]));
    I := Blk shl 4;
  end;
  {$ENDIF}
  while I < Len do
  begin
    C1 := D1[I];
    C2 := D2[I];
    if C1 <> C2 then
      Exit(C1 - C2);
    Inc(I);
  end;
  { the sign of the length difference, which need not fit an Integer }
  if Len1 < Len2 then Result := -1
  else if Len1 > Len2 then Result := 1
  else Result := 0;
end;

{ ------------------------------------------------------------------ }
{ _StringCompareText                                                   }
{ ------------------------------------------------------------------ }

function _StringCompareText(S1, S2: Pointer): Int32;
var
  Len1, Len2: Int64;
  D1, D2:     PChar;
  I1, I2:     Int64;
  C1, C2:     Int64;
  CP1, CP2:   Int64;
begin
  if S1 = S2 then Exit(0);
  Len1 := StrLen(S1);
  Len2 := StrLen(S2);
  D1 := StrData(S1);
  D2 := StrData(S2);
  I1 := 0;
  I2 := 0;
  while (I1 < Len1) and (I2 < Len2) do
  begin
    C1 := D1[I1];
    C2 := D2[I2];
    if (C1 < 128) and (C2 < 128) then
    begin
      if (C1 >= 65) and (C1 <= 90) then C1 := C1 + 32;
      if (C2 >= 65) and (C2 <= 90) then C2 := C2 + 32;
      if C1 <> C2 then Exit(Int32(C1 - C2));
      Inc(I1);
      Inc(I2);
    end
    else
    begin
      CP1 := UnicodeLowerCP(DecodeUtf8Step(D1, Len1, I1));
      CP2 := UnicodeLowerCP(DecodeUtf8Step(D2, Len2, I2));
      if CP1 <> CP2 then Exit(Int32(CP1 - CP2));
    end;
  end;
  if I1 < Len1 then Result := 1
  else if I2 < Len2 then Result := -1
  else Result := 0;
end;

{ ------------------------------------------------------------------ }
{ _StringFromPChar                                                     }
{ ------------------------------------------------------------------ }

function _StringFromPChar(P: PChar): Pointer;
var
  Len: Int64;
begin
  if P = nil then
  begin
    Exit(StrAlloc(0));
  end;
  Len := 0;
  while P[Len] <> 0 do
    Inc(Len);
  Result := StrAlloc(Len);
  if (Result <> nil) and (Len > 0) then
    MemCopy(StrData(Result), P, Len);
end;

{ ------------------------------------------------------------------ }
{ _Utf8DecodeAt                                                        }
{ ------------------------------------------------------------------ }

function _Utf8DecodeAt(S: Pointer; Idx: Int64): Int64;
var
  P: PChar;
  B0, B1, B2, B3: Int;
  CP: Int;
begin
  P := StrData(S);
  B0 := P[Idx];
  if B0 < 128 then
    Result := (Int64(1) shl 32) or Int64(B0)
  else if (B0 and $E0) = $C0 then
  begin
    B1 := P[Idx + 1] and $3F;
    CP := ((B0 and $1F) shl 6) or B1;
    Result := (Int64(2) shl 32) or Int64(CP);
  end
  else if (B0 and $F0) = $E0 then
  begin
    B1 := P[Idx + 1] and $3F;
    B2 := P[Idx + 2] and $3F;
    CP := ((B0 and $0F) shl 12) or (B1 shl 6) or B2;
    Result := (Int64(3) shl 32) or Int64(CP);
  end
  else
  begin
    B1 := P[Idx + 1] and $3F;
    B2 := P[Idx + 2] and $3F;
    B3 := P[Idx + 3] and $3F;
    CP := ((B0 and $07) shl 18) or (B1 shl 12) or (B2 shl 6) or B3;
    Result := (Int64(4) shl 32) or Int64(CP);
  end;
end;

{ ------------------------------------------------------------------ }
{ _StringFormat                                                        }
{ ------------------------------------------------------------------ }

{ Number of characters WriteDecimal will produce for N — used by
  _StringFormatN's sizing pass so it doesn't render the digits twice. }
function DecimalWidth(N: Int64): Int;
var
  AbsN: Int64;
begin
  if N = 0 then
    Exit(1);
  Result := 0;
  if N < 0 then
  begin
    Result := 1;   { '-' }
    AbsN := -N;
  end
  else
    AbsN := N;
  while AbsN > 0 do
  begin
    Result := Result + 1;
    AbsN := AbsN div 10;
  end;
end;

{ Write N in upper-case hexadecimal into Buf, zero-padded to at least
  MinDigits digits; return the number of digits written.  Buf must hold
  Max(16, MinDigits) bytes. }
function WriteHexU(N: UInt64; MinDigits: Int; Buf: PChar): Int;
var
  Tmp: array[0..15] of Byte;
  Count, I, Digit: Int;
begin
  Count := 0;
  repeat
    Digit := Int32(N and UInt64(15));
    if Digit < 10 then
      Tmp[Count] := 48 + Digit
    else
      Tmp[Count] := 55 + Digit;
    N := N shr 4;
    Inc(Count);
  until N = UInt64(0);
  Result := 0;
  while Result < MinDigits - Count do
  begin
    Buf[Result] := 48;
    Inc(Result);
  end;
  for I := Count - 1 downto 0 do
  begin
    Buf[Result] := Tmp[I];
    Inc(Result);
  end;
end;

{ Render one Format argument (without field-width padding) into a freshly
  allocated raw buffer.  Returns the buffer in OutBuf and its length as the
  function result.  The caller must _BlaiseFreeMem(OutBuf) when OutFree is
  True; when OutFree is False, OutBuf aliases an existing buffer (a string
  argument's data pointer) and must NOT be freed.
    Tag    : 0=int, 1=string, 2=float (raw double bits in Val).
    Conv   : ASCII code of the conversion letter ('d','s','f','e','g',...).
    Prec   : precision (-1 = default). }
function RenderFmtArg(Tag: Int; Val: Int64; Conv: Int; Prec: Int;
  out OutBuf: PChar; out OutFree: Boolean): Int64;
var
  Buf: PChar;
  N:   Int64;
  FStr: Pointer;
  V:    Float64;
  VP:   ^Float64;
  Sign, Pad, K: Int64;
begin
  OutFree := True;
  if Tag = 2 then
  begin
    { Float — delegate to blaise_float, copy out, release the temp string. }
    VP := Pointer(@Val);
    V := VP^;
    FStr := _FormatFloatSpec(V, Conv, Prec);
    N := StrLen(FStr);
    Buf := PChar(_BlaiseGetMem(N + 1));
    if N > 0 then
      MemCopy(Buf, PChar(FStr), N);
    Buf[N] := 0;
    _BlaiseFreeMem(Pointer(Pointer(FStr) - STR_HDR_SIZE));
    OutBuf := Buf;
    Exit(N);
  end;
  if Tag = 1 then
  begin
    { String — alias its data pointer, no copy, no free.  A precision is the
      most characters taken. }
    OutFree := False;
    OutBuf := PChar(Pointer(Val));
    N := StrLen(Pointer(Val));
    if (Prec >= 0) and (Prec < N) then
      N := Prec;
    Exit(N);
  end;
  { Integer (Tag = 0) — render decimal into a small heap buffer.  %u reads
    the 64-bit argument as unsigned, so a UInt64 above High(Int64) prints
    as itself (a negative signed argument prints its 64-bit two's
    complement; the argument record carries no narrower width). }
  if Conv = 120 then
  begin
    { %x: upper-case hex of the 64-bit value (a negative argument prints its
      two's complement), with at least Prec digits }
    if Prec > 16 then
      Buf := PChar(_BlaiseGetMem(Prec + 1))
    else
      Buf := PChar(_BlaiseGetMem(24));
    N := WriteHexU(UInt64(Val), Prec, Buf);
    Buf[N] := 0;
    OutBuf := Buf;
    Exit(N);
  end;
  if Prec > 20 then
    Buf := PChar(_BlaiseGetMem(Prec + 2))
  else
    Buf := PChar(_BlaiseGetMem(24));
  if Conv = 117 then
    N := WriteDecimalU(UInt64(Val), Buf)
  else
    N := WriteDecimal(Val, Buf);
  { a precision is the least number of digits: zero-fill after the sign }
  Sign := 0;
  if Buf[0] = 45 then  { '-' }
    Sign := 1;
  if Prec > N - Sign then
  begin
    Pad := Prec - (N - Sign);
    K := N - 1;
    while K >= Sign do
    begin
      Buf[K + Pad] := Buf[K];
      Dec(K);
    end;
    for K := Sign to Sign + Pad - 1 do
      Buf[K] := 48;  { '0' }
    N := N + Pad;
  end;
  Buf[N] := 0;
  OutBuf := Buf;
  Result := N;
end;

{ Append Len bytes from Src into the growable output buffer described by
  Out / OutLen / OutCap, growing it as needed.  Returns the (possibly
  reallocated) buffer; the caller writes back OutLen and OutCap from the
  var parameters. }
function FmtAppend(OutB: PChar; var OutLen: Int64; var OutCap: Int64;
  Src: PChar; Len: Int64): PChar;
var
  NewCap: Int64;
begin
  if OutLen + Len > OutCap then
  begin
    NewCap := OutCap * 2;
    if NewCap < OutLen + Len then
      NewCap := OutLen + Len + 16;
    OutB := PChar(_BlaiseReallocMem(OutB, NewCap));
    OutCap := NewCap;
  end;
  if Len > 0 then
    MemCopy(OutB + OutLen, Src, Len);
  OutLen := OutLen + Len;
  Result := OutB;
end;

{ Append Count copies of byte B (used for field-width space padding). }
function FmtAppendFill(OutB: PChar; var OutLen: Int64; var OutCap: Int64;
  B: Int64; Count: Int64): PChar;
var
  K: Int64;
begin
  if OutLen + Count > OutCap then
  begin
    if OutCap < OutLen + Count then
      OutCap := OutLen + Count + 16;
    OutB := PChar(_BlaiseReallocMem(OutB, OutCap));
  end;
  K := 0;
  while K < Count do
  begin
    OutB[OutLen] := B;
    OutLen := OutLen + 1;
    K := K + 1;
  end;
  Result := OutB;
end;

function _StringFormatN(Fmt: Pointer; Args: Pointer; Count: Int32): Pointer;
var
  F, Dst:  PChar;
  FLen, I: Int64;
  ArgIdx, Tag: Int;
  Val:     Int64;
  AP:      Pointer;
  TagPtr, ValPtr: ^Int64;
  OutB:    PChar;        { growable output buffer (raw bytes, no header) }
  OutLen, OutCap: Int64;
  Width, Prec, Conv: Int;
  LeftJust: Boolean;
  ArgBuf:  PChar;
  ArgFree: Boolean;
  ArgLen, Pad: Int64;
  ByteBuf: array[0..1] of Byte;
begin
  F := StrData(Fmt);
  FLen := StrLen(Fmt);
  ArgIdx := 0;

  OutCap := FLen + 16;
  OutB := PChar(_BlaiseGetMem(OutCap));
  OutLen := 0;

  I := 0;
  while I < FLen do
  begin
    if (F[I] = 37) and (I + 1 < FLen) then  { '%' }
    begin
      Inc(I);
      { Literal '%%'. }
      if F[I] = 37 then
      begin
        ByteBuf[0] := 37;
        OutB := FmtAppend(OutB, OutLen, OutCap, PChar(@ByteBuf[0]), 1);
        Inc(I);
        Continue;
      end;

      { Parse [-][width][.prec]. }
      LeftJust := False;
      while (I < FLen) and (F[I] = 45) do  { '-' }
      begin
        LeftJust := True;
        Inc(I);
      end;
      Width := 0;
      while (I < FLen) and (F[I] >= 48) and (F[I] <= 57) do
      begin
        Width := Width * 10 + (F[I] - 48);
        Inc(I);
      end;
      Prec := -1;
      if (I < FLen) and (F[I] = 46) then  { '.' }
      begin
        Inc(I);
        Prec := 0;
        while (I < FLen) and (F[I] >= 48) and (F[I] <= 57) do
        begin
          Prec := Prec * 10 + (F[I] - 48);
          Inc(I);
        end;
      end;

      if I >= FLen then
      begin
        { Trailing '%' with no conversion: emit it verbatim. }
        ByteBuf[0] := 37;
        OutB := FmtAppend(OutB, OutLen, OutCap, PChar(@ByteBuf[0]), 1);
        Continue;
      end;

      Conv := F[I];
      Inc(I);
      { An upper-case letter is the same conversion, as in FPC (%X prints
        upper-case hex like %x).  F, E and G keep their case: the float
        formatter takes the exponent letter's case from it. }
      if (Conv = 68) or (Conv = 83) or (Conv = 85) or (Conv = 88) then  { D S U X }
        Conv := Conv + 32;

      { Recognised conversions consume one argument. }
      if (Conv = 100) or (Conv = 115) or          { d s }
         (Conv = 117) or (Conv = 120) or          { u x }
         (Conv = 102) or (Conv = 70) or           { f F }
         (Conv = 101) or (Conv = 69) or           { e E }
         (Conv = 103) or (Conv = 71) then          { g G }
      begin
        if ArgIdx >= Count then
        begin
          { Missing argument — skip (no output). }
          Inc(ArgIdx);
          Continue;
        end;
        AP := Args + ArgIdx * 16;
        TagPtr := AP;
        ValPtr := AP + 8;
        Tag := Int32(TagPtr^);
        Val := ValPtr^;
        Inc(ArgIdx);

        ArgLen := RenderFmtArg(Tag, Val, Conv, Prec, ArgBuf, ArgFree);

        Pad := Width - ArgLen;
        if Pad < 0 then Pad := 0;
        if (Pad > 0) and (not LeftJust) then
          OutB := FmtAppendFill(OutB, OutLen, OutCap, 32, Pad);
        OutB := FmtAppend(OutB, OutLen, OutCap, ArgBuf, ArgLen);
        if (Pad > 0) and LeftJust then
          OutB := FmtAppendFill(OutB, OutLen, OutCap, 32, Pad);
        if ArgFree then
          _BlaiseFreeMem(ArgBuf);
      end
      else
      begin
        { Unknown conversion: emit '%' followed by the letter. }
        ByteBuf[0] := 37;
        ByteBuf[1] := Conv;
        OutB := FmtAppend(OutB, OutLen, OutCap, PChar(@ByteBuf[0]), 2);
      end;
    end
    else
    begin
      OutB := FmtAppend(OutB, OutLen, OutCap, F + I, 1);
      Inc(I);
    end;
  end;

  { Materialise the final Blaise string and release the scratch buffer. }
  Dst := PChar(StrAlloc(OutLen));
  if Dst <> nil then
  begin
    if OutLen > 0 then
      MemCopy(Dst, OutB, OutLen);
    Dst[OutLen] := 0;
  end;
  _BlaiseFreeMem(OutB);
  Result := Pointer(Dst);
end;

function _StringFormatVarRecs(Fmt: Pointer; VarRecs: Pointer;
  Count: Int32): Pointer;
var
  Block: Pointer;
  I: Int;
  VRec: Pointer;
  VType: Int;
  VTypePtr: ^Byte;
  VValPtr: ^Int64;
  VVal: Int64;
  TagPtr, ValPtr: ^Int64;
  DPtr: ^Int64;
begin
  { Translate Count real TVarRecs -> the [Tag:8][Val:8] block. }
  if Count < 0 then
    Count := 0;
  Block := _BlaiseGetMem(Count * 16 + 16);   { +16: never GetMem(0) }
  for I := 0 to Count - 1 do
  begin
    VRec := VarRecs + I * 16;      { real TVarRec: VType@0 (byte), VValue@8 }
    VTypePtr := VRec;
    VType := Int32(VTypePtr^);
    VValPtr := VRec + 8;
    VVal := VValPtr^;
    TagPtr := Block + I * 16;
    ValPtr := Block + I * 16 + 8;
    { vt* -> Format 3-tag.  vtInteger(0)/vtBoolean(1)/vtInt64(16)/vtEnum(24)
      are integers; vtAnsiString(20)/vtPointer(5)/vtObject(7) pass a pointer;
      vtExtended(3) is a HEAP-BOXED double — deref VValue for the raw bits. }
    if VType = 3 then             { vtExtended }
    begin
      TagPtr^ := 2;               { raw binary64 bits }
      DPtr := Pointer(VVal);      { VValue points at the boxed double }
      if DPtr <> nil then
        ValPtr^ := DPtr^
      else
        ValPtr^ := 0;
    end
    else if (VType = 20) or (VType = 5) or (VType = 7) then
    begin
      TagPtr^ := 1;               { string data ptr / pointer / object }
      ValPtr^ := VVal;
    end
    else
    begin
      TagPtr^ := 0;               { integer family }
      ValPtr^ := VVal;
    end;
  end;
  Result := _StringFormatN(Fmt, Block, Count);
  _BlaiseFreeMem(Block);
end;

{ ------------------------------------------------------------------ }
{ File-path manipulation                                               }
{ ------------------------------------------------------------------ }

{ Whether byte I of P separates path components: '/' on every target, and
  the target's own DirectorySeparator as well, so '\' too on Windows.  On a
  POSIX target the two are the same character and '\' stays an ordinary
  file-name byte. }
function IsPathDelim(P: PChar; I: Int64): Boolean;
const
  Native = DirectorySeparator;
begin
  Result := (P[I] = '/') or (P[I] = Native[0]);
end;

function _ChangeFileExt(Path, Ext: Pointer): Pointer;
var
  P, E: PChar;
  PLen, ELen, I, DotPos, StemLen: Int64;
begin
  P := StrData(Path);
  E := StrData(Ext);
  PLen := StrLen(Path);
  ELen := StrLen(Ext);
  DotPos := -1;
  I := PLen - 1;
  while I >= 0 do
  begin
    if IsPathDelim(P, I) then Break;
    if P[I] = 46 then begin DotPos := I; Break end;
    Dec(I);
  end;
  if DotPos >= 0 then StemLen := DotPos else StemLen := PLen;
  Result := StrAlloc(StemLen + ELen);
  if Result = nil then Exit;
  if StemLen > 0 then MemCopy(Result, P, StemLen);
  if ELen > 0 then MemCopy(Result + StemLen, E, ELen);
end;

function _ExtractFileName(Path: Pointer): Pointer;
var
  P: PChar;
  PLen, I, Start: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  Start := 0;
  for I := 0 to PLen - 1 do
    if IsPathDelim(P, I) then Start := I + 1;
  Result := StrAlloc(PLen - Start);
  if (Result <> nil) and (PLen - Start > 0) then
    MemCopy(Result, P + Start, PLen - Start);
end;

function _ExtractFilePath(Path: Pointer): Pointer;
var
  P: PChar;
  PLen, I, SlashPos: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  SlashPos := -1;
  for I := 0 to PLen - 1 do
    if IsPathDelim(P, I) then SlashPos := I;
  if SlashPos < 0 then
  begin
    Exit(StrAlloc(0));
  end;
  Result := StrAlloc(SlashPos + 1);
  if Result <> nil then MemCopy(Result, P, SlashPos + 1);
end;

function _ExtractFileDir(Path: Pointer): Pointer;
var
  P: PChar;
  PLen, I, SlashPos: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  SlashPos := -1;
  for I := 0 to PLen - 1 do
    if IsPathDelim(P, I) then SlashPos := I;
  if (SlashPos < 0) or (SlashPos = 0) then
  begin
    Exit(StrAlloc(0));
  end;
  Result := StrAlloc(SlashPos);
  if Result <> nil then MemCopy(Result, P, SlashPos);
end;

function _ExtractFileExt(Path: Pointer): Pointer;
var
  P: PChar;
  PLen, I, LastDot, LastSep: Int64;
  ExtLen: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  LastDot := -1;
  LastSep := -1;
  for I := 0 to PLen - 1 do
  begin
    if IsPathDelim(P, I) then LastSep := I;
    if P[I] = 46 then LastDot := I;
  end;
  if (LastDot < 0) or ((LastSep >= 0) and (LastDot < LastSep)) then
  begin
    Exit(StrAlloc(0));
  end;
  ExtLen := PLen - LastDot;
  Result := StrAlloc(ExtLen);
  if (Result <> nil) and (ExtLen > 0) then
    MemCopy(Result, P + LastDot, ExtLen);
end;

{ Path ending in a separator: the target's DirectorySeparator is added when
  it does not end in one already. }
function _IncludeTrailingPathDelimiter(Path: Pointer): Pointer;
const
  Native = DirectorySeparator;
var
  P, DP: PChar;
  PLen: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  if (PLen > 0) and IsPathDelim(P, PLen - 1) then
  begin
    Result := StrAlloc(PLen);
    if Result <> nil then MemCopy(Result, P, PLen);
    Exit;
  end;
  Result := StrAlloc(PLen + 1);
  if Result = nil then Exit;
  if PLen > 0 then MemCopy(Result, P, PLen);
  DP := StrData(Result);
  DP[PLen] := Native[0];
end;

function _ExcludeTrailingPathDelimiter(Path: Pointer): Pointer;
var
  P: PChar;
  PLen: Int64;
begin
  P := StrData(Path);
  PLen := StrLen(Path);
  if (PLen > 0) and IsPathDelim(P, PLen - 1) then Dec(PLen);
  Result := StrAlloc(PLen);
  if (Result <> nil) and (PLen > 0) then
    MemCopy(Result, P, PLen);
end;

{ ------------------------------------------------------------------ }
{ Dynamic array RTL                                                    }
{ ------------------------------------------------------------------ }

type
  TDynElemHook = procedure(Data: Pointer; Count: Int64; ARetain: Int32);

function _DynArrayLength(Ptr: Pointer): Int64;
var
  LenPtr: PDaLen;
begin
  if Ptr = nil then
  begin
    Exit(0);
  end;
  LenPtr := Ptr + DA_LEN_OFS;
  Result := LenPtr^;
end;

function _DynArraySetLengthM(Ptr: Pointer; NewLen: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
var
  NewBase:  Pointer;
  NewData:  PChar;
  DataSz:   Int64;
  OldLen:   Int64;
  CopyLen:  Int64;
  LenPtr:   PDaLen;
  HookSlot: ^Pointer;
  RC:       ^Int32;
  Shared:   Boolean;
  H:        TDynElemHook;
begin
  { No hook of the caller's own (an unmanaged element, or code from an older
    compiler): keep the one the existing block carries. }
  if (Hook = nil) and (Ptr <> nil) then
  begin
    HookSlot := Ptr + DA_HOOK_OFS;
    Hook := HookSlot^;
  end;
  { SetLength(A, 0) drops THIS reference -- other holders keep the block --
    and the last reference releases the elements. }
  if NewLen <= 0 then
  begin
    _DynArrayRelease(Ptr);
    Exit(nil);
  end;
  DataSz  := DA_HDR_SIZE + NewLen * ElemSize;
  { Uniquely owned: resize the block in place.  The allocator keeps
    geometric headroom on a large block, so an append loop
    (SetLength(A, Length(A) + N) then fill the tail) is amortised O(n) --
    it used to allocate, zero and copy the whole array on every call,
    which made such a loop quadratic.  Only the elements the shrink cuts
    off are released, and only the grown tail is zeroed: realloc leaves
    stale bytes there. }
  if Ptr <> nil then
  begin
    RC := Ptr + DA_RC_OFS;
    if RC^ = 1 then
    begin
      OldLen := _DynArrayLength(Ptr);
      if (Hook <> nil) and (OldLen > NewLen) then
      begin
        H := TDynElemHook(Hook);
        H(Ptr + NewLen * ElemSize, OldLen - NewLen, 0);
      end;
      NewBase := _BlaiseReallocMem(Ptr - DA_HDR_SIZE, DataSz);
      NewData := PChar(NewBase) + DA_HDR_SIZE;
      if Pointer(NewData) <> Ptr then
      begin
        _LeakTrackDynArray(Ptr, 0);
        _LeakTrackDynArray(NewData, 1);
      end;
      HookSlot  := Pointer(NewData) + DA_HOOK_OFS;
      HookSlot^ := Hook;
      LenPtr    := Pointer(NewData) + DA_LEN_OFS;
      LenPtr^   := NewLen;
      if NewLen > OldLen then
        _libc_memset(NewData + OldLen * ElemSize, 0,
          (NewLen - OldLen) * ElemSize);
      Exit(NewData);
    end;
  end;
  NewBase := _BlaiseGetMem(DataSz);
  NewData := PChar(NewBase) + DA_HDR_SIZE;
  HookSlot  := Pointer(NewData) + DA_HOOK_OFS;
  HookSlot^ := Hook;
  RC        := Pointer(NewData) + DA_RC_OFS;
  RC^       := 1;
  LenPtr    := Pointer(NewData) + DA_LEN_OFS;
  LenPtr^   := NewLen;
  _libc_memset(NewData, 0, NewLen * ElemSize);
  _LeakTrackDynArray(NewData, 1);
  if Ptr <> nil then
  begin
    OldLen := _DynArrayLength(Ptr);
    if OldLen < NewLen then CopyLen := OldLen else CopyLen := NewLen;
    if CopyLen > 0 then
      MemCopy(NewData, PChar(Ptr), CopyLen * ElemSize);
    RC := Ptr + DA_RC_OFS;
    Shared := RC^ <> 1;
    if Hook <> nil then
      H := TDynElemHook(Hook);
    if Shared then
    begin
      { copy-on-write: the other holders keep the old block, so the copied
        elements gain a reference and this holder drops its own }
      if (Hook <> nil) and (CopyLen > 0) then
        H(NewData, CopyLen, 1);
      _DynArrayRelease(Ptr);
    end
    else
    begin
      { uniquely owned: the elements MOVED; a shrink releases the tail that
        did not come along, then the old block goes without its hook }
      if (Hook <> nil) and (OldLen > NewLen) then
        H(Ptr + NewLen * ElemSize, OldLen - NewLen, 0);
      _LeakTrackDynArray(Ptr, 0);
      _BlaiseFreeMem(Ptr - DA_HDR_SIZE);
    end;
  end;
  Result := NewData;
end;

function _DynArraySetLength(Ptr: Pointer; NewLen: Int64;
  ElemSize: Int32): Pointer;
begin
  Result := _DynArraySetLengthM(Ptr, NewLen, ElemSize, nil);
end;

{ A fresh rc=1 block of ALen elements carrying AHook, or nil for ALen <= 0.
  The element bytes are left for the caller to fill. }
function DynArrayNewBlock(ALen: Int64; AElemSize: Int32;
  AHook: Pointer): Pointer;
var
  Data: PChar;
  HookSlot: ^Pointer;
  RC: ^Int32;
  LenPtr: PDaLen;
begin
  if ALen <= 0 then
    Exit(nil);
  Data := PChar(_BlaiseGetMem(DA_HDR_SIZE + ALen * AElemSize)) + DA_HDR_SIZE;
  HookSlot := Pointer(Data) + DA_HOOK_OFS;
  HookSlot^ := AHook;
  RC := Pointer(Data) + DA_RC_OFS;
  RC^ := 1;
  LenPtr := Pointer(Data) + DA_LEN_OFS;
  LenPtr^ := ALen;
  _LeakTrackDynArray(Data, 1);
  Result := Data;
end;

{ Append ACount elements of ASrc starting at element AFrom to the block being
  filled at ADst + AAt elements, retaining them through AHook.  Returns the
  next free element index. }
function DynArrayAppendRun(ADst: Pointer; AAt: Int64; ASrc: Pointer;
  AFrom, ACount: Int64; AElemSize: Int32; AHook: Pointer): Int64;
var
  H: TDynElemHook;
begin
  Result := AAt;
  if ACount <= 0 then Exit;
  MemCopy(PChar(ADst) + AAt * AElemSize, PChar(ASrc) + AFrom * AElemSize,
    ACount * AElemSize);
  if AHook <> nil then
  begin
    H := TDynElemHook(AHook);
    H(PChar(ADst) + AAt * AElemSize, ACount, 1);
  end;
  Result := AAt + ACount;
end;

function _DynArrayCopy(Src: Pointer; Index, Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
var
  Len: Int64;
begin
  Len := _DynArrayLength(Src);
  { a negative start shortens the run by as much (Copy(A, -2, 3) = A[0]) }
  if Index < 0 then
  begin
    Count := Count + Index;
    Index := 0;
  end;
  if Index >= Len then Exit(nil);
  if Count > Len - Index then
    Count := Len - Index;
  Result := DynArrayNewBlock(Count, ElemSize, Hook);
  if Result <> nil then
    DynArrayAppendRun(Result, 0, Src, Index, Count, ElemSize, Hook);
end;

function _DynArrayConcat(A, B: Pointer; ElemSize: Int32;
  Hook: Pointer): Pointer;
var
  LenA, LenB, At: Int64;
begin
  LenA := _DynArrayLength(A);
  LenB := _DynArrayLength(B);
  Result := DynArrayNewBlock(LenA + LenB, ElemSize, Hook);
  if Result = nil then Exit;
  At := DynArrayAppendRun(Result, 0, A, 0, LenA, ElemSize, Hook);
  DynArrayAppendRun(Result, At, B, 0, LenB, ElemSize, Hook);
end;

function _DynArrayFromElems(Src: Pointer; Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
begin
  Result := DynArrayNewBlock(Count, ElemSize, Hook);
  if Result <> nil then
    DynArrayAppendRun(Result, 0, Src, 0, Count, ElemSize, Hook);
end;

function _DynArrayDelete(Ptr: Pointer; Index, Count: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
var
  Len, At: Int64;
begin
  Len := _DynArrayLength(Ptr);
  { out of range, or nothing to delete: the holder keeps its array }
  if (Index < 0) or (Index >= Len) or (Count <= 0) then Exit(Ptr);
  if Count > Len - Index then
    Count := Len - Index;
  Result := DynArrayNewBlock(Len - Count, ElemSize, Hook);
  if Result <> nil then
  begin
    At := DynArrayAppendRun(Result, 0, Ptr, 0, Index, ElemSize, Hook);
    DynArrayAppendRun(Result, At, Ptr, Index + Count, Len - Index - Count,
      ElemSize, Hook);
  end;
  { the copies hold their own references: drop the holder's one to the old
    block (the last reference releases its elements) }
  _DynArrayRelease(Ptr);
end;

function _DynArrayInsert(Ptr, Src: Pointer; Index: Int64; ElemSize: Int32;
  Hook: Pointer): Pointer;
var
  Len, SrcLen, At: Int64;
begin
  Len := _DynArrayLength(Ptr);
  SrcLen := _DynArrayLength(Src);
  if SrcLen = 0 then Exit(Ptr);
  if Index < 0 then Index := 0;
  if Index > Len then Index := Len;
  { Src may be Ptr itself (Insert(A, A, I)): both are read before the old
    block is released }
  Result := DynArrayNewBlock(Len + SrcLen, ElemSize, Hook);
  At := DynArrayAppendRun(Result, 0, Ptr, 0, Index, ElemSize, Hook);
  At := DynArrayAppendRun(Result, At, Src, 0, SrcLen, ElemSize, Hook);
  DynArrayAppendRun(Result, At, Ptr, Index, Len - Index, ElemSize, Hook);
  _DynArrayRelease(Ptr);
end;

end.
