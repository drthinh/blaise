{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

{ Compression.Checksums - the CRC-32 and Adler-32 checksums that zip, gzip,
  PNG (CRC-32) and zlib (Adler-32) streams carry.

  Both are error-detection codes, not cryptographic digests: use
  Security.Crypto to authenticate data.

  Every function takes its input as a string of raw bytes.  The Update forms
  continue a running value, so data that arrives in pieces needs no
  concatenation:

    C := Crc32Update(0, Part1);
    C := Crc32Update(C, Part2);      // = Crc32(Part1 + Part2)

  A running CRC-32 starts at 0 and a running Adler-32 at 1, as in zlib. }

unit Compression.Checksums;

interface

{ CRC-32 (ISO-HDLC, reflected polynomial $EDB88320) of AData. }
function Crc32(const AData: string): UInt32;

{ Continues the CRC-32 ACrc (0 to start) over AData. }
function Crc32Update(ACrc: UInt32; const AData: string): UInt32;

{ Continues the CRC-32 ACrc over ACount bytes at ABuf. }
function Crc32UpdateBuf(ACrc: UInt32; ABuf: Pointer; ACount: Int): UInt32;

{ Adler-32 (RFC 1950) of AData. }
function Adler32(const AData: string): UInt32;

{ Continues the Adler-32 AAdler (1 to start) over AData. }
function Adler32Update(AAdler: UInt32; const AData: string): UInt32;

{ Continues the Adler-32 AAdler over ACount bytes at ABuf. }
function Adler32UpdateBuf(AAdler: UInt32; ABuf: Pointer; ACount: Int): UInt32;

implementation

const
  ADLER_MOD = 65521;
  { The most bytes whose sums cannot overflow 32 bits before the modulo
    must be taken (zlib's NMAX). }
  ADLER_NMAX = 5552;

{$IFDEF CPUARM64}

{ Continues the raw (uninverted) CRC-32 state ACrc over ACount bytes at ABuf
  with the ARMv8 CRC instructions: eight bytes a crc32x, the rest a crc32b
  each.  Every arm64 target Blaise supports has them (Apple silicon, and
  ARMv8.1 and later, where they are mandatory).
  x0 = ACrc, x1 = ABuf, x2 = ACount (> 0); the state is returned in w0. }
function Crc32Arm64(ACrc: UInt32; ABuf: Pointer; ACount: Int): UInt32; assembler; nostackframe;
asm
    subs x2, x2, #8
    b.lt .Lcrc32_tail
.Lcrc32_words:
    ldr x3, [x1]
    add x1, x1, #8
    crc32x w0, w0, x3
    subs x2, x2, #8
    b.ge .Lcrc32_words
.Lcrc32_tail:
    adds x2, x2, #8
    b.eq .Lcrc32_done
.Lcrc32_bytes:
    ldrb w3, [x1]
    add x1, x1, #1
    crc32b w0, w0, w3
    subs x2, x2, #1
    b.ne .Lcrc32_bytes
.Lcrc32_done:
    ret
end;

function Crc32UpdateBuf(ACrc: UInt32; ABuf: Pointer; ACount: Int): UInt32;
begin
  if ACount <= 0 then
    Exit(ACrc);
  Result := Crc32Arm64(ACrc xor $FFFFFFFF, ABuf, ACount) xor $FFFFFFFF;
end;

{$ELSE}

type
  PCrcWord = ^UInt32;

var
  { CrcTable0..7: slicing-by-8 lookup tables for x86-64. }
  CrcTable0, CrcTable1, CrcTable2, CrcTable3,
  CrcTable4, CrcTable5, CrcTable6, CrcTable7: array[0..255] of UInt32;

procedure BuildCrcTable;
var
  N, K: Int;
  C: UInt32;
begin
  for N := 0 to 255 do
  begin
    C := UInt32(N);
    for K := 0 to 7 do
      if (C and 1) <> 0 then
        C := $EDB88320 xor (C shr 1)
      else
        C := C shr 1;
    CrcTable0[N] := C;
  end;
  for N := 0 to 255 do
  begin
    C := CrcTable0[N];
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable1[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable2[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable3[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable4[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable5[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable6[N] := C;
    C := CrcTable0[C and $FF] xor (C shr 8);
    CrcTable7[N] := C;
  end;
end;

{ Slicing-by-8 CRC-32 over ABuf (little-endian x86-64). }
function Crc32UpdateBuf(ACrc: UInt32; ABuf: Pointer; ACount: Int): UInt32;
var
  P: ^Byte;
  W: PCrcWord;
  C, One, Two: UInt32;
  N: Int;
begin
  P := ABuf;
  C := ACrc xor $FFFFFFFF;
  N := ACount;
  while N >= 8 do
  begin
    W := Pointer(P);
    One := C xor W^;
    W := Pointer(P + 4);
    Two := W^;
    C := CrcTable7[One and $FF] xor
         CrcTable6[(One shr 8) and $FF] xor
         CrcTable5[(One shr 16) and $FF] xor
         CrcTable4[One shr 24] xor
         CrcTable3[Two and $FF] xor
         CrcTable2[(Two shr 8) and $FF] xor
         CrcTable1[(Two shr 16) and $FF] xor
         CrcTable0[Two shr 24];
    P := P + 8;
    N := N - 8;
  end;
  while N >= 4 do
  begin
    W := Pointer(P);
    C := C xor W^;
    C := CrcTable3[C and $FF] xor CrcTable2[(C shr 8) and $FF]
      xor CrcTable1[(C shr 16) and $FF] xor CrcTable0[C shr 24];
    P := P + 4;
    N := N - 4;
  end;
  while N > 0 do
  begin
    C := CrcTable0[(C xor P^) and $FF] xor (C shr 8);
    P := P + 1;
    N := N - 1;
  end;
  Result := C xor $FFFFFFFF;
end;

{$ENDIF}

function Crc32Update(ACrc: UInt32; const AData: string): UInt32;
begin
  if Length(AData) = 0 then
    Exit(ACrc);
  Result := Crc32UpdateBuf(ACrc, Pointer(AData), Length(AData));
end;

function Crc32(const AData: string): UInt32;
begin
  Result := Crc32Update(0, AData);
end;

function Adler32UpdateBuf(AAdler: UInt32; ABuf: Pointer; ACount: Int): UInt32;
var
  A, B: UInt32;
  P: PChar;
  N, Chunk: Int;
begin
  if (ABuf = nil) or (ACount <= 0) then
    Exit(AAdler);
  A := AAdler and $FFFF;
  B := (AAdler shr 16) and $FFFF;
  P := PChar(ABuf);
  N := ACount;
  while N > 0 do
  begin
    Chunk := N;
    if Chunk > ADLER_NMAX then
      Chunk := ADLER_NMAX;
    N := N - Chunk;
    while Chunk >= 16 do
    begin
      A := A + (P[0] and $FF);  B := B + A;
      A := A + (P[1] and $FF);  B := B + A;
      A := A + (P[2] and $FF);  B := B + A;
      A := A + (P[3] and $FF);  B := B + A;
      A := A + (P[4] and $FF);  B := B + A;
      A := A + (P[5] and $FF);  B := B + A;
      A := A + (P[6] and $FF);  B := B + A;
      A := A + (P[7] and $FF);  B := B + A;
      A := A + (P[8] and $FF);  B := B + A;
      A := A + (P[9] and $FF);  B := B + A;
      A := A + (P[10] and $FF); B := B + A;
      A := A + (P[11] and $FF); B := B + A;
      A := A + (P[12] and $FF); B := B + A;
      A := A + (P[13] and $FF); B := B + A;
      A := A + (P[14] and $FF); B := B + A;
      A := A + (P[15] and $FF); B := B + A;
      P := P + 16;
      Chunk := Chunk - 16;
    end;
    while Chunk > 0 do
    begin
      A := A + (P[0] and $FF);
      B := B + A;
      P := P + 1;
      Chunk := Chunk - 1;
    end;
    A := A mod ADLER_MOD;
    B := B mod ADLER_MOD;
  end;
  Result := (B shl 16) or A;
end;

function Adler32Update(AAdler: UInt32; const AData: string): UInt32;
begin
  if Length(AData) = 0 then
    Exit(AAdler);
  Result := Adler32UpdateBuf(AAdler, Pointer(AData), Length(AData));
end;

function Adler32(const AData: string): UInt32;
begin
  Result := Adler32Update(1, AData);
end;

initialization
  {$IFNDEF CPUARM64}
  BuildCrcTable();
  {$ENDIF}

end.
