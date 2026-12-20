{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

{ Blaise stdlib - cryptographic hash functions.

  The home for hash/digest primitives (Java's java.security, .NET's
  System.Security.Cryptography).  SHA-1, SHA-256, SHA-512 and MD5 are
  provided, with SHA-384 (SHA-512 truncated, with its own initial value),
  one-shot over a string or incrementally through THashDigest,
  and HMAC (RFC 2104) over any THashDigest, one-shot or incrementally
  through THmac.  Key derivation (PBKDF2, HKDF) is in Security.Kdf and
  random bytes for keys and nonces in Security.Random.

  Key material is not left behind: a THashDigest zeroes its buffered block
  when it is wiped or freed, and a THmac wipes its padded keys and hash
  states when it is freed.

  NB: SHA-1 is not collision-resistant and must not be used for new security
  decisions.  It remains required for interop where a protocol mandates it
  (e.g. the WebSocket opening handshake, Git object ids).

  NB: MD5 is cryptographically broken and must not be used for new security
  decisions.  It remains required for legacy interop where a protocol or
  existing system mandates it (e.g. content checksums, legacy API signatures).

  Base64 lives in Encoding.Base64, not here: it is a text encoding, not crypto.
  Compose them at the call site, e.g.  Base64Encode(Sha1(Key + GUID)).

  NB: shifts and 'not' are not masked to 32 bits by the backend, so every
  32-bit operation is wrapped with 'and $FFFFFFFF'. }

unit Security.Crypto;

interface

uses
  SysUtils, Streams;

type
  { Raised for a misuse of a cryptographic routine: a digest state copied
    from a different algorithm, a key length or iteration count out of
    range. }
  ECryptoError = class(Exception);

  { THashDigest - an incremental message digest (Java's MessageDigest, Go's
    hash.Hash).  Feed the message with any number of Update calls, then
    Finish returns the raw digest and resets the object for a new message:

      D := TSha256Digest.Create();
      D.UpdateFile('big.jar');        // read in pieces, never held whole
      Hex := D.FinishHex();
      D.Free();

    The one-shot functions below (Sha1, Sha256, Sha512 and their Hex forms)
    are thin wrappers over these classes. }
  THashDigest = class
  protected
    FBlock: array[0..127] of Byte;   { the partial block not yet compressed }
    FBlockLen: Int;                  { bytes in FBlock }
    FBlockSize: Int;                 { 64 for SHA-1/SHA-256, 128 for SHA-512 }
    FLengthBytes: Int;               { width of the trailing bit length: 8 or 16 }
    FTotal: Int64;                   { message bytes seen so far }
    procedure Compress; virtual; abstract;
    procedure InitState; virtual; abstract;
    function StateBytes: string; virtual; abstract;
  public
    constructor Create;
    { Wipes the buffered block before the object goes. }
    destructor Destroy; override;
    { Appends AData (treated as raw bytes) to the message. }
    procedure Update(const AData: string);
    { Appends ACount bytes starting at ABuf to the message. }
    procedure UpdateBuf(ABuf: Pointer; ACount: Int);
    { Appends everything readable from AStream; does not close it. }
    procedure UpdateStream(AStream: TInputStream);
    { Appends the contents of the file at APath, read in pieces.  Raises
      EStreamError when the file cannot be opened. }
    procedure UpdateFile(const APath: string);
    { The raw digest of the message so far, then Reset. }
    function Finish: string;
    { Finish as a lower-case hex string. }
    function FinishHex: string;
    { Discards the message so far. }
    procedure Reset;
    { Reset, and zeroes the buffered block too, which Reset leaves holding
      the last bytes of the message: use it when the message was secret,
      such as an HMAC key.  Destroy does it. }
    procedure Wipe;
    { Makes this digest continue from exactly where ASource stands: the
      same algorithm state, buffered bytes and length.  Raises ECryptoError
      when ASource is a different algorithm.  HMAC uses it to start each
      message from the keyed state without hashing the key again. }
    procedure Assign(ASource: THashDigest); virtual;
    { Length in bytes of the raw digest. }
    function DigestSize: Int; virtual; abstract;
    { Length in bytes of the block the algorithm compresses: 64 for SHA-1
      and SHA-256, 128 for SHA-512.  HMAC pads its key to this length. }
    function BlockSize: Int;
  end;

  { A digest algorithm, as THmac and the key-derivation routines take it:
    TSha1Digest, TSha256Digest, TSha384Digest or TSha512Digest. }
  THashDigestClass = class of THashDigest;

  { SHA-1 (FIPS 180-4).  See the unit header: interop only. }
  TSha1Digest = class(THashDigest)
  private
    FH: array[0..4] of UInt32;
  protected
    procedure Compress; override;
    procedure InitState; override;
    function StateBytes: string; override;
  public
    function DigestSize: Int; override;
    procedure Assign(ASource: THashDigest); override;
  end;

  { SHA-256 (FIPS 180-4). }
  TSha256Digest = class(THashDigest)
  private
    FH: array[0..7] of UInt32;
  protected
    procedure Compress; override;
    procedure InitState; override;
    function StateBytes: string; override;
  public
    function DigestSize: Int; override;
    procedure Assign(ASource: THashDigest); override;
  end;

  { SHA-512 (FIPS 180-4). }
  TSha512Digest = class(THashDigest)
  protected
    FH: array[0..7] of UInt64;
    procedure Compress; override;
    procedure InitState; override;
    function StateBytes: string; override;
  public
    function DigestSize: Int; override;
    procedure Assign(ASource: THashDigest); override;
  end;

  { SHA-384 (FIPS 180-4 section 6.5): the SHA-512 compression with its own
    initial hash value (section 5.3.4), the digest being the leftmost 384
    bits of the final state.  It is a distinct algorithm: Assign does not
    take a SHA-512 state, nor SHA-512's a SHA-384 one. }
  TSha384Digest = class(TSha512Digest)
  protected
    procedure InitState; override;
    function StateBytes: string; override;
  public
    function DigestSize: Int; override;
  end;

{ Raw 20-byte SHA-1 digest of S (S treated as raw bytes), returned as a string
  of 20 bytes. }
function Sha1(const AData: string): string;

{ SHA-1 digest as a 40-character lower-case hex string. }
function Sha1Hex(const AData: string): string;

{ Raw 32-byte SHA-256 digest of AData (treated as raw bytes). }
function Sha256(const AData: string): string;

{ SHA-256 digest as a 64-character lower-case hex string. }
function Sha256Hex(const AData: string): string;

{ Raw 64-byte SHA-512 digest of AData (treated as raw bytes). }
function Sha512(const AData: string): string;

{ SHA-512 digest as a 128-character lower-case hex string. }
function Sha512Hex(const AData: string): string;

{ Raw 48-byte SHA-384 digest of AData (treated as raw bytes). }
function Sha384(const AData: string): string;

{ SHA-384 digest as a 96-character lower-case hex string. }
function Sha384Hex(const AData: string): string;

{ Hex digests of the file at APath, read in pieces rather than loaded whole.
  Raise EStreamError when the file cannot be opened. }
function Sha1FileHex(const APath: string): string;
function Sha256FileHex(const APath: string): string;
function Sha384FileHex(const APath: string): string;
function Sha512FileHex(const APath: string): string;

{ Raw 16-byte MD5 digest of AData (treated as raw bytes). }
function Md5(const AData: string): string;

{ MD5 digest as a 32-character lower-case hex string. }
function Md5Hex(const AData: string): string;

type
  { THmac - an incremental HMAC (RFC 2104) over any THashDigest, keyed once
    and reusable: Finish returns the MAC of the message so far and starts a
    new message under the same key.

      M := THmac.Create(TSha256Digest, Key);
      M.Update(Header);
      M.Update(Body);
      Tag := M.Finish();               // = HmacSha256(Key, Header + Body)

    A key longer than the algorithm's block is hashed first, as RFC 2104
    says.  The key is padded and absorbed once, at Create; each message
    then starts from a copy of that keyed state.  Destroy wipes the padded
    key and every keyed state.  Compare tags with ConstantTimeEqual. }
  THmac = class
  private
    FInnerStart: THashDigest;   { state after absorbing key xor ipad }
    FOuterStart: THashDigest;   { state after absorbing key xor opad }
    FInner: THashDigest;        { the message so far }
    FOuter: THashDigest;        { scratch for the outer hash }
  public
    { Keys an HMAC over the digest algorithm AHash with AKey (raw bytes,
      any length). }
    constructor Create(AHash: THashDigestClass; const AKey: string);
    { Wipes the padded key and the keyed hash states. }
    destructor Destroy; override;
    { Appends AData (raw bytes) to the message. }
    procedure Update(const AData: string);
    { Appends ACount bytes at ABuf to the message. }
    procedure UpdateBuf(ABuf: Pointer; ACount: Int);
    { The raw MAC of the message so far; then starts a new message under
      the same key. }
    function Finish: string;
    { Finish as a lower-case hex string. }
    function FinishHex: string;
    { Discards the message so far, keeping the key. }
    procedure Reset;
    { Length in bytes of the MAC: the digest size of the algorithm. }
    function MacSize: Int;
  end;

{ HMAC (RFC 2104) of AData under AKey with the digest algorithm AHash, as
  raw bytes: Hmac(TSha512Digest, Key, Data). }
function Hmac(AHash: THashDigestClass; const AKey, AData: string): string;

{ Hmac as a lower-case hex string. }
function HmacHex(AHash: THashDigestClass; const AKey, AData: string): string;

{ HMAC-SHA256 (RFC 2104 / RFC 4231).  Returns raw 32-byte MAC.
  Keys longer than 64 bytes (SHA-256 block size) are hashed first. }
function HmacSha256(const AKey, AData: string): string;

{ HMAC-SHA256 as a 64-character lower-case hex string. }
function HmacSha256Hex(const AKey, AData: string): string;

{ HMAC-SHA512 (RFC 2104 / RFC 4231).  Returns the raw 64-byte MAC.
  Keys longer than 128 bytes (the SHA-512 block size) are hashed first. }
function HmacSha512(const AKey, AData: string): string;

{ HMAC-SHA512 as a 128-character lower-case hex string. }
function HmacSha512Hex(const AKey, AData: string): string;

{ HMAC-SHA384 (RFC 2104 / RFC 4231).  Returns the raw 48-byte MAC.
  Keys longer than 128 bytes (the SHA-384 block size) are hashed first. }
function HmacSha384(const AKey, AData: string): string;

{ HMAC-SHA384 as a 96-character lower-case hex string. }
function HmacSha384Hex(const AKey, AData: string): string;

{ Timing-safe comparison.  XOR-accumulates all bytes up to the shorter
  length, then ORs in a length-mismatch flag.  Never short-circuits. }
function ConstantTimeEqual(const A, B: string): Boolean;

{ Cryptographic random bytes via lazy-loaded Windows BCryptGenRandom. }
function RandomBytes(ACount: Int): string;
function RandomHex(AByteCount: Int): string;

{ HMAC-SHA512 (RFC 2104 / RFC 4231).  Returns raw 64-byte MAC / 128-char hex. }
function HmacSha512(const AKey, AData: string): string;
function HmacSha512Hex(const AKey, AData: string): string;

{ PBKDF2-HMAC-SHA256 key derivation (RFC 2898). }
function Pbkdf2HmacSha256(const APassword, ASalt: string; AIterations, AKeyLen: Int): string;

{ HKDF-SHA256 Extract & Expand (RFC 5869). }
function HkdfExtractSha256(const ASalt, AIkm: string): string;
function HkdfExpandSha256(const APrk, AInfo: string; ALen: Int): string;
function HkdfSha256(const ASalt, AIkm, AInfo: string; ALen: Int): string;

{ ChaCha20 stream cipher (RFC 8439, 32-byte key, 12-byte nonce). }
function ChaCha20Xor(const AKey32, ANonce12: string; ACounter: UInt32; const AData: string): string;

{ Poly1305 one-time MAC (RFC 8439, 32-byte key -> 16-byte tag). }
function Poly1305Tag(const AKey32, AData: string): string;

{ Authenticated encryption AEAD_ChaCha20_Poly1305 (RFC 8439 Section 2.8). }
procedure ChaCha20Poly1305Encrypt(const AKey32, ANonce12, AAad, APlain: string;
  out ACipher, ATag16: string);
function ChaCha20Poly1305Decrypt(const AKey32, ANonce12, AAad, ACipher, ATag16: string;
  out APlain: string): Boolean;

implementation

uses
  SysUtils, StrUtils;

type
  TBCryptGenRandomFn = function(AAlg: Pointer; ABuf: Pointer;
    ABufLen, AFlags: UInt32): Int32; cdecl;

function sc_LoadLibraryA(AName: PChar): Pointer; external 'kernel32' name 'LoadLibraryA';
function sc_GetProcAddress(AMod: Pointer; AName: PChar): Pointer; external 'kernel32' name 'GetProcAddress';

var
  GBCryptMod: Pointer;
  GBCryptGenRandom: TBCryptGenRandomFn;
  GBCryptLoaded: Boolean;

const
  MASK32 = $FFFFFFFF;

function Rotl32(V: UInt32; ABits: Int): UInt32;
begin
  Result := ((V shl ABits) or (V shr (32 - ABits))) and MASK32;
end;

function Rotr32(V: UInt32; ABits: Int): UInt32;
begin
  Result := ((V shr ABits) or (V shl (32 - ABits))) and MASK32;
end;

function DigestToHex(const ARaw: string): string;
var
  SB: TStringBuilder;
  I, B: Int;
const
  Hex = '0123456789abcdef';
begin
  SB := TStringBuilder.Create();
  for I := 0 to Length(ARaw) - 1 do
  begin
    B := Byte(ARaw[I]);
    SB.AppendByte(Byte(Hex[B div 16]));
    SB.AppendByte(Byte(Hex[B mod 16]));
  end;
  Result := SB.ToString();
  SB.Free();
end;

{ ------------------------------------------------------------------ }
{ THashDigest                                                         }
{ ------------------------------------------------------------------ }

constructor THashDigest.Create;
begin
  inherited Create();
  Self.Reset();
end;

procedure THashDigest.Reset;
begin
  Self.FBlockLen := 0;
  Self.FTotal := 0;
  Self.InitState();
end;

destructor THashDigest.Destroy;
begin
  Self.Wipe();
  inherited Destroy();
end;

procedure THashDigest.Wipe;
begin
  FillByte(Self.FBlock, SizeOf(Self.FBlock), 0);
  { InitState overwrites every word of the chaining state }
  Self.Reset();
end;

function THashDigest.BlockSize: Int;
begin
  Result := Self.FBlockSize;
end;

procedure THashDigest.Assign(ASource: THashDigest);
begin
  Self.FBlock := ASource.FBlock;
  Self.FBlockLen := ASource.FBlockLen;
  Self.FBlockSize := ASource.FBlockSize;
  Self.FLengthBytes := ASource.FLengthBytes;
  Self.FTotal := ASource.FTotal;
end;

procedure THashDigest.Update(const AData: string);
begin
  if Length(AData) > 0 then
    Self.UpdateBuf(Pointer(AData), Length(AData));
end;

procedure THashDigest.UpdateBuf(ABuf: Pointer; ACount: Int);
var
  P: PByte;
  I: Int;
begin
  { Assigned, not cast: a PByte(...) cast here hits a compiler bug when
    another unit in the program declares its own implementation-section
    PByte (io.process does). }
  P := ABuf;
  for I := 0 to ACount - 1 do
  begin
    Self.FBlock[Self.FBlockLen] := (P + I)^;
    Self.FBlockLen := Self.FBlockLen + 1;
    if Self.FBlockLen = Self.FBlockSize then
    begin
      Self.Compress();
      Self.FBlockLen := 0;
    end;
  end;
  Self.FTotal := Self.FTotal + ACount;
end;

procedure THashDigest.UpdateStream(AStream: TInputStream);
var
  Buf: array[0..16383] of Byte;
  N: Int;
begin
  repeat
    N := AStream.Read(@Buf[0], 16384);
    if N > 0 then
      Self.UpdateBuf(@Buf[0], N);
  until N <= 0;
end;

procedure THashDigest.UpdateFile(const APath: string);
var
  F: TFileInputStream;
begin
  F := TFileInputStream.Create(APath);
  try
    Self.UpdateStream(F);
  finally
    F.Close();
    F.Free();
  end;
end;

function THashDigest.Finish: string;
var
  Bits: Int64;
  I: Int;
begin
  { Padding (FIPS 180-4 5.1): a single 1 bit, zeros, then the message length
    in bits, big-endian, filling the last block.  The length field is 8 bytes
    for 64-byte blocks and 16 bytes for SHA-512; a message cannot exceed
    2^63 bits here, so the upper 8 bytes of a 16-byte field are zero. }
  Bits := Self.FTotal * 8;
  Self.FBlock[Self.FBlockLen] := $80;
  Self.FBlockLen := Self.FBlockLen + 1;
  if Self.FBlockLen > Self.FBlockSize - Self.FLengthBytes then
  begin
    while Self.FBlockLen < Self.FBlockSize do
    begin
      Self.FBlock[Self.FBlockLen] := 0;
      Self.FBlockLen := Self.FBlockLen + 1;
    end;
    Self.Compress();
    Self.FBlockLen := 0;
  end;
  while Self.FBlockLen < Self.FBlockSize - 8 do
  begin
    Self.FBlock[Self.FBlockLen] := 0;
    Self.FBlockLen := Self.FBlockLen + 1;
  end;
  for I := 7 downto 0 do
  begin
    Self.FBlock[Self.FBlockLen] := Byte((Bits shr (I * 8)) and $FF);
    Self.FBlockLen := Self.FBlockLen + 1;
  end;
  Self.Compress();
  Result := Self.StateBytes();
  Self.Reset();
end;

function THashDigest.FinishHex: string;
begin
  Result := DigestToHex(Self.Finish());
end;

{ Writes V big-endian into S at AOffset.  The digest is built in place in
  its result string, so no other buffer is left holding a copy. }
procedure PutBE32(var S: string; AOffset: Int; V: UInt32);
begin
  S[AOffset] := Byte((V shr 24) and $FF);
  S[AOffset + 1] := Byte((V shr 16) and $FF);
  S[AOffset + 2] := Byte((V shr 8) and $FF);
  S[AOffset + 3] := Byte(V and $FF);
end;

{ ------------------------------------------------------------------ }
{ TSha1Digest                                                         }
{ ------------------------------------------------------------------ }

procedure TSha1Digest.InitState;
begin
  Self.FBlockSize := 64;
  Self.FLengthBytes := 8;
  Self.FH[0] := $67452301;
  Self.FH[1] := $EFCDAB89;
  Self.FH[2] := $98BADCFE;
  Self.FH[3] := $10325476;
  Self.FH[4] := $C3D2E1F0;
end;

function TSha1Digest.DigestSize: Int;
begin
  Result := 20;
end;

procedure TSha1Digest.Compress;
var
  W: array[0..79] of UInt32;
  A, B, Cc, D, E, F, K, Temp: UInt32;
  T: Int;
begin
  for T := 0 to 15 do
    W[T] := ((UInt32(Self.FBlock[T * 4]) shl 24) or
             (UInt32(Self.FBlock[T * 4 + 1]) shl 16) or
             (UInt32(Self.FBlock[T * 4 + 2]) shl 8) or
              UInt32(Self.FBlock[T * 4 + 3])) and MASK32;
  for T := 16 to 79 do
    W[T] := Rotl32((W[T-3] xor W[T-8] xor W[T-14] xor W[T-16]), 1);

  A := Self.FH[0]; B := Self.FH[1]; Cc := Self.FH[2];
  D := Self.FH[3]; E := Self.FH[4];

  for T := 0 to 79 do
  begin
    if T < 20 then
    begin
      F := (B and Cc) or ((not B) and D);
      K := $5A827999;
    end
    else if T < 40 then
    begin
      F := B xor Cc xor D;
      K := $6ED9EBA1;
    end
    else if T < 60 then
    begin
      F := (B and Cc) or (B and D) or (Cc and D);
      K := $8F1BBCDC;
    end
    else
    begin
      F := B xor Cc xor D;
      K := $CA62C1D6;
    end;
    F := F and MASK32;
    Temp := (Rotl32(A, 5) + F + E + K + W[T]) and MASK32;
    E := D;
    D := Cc;
    Cc := Rotl32(B, 30);
    B := A;
    A := Temp;
  end;

  Self.FH[0] := (Self.FH[0] + A) and MASK32;
  Self.FH[1] := (Self.FH[1] + B) and MASK32;
  Self.FH[2] := (Self.FH[2] + Cc) and MASK32;
  Self.FH[3] := (Self.FH[3] + D) and MASK32;
  Self.FH[4] := (Self.FH[4] + E) and MASK32;
end;

function TSha1Digest.StateBytes: string;
var
  I: Int;
begin
  SetLength(Result, 20);
  for I := 0 to 4 do
    PutBE32(Result, I * 4, Self.FH[I]);
end;

procedure TSha1Digest.Assign(ASource: THashDigest);
begin
  if not (ASource is TSha1Digest) then
    raise ECryptoError.Create('TSha1Digest.Assign: the source is not a SHA-1 digest');
  inherited Assign(ASource);
  Self.FH := TSha1Digest(ASource).FH;
end;

{ ------------------------------------------------------------------ }
{ TSha256Digest                                                       }
{ ------------------------------------------------------------------ }

const
  SHA256_K: array[0..63] of UInt32 = (
    $428a2f98, $71374491, $b5c0fbcf, $e9b5dba5,
    $3956c25b, $59f111f1, $923f82a4, $ab1c5ed5,
    $d807aa98, $12835b01, $243185be, $550c7dc3,
    $72be5d74, $80deb1fe, $9bdc06a7, $c19bf174,
    $e49b69c1, $efbe4786, $0fc19dc6, $240ca1cc,
    $2de92c6f, $4a7484aa, $5cb0a9dc, $76f988da,
    $983e5152, $a831c66d, $b00327c8, $bf597fc7,
    $c6e00bf3, $d5a79147, $06ca6351, $14292967,
    $27b70a85, $2e1b2138, $4d2c6dfc, $53380d13,
    $650a7354, $766a0abb, $81c2c92e, $92722c85,
    $a2bfe8a1, $a81a664b, $c24b8b70, $c76c51a3,
    $d192e819, $d6990624, $f40e3585, $106aa070,
    $19a4c116, $1e376c08, $2748774c, $34b0bcb5,
    $391c0cb3, $4ed8aa4a, $5b9cca4f, $682e6ff3,
    $748f82ee, $78a5636f, $84c87814, $8cc70208,
    $90befffa, $a4506ceb, $bef9a3f7, $c67178f2
  );

procedure TSha256Digest.InitState;
begin
  Self.FBlockSize := 64;
  Self.FLengthBytes := 8;
  Self.FH[0] := $6a09e667;
  Self.FH[1] := $bb67ae85;
  Self.FH[2] := $3c6ef372;
  Self.FH[3] := $a54ff53a;
  Self.FH[4] := $510e527f;
  Self.FH[5] := $9b05688c;
  Self.FH[6] := $1f83d9ab;
  Self.FH[7] := $5be0cd19;
end;

function TSha256Digest.DigestSize: Int;
begin
  Result := 32;
end;

procedure TSha256Digest.Compress;
var
  W: array[0..63] of UInt32;
  A, B, Cc, D, E, F, G, Hh: UInt32;
  S0, S1, Ch, Maj, Temp1, Temp2: UInt32;
  T: Int;
begin
  for T := 0 to 15 do
    W[T] := ((UInt32(Self.FBlock[T * 4]) shl 24) or
             (UInt32(Self.FBlock[T * 4 + 1]) shl 16) or
             (UInt32(Self.FBlock[T * 4 + 2]) shl 8) or
              UInt32(Self.FBlock[T * 4 + 3])) and MASK32;
  for T := 16 to 63 do
  begin
    S0 := (Rotr32(W[T-15], 7) xor Rotr32(W[T-15], 18) xor (W[T-15] shr 3)) and MASK32;
    S1 := (Rotr32(W[T-2], 17) xor Rotr32(W[T-2], 19) xor (W[T-2] shr 10)) and MASK32;
    W[T] := (W[T-16] + S0 + W[T-7] + S1) and MASK32;
  end;

  A := Self.FH[0]; B := Self.FH[1]; Cc := Self.FH[2]; D := Self.FH[3];
  E := Self.FH[4]; F := Self.FH[5]; G := Self.FH[6]; Hh := Self.FH[7];

  for T := 0 to 63 do
  begin
    S1 := (Rotr32(E, 6) xor Rotr32(E, 11) xor Rotr32(E, 25)) and MASK32;
    Ch := ((E and F) xor (((not E) and MASK32) and G)) and MASK32;
    Temp1 := (Hh + S1 + Ch + SHA256_K[T] + W[T]) and MASK32;
    S0 := (Rotr32(A, 2) xor Rotr32(A, 13) xor Rotr32(A, 22)) and MASK32;
    Maj := ((A and B) xor (A and Cc) xor (B and Cc)) and MASK32;
    Temp2 := (S0 + Maj) and MASK32;
    Hh := G;
    G := F;
    F := E;
    E := (D + Temp1) and MASK32;
    D := Cc;
    Cc := B;
    B := A;
    A := (Temp1 + Temp2) and MASK32;
  end;

  Self.FH[0] := (Self.FH[0] + A) and MASK32;
  Self.FH[1] := (Self.FH[1] + B) and MASK32;
  Self.FH[2] := (Self.FH[2] + Cc) and MASK32;
  Self.FH[3] := (Self.FH[3] + D) and MASK32;
  Self.FH[4] := (Self.FH[4] + E) and MASK32;
  Self.FH[5] := (Self.FH[5] + F) and MASK32;
  Self.FH[6] := (Self.FH[6] + G) and MASK32;
  Self.FH[7] := (Self.FH[7] + Hh) and MASK32;
end;

function TSha256Digest.StateBytes: string;
var
  I: Int;
begin
  SetLength(Result, 32);
  for I := 0 to 7 do
    PutBE32(Result, I * 4, Self.FH[I]);
end;

procedure TSha256Digest.Assign(ASource: THashDigest);
begin
  if not (ASource is TSha256Digest) then
    raise ECryptoError.Create('TSha256Digest.Assign: the source is not a SHA-256 digest');
  inherited Assign(ASource);
  Self.FH := TSha256Digest(ASource).FH;
end;

{ ------------------------------------------------------------------ }
{ TSha512Digest                                                       }
{ ------------------------------------------------------------------ }

const
  SHA512_K: array[0..79] of UInt64 = (
    $428a2f98d728ae22, $7137449123ef65cd, $b5c0fbcfec4d3b2f, $e9b5dba58189dbbc,
    $3956c25bf348b538, $59f111f1b605d019, $923f82a4af194f9b, $ab1c5ed5da6d8118,
    $d807aa98a3030242, $12835b0145706fbe, $243185be4ee4b28c, $550c7dc3d5ffb4e2,
    $72be5d74f27b896f, $80deb1fe3b1696b1, $9bdc06a725c71235, $c19bf174cf692694,
    $e49b69c19ef14ad2, $efbe4786384f25e3, $0fc19dc68b8cd5b5, $240ca1cc77ac9c65,
    $2de92c6f592b0275, $4a7484aa6ea6e483, $5cb0a9dcbd41fbd4, $76f988da831153b5,
    $983e5152ee66dfab, $a831c66d2db43210, $b00327c898fb213f, $bf597fc7beef0ee4,
    $c6e00bf33da88fc2, $d5a79147930aa725, $06ca6351e003826f, $142929670a0e6e70,
    $27b70a8546d22ffc, $2e1b21385c26c926, $4d2c6dfc5ac42aed, $53380d139d95b3df,
    $650a73548baf63de, $766a0abb3c77b2a8, $81c2c92e47edaee6, $92722c851482353b,
    $a2bfe8a14cf10364, $a81a664bbc423001, $c24b8b70d0f89791, $c76c51a30654be30,
    $d192e819d6ef5218, $d69906245565a910, $f40e35855771202a, $106aa07032bbd1b8,
    $19a4c116b8d2d0c8, $1e376c085141ab53, $2748774cdf8eeb99, $34b0bcb5e19b48a8,
    $391c0cb3c5c95a63, $4ed8aa4ae3418acb, $5b9cca4f7763e373, $682e6ff3d6b2b8a3,
    $748f82ee5defb2fc, $78a5636f43172f60, $84c87814a1f0ab72, $8cc702081a6439ec,
    $90befffa23631e28, $a4506cebde82bde9, $bef9a3f7b2c67915, $c67178f2e372532b,
    $ca273eceea26619c, $d186b8c721c0c207, $eada7dd6cde0eb1e, $f57d4f7fee6ed178,
    $06f067aa72176fba, $0a637dc5a2c898a6, $113f9804bef90dae, $1b710b35131c471b,
    $28db77f523047d84, $32caab7b40c72493, $3c9ebe0a15c9bebc, $431d67c49c100d4c,
    $4cc5d4becb3e42b6, $597f299cfc657e2a, $5fcb6fab3ad6faec, $6c44198c4a475817
  );

function Rotr64(V: UInt64; ABits: Int): UInt64;
begin
  Result := (V shr ABits) or (V shl (64 - ABits));
end;

procedure TSha512Digest.InitState;
begin
  Self.FBlockSize := 128;
  Self.FLengthBytes := 16;
  Self.FH[0] := $6a09e667f3bcc908;
  Self.FH[1] := $bb67ae8584caa73b;
  Self.FH[2] := $3c6ef372fe94f82b;
  Self.FH[3] := $a54ff53a5f1d36f1;
  Self.FH[4] := $510e527fade682d1;
  Self.FH[5] := $9b05688c2b3e6c1f;
  Self.FH[6] := $1f83d9abfb41bd6b;
  Self.FH[7] := $5be0cd19137e2179;
end;

function TSha512Digest.DigestSize: Int;
begin
  Result := 64;
end;

procedure TSha512Digest.Compress;
var
  W: array[0..79] of UInt64;
  A, B, Cc, D, E, F, G, Hh: UInt64;
  S0, S1, Ch, Maj, Temp1, Temp2: UInt64;
  T, J: Int;
begin
  for T := 0 to 15 do
  begin
    W[T] := 0;
    for J := 0 to 7 do
      W[T] := (W[T] shl 8) or UInt64(Self.FBlock[T * 8 + J]);
  end;
  for T := 16 to 79 do
  begin
    S0 := Rotr64(W[T-15], 1) xor Rotr64(W[T-15], 8) xor (W[T-15] shr 7);
    S1 := Rotr64(W[T-2], 19) xor Rotr64(W[T-2], 61) xor (W[T-2] shr 6);
    W[T] := W[T-16] + S0 + W[T-7] + S1;
  end;

  A := Self.FH[0]; B := Self.FH[1]; Cc := Self.FH[2]; D := Self.FH[3];
  E := Self.FH[4]; F := Self.FH[5]; G := Self.FH[6]; Hh := Self.FH[7];

  for T := 0 to 79 do
  begin
    S1 := Rotr64(E, 14) xor Rotr64(E, 18) xor Rotr64(E, 41);
    Ch := (E and F) xor ((not E) and G);
    Temp1 := Hh + S1 + Ch + SHA512_K[T] + W[T];
    S0 := Rotr64(A, 28) xor Rotr64(A, 34) xor Rotr64(A, 39);
    Maj := (A and B) xor (A and Cc) xor (B and Cc);
    Temp2 := S0 + Maj;
    Hh := G;
    G := F;
    F := E;
    E := D + Temp1;
    D := Cc;
    Cc := B;
    B := A;
    A := Temp1 + Temp2;
  end;

  Self.FH[0] := Self.FH[0] + A;
  Self.FH[1] := Self.FH[1] + B;
  Self.FH[2] := Self.FH[2] + Cc;
  Self.FH[3] := Self.FH[3] + D;
  Self.FH[4] := Self.FH[4] + E;
  Self.FH[5] := Self.FH[5] + F;
  Self.FH[6] := Self.FH[6] + G;
  Self.FH[7] := Self.FH[7] + Hh;
end;

function TSha512Digest.StateBytes: string;
var
  I, J: Int;
begin
  SetLength(Result, 64);
  for I := 0 to 7 do
    for J := 0 to 7 do
      Result[I * 8 + J] := Byte((Self.FH[I] shr ((7 - J) * 8)) and $FF);
end;

procedure TSha512Digest.Assign(ASource: THashDigest);
begin
  { TSha384Digest descends from TSha512Digest, so 'is' alone would let a
    SHA-384 state continue as SHA-512 and the reverse }
  if not (ASource is TSha512Digest)
     or ((ASource is TSha384Digest) <> (Self is TSha384Digest)) then
  begin
    if Self is TSha384Digest then
      raise ECryptoError.Create('TSha384Digest.Assign: the source is not a SHA-384 digest');
    raise ECryptoError.Create('TSha512Digest.Assign: the source is not a SHA-512 digest');
  end;
  inherited Assign(ASource);
  Self.FH := TSha512Digest(ASource).FH;
end;

{ ------------------------------------------------------------------ }
{ TSha384Digest                                                       }
{ ------------------------------------------------------------------ }

procedure TSha384Digest.InitState;
begin
  { FIPS 180-4 5.3.4: the first 64 bits of the fractional parts of the
    square roots of the ninth through sixteenth primes }
  Self.FBlockSize := 128;
  Self.FLengthBytes := 16;
  Self.FH[0] := $cbbb9d5dc1059ed8;
  Self.FH[1] := $629a292a367cd507;
  Self.FH[2] := $9159015a3070dd17;
  Self.FH[3] := $152fecd8f70e5939;
  Self.FH[4] := $67332667ffc00b31;
  Self.FH[5] := $8eb44a8768581511;
  Self.FH[6] := $db0c2e0d64f98fa7;
  Self.FH[7] := $47b5481dbefa4fa4;
end;

function TSha384Digest.DigestSize: Int;
begin
  Result := 48;
end;

function TSha384Digest.StateBytes: string;
var
  I, J: Int;
begin
  { FIPS 180-4 6.5.2: the leftmost 384 bits, H0 to H5 }
  SetLength(Result, 48);
  for I := 0 to 5 do
    for J := 0 to 7 do
      Result[I * 8 + J] := Byte((Self.FH[I] shr ((7 - J) * 8)) and $FF);
end;

{ ------------------------------------------------------------------ }
{ One-shot wrappers                                                   }
{ ------------------------------------------------------------------ }

function DigestOf(D: THashDigest; const AData: string): string;
begin
  D.Update(AData);
  Result := D.Finish();
  D.Free();
end;

function DigestFileHex(D: THashDigest; const APath: string): string;
begin
  try
    D.UpdateFile(APath);
    Result := D.FinishHex();
  finally
    D.Free();
  end;
end;

function Sha1(const AData: string): string;
begin
  Result := DigestOf(TSha1Digest.Create(), AData);
end;

function Sha256(const AData: string): string;
begin
  Result := DigestOf(TSha256Digest.Create(), AData);
end;

function Sha512(const AData: string): string;
begin
  Result := DigestOf(TSha512Digest.Create(), AData);
end;

function Sha512Hex(const AData: string): string;
begin
  Result := DigestToHex(Sha512(AData));
end;

function Sha384(const AData: string): string;
begin
  Result := DigestOf(TSha384Digest.Create(), AData);
end;

function Sha384Hex(const AData: string): string;
begin
  Result := DigestToHex(Sha384(AData));
end;

function Sha384FileHex(const APath: string): string;
begin
  Result := DigestFileHex(TSha384Digest.Create(), APath);
end;

function Sha1FileHex(const APath: string): string;
begin
  Result := DigestFileHex(TSha1Digest.Create(), APath);
end;

function Sha256FileHex(const APath: string): string;
begin
  Result := DigestFileHex(TSha256Digest.Create(), APath);
end;

function Sha512FileHex(const APath: string): string;
begin
  Result := DigestFileHex(TSha512Digest.Create(), APath);
end;

function Sha1Hex(const AData: string): string;
begin
  Result := DigestToHex(Sha1(AData));
end;

function Sha256Hex(const AData: string): string;
begin
  Result := DigestToHex(Sha256(AData));
end;

function Md5(const AData: string): string;
const
  T: array[0..63] of UInt32 = (
    $d76aa478, $e8c7b756, $242070db, $c1bdceee,
    $f57c0faf, $4787c62a, $a8304613, $fd469501,
    $698098d8, $8b44f7af, $ffff5bb1, $895cd7be,
    $6b901122, $fd987193, $a679438e, $49b40821,
    $f61e2562, $c040b340, $265e5a51, $e9b6c7aa,
    $d62f105d, $02441453, $d8a1e681, $e7d3fbc8,
    $21e1cde6, $c33707d6, $f4d50d87, $455a14ed,
    $a9e3e905, $fcefa3f8, $676f02d9, $8d2a4c8a,
    $fffa3942, $8771f681, $6d9d6122, $fde5380c,
    $a4beea44, $4bdecfa9, $f6bb4b60, $bebfbc70,
    $289b7ec6, $eaa127fa, $d4ef3085, $04881d05,
    $d9d4d039, $e6db99e5, $1fa27cf8, $c4ac5665,
    $f4292244, $432aff97, $ab9423a7, $fc93a039,
    $655b59c3, $8f0ccc92, $ffeff47d, $85845dd1,
    $6fa87e4f, $fe2ce6e0, $a3014314, $4e0811a1,
    $f7537e82, $bd3af235, $2ad7d2bb, $eb86d391
  );
  S: array[0..63] of Int32 = (
    7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
    5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
    4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
    6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
  );
var
  H0, H1, H2, H3: UInt32;
  MsgLen, TotalBits: Int64;
  PadLen, I, J, Chunk, ChunkStart, NumChunks, G: Int;
  M: array[0..15] of UInt32;
  A, B, Cc, D, F, Tmp: UInt32;
  PData: string;
  SB, OutSB: TStringBuilder;
begin
  MsgLen := Length(AData);
  TotalBits := MsgLen * 8;

  PadLen := 56 - ((MsgLen + 1) mod 64);
  if PadLen < 0 then
    PadLen := PadLen + 64;

  SB := TStringBuilder.Create();
  SB.Append(AData);
  SB.AppendByte(128);
  for I := 1 to PadLen do
    SB.AppendByte(0);
  { MD5 uses LITTLE-ENDIAN 64-bit bit length. }
  for I := 0 to 7 do
    SB.AppendByte((TotalBits shr (I * 8)) and $FF);
  PData := SB.ToString();
  SB.Free();

  H0 := $67452301;
  H1 := $efcdab89;
  H2 := $98badcfe;
  H3 := $10325476;

  NumChunks := Length(PData) div 64;
  for Chunk := 0 to NumChunks - 1 do
  begin
    ChunkStart := Chunk * 64;
    { Read 16 words in LITTLE-ENDIAN order. }
    for J := 0 to 15 do
      M[J] := (UInt32(Byte(PData[ChunkStart + J * 4 + 3])) shl 24) or
              (UInt32(Byte(PData[ChunkStart + J * 4 + 2])) shl 16) or
              (UInt32(Byte(PData[ChunkStart + J * 4 + 1])) shl 8) or
               UInt32(Byte(PData[ChunkStart + J * 4]));

    A := H0; B := H1; Cc := H2; D := H3;

    for I := 0 to 63 do
    begin
      if I < 16 then
      begin
        F := (B and Cc) or (((not B) and MASK32) and D);
        G := I;
      end
      else if I < 32 then
      begin
        F := (D and B) or (((not D) and MASK32) and Cc);
        G := (5 * I + 1) mod 16;
      end
      else if I < 48 then
      begin
        F := B xor Cc xor D;
        G := (3 * I + 5) mod 16;
      end
      else
      begin
        F := (Cc xor (B or ((not D) and MASK32))) and MASK32;
        G := (7 * I) mod 16;
      end;
      F := F and MASK32;
      Tmp := D;
      D := Cc;
      Cc := B;
      B := (B + Rotl32((A + F + T[I] + M[G]) and MASK32, S[I])) and MASK32;
      A := Tmp;
    end;

    H0 := (H0 + A) and MASK32;
    H1 := (H1 + B) and MASK32;
    H2 := (H2 + Cc) and MASK32;
    H3 := (H3 + D) and MASK32;
  end;

  { Emit 16 raw bytes, LITTLE-ENDIAN per word. }
  OutSB := TStringBuilder.Create();
  OutSB.AppendByte(H0 and $FF); OutSB.AppendByte((H0 shr 8) and $FF);
  OutSB.AppendByte((H0 shr 16) and $FF); OutSB.AppendByte((H0 shr 24) and $FF);
  OutSB.AppendByte(H1 and $FF); OutSB.AppendByte((H1 shr 8) and $FF);
  OutSB.AppendByte((H1 shr 16) and $FF); OutSB.AppendByte((H1 shr 24) and $FF);
  OutSB.AppendByte(H2 and $FF); OutSB.AppendByte((H2 shr 8) and $FF);
  OutSB.AppendByte((H2 shr 16) and $FF); OutSB.AppendByte((H2 shr 24) and $FF);
  OutSB.AppendByte(H3 and $FF); OutSB.AppendByte((H3 shr 8) and $FF);
  OutSB.AppendByte((H3 shr 16) and $FF); OutSB.AppendByte((H3 shr 24) and $FF);
  Result := OutSB.ToString();
  OutSB.Free();
end;

function Md5Hex(const AData: string): string;
begin
  Result := DigestToHex(Md5(AData));
end;

{ ------------------------------------------------------------------ }
{ THmac                                                               }
{ ------------------------------------------------------------------ }

constructor THmac.Create(AHash: THashDigestClass; const AKey: string);
var
  Pad: array[0..127] of Byte;
  KeyHash: THashDigest;
  KeyBlock: string;
  Block, I: Int;
begin
  inherited Create();
  Self.FInnerStart := AHash.Create();
  Self.FOuterStart := AHash.Create();
  Self.FInner := AHash.Create();
  Self.FOuter := AHash.Create();
  Block := Self.FInnerStart.BlockSize();
  { RFC 2104 section 2: a key longer than the block is replaced by its
    hash; the key is then padded with zeros to the block.  Only the key's
    length, which is not secret, decides anything here. }
  if Length(AKey) > Block then
  begin
    KeyHash := AHash.Create();
    KeyHash.Update(AKey);
    KeyBlock := KeyHash.Finish();
    KeyHash.Wipe();
  end
  else
    KeyBlock := AKey;
  FillByte(Pad, SizeOf(Pad), 0);
  for I := 0 to Length(KeyBlock) - 1 do
    Pad[I] := Byte(KeyBlock[I]);
  if Length(AKey) > Block then
  begin
    { the hashed key is this routine's own copy: zero it }
    for I := 0 to Length(KeyBlock) - 1 do
      KeyBlock[I] := 0;
  end;
  for I := 0 to Block - 1 do
    Pad[I] := Pad[I] xor $36;
  Self.FInnerStart.UpdateBuf(@Pad[0], Block);
  { (K xor ipad) xor ($36 xor $5C) = K xor opad }
  for I := 0 to Block - 1 do
    Pad[I] := Pad[I] xor ($36 xor $5C);
  Self.FOuterStart.UpdateBuf(@Pad[0], Block);
  FillByte(Pad, SizeOf(Pad), 0);
  Self.FInner.Assign(Self.FInnerStart);
end;

destructor THmac.Destroy;
begin
  Self.FInnerStart.Wipe();
  Self.FOuterStart.Wipe();
  Self.FInner.Wipe();
  Self.FOuter.Wipe();
  inherited Destroy();
end;

procedure THmac.Update(const AData: string);
begin
  Self.FInner.Update(AData);
end;

procedure THmac.UpdateBuf(ABuf: Pointer; ACount: Int);
begin
  Self.FInner.UpdateBuf(ABuf, ACount);
end;

function THmac.Finish: string;
var
  InnerHash: string;
  I: Int;
begin
  { RFC 2104: H(K xor opad, H(K xor ipad, text)) }
  InnerHash := Self.FInner.Finish();
  Self.FOuter.Assign(Self.FOuterStart);
  Self.FOuter.Update(InnerHash);
  Result := Self.FOuter.Finish();
  for I := 0 to Length(InnerHash) - 1 do
    InnerHash[I] := 0;
  Self.FInner.Assign(Self.FInnerStart);
end;

function THmac.FinishHex: string;
begin
  Result := DigestToHex(Self.Finish());
end;

procedure THmac.Reset;
begin
  Self.FInner.Assign(Self.FInnerStart);
end;

function THmac.MacSize: Int;
begin
  Result := Self.FInner.DigestSize();
end;

function Hmac(AHash: THashDigestClass; const AKey, AData: string): string;
var
  M: THmac;
begin
  M := THmac.Create(AHash, AKey);
  M.Update(AData);
  Result := M.Finish();
  M.Free();
end;

function HmacHex(AHash: THashDigestClass; const AKey, AData: string): string;
begin
  Result := DigestToHex(Hmac(AHash, AKey, AData));
end;

function HmacSha256(const AKey, AData: string): string;
begin
  Result := Hmac(TSha256Digest, AKey, AData);
end;

function HmacSha512(const AKey, AData: string): string;
begin
  Result := Hmac(TSha512Digest, AKey, AData);
end;

function HmacSha512Hex(const AKey, AData: string): string;
begin
  Result := DigestToHex(HmacSha512(AKey, AData));
end;

function HmacSha384(const AKey, AData: string): string;
begin
  Result := Hmac(TSha384Digest, AKey, AData);
end;

function HmacSha384Hex(const AKey, AData: string): string;
begin
  Result := DigestToHex(HmacSha384(AKey, AData));
end;

function HmacSha256Hex(const AKey, AData: string): string;
begin
  Result := DigestToHex(HmacSha256(AKey, AData));
end;

function ConstantTimeEqual(const A, B: string): Boolean;
var
  Diff, I, MinLen: Int;
begin
  Diff := Length(A) xor Length(B);
  MinLen := Length(A);
  if Length(B) < MinLen then
    MinLen := Length(B);
  for I := 0 to MinLen - 1 do
    Diff := Diff or (Byte(A[I]) xor Byte(B[I]));
  Result := Diff = 0;
end;

function RandomBytes(ACount: Int): string;
const
  BCRYPT_USE_SYSTEM_PREFERRED_RNG = $00000002;
var
  Buf: string;
  Status: Int32;
begin
  if ACount < 0 then
    raise Exception.Create('RandomBytes: negative count');
  if ACount = 0 then Exit('');
  if not GBCryptLoaded then
  begin
    GBCryptMod := sc_LoadLibraryA(PChar('bcrypt.dll'));
    if GBCryptMod <> nil then
      GBCryptGenRandom := TBCryptGenRandomFn(sc_GetProcAddress(GBCryptMod, PChar('BCryptGenRandom')));
    GBCryptLoaded := True;
  end;
  if not Assigned(GBCryptGenRandom) then
    raise Exception.Create('RandomBytes: bcrypt.dll / BCryptGenRandom unavailable');
  SetLength(Buf, ACount);
  Status := GBCryptGenRandom(nil, Pointer(Buf), UInt32(ACount), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if Status < 0 then
    raise Exception.Create('RandomBytes: BCryptGenRandom failed (' + IntToStr(Status) + ')');
  Result := Buf;
end;

function RandomHex(AByteCount: Int): string;
begin
  Result := DigestToHex(RandomBytes(AByteCount));
end;

function HmacSha512(const AKey, AData: string): string;
const
  BLOCK_SIZE = 128;
var
  KeyBlock, InnerHash: string;
  IPad, OPad: TStringBuilder;
  I: Int;
begin
  if Length(AKey) > BLOCK_SIZE then
    KeyBlock := Sha512(AKey)
  else
    KeyBlock := AKey;

  IPad := TStringBuilder.Create();
  OPad := TStringBuilder.Create();
  try
    for I := 0 to BLOCK_SIZE - 1 do
    begin
      if I < Length(KeyBlock) then
      begin
        IPad.AppendByte(Byte(KeyBlock[I]) xor $36);
        OPad.AppendByte(Byte(KeyBlock[I]) xor $5C);
      end
      else
      begin
        IPad.AppendByte($36);
        OPad.AppendByte($5C);
      end;
    end;
    IPad.Append(AData);
    InnerHash := Sha512(IPad.ToString());
    OPad.Append(InnerHash);
    Result := Sha512(OPad.ToString());
  finally
    IPad.Free();
    OPad.Free();
  end;
end;

function HmacSha512Hex(const AKey, AData: string): string;
begin
  Result := DigestToHex(HmacSha512(AKey, AData));
end;

function Pbkdf2HmacSha256(const APassword, ASalt: string; AIterations, AKeyLen: Int): string;
var
  Blocks, Blk, It, K: Int;
  SaltBlk, U: string;
  TAcc: array[0..31] of Byte;
  OutSB, BlkSB: TStringBuilder;
begin
  if AIterations <= 0 then
    raise Exception.Create('Pbkdf2HmacSha256: iterations must be > 0');
  if AKeyLen < 0 then
    raise Exception.Create('Pbkdf2HmacSha256: key length must be >= 0');
  if AKeyLen = 0 then Exit('');
  Blocks := (AKeyLen + 31) div 32;
  OutSB := TStringBuilder.Create();
  BlkSB := TStringBuilder.Create();
  try
    for Blk := 1 to Blocks do
    begin
      BlkSB.Clear();
      BlkSB.Append(ASalt);
      BlkSB.AppendByte(Byte((Blk shr 24) and $FF));
      BlkSB.AppendByte(Byte((Blk shr 16) and $FF));
      BlkSB.AppendByte(Byte((Blk shr 8) and $FF));
      BlkSB.AppendByte(Byte(Blk and $FF));
      SaltBlk := BlkSB.ToString();
      U := HmacSha256(APassword, SaltBlk);
      for K := 0 to 31 do
        TAcc[K] := Byte(U[K]);
      for It := 2 to AIterations do
      begin
        U := HmacSha256(APassword, U);
        for K := 0 to 31 do
          TAcc[K] := TAcc[K] xor Byte(U[K]);
      end;
      for K := 0 to 31 do
        if OutSB.Length < AKeyLen then
          OutSB.AppendByte(TAcc[K]);
    end;
    Result := OutSB.ToString();
  finally
    BlkSB.Free();
    OutSB.Free();
  end;
end;

function HkdfExtractSha256(const ASalt, AIkm: string): string;
type
  PBytePtr = ^Byte;
var
  Salt: string;
begin
  if Length(ASalt) = 0 then
  begin
    SetLength(Salt, 32);
    FillByte(PBytePtr(Pointer(Salt))^, 32, 0);
  end
  else
    Salt := ASalt;
  Result := HmacSha256(Salt, AIkm);
end;

function HkdfExpandSha256(const APrk, AInfo: string; ALen: Int): string;
var
  TPrev, InMsg: string;
  Counter, NBlocks, K: Int;
  OutSB, MsgSB: TStringBuilder;
begin
  if (ALen < 0) or (ALen > 255 * 32) then
    raise Exception.Create('HkdfExpandSha256: invalid output length');
  if ALen = 0 then Exit('');
  NBlocks := (ALen + 31) div 32;
  TPrev := '';
  OutSB := TStringBuilder.Create();
  MsgSB := TStringBuilder.Create();
  try
    for Counter := 1 to NBlocks do
    begin
      MsgSB.Clear();
      MsgSB.Append(TPrev);
      MsgSB.Append(AInfo);
      MsgSB.AppendByte(Byte(Counter and $FF));
      InMsg := MsgSB.ToString();
      TPrev := HmacSha256(APrk, InMsg);
      for K := 0 to 31 do
        if OutSB.Length < ALen then
          OutSB.AppendByte(Byte(TPrev[K]));
    end;
    Result := OutSB.ToString();
  finally
    MsgSB.Free();
    OutSB.Free();
  end;
end;

function HkdfSha256(const ASalt, AIkm, AInfo: string; ALen: Int): string;
begin
  Result := HkdfExpandSha256(HkdfExtractSha256(ASalt, AIkm), AInfo, ALen);
end;

function LoadLeU32(P: PChar): UInt32;
begin
  Result := UInt32(P[0] and $FF) or
            (UInt32(P[1] and $FF) shl 8) or
            (UInt32(P[2] and $FF) shl 16) or
            (UInt32(P[3] and $FF) shl 24);
end;

procedure StoreLeU32(P: PChar; V: UInt32);
begin
  P[0] := V and $FF;
  P[1] := (V shr 8) and $FF;
  P[2] := (V shr 16) and $FF;
  P[3] := (V shr 24) and $FF;
end;

procedure ChaCha20Block(const AKey32, ANonce12: string; ACounter: UInt32; var AOut64: array of Byte);
var
  State, Work: array[0..15] of UInt32;
  KP, NP, OP: PChar;
  I, R: Int;

  procedure QR(A, B, C, D: Int);
  begin
    Work[A] := (Work[A] + Work[B]) and MASK32; Work[D] := Rotl32(Work[D] xor Work[A], 16);
    Work[C] := (Work[C] + Work[D]) and MASK32; Work[B] := Rotl32(Work[B] xor Work[C], 12);
    Work[A] := (Work[A] + Work[B]) and MASK32; Work[D] := Rotl32(Work[D] xor Work[A], 8);
    Work[C] := (Work[C] + Work[D]) and MASK32; Work[B] := Rotl32(Work[B] xor Work[C], 7);
  end;
begin
  KP := PChar(Pointer(AKey32));
  NP := PChar(Pointer(ANonce12));
  State[0] := $61707865; State[1] := $3320646E;
  State[2] := $79622D32; State[3] := $6B206574;
  for I := 0 to 7 do
    State[4 + I] := LoadLeU32(KP + I * 4);
  State[12] := ACounter and MASK32;
  State[13] := LoadLeU32(NP);
  State[14] := LoadLeU32(NP + 4);
  State[15] := LoadLeU32(NP + 8);
  for I := 0 to 15 do Work[I] := State[I];
  for R := 1 to 10 do
  begin
    QR(0, 4, 8, 12);  QR(1, 5, 9, 13);  QR(2, 6, 10, 14); QR(3, 7, 11, 15);
    QR(0, 5, 10, 15); QR(1, 6, 11, 12); QR(2, 7, 8, 13);  QR(3, 4, 9, 14);
  end;
  OP := PChar(@AOut64[0]);
  for I := 0 to 15 do
    StoreLeU32(OP + I * 4, (Work[I] + State[I]) and MASK32);
end;

function ChaCha20Xor(const AKey32, ANonce12: string; ACounter: UInt32; const AData: string): string;
var
  KeyStream: array[0..63] of Byte;
  OutBuf: string;
  SrcP, DstP: PChar;
  Off, N, Chunk, I: Int;
  Ctr: UInt32;
begin
  if Length(AKey32) <> 32 then
    raise Exception.Create('ChaCha20Xor: key must be 32 bytes');
  if Length(ANonce12) <> 12 then
    raise Exception.Create('ChaCha20Xor: nonce must be 12 bytes');
  N := Length(AData);
  if N = 0 then Exit('');
  SetLength(OutBuf, N);
  SrcP := PChar(Pointer(AData));
  DstP := PChar(Pointer(OutBuf));
  Off := 0;
  Ctr := ACounter;
  while Off < N do
  begin
    ChaCha20Block(AKey32, ANonce12, Ctr, KeyStream);
    Chunk := N - Off;
    if Chunk > 64 then Chunk := 64;
    for I := 0 to Chunk - 1 do
      DstP[Off + I] := (SrcP[Off + I] and $FF) xor KeyStream[I];
    Off := Off + Chunk;
    Inc(Ctr);
  end;
  Result := OutBuf;
end;

function Poly1305Tag(const AKey32, AData: string): string;
var
  RBytes: array[0..15] of Byte;
  BlkBuf: array[0..16] of Byte;
  KP, DP, BlkP: PChar;
  T0, T1, T2, T3: UInt64;
  R0, R1, R2, R3, R4, S1, S2, S3, S4: UInt64;
  H0, H1, H2, H3, H4: UInt64;
  D0, D1, D2, D3, D4, C: UInt64;
  U0, U1, U2, U3, U4: UInt64;
  G0, G1, G2, G3, G4, Mask, NMask: UInt64;
  F0, F1, F2, F3: UInt64;
  Off, N, BlkLen, I: Int;
  OutStr: string;
  OutP: PChar;
begin
  if Length(AKey32) <> 32 then
    raise Exception.Create('Poly1305Tag: key must be 32 bytes');
  KP := PChar(Pointer(AKey32));
  for I := 0 to 15 do RBytes[I] := KP[I] and $FF;
  RBytes[3] := RBytes[3] and 15;
  RBytes[7] := RBytes[7] and 15;
  RBytes[11] := RBytes[11] and 15;
  RBytes[15] := RBytes[15] and 15;
  RBytes[4] := RBytes[4] and 252;
  RBytes[8] := RBytes[8] and 252;
  RBytes[12] := RBytes[12] and 252;

  BlkP := PChar(@RBytes[0]);
  T0 := UInt64(LoadLeU32(BlkP));
  T1 := UInt64(LoadLeU32(BlkP + 4));
  T2 := UInt64(LoadLeU32(BlkP + 8));
  T3 := UInt64(LoadLeU32(BlkP + 12));

  R0 := T0 and $03FFFFFF;
  R1 := ((T0 shr 26) or (T1 shl 6)) and $03FFFFFF;
  R2 := ((T1 shr 20) or (T2 shl 12)) and $03FFFFFF;
  R3 := ((T2 shr 14) or (T3 shl 18)) and $03FFFFFF;
  R4 := (T3 shr 8) and $00FFFFFF;

  S1 := R1 * 5; S2 := R2 * 5; S3 := R3 * 5; S4 := R4 * 5;
  H0 := 0; H1 := 0; H2 := 0; H3 := 0; H4 := 0;

  N := Length(AData);
  DP := PChar(Pointer(AData));
  Off := 0;
  BlkP := PChar(@BlkBuf[0]);
  while Off < N do
  begin
    BlkLen := N - Off;
    if BlkLen > 16 then BlkLen := 16;
    for I := 0 to 16 do BlkBuf[I] := 0;
    for I := 0 to BlkLen - 1 do BlkBuf[I] := DP[Off + I] and $FF;
    BlkBuf[BlkLen] := 1;

    U0 := UInt64(LoadLeU32(BlkP));
    U1 := UInt64(LoadLeU32(BlkP + 4));
    U2 := UInt64(LoadLeU32(BlkP + 8));
    U3 := UInt64(LoadLeU32(BlkP + 12));
    U4 := UInt64(BlkBuf[16]);

    H0 := H0 + (U0 and $03FFFFFF);
    H1 := H1 + (((U0 shr 26) or (U1 shl 6)) and $03FFFFFF);
    H2 := H2 + (((U1 shr 20) or (U2 shl 12)) and $03FFFFFF);
    H3 := H3 + (((U2 shr 14) or (U3 shl 18)) and $03FFFFFF);
    H4 := H4 + ((U3 shr 8) or (U4 shl 24));

    D0 := H0 * R0 + H1 * S4 + H2 * S3 + H3 * S2 + H4 * S1;
    D1 := H0 * R1 + H1 * R0 + H2 * S4 + H3 * S3 + H4 * S2;
    D2 := H0 * R2 + H1 * R1 + H2 * R0 + H3 * S4 + H4 * S3;
    D3 := H0 * R3 + H1 * R2 + H2 * R1 + H3 * R0 + H4 * S4;
    D4 := H0 * R4 + H1 * R3 + H2 * R2 + H3 * R1 + H4 * R0;

    C := D0 shr 26; H0 := D0 and $03FFFFFF; D1 := D1 + C;
    C := D1 shr 26; H1 := D1 and $03FFFFFF; D2 := D2 + C;
    C := D2 shr 26; H2 := D2 and $03FFFFFF; D3 := D3 + C;
    C := D3 shr 26; H3 := D3 and $03FFFFFF; D4 := D4 + C;
    C := D4 shr 26; H4 := D4 and $03FFFFFF; H0 := H0 + C * 5;
    C := H0 shr 26; H0 := H0 and $03FFFFFF; H1 := H1 + C;

    Off := Off + BlkLen;
  end;

  C := H1 shr 26; H1 := H1 and $03FFFFFF; H2 := H2 + C;
  C := H2 shr 26; H2 := H2 and $03FFFFFF; H3 := H3 + C;
  C := H3 shr 26; H3 := H3 and $03FFFFFF; H4 := H4 + C;
  C := H4 shr 26; H4 := H4 and $03FFFFFF; H0 := H0 + C * 5;
  C := H0 shr 26; H0 := H0 and $03FFFFFF; H1 := H1 + C;

  G0 := H0 + 5; C := G0 shr 26; G0 := G0 and $03FFFFFF;
  G1 := H1 + C; C := G1 shr 26; G1 := G1 and $03FFFFFF;
  G2 := H2 + C; C := G2 shr 26; G2 := G2 and $03FFFFFF;
  G3 := H3 + C; C := G3 shr 26; G3 := G3 and $03FFFFFF;
  G4 := (H4 + C) - (UInt64(1) shl 26);

  Mask := (G4 shr 63) - UInt64(1);
  NMask := not Mask;
  H0 := (H0 and NMask) or (G0 and Mask);
  H1 := (H1 and NMask) or (G1 and Mask);
  H2 := (H2 and NMask) or (G2 and Mask);
  H3 := (H3 and NMask) or (G3 and Mask);
  H4 := (H4 and NMask) or (G4 and Mask);

  T0 := (H0 or (H1 shl 26)) and $FFFFFFFF;
  T1 := ((H1 shr 6) or (H2 shl 20)) and $FFFFFFFF;
  T2 := ((H2 shr 12) or (H3 shl 14)) and $FFFFFFFF;
  T3 := ((H3 shr 18) or (H4 shl 8)) and $FFFFFFFF;

  F0 := T0 + UInt64(LoadLeU32(KP + 16));
  F1 := T1 + UInt64(LoadLeU32(KP + 20)) + (F0 shr 32);
  F2 := T2 + UInt64(LoadLeU32(KP + 24)) + (F1 shr 32);
  F3 := T3 + UInt64(LoadLeU32(KP + 28)) + (F2 shr 32);

  SetLength(OutStr, 16);
  OutP := PChar(Pointer(OutStr));
  StoreLeU32(OutP,      UInt32(F0 and $FFFFFFFF));
  StoreLeU32(OutP + 4,  UInt32(F1 and $FFFFFFFF));
  StoreLeU32(OutP + 8,  UInt32(F2 and $FFFFFFFF));
  StoreLeU32(OutP + 12, UInt32(F3 and $FFFFFFFF));
  Result := OutStr;
end;

function BuildAeadMacInput(const AAad, ACipher: string): string;
var
  MacSB: TStringBuilder;
  PadLen: Int;
  ALen, CLen: UInt64;
  I: Int;
begin
  MacSB := TStringBuilder.Create();
  try
    MacSB.Append(AAad);
    PadLen := (16 - (Length(AAad) mod 16)) mod 16;
    for I := 1 to PadLen do MacSB.AppendByte(0);
    MacSB.Append(ACipher);
    PadLen := (16 - (Length(ACipher) mod 16)) mod 16;
    for I := 1 to PadLen do MacSB.AppendByte(0);
    ALen := UInt64(Length(AAad));
    CLen := UInt64(Length(ACipher));
    for I := 0 to 7 do MacSB.AppendByte(Byte((ALen shr (I * 8)) and $FF));
    for I := 0 to 7 do MacSB.AppendByte(Byte((CLen shr (I * 8)) and $FF));
    Result := MacSB.ToString();
  finally
    MacSB.Free();
  end;
end;

function Poly1305Otk(const AKey32, ANonce12: string): string;
var
  Blk: array[0..63] of Byte;
  Res: string;
  P: PChar;
  I: Int;
begin
  ChaCha20Block(AKey32, ANonce12, 0, Blk);
  SetLength(Res, 32);
  P := PChar(Pointer(Res));
  for I := 0 to 31 do P[I] := Blk[I];
  Result := Res;
end;

procedure ChaCha20Poly1305Encrypt(const AKey32, ANonce12, AAad, APlain: string;
  out ACipher, ATag16: string);
var
  Otk, MacIn: string;
begin
  Otk := Poly1305Otk(AKey32, ANonce12);
  ACipher := ChaCha20Xor(AKey32, ANonce12, 1, APlain);
  MacIn := BuildAeadMacInput(AAad, ACipher);
  ATag16 := Poly1305Tag(Otk, MacIn);
end;

function ChaCha20Poly1305Decrypt(const AKey32, ANonce12, AAad, ACipher, ATag16: string;
  out APlain: string): Boolean;
var
  Otk, MacIn, ExpectedTag: string;
begin
  APlain := '';
  if Length(ATag16) <> 16 then Exit(False);
  Otk := Poly1305Otk(AKey32, ANonce12);
  MacIn := BuildAeadMacInput(AAad, ACipher);
  ExpectedTag := Poly1305Tag(Otk, MacIn);
  if not ConstantTimeEqual(ExpectedTag, ATag16) then Exit(False);
  APlain := ChaCha20Xor(AKey32, ANonce12, 1, ACipher);
  Result := True;
end;

end.
