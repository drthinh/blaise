{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
  Modified 2026: Added .rsrc manifest, icon, and Win32 .res merging builders.
}

unit blaise.pewriter;

{ PE32+ image writer for the windows-x86_64 target
  (windows-x86_64-backend-design.adoc, "PE32+ linker").

  TPeImageWriter serialises the DOS header and stub, the COFF and PE32+
  optional headers, the section table and the section bodies.  The caller
  (the PE linker) chooses every section's RVA, so it can resolve
  relocations before the image is written; the writer checks the layout and
  places the raw data.

  The table builders produce the bytes of the tables the loader reads -- the
  import directory with its lookup and address tables, base relocations and
  the TLS directory -- so the linker and the tests share one encoding.

  Output is deterministic: TimeDateStamp and CheckSum are 0, and every table
  is emitted in sorted order. }

interface

uses
  SysUtils, Classes, Generics.Collections, blaise.container.writer;

const
  PeMachineAmd64 = $8664;

  { COFF file-header characteristics }
  PeFileExecutableImage = $0002;
  PeFileLargeAddressAware = $0020;
  PeFileDll = $2000;

  PeMagicPe32Plus = $20B;

  PeSubsystemGui = 2;
  PeSubsystemConsole = 3;

  { optional-header DllCharacteristics }
  PeDllHighEntropyVa = $0020;
  PeDllDynamicBase = $0040;
  PeDllNxCompat = $0100;
  PeDllTerminalServerAware = $8000;

  { section characteristics }
  PeScnCode = $00000020;
  PeScnInitialisedData = $00000040;
  PeScnUninitialisedData = $00000080;
  PeScnMemDiscardable = $02000000;
  PeScnMemExecute = $20000000;
  PeScnMemRead = $40000000;
  PeScnMemWrite = $80000000;

  { data-directory indices }
  PeDirExport = 0;
  PeDirImport = 1;
  PeDirResource = 2;
  PeDirException = 3;
  PeDirBaseReloc = 5;
  PeDirDebug = 6;
  PeDirTls = 9;
  PeDirIat = 12;
  PeDirectoryCount = 16;

  PeDebugTypeCodeView = 2;

  { base-relocation entry types }
  PeRelBasedAbsolute = 0;
  PeRelBasedDir64 = 10;

  PeDefaultImageBase = $140000000;
  PeDefaultDllImageBase = $180000000;
  PeSectionAlignment = $1000;
  PeFileAlignment = $200;
  { e_lfanew: the PE signature follows the DOS header and stub }
  PeHeaderOffset = $80;

  PeTlsDirectorySize = 40;

type
  EPeWriter = class(Exception);

  { One image section as the linker lays it out. }
  TPeOutSection = class
  public
    Name: string;
    VirtualAddress: Int;
    VirtualSize: Int;
    Data: string;
    Characteristics: Int64;
  end;

  TPdbPublicSym = record
    Name: string;
    Offset: Int64;
  end;

  TPeImageWriter = class
  private
    FSections: TList<TPeOutSection>;
    FDirRva: array[0..15] of Int;
    FDirSize: array[0..15] of Int;
    FDebugSecName: string;
    FDebugDirOff: Int;
    FDebugRsdsOff: Int;
    procedure CheckLayout;
  public
    ImageBase: Int64;
    IsDll: Boolean;
    Subsystem: Int;
    EntryRva: Int;
    StackReserve: Int64;
    StackCommit: Int64;
    HeapReserve: Int64;
    HeapCommit: Int64;
    constructor Create;
    destructor Destroy; override;
    { Add a section at ARva spanning AVirtualSize bytes in memory, of which
      AData are initialised; the rest of the span reads as zero.  Sections
      are added in ascending RVA order. }
    procedure AddSection(const AName: string; ARva, AVirtualSize: Int;
      const AData: string; ACharacteristics: Int64);
    procedure SetDirectory(AIndex, ARva, ASize: Int);
    procedure SetCodeViewDebugInSection(const ASecName: string;
      ADirOff, ARsdsOff: Int);
    { Serialise the image. }
    function Finish: string;
  end;

  { The import directory: one descriptor per DLL, a lookup table and an
    address table per DLL (the address tables contiguous, so one IAT
    directory covers them), hint/name entries and the DLL names.  Imports
    are by name with hint 0. }
  TPeImportTableBuilder = class
  private
    FDlls: TList<string>;
    FSyms: TList<TList<string>>;
    FSlotRva: TDictionary<string, Int>;
    FBuilt: Boolean;
    function DllIndex(const ADll: string): Int;
  public
    DirectoryRva: Int;
    DirectorySize: Int;
    IatRva: Int;
    IatSize: Int;
    constructor Create;
    destructor Destroy; override;
    { Import ASymbol from ADll.  A repeated pair is ignored; DLL names
      compare case-insensitively, as Windows compares them. }
    procedure Add(const ADll, ASymbol: string);
    function IsEmpty: Boolean;
    { Lay the tables out starting at ABaseRva and return their bytes ('' when
      nothing is imported).  Sets the directory fields. }
    function Build(ABaseRva: Int): string;
    { The RVA of the address-table slot the loader fills with ASymbol's
      address.  Valid after Build. }
    function IatSlotRva(const ADll, ASymbol: string): Int;
  end;

  { Export directory builder for Windows PE32+ DLLs: emits the 40-byte
    IMAGE_EXPORT_DIRECTORY followed by the Address Table, Name Pointer Table
    (sorted ASCII case-sensitively for GetProcAddress binary search), Ordinal
    Table, DLL name and export names. }
  TPeExportTableBuilder = class
  private
    FNames: TList<string>;
    FRvas: TList<Int>;
  public
    DirectorySize: Int;
    constructor Create;
    destructor Destroy; override;
    procedure Add(const ASymbol: string; ARva: Int);
    function IsEmpty: Boolean;
    function Build(ABaseRva: Int; const ADllName: string): string;
  end;

{ The size of the headers for an image of ASectionCount sections, rounded up
  to the file alignment. }
function PeHeadersSize(ASectionCount: Int): Int;

{ The lowest RVA the first section may take. }
function PeFirstSectionRva(ASectionCount: Int): Int;

function PeAlignUp(AValue, AAlign: Int64): Int64;

{ The .reloc contents for the 64-bit absolute pointers at ARvas: one block per
  4 KiB page, entries sorted, each block padded to a multiple of four bytes.
  Duplicates are dropped.  '' when ARvas is empty. }
function BuildBaseRelocs(ARvas: TList<Int>): string;

{ An IMAGE_TLS_DIRECTORY64.  The addresses are virtual addresses (image base
  included) and each needs a base relocation. }
function BuildTlsDirectory(AStartVa, AEndVa, AIndexVa, ACallbacksVa: Int64;
  AZeroFill: Int): string;

{ Default Win32 GUI application manifest: ComCtl32 v6 + PerMonitorV2 HiDPI. }
function DefaultWindowsGuiManifest(): string;

{ Minimal 3-level .rsrc section containing RT_MANIFEST (24), ID=1, Lang=$0409. }
function BuildManifestResourceSection(ARsrcRva: Int;
  const AManifestXml: string): string;

{ 3-level Win32 .rsrc section containing optional RT_ICON (3) + RT_GROUP_ICON (14)
  parsed from a .ico byte buffer, and/or RT_MANIFEST (24) UTF-8 XML. }
function BuildWindowsResourceSection(ARsrcRva: Int;
  const AManifestXml, AIcoBytes: string): string;

{ Extended 3-level Win32 .rsrc builder merging a standard Win32 .res byte stream
  (VERSIONINFO, RCDATA, BITMAP, STRINGTABLE, ICON, etc.) with optional .ico and manifest. }
function BuildWindowsResourceSectionEx(ARsrcRva: Int;
  const AManifestXml, AIcoBytes, AResBytes: string): string;

function BuildMinimalPdb70(const AGuid16: string;
  const ASymbols: array of TPdbPublicSym): string;

implementation

uses
  uStrCompat;

{ V in hexadecimal, for diagnostics. }
function HexOf(AValue: Int64): string;
const
  Digits = '0123456789ABCDEF';
var
  V: Int64;
begin
  if AValue = 0 then
  begin
    Result := '0';
    Exit;
  end;
  Result := '';
  V := AValue;
  while V <> 0 do
  begin
    Result := Copy(Digits, V and 15, 1) + Result;
    V := V shr 4;
  end;
end;

function PeAlignUp(AValue, AAlign: Int64): Int64;
begin
  Result := ((AValue + AAlign - 1) div AAlign) * AAlign;
end;

function PeHeadersSize(ASectionCount: Int): Int;
begin
  { DOS header and stub, signature, COFF header, PE32+ optional header with
    16 directories, section table }
  Result := PeAlignUp(PeHeaderOffset + 4 + 20 + 240 + 40 * ASectionCount,
    PeFileAlignment);
end;

function PeFirstSectionRva(ASectionCount: Int): Int;
begin
  Result := PeAlignUp(PeHeadersSize(ASectionCount), PeSectionAlignment);
end;

{ ---- TPeImageWriter ---- }

constructor TPeImageWriter.Create;
var
  I: Int;
begin
  inherited Create();
  FSections := TList<TPeOutSection>.Create();
  for I := 0 to PeDirectoryCount - 1 do
  begin
    FDirRva[I] := 0;
    FDirSize[I] := 0;
  end;
  FDebugSecName := '';
  FDebugDirOff := -1;
  FDebugRsdsOff := -1;
  ImageBase := PeDefaultImageBase;
  IsDll := False;
  Subsystem := PeSubsystemConsole;
  EntryRva := 0;
  StackReserve := 8 * 1024 * 1024;
  StackCommit := 64 * 1024;
  HeapReserve := 1024 * 1024;
  HeapCommit := 4096;
end;

destructor TPeImageWriter.Destroy;
var
  I: Int;
begin
  for I := 0 to FSections.Count - 1 do
    FSections[I].Free();
  FSections.Free();
  inherited Destroy();
end;

procedure TPeImageWriter.AddSection(const AName: string; ARva,
  AVirtualSize: Int; const AData: string; ACharacteristics: Int64);
var
  S: TPeOutSection;
begin
  if (Length(AName) = 0) or (Length(AName) > 8) then
    raise EPeWriter.Create('PE section name ''' + AName +
      ''' must be one to eight bytes');
  if Length(AData) > AVirtualSize then
    raise EPeWriter.Create('PE section ' + AName +
      ': initialised data exceeds its virtual size');
  S := TPeOutSection.Create();
  S.Name := AName;
  S.VirtualAddress := ARva;
  S.VirtualSize := AVirtualSize;
  S.Data := AData;
  S.Characteristics := ACharacteristics;
  FSections.Add(S);
end;

procedure TPeImageWriter.SetDirectory(AIndex, ARva, ASize: Int);
begin
  if (AIndex < 0) or (AIndex >= PeDirectoryCount) then
    raise EPeWriter.Create('PE data directory index out of range: ' +
      IntToStr(AIndex));
  FDirRva[AIndex] := ARva;
  FDirSize[AIndex] := ASize;
end;

procedure TPeImageWriter.SetCodeViewDebugInSection(const ASecName: string;
  ADirOff, ARsdsOff: Int);
begin
  FDebugSecName := ASecName;
  FDebugDirOff := ADirOff;
  FDebugRsdsOff := ARsdsOff;
end;

procedure TPeImageWriter.CheckLayout;
var
  I: Int;
  S, Prev: TPeOutSection;
begin
  if FSections.Count = 0 then
    raise EPeWriter.Create('a PE image needs at least one section');
  for I := 0 to FSections.Count - 1 do
  begin
    S := FSections[I];
    if S.VirtualAddress mod PeSectionAlignment <> 0 then
      raise EPeWriter.Create('PE section ' + S.Name + ' at RVA $' +
        HexOf(S.VirtualAddress) + ' is not section-aligned');
    if I = 0 then
    begin
      if S.VirtualAddress < PeFirstSectionRva(FSections.Count) then
        raise EPeWriter.Create('PE section ' + S.Name +
          ' overlaps the headers');
    end
    else
    begin
      Prev := FSections[I - 1];
      if S.VirtualAddress < Prev.VirtualAddress + Prev.VirtualSize then
        raise EPeWriter.Create('PE section ' + S.Name + ' overlaps ' +
          Prev.Name);
    end;
  end;
end;

procedure PushName8(ABuf: TByteBuf; const AName: string);
var
  I: Int;
begin
  for I := 0 to 7 do
    if I < Length(AName) then
      ABuf.PushByte(StrAt(AName, I))
    else
      ABuf.PushByte(0);
end;

procedure PushDosHeaderAndStub(ABuf: TByteBuf);
const
  { push cs; pop ds; mov dx, 0Eh; mov ah, 9; int 21h; mov ax, 4C01h;
    int 21h.  Bytes, not a string literal: a character above #127 in a
    literal is UTF-8 encoded. }
  StubCode: array[0..13] of Byte = ($0E, $1F, $BA, $0E, $00, $B4, $09, $CD,
    $21, $B8, $01, $4C, $CD, $21);
  StubText = 'This program cannot be run in DOS mode.'#13#13#10'$';
var
  I: Int;
begin
  ABuf.PushU16($5A4D);          { e_magic 'MZ' }
  ABuf.PushU16($90);            { e_cblp }
  ABuf.PushU16(3);              { e_cp }
  ABuf.PushU16(0);              { e_crlc }
  ABuf.PushU16(4);              { e_cparhdr }
  ABuf.PushU16(0);              { e_minalloc }
  ABuf.PushU16($FFFF);          { e_maxalloc }
  ABuf.PushU16(0);              { e_ss }
  ABuf.PushU16($B8);            { e_sp }
  ABuf.PushU16(0);              { e_csum }
  ABuf.PushU16(0);              { e_ip }
  ABuf.PushU16(0);              { e_cs }
  ABuf.PushU16($40);            { e_lfarlc }
  ABuf.PushU16(0);              { e_ovno }
  ABuf.PadTo($3C);              { e_res, e_oemid, e_oeminfo, e_res2 }
  ABuf.PushU32(PeHeaderOffset); { e_lfanew }
  for I := 0 to High(StubCode) do
    ABuf.PushByte(StubCode[I]);
  ABuf.AppendBytes(StubText);
  ABuf.PadTo(PeHeaderOffset);
end;

function TPeImageWriter.Finish: string;
var
  Buf: TByteBuf;
  I, N, HdrSize, RawPtr, RawSize, BaseOfCode, DebugPtr: Int;
  SizeOfCode, SizeOfInit, SizeOfUninit, SizeOfImage: Int64;
  RawPtrs: array of Int;
  RawSizes: array of Int;
  S, Last: TPeOutSection;
begin
  CheckLayout();
  N := FSections.Count;
  HdrSize := PeHeadersSize(N);
  SetLength(RawPtrs, N);
  SetLength(RawSizes, N);
  RawPtr := HdrSize;
  SizeOfCode := 0;
  SizeOfInit := 0;
  SizeOfUninit := 0;
  BaseOfCode := 0;
  for I := 0 to N - 1 do
  begin
    S := FSections[I];
    RawSize := PeAlignUp(Length(S.Data), PeFileAlignment);
    RawSizes[I] := RawSize;
    if RawSize > 0 then
    begin
      RawPtrs[I] := RawPtr;
      RawPtr := RawPtr + RawSize;
    end
    else
      RawPtrs[I] := 0;
    if (S.Characteristics and PeScnCode) <> 0 then
    begin
      SizeOfCode := SizeOfCode + RawSize;
      if BaseOfCode = 0 then
        BaseOfCode := S.VirtualAddress;
    end;
    if (S.Characteristics and PeScnInitialisedData) <> 0 then
      SizeOfInit := SizeOfInit + RawSize;
    if (S.Characteristics and PeScnUninitialisedData) <> 0 then
      SizeOfUninit := SizeOfUninit + PeAlignUp(S.VirtualSize,
        PeFileAlignment);
    if (FDebugSecName <> '') and (S.Name = FDebugSecName) and
       (FDebugDirOff >= 0) and (FDebugDirOff + 28 <= Length(S.Data)) and
       (RawPtrs[I] > 0) then
      SetDirectory(PeDirDebug, S.VirtualAddress + FDebugDirOff, 28);
  end;
  Last := FSections[N - 1];
  SizeOfImage := PeAlignUp(Last.VirtualAddress + Last.VirtualSize,
    PeSectionAlignment);

  Buf := TByteBuf.Create();
  try
    PushDosHeaderAndStub(Buf);
    Buf.PushU32($00004550);   { 'PE'#0#0 }

    { COFF file header }
    Buf.PushU16(PeMachineAmd64);
    Buf.PushU16(N);
    Buf.PushU32(0);           { TimeDateStamp: deterministic }
    Buf.PushU32(0);           { PointerToSymbolTable }
    Buf.PushU32(0);           { NumberOfSymbols }
    Buf.PushU16(240);         { SizeOfOptionalHeader }
    if IsDll then
      Buf.PushU16(PeFileExecutableImage or PeFileLargeAddressAware or PeFileDll)
    else
      Buf.PushU16(PeFileExecutableImage or PeFileLargeAddressAware);

    { PE32+ optional header }
    Buf.PushU16(PeMagicPe32Plus);
    Buf.PushByte(1);          { MajorLinkerVersion }
    Buf.PushByte(0);          { MinorLinkerVersion }
    Buf.PushU32(SizeOfCode);
    Buf.PushU32(SizeOfInit);
    Buf.PushU32(SizeOfUninit);
    Buf.PushU32(EntryRva);
    Buf.PushU32(BaseOfCode);
    Buf.PushU64(ImageBase);
    Buf.PushU32(PeSectionAlignment);
    Buf.PushU32(PeFileAlignment);
    Buf.PushU16(6);           { MajorOperatingSystemVersion }
    Buf.PushU16(0);
    Buf.PushU16(0);           { MajorImageVersion }
    Buf.PushU16(0);
    Buf.PushU16(6);           { MajorSubsystemVersion }
    Buf.PushU16(0);
    Buf.PushU32(0);           { Win32VersionValue }
    Buf.PushU32(SizeOfImage);
    Buf.PushU32(HdrSize);
    Buf.PushU32(0);           { CheckSum: deterministic }
    Buf.PushU16(Subsystem);
    Buf.PushU16(PeDllHighEntropyVa or PeDllDynamicBase or PeDllNxCompat or
      PeDllTerminalServerAware);
    Buf.PushU64(StackReserve);
    Buf.PushU64(StackCommit);
    Buf.PushU64(HeapReserve);
    Buf.PushU64(HeapCommit);
    Buf.PushU32(0);           { LoaderFlags }
    Buf.PushU32(PeDirectoryCount);
    for I := 0 to PeDirectoryCount - 1 do
    begin
      Buf.PushU32(FDirRva[I]);
      Buf.PushU32(FDirSize[I]);
    end;

    { section table }
    for I := 0 to N - 1 do
    begin
      S := FSections[I];
      PushName8(Buf, S.Name);
      Buf.PushU32(S.VirtualSize);
      Buf.PushU32(S.VirtualAddress);
      Buf.PushU32(RawSizes[I]);
      Buf.PushU32(RawPtrs[I]);
      Buf.PushU32(0);         { PointerToRelocations }
      Buf.PushU32(0);         { PointerToLinenumbers }
      Buf.PushU16(0);
      Buf.PushU16(0);
      Buf.PushU32(S.Characteristics);
    end;
    Buf.PadTo(HdrSize);

    for I := 0 to N - 1 do
      if RawSizes[I] > 0 then
      begin
        Buf.AppendBytes(FSections[I].Data);
        if (FDebugSecName <> '') and (FSections[I].Name = FDebugSecName) and
           (FDebugDirOff >= 0) and (FDebugDirOff + 28 <= Length(FSections[I].Data)) then
        begin
          DebugPtr := RawPtrs[I] + FDebugRsdsOff;
          Buf.Bytes[RawPtrs[I] + FDebugDirOff + 24] := DebugPtr and $FF;
          Buf.Bytes[RawPtrs[I] + FDebugDirOff + 25] := (DebugPtr shr 8) and $FF;
          Buf.Bytes[RawPtrs[I] + FDebugDirOff + 26] := (DebugPtr shr 16) and $FF;
          Buf.Bytes[RawPtrs[I] + FDebugDirOff + 27] := (DebugPtr shr 24) and $FF;
        end;
        Buf.PadTo(RawPtrs[I] + RawSizes[I]);
      end;
    Result := Buf.AsString();
  finally
    Buf.Free();
  end;
end;

{ ---- TPeImportTableBuilder ---- }

constructor TPeImportTableBuilder.Create;
begin
  inherited Create();
  FDlls := TList<string>.Create();
  FSyms := TList<TList<string>>.Create();
  FSlotRva := TDictionary<string, Int>.Create();
  FBuilt := False;
  DirectoryRva := 0;
  DirectorySize := 0;
  IatRva := 0;
  IatSize := 0;
end;

destructor TPeImportTableBuilder.Destroy;
var
  I: Int;
begin
  for I := 0 to FSyms.Count - 1 do
    FSyms[I].Free();
  FSyms.Free();
  FDlls.Free();
  FSlotRva.Free();
  inherited Destroy();
end;

function TPeImportTableBuilder.DllIndex(const ADll: string): Int;
var
  I: Int;
begin
  Result := -1;
  for I := 0 to FDlls.Count - 1 do
    if LowerCase(FDlls[I]) = LowerCase(ADll) then
    begin
      Result := I;
      Exit;
    end;
end;

procedure TPeImportTableBuilder.Add(const ADll, ASymbol: string);
var
  D, I: Int;
  Syms: TList<string>;
begin
  D := DllIndex(ADll);
  if D < 0 then
  begin
    { keep the DLLs sorted, case-insensitively }
    D := 0;
    while (D < FDlls.Count) and (LowerCase(FDlls[D]) < LowerCase(ADll)) do
      Inc(D);
    FDlls.Insert(D, ADll);
    FSyms.Insert(D, TList<string>.Create());
  end;
  Syms := FSyms[D];
  I := 0;
  while (I < Syms.Count) and (Syms[I] < ASymbol) do
    Inc(I);
  if (I < Syms.Count) and (Syms[I] = ASymbol) then
    Exit;
  Syms.Insert(I, ASymbol);
  FBuilt := False;
end;

function TPeImportTableBuilder.IsEmpty: Boolean;
begin
  Result := FDlls.Count = 0;
end;

function SlotKey(const ADll, ASymbol: string): string;
begin
  Result := LowerCase(ADll) + #0 + ASymbol;
end;

function TPeImportTableBuilder.Build(ABaseRva: Int): string;
var
  Buf: TByteBuf;
  D, I, J, Pass, Off, IltOff, IatOff, HintOff, NameOff, Slots: Int;
  IltStart: array of Int;
  IatStart: array of Int;
  NameRva: array of Int;
  HintRva: TList<Int>;
  Syms: TList<string>;
begin
  FSlotRva.Clear();
  if FDlls.Count = 0 then
  begin
    DirectoryRva := 0;
    DirectorySize := 0;
    IatRva := 0;
    IatSize := 0;
    FBuilt := True;
    Result := '';
    Exit;
  end;
  SetLength(IltStart, FDlls.Count);
  SetLength(IatStart, FDlls.Count);
  SetLength(NameRva, FDlls.Count);
  Slots := 0;
  for D := 0 to FDlls.Count - 1 do
    Slots := Slots + FSyms[D].Count + 1;

  { pass 1: offsets }
  DirectorySize := (FDlls.Count + 1) * 20;
  IltOff := PeAlignUp(DirectorySize, 8);
  IatOff := IltOff + Slots * 8;
  HintOff := IatOff + Slots * 8;
  Off := 0;
  for D := 0 to FDlls.Count - 1 do
  begin
    IltStart[D] := IltOff + Off;
    IatStart[D] := IatOff + Off;
    Off := Off + (FSyms[D].Count + 1) * 8;
  end;
  HintRva := TList<Int>.Create();
  Buf := TByteBuf.Create();
  try
    NameOff := HintOff;
    for D := 0 to FDlls.Count - 1 do
    begin
      Syms := FSyms[D];
      for I := 0 to Syms.Count - 1 do
      begin
        HintRva.Add(ABaseRva + NameOff);
        NameOff := NameOff + PeAlignUp(2 + Length(Syms[I]) + 1, 2);
      end;
    end;
    for D := 0 to FDlls.Count - 1 do
    begin
      NameRva[D] := ABaseRva + NameOff;
      NameOff := NameOff + PeAlignUp(Length(FDlls[D]) + 1, 2);
    end;

    { pass 2: bytes }
    for D := 0 to FDlls.Count - 1 do
    begin
      Buf.PushU32(ABaseRva + IltStart[D]);  { OriginalFirstThunk }
      Buf.PushU32(0);                       { TimeDateStamp }
      Buf.PushU32(0);                       { ForwarderChain }
      Buf.PushU32(NameRva[D]);
      Buf.PushU32(ABaseRva + IatStart[D]);  { FirstThunk }
    end;
    Buf.PadTo(DirectorySize);
    Buf.PadTo(IltOff);
    { the lookup tables, then the address tables: identical before binding }
    for Pass := 0 to 1 do
    begin
      I := 0;
      for D := 0 to FDlls.Count - 1 do
      begin
        Syms := FSyms[D];
        for J := 0 to Syms.Count - 1 do
        begin
          Buf.PushU64(HintRva[I]);
          if Pass = 1 then
            FSlotRva.SetItem(SlotKey(FDlls[D], Syms[J]),
              ABaseRva + IatStart[D] + J * 8);
          Inc(I);
        end;
        Buf.PushU64(0);
      end;
    end;
    for D := 0 to FDlls.Count - 1 do
    begin
      Syms := FSyms[D];
      for I := 0 to Syms.Count - 1 do
      begin
        Buf.PushU16(0);                     { hint }
        Buf.AppendBytes(Syms[I]);
        Buf.PushByte(0);
        if Buf.Count mod 2 <> 0 then
          Buf.PushByte(0);
      end;
    end;
    for D := 0 to FDlls.Count - 1 do
    begin
      Buf.AppendBytes(FDlls[D]);
      Buf.PushByte(0);
      if Buf.Count mod 2 <> 0 then
        Buf.PushByte(0);
    end;
    Result := Buf.AsString();
  finally
    Buf.Free();
    HintRva.Free();
  end;
  DirectoryRva := ABaseRva;
  IatRva := ABaseRva + IatOff;
  IatSize := Slots * 8;
  FBuilt := True;
end;

function TPeImportTableBuilder.IatSlotRva(const ADll,
  ASymbol: string): Int;
begin
  if not FBuilt then
    raise EPeWriter.Create('import table not built');
  if not FSlotRva.TryGetValue(SlotKey(ADll, ASymbol), Result) then
    raise EPeWriter.Create('no import of ' + ASymbol + ' from ' + ADll);
end;

{ ---- TPeExportTableBuilder ---- }

constructor TPeExportTableBuilder.Create;
begin
  inherited Create();
  FNames := TList<string>.Create();
  FRvas := TList<Int>.Create();
  DirectorySize := 0;
end;

destructor TPeExportTableBuilder.Destroy;
begin
  FRvas.Free();
  FNames.Free();
  inherited Destroy();
end;

procedure TPeExportTableBuilder.Add(const ASymbol: string; ARva: Int);
var
  I: Int;
begin
  I := 0;
  while (I < FNames.Count) and (FNames[I] < ASymbol) do
    Inc(I);
  if (I < FNames.Count) and (FNames[I] = ASymbol) then
  begin
    FRvas[I] := ARva;
    Exit;
  end;
  FNames.Insert(I, ASymbol);
  FRvas.Insert(I, ARva);
end;

function TPeExportTableBuilder.IsEmpty: Boolean;
begin
  Result := FNames.Count = 0;
end;

function TPeExportTableBuilder.Build(ABaseRva: Int; const ADllName: string): string;
var
  Buf: TByteBuf;
  I, N, EatOff, EnptOff, EotOff, StrOff, DllNameRva: Int;
  NameRvas: array of Int;
begin
  N := FNames.Count;
  if N = 0 then
  begin
    DirectorySize := 0;
    Exit('');
  end;
  EatOff := 40;
  EnptOff := EatOff + N * 4;
  EotOff := EnptOff + N * 4;
  StrOff := EotOff + N * 2;
  DllNameRva := ABaseRva + StrOff;
  StrOff := StrOff + Length(ADllName) + 1;
  SetLength(NameRvas, N);
  for I := 0 to N - 1 do
  begin
    NameRvas[I] := ABaseRva + StrOff;
    StrOff := StrOff + Length(FNames[I]) + 1;
  end;
  DirectorySize := StrOff;

  Buf := TByteBuf.Create();
  try
    Buf.PushU32(0);                       { Characteristics }
    Buf.PushU32(0);                       { TimeDateStamp }
    Buf.PushU16(0);                       { MajorVersion }
    Buf.PushU16(0);                       { MinorVersion }
    Buf.PushU32(DllNameRva);              { Name }
    Buf.PushU32(1);                       { Base }
    Buf.PushU32(N);                       { NumberOfFunctions }
    Buf.PushU32(N);                       { NumberOfNames }
    Buf.PushU32(ABaseRva + EatOff);       { AddressOfFunctions }
    Buf.PushU32(ABaseRva + EnptOff);      { AddressOfNames }
    Buf.PushU32(ABaseRva + EotOff);       { AddressOfNameOrdinals }
    for I := 0 to N - 1 do
      Buf.PushU32(FRvas[I]);
    for I := 0 to N - 1 do
      Buf.PushU32(NameRvas[I]);
    for I := 0 to N - 1 do
      Buf.PushU16(I);
    Buf.AppendBytes(ADllName);
    Buf.PushByte(0);
    for I := 0 to N - 1 do
    begin
      Buf.AppendBytes(FNames[I]);
      Buf.PushByte(0);
    end;
    Result := Buf.AsString();
  finally
    Buf.Free();
  end;
end;

{ ---- base relocations and TLS ---- }

function BuildBaseRelocs(ARvas: TList<Int>): string;
var
  Sorted: TList<Int>;
  Buf: TByteBuf;
  I, J, K, Page, Count: Int;
begin
  Sorted := TList<Int>.Create();
  Buf := TByteBuf.Create();
  try
    { insertion into a sorted, duplicate-free list }
    for I := 0 to ARvas.Count - 1 do
    begin
      J := 0;
      while (J < Sorted.Count) and (Sorted[J] < ARvas[I]) do
        Inc(J);
      if (J >= Sorted.Count) or (Sorted[J] <> ARvas[I]) then
        Sorted.Insert(J, ARvas[I]);
    end;
    I := 0;
    while I < Sorted.Count do
    begin
      Page := Sorted[I] and not $FFF;
      J := I;
      while (J < Sorted.Count) and ((Sorted[J] and not $FFF) = Page) do
        Inc(J);
      Count := J - I;
      if Count mod 2 <> 0 then
        Count := Count + 1;
      Buf.PushU32(Page);
      Buf.PushU32(8 + Count * 2);
      for K := I to J - 1 do
        Buf.PushU16((PeRelBasedDir64 shl 12) or (Sorted[K] and $FFF));
      if (J - I) mod 2 <> 0 then
        Buf.PushU16(PeRelBasedAbsolute shl 12);
      I := J;
    end;
    Result := Buf.AsString();
  finally
    Buf.Free();
    Sorted.Free();
  end;
end;

function BuildTlsDirectory(AStartVa, AEndVa, AIndexVa, ACallbacksVa: Int64;
  AZeroFill: Int): string;
var
  Buf: TByteBuf;
begin
  Buf := TByteBuf.Create();
  try
    Buf.PushU64(AStartVa);
    Buf.PushU64(AEndVa);
    Buf.PushU64(AIndexVa);
    Buf.PushU64(ACallbacksVa);
    Buf.PushU32(AZeroFill);
    Buf.PushU32(0);           { Characteristics }
    Result := Buf.AsString();
  finally
    Buf.Free();
  end;
end;

function DefaultWindowsGuiManifest(): string;
begin
  Result :=
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'#13#10 +
    '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'#13#10 +
    '  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="Blaise.Application" type="win32"/>'#13#10 +
    '  <dependency>'#13#10 +
    '    <dependentAssembly>'#13#10 +
    '      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>'#13#10 +
    '    </dependentAssembly>'#13#10 +
    '  </dependency>'#13#10 +
    '  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">'#13#10 +
    '    <application>'#13#10 +
    '      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>'#13#10 +
    '    </application>'#13#10 +
    '  </compatibility>'#13#10 +
    '  <application xmlns="urn:schemas-microsoft-com:asm.v3">'#13#10 +
    '    <windowsSettings>'#13#10 +
    '      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>'#13#10 +
    '      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>'#13#10 +
    '    </windowsSettings>'#13#10 +
    '  </application>'#13#10 +
    '</assembly>'#13#10;
end;

function ReadIcoU16(const S: string; AOff: Int): Int;
begin
  Result := Int(StrAt(S, AOff)) or (Int(StrAt(S, AOff + 1)) shl 8);
end;

function ReadIcoU32(const S: string; AOff: Int): Int64;
begin
  Result := Int64(StrAt(S, AOff)) or
            (Int64(StrAt(S, AOff + 1)) shl 8) or
            (Int64(StrAt(S, AOff + 2)) shl 16) or
            (Int64(StrAt(S, AOff + 3)) shl 24);
end;

procedure PushResDirHeader(ABuf: TByteBuf; AIdCount: Int);
begin
  ABuf.PushU32(0);        { Characteristics }
  ABuf.PushU32(0);        { TimeDateStamp }
  ABuf.PushU16(0);        { MajorVersion }
  ABuf.PushU16(0);        { MinorVersion }
  ABuf.PushU16(0);        { NumberOfNamedEntries }
  ABuf.PushU16(AIdCount); { NumberOfIdEntries }
end;

type
  TResLeafItem = record
    TypeId: Int;
    NameId: Int;
    LangId: Int;
    CodePage: Int;
    Data: string;
    PayloadOff: Int;
  end;

function BuildWindowsResourceSectionEx(ARsrcRva: Int;
  const AManifestXml, AIcoBytes, AResBytes: string): string;
var
  Items: array of TResLeafItem;
  ItemCount: Int;

  procedure AddOrReplaceLeaf(ATypeId, ANameId, ALangId, ACodePage: Int;
    const AData: string);
  var
    I: Int;
  begin
    for I := 0 to ItemCount - 1 do
    begin
      if (Items[I].TypeId = ATypeId) and (Items[I].NameId = ANameId) and
         (Items[I].LangId = ALangId) then
      begin
        Items[I].CodePage := ACodePage;
        Items[I].Data := AData;
        Exit;
      end;
    end;
    SetLength(Items, ItemCount + 1);
    Items[ItemCount].TypeId := ATypeId;
    Items[ItemCount].NameId := ANameId;
    Items[ItemCount].LangId := ALangId;
    Items[ItemCount].CodePage := ACodePage;
    Items[ItemCount].Data := AData;
    Items[ItemCount].PayloadOff := 0;
    Inc(ItemCount);
  end;

  function HasLeafTypeAndId(ATypeId, ANameId: Int): Boolean;
  var
    I: Int;
  begin
    for I := 0 to ItemCount - 1 do
      if (Items[I].TypeId = ATypeId) and (Items[I].NameId = ANameId) then
        Exit(True);
    Result := False;
  end;

var
  Buf, GrpBuf: TByteBuf;
  Pos, ResLen, HeaderSz, TypeId, NameId, LangId: Int;
  DataSz: Int64;
  MaxIconId, IconCount, I, J: Int;
  EntryOff, ImgOff, ImgSize: Int64;
  Tmp: TResLeafItem;
  TypeCount, NameDirCount, CurOff, DirEntryOff: Int;
  TypeDirsBase, NameDirsBase, LangDirsBase, DataEntriesBase, PayloadsBase: Int;
  NameDirIdx, LangDirIdx: Int;
begin
  ItemCount := 0;
  SetLength(Items, 0);

  { 1. Parse optional Win32 32-bit binary .res stream }
  if AResBytes <> '' then
  begin
    ResLen := Length(AResBytes);
    Pos := 0;
    while Pos + 8 <= ResLen do
    begin
      DataSz := ReadIcoU32(AResBytes, Pos);
      HeaderSz := Int(ReadIcoU32(AResBytes, Pos + 4));
      if (HeaderSz < 28) or (Pos + HeaderSz + DataSz > ResLen) then
        raise EPeWriter.Create('invalid .res resource record header');
      if (ReadIcoU16(AResBytes, Pos + 8) = $FFFF) and
         (ReadIcoU16(AResBytes, Pos + 12) = $FFFF) then
      begin
        TypeId := ReadIcoU16(AResBytes, Pos + 10);
        NameId := ReadIcoU16(AResBytes, Pos + 14);
        if (DataSz > 0) or (TypeId <> 0) or (NameId <> 0) then
        begin
          LangId := ReadIcoU16(AResBytes, Pos + HeaderSz - 10);
          if LangId = 0 then LangId := $0409;
          if TypeId = 24 then
            AddOrReplaceLeaf(TypeId, NameId, LangId, 65001, Copy(AResBytes, Pos + HeaderSz, DataSz))
          else
            AddOrReplaceLeaf(TypeId, NameId, LangId, 0, Copy(AResBytes, Pos + HeaderSz, DataSz));
        end;
      end;
      Pos := Int(PeAlignUp(Pos + HeaderSz + DataSz, 4));
    end;
  end;

  { 2. Merge optional --icon if RT_GROUP_ICON ID=1 is not already in .res }
  if (AIcoBytes <> '') and (not HasLeafTypeAndId(14, 1)) then
  begin
    if Length(AIcoBytes) < 22 then
      raise EPeWriter.Create('invalid .ico resource: file too short');
    if (ReadIcoU16(AIcoBytes, 0) <> 0) or (ReadIcoU16(AIcoBytes, 2) <> 1) then
      raise EPeWriter.Create('invalid .ico resource: expected ICONDIR header (0, 1)');
    IconCount := ReadIcoU16(AIcoBytes, 4);
    if (IconCount <= 0) or (Length(AIcoBytes) < 6 + IconCount * 16) then
      raise EPeWriter.Create('invalid .ico resource: bad icon image count');

    MaxIconId := 0;
    for I := 0 to ItemCount - 1 do
      if (Items[I].TypeId = 3) and (Items[I].NameId > MaxIconId) then
        MaxIconId := Items[I].NameId;

    GrpBuf := TByteBuf.Create();
    try
      GrpBuf.PushU16(0);         { idReserved }
      GrpBuf.PushU16(1);         { idType = icon }
      GrpBuf.PushU16(IconCount); { idCount }
      for I := 0 to IconCount - 1 do
      begin
        EntryOff := 6 + Int64(I) * 16;
        ImgSize := ReadIcoU32(AIcoBytes, EntryOff + 8);
        ImgOff := ReadIcoU32(AIcoBytes, EntryOff + 12);
        if (ImgSize <= 0) or (ImgOff < 6 + Int64(IconCount) * 16) or
           (ImgOff + ImgSize > Int64(Length(AIcoBytes))) then
          raise EPeWriter.Create('invalid .ico resource: image bounds out of range');
        AddOrReplaceLeaf(3, MaxIconId + I + 1, $0409, 0, Copy(AIcoBytes, ImgOff, ImgSize));
        GrpBuf.AppendBytes(Copy(AIcoBytes, EntryOff, 12));
        GrpBuf.PushU16(MaxIconId + I + 1);
      end;
      AddOrReplaceLeaf(14, 1, $0409, 0, GrpBuf.AsString());
    finally
      GrpBuf.Free();
    end;
  end;

  { 3. Merge optional --manifest / GUI default manifest if not already in .res }
  if (AManifestXml <> '') and (not HasLeafTypeAndId(24, 1)) then
    AddOrReplaceLeaf(24, 1, $0409, 65001, AManifestXml);

  if ItemCount = 0 then
    Exit('');

  { 4. Sort ascending by (TypeId, NameId, LangId) as required by PE .rsrc loader }
  for I := 0 to ItemCount - 2 do
    for J := I + 1 to ItemCount - 1 do
      if (Items[J].TypeId < Items[I].TypeId) or
         ((Items[J].TypeId = Items[I].TypeId) and (Items[J].NameId < Items[I].NameId)) or
         ((Items[J].TypeId = Items[I].TypeId) and (Items[J].NameId = Items[I].NameId) and
          (Items[J].LangId < Items[I].LangId)) then
      begin
        Tmp := Items[I];
        Items[I] := Items[J];
        Items[J] := Tmp;
      end;

  { 5. Count distinct TypeIds (Level 2 dirs) and distinct (TypeId, NameId) pairs (Level 3 dirs) }
  TypeCount := 0;
  NameDirCount := 0;
  for I := 0 to ItemCount - 1 do
  begin
    if (I = 0) or (Items[I].TypeId <> Items[I - 1].TypeId) then
      Inc(TypeCount);
    if (I = 0) or (Items[I].TypeId <> Items[I - 1].TypeId) or
       (Items[I].NameId <> Items[I - 1].NameId) then
      Inc(NameDirCount);
  end;

  { 6. Compute section-relative offsets cleanly }
  TypeDirsBase := 16 + TypeCount * 8;
  { Each TypeDir has 16 + (number of distinct NameIds in that Type) * 8 bytes.
    Sum over all types of (NameIds in that Type) equals NameDirCount! }
  NameDirsBase := TypeDirsBase + TypeCount * 16 + NameDirCount * 8;
  { Each LangDir has 16 + (number of LangIds in that (Type, Name)) * 8 bytes.
    Sum over all (Type, Name) pairs equals ItemCount! }
  LangDirsBase := NameDirsBase + NameDirCount * 16 + ItemCount * 8;
  DataEntriesBase := LangDirsBase;
  PayloadsBase := DataEntriesBase + ItemCount * 16;

  CurOff := PayloadsBase;
  for I := 0 to ItemCount - 1 do
  begin
    Items[I].PayloadOff := CurOff;
    CurOff := Int(PeAlignUp(CurOff + Length(Items[I].Data), 4));
  end;

  Buf := TByteBuf.Create();
  try
    { Level 1: Root directory (sorted TypeId entries) }
    PushResDirHeader(Buf, TypeCount);
    CurOff := TypeDirsBase;
    I := 0;
    while I < ItemCount do
    begin
      { Count distinct NameIds under Items[I].TypeId }
      NameDirIdx := 0;
      J := I;
      while (J < ItemCount) and (Items[J].TypeId = Items[I].TypeId) do
      begin
        if (J = I) or (Items[J].NameId <> Items[J - 1].NameId) then
          Inc(NameDirIdx);
        Inc(J);
      end;
      Buf.PushU32(Items[I].TypeId);
      Buf.PushU32(Int64($80000000) or CurOff);
      CurOff := CurOff + 16 + NameDirIdx * 8;
      I := J;
    end;

    { Level 2: Name/ID directories (one per distinct TypeId) }
    CurOff := NameDirsBase;
    I := 0;
    while I < ItemCount do
    begin
      NameDirIdx := 0;
      J := I;
      while (J < ItemCount) and (Items[J].TypeId = Items[I].TypeId) do
      begin
        if (J = I) or (Items[J].NameId <> Items[J - 1].NameId) then
          Inc(NameDirIdx);
        Inc(J);
      end;
      PushResDirHeader(Buf, NameDirIdx);
      J := I;
      while (J < ItemCount) and (Items[J].TypeId = Items[I].TypeId) do
      begin
        LangDirIdx := J;
        while (LangDirIdx < ItemCount) and
              (Items[LangDirIdx].TypeId = Items[I].TypeId) and
              (Items[LangDirIdx].NameId = Items[J].NameId) do
          Inc(LangDirIdx);
        Buf.PushU32(Items[J].NameId);
        Buf.PushU32(Int64($80000000) or CurOff);
        CurOff := CurOff + 16 + (LangDirIdx - J) * 8;
        J := LangDirIdx;
      end;
      I := J;
    end;

    { Level 3: Language directories (one per distinct (TypeId, NameId)) }
    I := 0;
    while I < ItemCount do
    begin
      J := I;
      while (J < ItemCount) and (Items[J].TypeId = Items[I].TypeId) and
            (Items[J].NameId = Items[I].NameId) do
        Inc(J);
      PushResDirHeader(Buf, J - I);
      while I < J do
      begin
        Buf.PushU32(Items[I].LangId);
        DirEntryOff := DataEntriesBase + I * 16;
        Buf.PushU32(DirEntryOff);
        Inc(I);
      end;
    end;

    { IMAGE_RESOURCE_DATA_ENTRY table }
    for I := 0 to ItemCount - 1 do
    begin
      Buf.PushU32(ARsrcRva + Items[I].PayloadOff);
      Buf.PushU32(Length(Items[I].Data));
      Buf.PushU32(Items[I].CodePage);
      Buf.PushU32(0);
    end;

    { Payloads, each 4-byte aligned }
    for I := 0 to ItemCount - 1 do
    begin
      Buf.AppendBytes(Items[I].Data);
      Buf.PadTo(PeAlignUp(Items[I].PayloadOff + Length(Items[I].Data), 4));
    end;

    Result := Buf.AsString();
  finally
    Buf.Free();
  end;
end;

function BuildWindowsResourceSection(ARsrcRva: Int;
  const AManifestXml, AIcoBytes: string): string;
begin
  Result := BuildWindowsResourceSectionEx(ARsrcRva, AManifestXml, AIcoBytes, '');
end;

function BuildManifestResourceSection(ARsrcRva: Int;
  const AManifestXml: string): string;
begin
  Result := BuildWindowsResourceSection(ARsrcRva, AManifestXml, '');
end;

function BuildMinimalPdb70(const AGuid16: string;
  const ASymbols: array of TPdbPublicSym): string;
const
  MsfPageSize = 4096;
  MsfMagic = 'Microsoft C/C++ MSF 7.00'#13#10#26'DS'#0#0#0;
var
  Streams: array[0..4] of string;
  StreamPages: array[0..4] of array of Int;
  Buf, SymBuf, DirBuf: TByteBuf;
  I, J, PageIdx, DirPages, TotalPages, RecLen, PadBytes, FpmPageCount: Int;
  GuidBytes, SymName: string;
begin
  GuidBytes := AGuid16;
  while Length(GuidBytes) < 16 do
    GuidBytes := GuidBytes + #0;
  if Length(GuidBytes) > 16 then
    GuidBytes := Copy(GuidBytes, 0, 16);

  Streams[0] := '';

  Buf := TByteBuf.Create();
  try
    Buf.PushU32(20000404);    { VC70 version }
    Buf.PushU32(0);           { deterministic signature }
    Buf.PushU32(1);           { Age }
    Buf.AppendBytes(GuidBytes);
    Buf.PushU32(0);           { Named stream map buffer size }
    Streams[1] := Buf.AsString();
  finally
    Buf.Free();
  end;

  Buf := TByteBuf.Create();
  try
    Buf.PushU32(20040203);    { V80 }
    Buf.PushU32(56);          { HeaderSize }
    Buf.PushU32($1000);       { TypeIndexBegin }
    Buf.PushU32($1000);       { TypeIndexEnd }
    Buf.PushU32(0);           { TypeRecordBytes }
    Buf.PushU16($FFFF);       { HashStreamIndex }
    Buf.PushU16($FFFF);       { HashAuxStreamIndex }
    Buf.PushU32(4);           { HashKeySize }
    Buf.PushU32($3FFFF);      { NumHashBuckets }
    Buf.PushU32(0);
    Buf.PushU32(0);
    Buf.PushU32(0);
    Buf.PushU32(0);
    Buf.PushU32(0);
    Buf.PushU32(0);
    Streams[2] := Buf.AsString();
  finally
    Buf.Free();
  end;

  Buf := TByteBuf.Create();
  try
    Buf.PushU32($FFFFFFFF);   { VersionSignature = -1 }
    Buf.PushU32(19990903);    { VersionHeader = V70 }
    Buf.PushU32(1);           { Age }
    Buf.PushU16($FFFF);       { GlobalSymbolStreamIndex }
    Buf.PushU16(0);           { BuildNumber }
    Buf.PushU16($FFFF);       { PublicSymbolStreamIndex }
    Buf.PushU16(0);           { PdbDllVersion }
    Buf.PushU16(4);           { SymRecordStream = 4 }
    Buf.PushU16(0);           { PdbDllRbld }
    Buf.PushU32(0);           { ModInfoSize }
    Buf.PushU32(0);           { SectionContributionSize }
    Buf.PushU32(0);           { SectionMapSize }
    Buf.PushU32(0);           { SourceInfoSize }
    Buf.PushU32(0);           { TypeServerMapSize }
    Buf.PushU32(0);           { MFCTypeServerIndex }
    Buf.PushU32(0);           { OptionalDbgHeaderSize }
    Buf.PushU32(0);           { ECSubstreamSize }
    Buf.PushU16(0);           { Flags }
    Buf.PushU16(PeMachineAmd64);
    Buf.PushU32(0);           { Padding }
    Streams[3] := Buf.AsString();
  finally
    Buf.Free();
  end;

  SymBuf := TByteBuf.Create();
  try
    for I := 0 to High(ASymbols) do
    begin
      SymName := ASymbols[I].Name;
      if SymName = '' then Continue;
      RecLen := 2 + 4 + 4 + 2 + Length(SymName) + 1;
      PadBytes := (4 - ((2 + RecLen) mod 4)) mod 4;
      SymBuf.PushU16(RecLen + PadBytes);
      SymBuf.PushU16($110E);  { S_PUB32 }
      SymBuf.PushU32(2);      { CV_PUBSYMFLAGS_FUNCTION }
      SymBuf.PushU32(ASymbols[I].Offset);
      SymBuf.PushU16(1);      { PE section 1 = .text }
      SymBuf.AppendBytes(SymName);
      SymBuf.PushByte(0);
      for J := 1 to PadBytes do
        SymBuf.PushByte(0);
    end;
    Streams[4] := SymBuf.AsString();
  finally
    SymBuf.Free();
  end;

  DirBuf := TByteBuf.Create();
  try
    DirBuf.PushU32(5);
    for I := 0 to 4 do
      DirBuf.PushU32(Length(Streams[I]));
    for I := 0 to 4 do
    begin
      FpmPageCount := (Length(Streams[I]) + MsfPageSize - 1) div MsfPageSize;
      SetLength(StreamPages[I], FpmPageCount);
      for J := 0 to FpmPageCount - 1 do
        DirBuf.PushU32(0);
    end;
    DirPages := (DirBuf.Count + MsfPageSize - 1) div MsfPageSize;
    if DirPages < 1 then DirPages := 1;
  finally
    DirBuf.Free();
  end;

  PageIdx := 4 + DirPages;
  for I := 0 to 4 do
  begin
    FpmPageCount := Length(StreamPages[I]);
    for J := 0 to FpmPageCount - 1 do
    begin
      StreamPages[I][J] := PageIdx;
      Inc(PageIdx);
    end;
  end;
  TotalPages := PageIdx;

  DirBuf := TByteBuf.Create();
  try
    DirBuf.PushU32(5);
    for I := 0 to 4 do
      DirBuf.PushU32(Length(Streams[I]));
    for I := 0 to 4 do
      for J := 0 to High(StreamPages[I]) do
        DirBuf.PushU32(StreamPages[I][J]);

    Buf := TByteBuf.Create();
    try
      Buf.AppendBytes(MsfMagic);
      Buf.PushU32(MsfPageSize);
      Buf.PushU32(1);
      Buf.PushU32(TotalPages);
      Buf.PushU32(DirBuf.Count);
      Buf.PushU32(0);
      Buf.PushU32(3);
      Buf.PadTo(MsfPageSize);

      Buf.PadTo(3 * MsfPageSize);

      for I := 0 to DirPages - 1 do
        Buf.PushU32(4 + I);
      Buf.PadTo(4 * MsfPageSize);

      Buf.AppendBytes(DirBuf.AsString());
      Buf.PadTo((4 + DirPages) * MsfPageSize);

      for I := 0 to 4 do
        if Length(Streams[I]) > 0 then
        begin
          Buf.AppendBytes(Streams[I]);
          Buf.PadTo(Buf.Count + ((MsfPageSize - (Length(Streams[I]) mod MsfPageSize)) mod MsfPageSize));
        end;

      Result := Buf.AsString();
    finally
      Buf.Free();
    end;
  finally
    DirBuf.Free();
  end;
end;

end.
