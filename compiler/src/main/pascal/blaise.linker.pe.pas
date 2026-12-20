{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
  Modified 2026: Added PE .rsrc IconBytes and ResBytes merging support.
}

unit blaise.linker.pe;

{ The PE32+ linker for windows-x86_64 (windows-x86_64-backend-design.adoc,
  "PE32+ linker").

  Input is the ELF relocatable objects the x86_64 backend and the internal
  assembler produce for every x86_64 target (design decision D2).  The linker
  merges their sections into the image sections, resolves symbols (strong
  over weak; the first strong definition wins, as in the ELF linker), turns
  every undefined symbol named in a .blaise.imports pair into a DLL import
  reached through a jmp thunk, applies the relocations, and writes the image
  with blaise.pewriter.

  A named library says where a routine lives and that it is called the C
  way (design decision D6).  So a reference from an object that names a
  library for its symbol binds to the DLL even when the link defines the
  same name -- runtime.cstub's strlen, say, compiled the internal way --
  unless that definition is itself a C entry: a cdecl routine with a body,
  whose object lists it in .blaise.imports with an empty library (the
  pthread_* routines runtime.thread.windows supplies).

  Image sections, in address order, each present only when it has content
  (.text always):

    .text   R X   code, then the import thunks
    .rdata  R     read-only data, the import tables, the TLS directory, the
                  unwind data (.pdata entries and their one UNWIND_INFO)
    .data   R W   initialised data, the TLS index, then .bss as a tail
    .tls    R W   .tdata, then .tbss written out as zero bytes
    .blunw  R W   the blaise_unwind blocks, bracketed by
                  __start_blaise_unwind and __stop_blaise_unwind
    .opdf   R     OPDF debug records
    .reloc  R     base relocations (discardable)

  Relocations: PC32 and PLT32 resolve directly (an import resolves to its
  thunk); R_X86_64_64 writes the preferred virtual address and records a
  DIR64 base relocation; TPOFF32 is the symbol's offset into the TLS
  template.  A 32-bit absolute relocation cannot be rebased above 4 GiB and
  is an error, as is any GOT relocation: the backend emits neither.

  Unwind data.  Windows walks a stack -- for a debugger, a crash report,
  RtlCaptureStackBackTrace, the exception dispatcher -- with the image's
  exception directory: a RUNTIME_FUNCTION per routine, naming its
  UNWIND_INFO.  A routine with none is taken for a leaf, whose return
  address is at the stack pointer, so a walk lost its way in the first
  Blaise frame.  Every routine the backend compiles opens with the same
  frame, push %rbp then mov %rsp, %rbp, so one UNWIND_INFO describes them
  all: a 4-byte prologue that pushes RBP and makes it the frame register.
  The linker gives an entry to every routine (an STT_FUNC symbol in .text)
  whose code starts with those 4 bytes, ending where the next routine or
  its input section does;
  a routine that starts any other way (a nostackframe assembler routine,
  an import thunk) keeps no entry and is walked as a leaf, which is what
  it is.  The registers a routine saves into its frame by MOV are not
  described, so the data serves a walk of the stack, not the recovery of
  those registers by an exception unwinding through Blaise frames.  Nor is
  the one instruction between pop %rbp and ret, where RBP is the caller's
  again. }

interface

uses
  SysUtils, Classes, Generics.Collections, blaise.elfreader,
  blaise.container.writer, blaise.pewriter, blaise.pereader;

type
  EPeLinker = class(Exception);

  { Maps a library name as written in external '<lib>' to its DLL file
    name.  The Windows toolkit supplies it; without one the name is used
    verbatim. }
  TPeDllNameFunc = function(const ALib: string): string of object;

  TPeLinker = class
  private
    FObjs: TList<TElfObjectFile>;      { owned }
    FObjArchive: TList<Boolean>;       { True for lazy/archive RTL objects }
    FStreams: array[0..7] of TByteBuf;  { owned; nil for the NOBITS ones }
    FStreamSize: array[0..7] of Int64;
    FStreamAlign: array[0..7] of Int64;
    FStreamRva: array[0..7] of Int64;
    { per input section, flat in FSecFirst[obj] + section index order: the
      stream (-1 = not placed) and the offset in it }
    FSecFirst: TList<Int>;
    FSecStream: TList<Int>;
    FSecOff: TList<Int64>;
    FLiveSec: array of Boolean;
    FHasUnwEdge: array of Boolean;
    FFoldedSec: array of Boolean;
    FWantUnwindBounds: Boolean;
    FCatchAllUnwOff: Int64;
    { global definitions: name -> index into the FDef lists }
    FDefIndex: TDictionary<string, Int>;
    FDefStream: TList<Int>;
    FDefOff: TList<Int64>;
    FDefWeak: TList<Boolean>;
    { .blaise.imports pairs, symbol -> library }
    FImportLib: TDictionary<string, string>;
    { the pairs per object, keyed ObjIdx#0symbol }
    FObjImports: TDictionary<string, Boolean>;
    { symbols some object defines as a C entry (an empty library) }
    FCEntries: TDictionary<string, Boolean>;
    { the imports actually used, in first-reference order }
    FImpNames: TList<string>;
    FImpIndex: TDictionary<string, Int>;
    FImpTable: TPeImportTableBuilder;
    FExpTable: TPeExportTableBuilder;
    FExpTableOff: Int64;
    FImageBase: Int64;
    FThunkOff: Int64;                  { offset of thunk 0 in .text }
    FBaseRelocs: TList<Int>;
    FHasTls: Boolean;
    FTlsIndexOff: Int64;               { offset of the index slot in .data }
    FWantTlsIndex: Boolean;            { an object references _tls_index }
    FTlsDirOff: Int64;                 { offset of the TLS directory in .rdata }
    FImpTableOff: Int64;               { offset of the import tables in .rdata }
    { the routines given unwind data: start and end offsets in .text }
    FUnwStarts, FUnwEnds: TList<Int64>;
    FXdataOff: Int64;                  { the UNWIND_INFO, in .rdata }
    FPdataOff: Int64;                  { the RUNTIME_FUNCTION entries }
    FDebugDirOff, FDebugRsdsOff, FRsdsSize: Int64;
    FPdbGuid: string;
    FTextRva, FRdataRva, FDataRva, FTlsRva, FUnwRva, FOpdfRva: Int64;
    procedure MarkLiveSections(const AEntrySym: string);
    procedure PlaceSections;
    procedure ReadImportPairs(AObjIdx: Int; AObj: TElfObjectFile;
      ASec: TRdSection);
    { True when object AObjIdx's reference to AName goes to the DLL its
      import pair names, although the link defines AName. }
    function ImportOverridesDefinition(AObjIdx: Int;
      const AName: string): Boolean;
    procedure CollectDefinitions;
    procedure CollectImports;
    procedure CheckImportsExported;
    procedure CollectUnwindRanges;
    procedure Layout;
    procedure ApplyRelocations;
    function SymbolRva(AObjIdx, ASymIdx: Int; out AAbsolute: Boolean;
      const ACtx: string): Int64;
    function DefinedRva(const AName: string; out AFound: Boolean): Int64;
    function IsSynthName(const AName: string): Boolean;
    function SynthRva(const AName: string): Int64;
    function DllOf(const ALib: string): string;
    procedure Patch32(AStream: Int; AOff: Int64; AValue: Int64);
    procedure Patch64(AStream: Int; AOff: Int64; AValue: Int64);
  public
    { PE subsystem of the image: PeSubsystemConsole (default) or
      PeSubsystemGui. }
    Subsystem: Int;
    GcSections: Boolean;
    FoldIdentical: Boolean;
    IsDll: Boolean;
    DllName: string;
    ManifestXml: string;
    IconBytes: string;
    ResBytes: string;
    DebugPdbPath: string;
    ExportSyms: TStringList;
    DllNameOf: TPeDllNameFunc;
    { Directories holding the DLLs the image imports from, for the export
      check: each import from a DLL found here must be one it exports.  A
      native Windows link names the system directory; a cross link has
      none and trusts the names.  Not owned; may be nil. }
    LibDirs: TStringList;
    constructor Create;
    destructor Destroy; override;
    { Takes ownership of AObj. }
    procedure AddObject(AObj: TElfObjectFile);
    procedure AddObjectFile(const APath: string);
    procedure AddArchiveObjectFile(const APath: string);
    procedure AddArchive(const APath: string);
    { Link everything into a PE32+ image whose entry point is AEntrySym. }
    function Link(const AEntrySym: string): string;
    procedure LinkToFile(const AEntrySym, AOutPath: string);
  end;

implementation

uses
  streams, uStrCompat, blaise.sha256;

const
  stText = 0;
  stRdata = 1;
  stData = 2;
  stBss = 3;
  stTdata = 4;
  stTbss = 5;
  stUnwind = 6;
  stOpdf = 7;
  StreamCount = 8;

  ThunkSize = 8;    { jmp *disp32(%rip) is 6 bytes, padded to 8 }

  R_X86_64_REX_GOTPCRELX = 42;

function StartsWith(const S, APrefix: string): Boolean;
begin
  Result := Copy(S, 0, Length(APrefix)) = APrefix;
end;

{ The stream an allocated input section merges into, or -1 for a section
  the image has no place for. }
function StreamOfSection(ASec: TRdSection): Int;
var
  N: string;
begin
  N := ASec.Name;
  if (N = '.text') or StartsWith(N, '.text.') then
    Result := stText
  else if (N = '.rodata') or StartsWith(N, '.rodata.') then
    Result := stRdata
  else if (N = '.data') or StartsWith(N, '.data.') then
    Result := stData
  else if (N = '.bss') or StartsWith(N, '.bss.') then
    Result := stBss
  else if (N = '.tdata') or StartsWith(N, '.tdata.') then
    Result := stTdata
  else if (N = '.tbss') or StartsWith(N, '.tbss.') then
    Result := stTbss
  else if (N = 'blaise_unwind') or StartsWith(N, 'blaise_unwind.') then
    Result := stUnwind
  else if N = '.opdf' then
    Result := stOpdf
  else
    Result := -1;
end;

function IsNoBits(AStream: Int): Boolean;
begin
  Result := (AStream = stBss) or (AStream = stTbss);
end;

{ ---- TPeLinker ---- }

constructor TPeLinker.Create;
var
  I: Int;
begin
  inherited Create();
  FObjs := TList<TElfObjectFile>.Create();
  FObjArchive := TList<Boolean>.Create();
  for I := 0 to StreamCount - 1 do
  begin
    if IsNoBits(I) then
      FStreams[I] := nil
    else
      FStreams[I] := TByteBuf.Create();
    FStreamSize[I] := 0;
    FStreamAlign[I] := 1;
    FStreamRva[I] := 0;
  end;
  FSecFirst := TList<Int>.Create();
  FSecStream := TList<Int>.Create();
  FSecOff := TList<Int64>.Create();
  FDefIndex := TDictionary<string, Int>.Create();
  FDefStream := TList<Int>.Create();
  FDefOff := TList<Int64>.Create();
  FDefWeak := TList<Boolean>.Create();
  FImportLib := TDictionary<string, string>.Create();
  FObjImports := TDictionary<string, Boolean>.Create();
  FCEntries := TDictionary<string, Boolean>.Create();
  FImpNames := TList<string>.Create();
  FImpIndex := TDictionary<string, Int>.Create();
  FImpTable := TPeImportTableBuilder.Create();
  FExpTable := TPeExportTableBuilder.Create();
  FExpTableOff := -1;
  FImageBase := PeDefaultImageBase;
  FBaseRelocs := TList<Int>.Create();
  FUnwStarts := TList<Int64>.Create();
  FUnwEnds := TList<Int64>.Create();
  Subsystem := PeSubsystemConsole;
  GcSections := False;
  FoldIdentical := False;
  IsDll := False;
  DllName := '';
  ManifestXml := '';
  IconBytes := '';
  ResBytes := '';
  DebugPdbPath := '';
  FDebugDirOff := -1;
  FDebugRsdsOff := -1;
  FRsdsSize := 0;
  FPdbGuid := '';
  ExportSyms := TStringList.Create();
  ExportSyms.CaseSensitive := True;
  FWantUnwindBounds := False;
  FCatchAllUnwOff := -1;
  DllNameOf := nil;
  LibDirs := nil;
end;

destructor TPeLinker.Destroy;
var
  I: Int;
begin
  for I := 0 to FObjs.Count - 1 do
    FObjs[I].Free();
  FObjs.Free();
  FObjArchive.Free();
  for I := 0 to StreamCount - 1 do
    FStreams[I].Free();
  FSecFirst.Free();
  FSecStream.Free();
  FSecOff.Free();
  FDefIndex.Free();
  FDefStream.Free();
  FDefOff.Free();
  FDefWeak.Free();
  FImportLib.Free();
  FObjImports.Free();
  FCEntries.Free();
  FImpNames.Free();
  FImpIndex.Free();
  FImpTable.Free();
  FExpTable.Free();
  ExportSyms.Free();
  FBaseRelocs.Free();
  FUnwStarts.Free();
  FUnwEnds.Free();
  inherited Destroy();
end;

procedure TPeLinker.AddObject(AObj: TElfObjectFile);
begin
  FObjs.Add(AObj);
  FObjArchive.Add(False);
end;

procedure TPeLinker.AddObjectFile(const APath: string);
begin
  AddObject(ReadElfObjectFile(APath));
end;

procedure TPeLinker.AddArchiveObjectFile(const APath: string);
begin
  FObjs.Add(ReadElfObjectFile(APath));
  FObjArchive.Add(True);
end;

procedure TPeLinker.AddArchive(const APath: string);
var
  Members: TList<TArchiveMember>;
  M: TArchiveMember;
  I: Int;
begin
  Members := TList<TArchiveMember>.Create();
  try
    ReadArchiveFile(APath, Members);
    for I := 0 to Members.Count - 1 do
    begin
      M := Members[I];
      FObjs.Add(ParseElfObject(M.Data, APath + '(' + M.Name + ')'));
      FObjArchive.Add(True);
    end;
  finally
    for I := 0 to Members.Count - 1 do
      Members[I].Free();
    Members.Free();
  end;
end;

function TPeLinker.DllOf(const ALib: string): string;
begin
  if Assigned(DllNameOf) then
    Result := DllNameOf(ALib)
  else
    Result := ALib;
end;

procedure TPeLinker.ReadImportPairs(AObjIdx: Int; AObj: TElfObjectFile;
  ASec: TRdSection);
var
  P, Q: Int;
  Sym, Lib, Prev: string;
begin
  P := 0;
  while P < Length(ASec.Data) do
  begin
    Q := P;
    while (Q < Length(ASec.Data)) and (StrAt(ASec.Data, Q) <> 0) do
      Inc(Q);
    Sym := Copy(ASec.Data, P, Q - P);
    P := Q + 1;
    Q := P;
    while (Q < Length(ASec.Data)) and (StrAt(ASec.Data, Q) <> 0) do
      Inc(Q);
    if Q >= Length(ASec.Data) then
      raise EPeLinker.Create(AObj.SourceName +
        ': malformed .blaise.imports (unterminated pair)');
    Lib := Copy(ASec.Data, P, Q - P);
    P := Q + 1;
    if Lib = '' then
    begin
      { a C entry this object defines }
      if not FCEntries.ContainsKey(Sym) then
        FCEntries.Add(Sym, True);
      Continue;
    end;
    if not FObjImports.ContainsKey(IntToStr(AObjIdx) + #0 + Sym) then
      FObjImports.Add(IntToStr(AObjIdx) + #0 + Sym, True);
    if FImportLib.TryGetValue(Sym, Prev) then
    begin
      if LowerCase(DllOf(Prev)) <> LowerCase(DllOf(Lib)) then
        raise EPeLinker.Create('''' + Sym + ''' is imported from both ' +
          DllOf(Prev) + ' and ' + DllOf(Lib));
    end
    else
      FImportLib.Add(Sym, Lib);
  end;
end;

function IsAllocatablePeInputSec(ASec: TRdSection): Boolean;
begin
  Result := (ASec.ShType <> SHT_NULL) and (ASec.ShType <> SHT_SYMTAB) and
    (ASec.ShType <> SHT_STRTAB) and (ASec.ShType <> SHT_RELA) and
    (ASec.Name <> '.blaise.imports') and ((ASec.Flags and SHF_ALLOC) <> 0);
end;

procedure TPeLinker.MarkLiveSections(const AEntrySym: string);
var
  Oi, Si, Ri, Flat, TotalSecs, TotalRelocs, CurFlat, TargetFlat, QHead: Int;
  Obj: TElfObjectFile;
  Sec: TRdSection;
  Sym: TRdSymbol;
  Rel: TRdReloc;
  HasArchive, FoundAnchor: Boolean;
  FlatObj, FlatSec: array of Int;
  SymDefFlat: TDictionary<string, Int>;
  SymDefWeak: TDictionary<string, Boolean>;
  PrevFlat: Int;
  PrevWeak, IsWeak: Boolean;
  LiveObj: array of Boolean;
  ObjQueue, SecQueue: TList<Int>;
  SymToObj: TDictionary<string, Int>;
  SymObjWeak: TDictionary<string, Boolean>;
  FlatRelHead, RelNext, RelIdxArr: array of Int;
  UnwHead: array of Int;
  UnwNext, UnwTarget: TList<Int>;
  EdgeIdx, TargetOi: Int;

  procedure EnqueueSec(AFlat: Int);
  begin
    if (AFlat < 0) or (AFlat >= TotalSecs) then Exit;
    if FLiveSec[AFlat] then Exit;
    if not IsAllocatablePeInputSec(FObjs[FlatObj[AFlat]].Sections[FlatSec[AFlat]]) then
      Exit;
    FLiveSec[AFlat] := True;
    SecQueue.Add(AFlat);
  end;

  procedure AddUnwEdge(ATargetFlat, AUnwFlat: Int);
  var
    E: Int;
  begin
    if (ATargetFlat < 0) or (ATargetFlat >= TotalSecs) then Exit;
    FHasUnwEdge[ATargetFlat] := True;
    E := UnwTarget.Count;
    UnwTarget.Add(AUnwFlat);
    UnwNext.Add(UnwHead[ATargetFlat]);
    UnwHead[ATargetFlat] := E;
  end;

  procedure EnsureAutoDllExports;
  var
    Oi2, Si2: Int;
    O2: TElfObjectFile;
    Sy2: TRdSymbol;
    Sn: string;
  begin
    if (not IsDll) or (ExportSyms.Count > 0) then Exit;
    for Oi2 := 0 to FObjs.Count - 1 do
    begin
      if FObjArchive[Oi2] then Continue;
      O2 := FObjs[Oi2];
      for Si2 := 0 to O2.Symbols.Count - 1 do
      begin
        Sy2 := O2.Symbols[Si2];
        if (Sy2.Bind <> STB_GLOBAL) or (Sy2.SymType <> STT_FUNC) then Continue;
        Sn := Sy2.Name;
        if (Sn = '') or (Sy2.Shndx = SHN_UNDEF) or
           (Sy2.Shndx = SHN_ABS) or (Sy2.Shndx = SHN_COMMON) then Continue;
        if (StrAt(Sn, 0) = Ord('_')) or (Pos('typeinfo_', Sn) = 0) or
           (Pos('vtable_', Sn) = 0) or (Pos('itab_', Sn) = 0) or
           (Pos('impllist_', Sn) = 0) or (Pos('class_', Sn) = 0) then Continue;
        if (Length(Sn) > 5) and
           ((Copy(Sn, Length(Sn) - 5, 5) = '_init') or
            (Copy(Sn, Length(Sn) - 5, 5) = '_fini')) then Continue;
        if ExportSyms.IndexOf(Sn) < 0 then
          ExportSyms.Add(Sn);
      end;
    end;
  end;

begin
  EnsureAutoDllExports();
  TotalSecs := 0;
  TotalRelocs := 0;
  HasArchive := False;
  for Oi := 0 to FObjs.Count - 1 do
  begin
    Obj := FObjs[Oi];
    FSecFirst.Add(TotalSecs);
    TotalSecs := TotalSecs + Obj.Sections.Count;
    TotalRelocs := TotalRelocs + Obj.Relocs.Count;
    if FObjArchive[Oi] then
      HasArchive := True;
    for Si := 0 to Obj.Sections.Count - 1 do
    begin
      Sec := Obj.Sections[Si];
      if Sec.Name = '.blaise.imports' then
        ReadImportPairs(Oi, Obj, Sec);
    end;
  end;

  SetLength(FLiveSec, TotalSecs);
  SetLength(FHasUnwEdge, TotalSecs);
  SetLength(FFoldedSec, TotalSecs);
  SetLength(FlatObj, TotalSecs);
  SetLength(FlatSec, TotalSecs);
  for Oi := 0 to FObjs.Count - 1 do
  begin
    Obj := FObjs[Oi];
    for Si := 0 to Obj.Sections.Count - 1 do
    begin
      Flat := FSecFirst[Oi] + Si;
      FLiveSec[Flat] := False;
      FHasUnwEdge[Flat] := False;
      FFoldedSec[Flat] := False;
      FlatObj[Flat] := Oi;
      FlatSec[Flat] := Si;
    end;
  end;
  FWantUnwindBounds := False;
  FCatchAllUnwOff := -1;

  if not GcSections then
  begin
    if not HasArchive then
    begin
      for Flat := 0 to TotalSecs - 1 do
        FLiveSec[Flat] := IsAllocatablePeInputSec(
          FObjs[FlatObj[Flat]].Sections[FlatSec[Flat]]);
      Exit;
    end;

    { Selective object-level pulling for archive (RTL) objects }
    SetLength(LiveObj, FObjs.Count);
    ObjQueue := TList<Int>.Create();
    SymToObj := TDictionary<string, Int>.Create();
    SymObjWeak := TDictionary<string, Boolean>.Create();
    try
      for Oi := 0 to FObjs.Count - 1 do
      begin
        LiveObj[Oi] := not FObjArchive[Oi];
        if LiveObj[Oi] then
          ObjQueue.Add(Oi);
        Obj := FObjs[Oi];
        for Si := 0 to Obj.Symbols.Count - 1 do
        begin
          Sym := Obj.Symbols[Si];
          if (Sym.Bind <> STB_GLOBAL) and (Sym.Bind <> STB_WEAK) then Continue;
          if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) or
             (Sym.Shndx = SHN_COMMON) or (Sym.Shndx = SHN_ABS) then Continue;
          if not IsAllocatablePeInputSec(Obj.Sections[Sym.Shndx]) then Continue;
          IsWeak := Sym.Bind = STB_WEAK;
          if SymToObj.TryGetValue(Sym.Name, PrevFlat) then
          begin
            if SymObjWeak.GetItem(Sym.Name) and (not IsWeak) then
            begin
              SymToObj.SetItem(Sym.Name, Oi);
              SymObjWeak.SetItem(Sym.Name, False);
            end;
          end
          else
          begin
            SymToObj.Add(Sym.Name, Oi);
            SymObjWeak.Add(Sym.Name, IsWeak);
          end;
        end;
      end;

      QHead := 0;
      while QHead < ObjQueue.Count do
      begin
        Oi := ObjQueue[QHead];
        Inc(QHead);
        Obj := FObjs[Oi];
        for Ri := 0 to Obj.Relocs.Count - 1 do
        begin
          Rel := Obj.Relocs[Ri];
          if (Rel.TargetSection < 0) or
             (Rel.TargetSection >= Obj.Sections.Count) then Continue;
          if not IsAllocatablePeInputSec(Obj.Sections[Rel.TargetSection]) then
            Continue;
          Sym := Obj.Symbols[Rel.SymIndex];
          if Sym.Shndx <> SHN_UNDEF then Continue;
          if IsSynthName(Sym.Name) then Continue;
          if ImportOverridesDefinition(Oi, Sym.Name) then Continue;
          if SymToObj.TryGetValue(Sym.Name, TargetOi) then
          begin
            if not LiveObj[TargetOi] then
            begin
              LiveObj[TargetOi] := True;
              ObjQueue.Add(TargetOi);
            end;
          end;
        end;
      end;

      for Oi := 0 to FObjs.Count - 1 do
        if LiveObj[Oi] then
          for Si := 0 to FObjs[Oi].Sections.Count - 1 do
          begin
            Flat := FSecFirst[Oi] + Si;
            FLiveSec[Flat] := IsAllocatablePeInputSec(FObjs[Oi].Sections[Si]);
          end;
    finally
      SymObjWeak.Free();
      SymToObj.Free();
      ObjQueue.Free();
    end;
    Exit;
  end;

  { Section-level GC (--gc-sections equivalent) }
  SymDefFlat := TDictionary<string, Int>.Create();
  SymDefWeak := TDictionary<string, Boolean>.Create();
  SecQueue := TList<Int>.Create();
  UnwNext := TList<Int>.Create();
  UnwTarget := TList<Int>.Create();
  try
    SetLength(FlatRelHead, TotalSecs);
    SetLength(UnwHead, TotalSecs);
    for Flat := 0 to TotalSecs - 1 do
    begin
      FlatRelHead[Flat] := -1;
      UnwHead[Flat] := -1;
    end;
    SetLength(RelNext, TotalRelocs);
    SetLength(RelIdxArr, TotalRelocs);
    Ri := 0;
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Relocs.Count - 1 do
      begin
        Rel := Obj.Relocs[Si];
        if (Rel.TargetSection >= 0) and
           (Rel.TargetSection < Obj.Sections.Count) then
        begin
          Flat := FSecFirst[Oi] + Rel.TargetSection;
          RelIdxArr[Ri] := Si;
          RelNext[Ri] := FlatRelHead[Flat];
          FlatRelHead[Flat] := Ri;
        end
        else
        begin
          RelIdxArr[Ri] := -1;
          RelNext[Ri] := -1;
        end;
        Inc(Ri);
      end;
    end;

    { Canonical global/weak symbol -> (ObjIdx, SecIdx) }
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Symbols.Count - 1 do
      begin
        Sym := Obj.Symbols[Si];
        if (Sym.Bind <> STB_GLOBAL) and (Sym.Bind <> STB_WEAK) then Continue;
        if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) or
           (Sym.Shndx = SHN_COMMON) or (Sym.Shndx = SHN_ABS) then Continue;
        if Sym.Shndx >= Obj.Sections.Count then Continue;
        if not IsAllocatablePeInputSec(Obj.Sections[Sym.Shndx]) then Continue;
        Flat := FSecFirst[Oi] + Sym.Shndx;
        IsWeak := Sym.Bind = STB_WEAK;
        if SymDefFlat.TryGetValue(Sym.Name, PrevFlat) then
        begin
          PrevWeak := SymDefWeak.GetItem(Sym.Name);
          if PrevWeak and (not IsWeak) then
          begin
            SymDefFlat.SetItem(Sym.Name, Flat);
            SymDefWeak.SetItem(Sym.Name, False);
          end;
        end
        else
        begin
          SymDefFlat.Add(Sym.Name, Flat);
          SymDefWeak.Add(Sym.Name, IsWeak);
        end;
      end;
    end;

    { Reverse-unwind edges: .text.<Sym> -> blaise_unwind.<Sym> (anchor @ off 8) }
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Sections.Count - 1 do
      begin
        Sec := Obj.Sections[Si];
        if (Sec.Name <> 'blaise_unwind') and
           (not StartsWith(Sec.Name, 'blaise_unwind.')) then Continue;
        Flat := FSecFirst[Oi] + Si;
        FoundAnchor := False;
        EdgeIdx := FlatRelHead[Flat];
        while EdgeIdx >= 0 do
        begin
          Rel := Obj.Relocs[RelIdxArr[EdgeIdx]];
          if Rel.Offset = 8 then
          begin
            Sym := Obj.Symbols[Rel.SymIndex];
            TargetFlat := -1;
            if (Sym.Shndx <> SHN_UNDEF) and (Sym.Shndx <> SHN_ABS) and
               (Sym.Shndx <> SHN_COMMON) then
            begin
              if (Sym.Bind <> STB_LOCAL) and
                 SymDefFlat.TryGetValue(Sym.Name, PrevFlat) then
                TargetFlat := PrevFlat
              else if Sym.Shndx < Obj.Sections.Count then
                TargetFlat := FSecFirst[Oi] + Sym.Shndx;
            end
            else if (Sym.Shndx = SHN_UNDEF) and
                    SymDefFlat.TryGetValue(Sym.Name, PrevFlat) then
              TargetFlat := PrevFlat;
            if TargetFlat >= 0 then
            begin
              AddUnwEdge(TargetFlat, Flat);
              FoundAnchor := True;
            end;
            Break;
          end;
          EdgeIdx := RelNext[EdgeIdx];
        end;
        { Monolithic fallback if a non-empty unwind block lacks offset-8 anchor }
        if (not FoundAnchor) and (Sec.Name = 'blaise_unwind') and
           (Sec.Size > 0) then
          for TargetOi := 0 to Obj.Sections.Count - 1 do
            if Obj.Sections[TargetOi].Name = '.text' then
              AddUnwEdge(FSecFirst[Oi] + TargetOi, Flat);
      end;
    end;

    { Seed GC roots: entry symbol, DLL exports, and any .opdf debug sections }
    if (AEntrySym <> '') and SymDefFlat.TryGetValue(AEntrySym, TargetFlat) then
      EnqueueSec(TargetFlat);
    if IsDll then
      for Si := 0 to ExportSyms.Count - 1 do
        if SymDefFlat.TryGetValue(ExportSyms[Si], TargetFlat) then
          EnqueueSec(TargetFlat);
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Sections.Count - 1 do
        if Obj.Sections[Si].Name = '.opdf' then
          EnqueueSec(FSecFirst[Oi] + Si);
    end;

    { BFS over section relocations and reverse-unwind edges }
    QHead := 0;
    while QHead < SecQueue.Count do
    begin
      CurFlat := SecQueue[QHead];
      Inc(QHead);
      Oi := FlatObj[CurFlat];
      Obj := FObjs[Oi];

      EdgeIdx := FlatRelHead[CurFlat];
      while EdgeIdx >= 0 do
      begin
        Rel := Obj.Relocs[RelIdxArr[EdgeIdx]];
        Sym := Obj.Symbols[Rel.SymIndex];
        if (Sym.Name = '__start_blaise_unwind') or
           (Sym.Name = '__stop_blaise_unwind') then
          FWantUnwindBounds := True;
        if Sym.Shndx <> SHN_ABS then
        begin
          if Sym.Shndx <> SHN_UNDEF then
          begin
            if (Sym.Bind <> STB_LOCAL) and
               SymDefFlat.TryGetValue(Sym.Name, TargetFlat) then
              EnqueueSec(TargetFlat)
            else if Sym.Shndx < Obj.Sections.Count then
              EnqueueSec(FSecFirst[Oi] + Sym.Shndx);
          end
          else
          begin
            if (not IsSynthName(Sym.Name)) and
               (not ImportOverridesDefinition(Oi, Sym.Name)) and
               SymDefFlat.TryGetValue(Sym.Name, TargetFlat) then
              EnqueueSec(TargetFlat);
          end;
        end;
        EdgeIdx := RelNext[EdgeIdx];
      end;

      EdgeIdx := UnwHead[CurFlat];
      while EdgeIdx >= 0 do
      begin
        EnqueueSec(UnwTarget[EdgeIdx]);
        EdgeIdx := UnwNext[EdgeIdx];
      end;
    end;
  finally
    UnwTarget.Free();
    UnwNext.Free();
    SecQueue.Free();
    SymDefWeak.Free();
    SymDefFlat.Free();
  end;
end;

{ Merge every placed input section into its stream, in input order. }
procedure TPeLinker.PlaceSections;
var
  Oi, Si, Ri, St, Flat, CanonFlat: Int;
  Obj: TElfObjectFile;
  Sec: TRdSection;
  Align, Off: Int64;
  IcfMap: TDictionary<string, Int>;
  SecRelHead, RelNext: array of Int;
  IcfKey: string;

  function IsRttiRdataName(const AN: string): Boolean;
  begin
    Result := (Pos('typeinfo_', AN) >= 0) or (Pos('vtable_', AN) >= 0) or
              (Pos('itab_', AN) >= 0) or (Pos('impllist_', AN) >= 0) or
              (Pos('class_', AN) >= 0);
  end;

  function BuildPeIcfKey(AObjIdx, ASecIdx, AFlat, AStream: Int;
    ASec: TRdSection; out AKey: string): Boolean;
  var
    O: TElfObjectFile;
    Ei: Int;
    Rl: TRdReloc;
    Sy: TRdSymbol;
    RelSig, Tag, Lib: string;
  begin
    Result := False;
    AKey := '';
    if (ASec.Size = 0) or (ASec.AddrAlign > 16) then Exit;
    if AStream = stText then
    begin
      if Pos('.text.', ASec.Name) <> 0 then Exit;
      if FHasUnwEdge[AFlat] then Exit;
    end
    else if AStream = stRdata then
    begin
      if (Pos('.rodata.', ASec.Name) <> 0) or IsRttiRdataName(ASec.Name) then Exit;
    end
    else
      Exit;

    O := FObjs[AObjIdx];
    RelSig := '';
    Ei := SecRelHead[ASecIdx];
    while Ei >= 0 do
    begin
      Rl := O.Relocs[Ei];
      Sy := O.Symbols[Rl.SymIndex];
      if Sy.Bind = STB_LOCAL then
      begin
        if (Sy.Shndx = ASecIdx) and (Sy.Shndx <> SHN_UNDEF) and
           (Sy.Shndx <> SHN_ABS) and (Sy.Shndx <> SHN_COMMON) then
          Tag := 'L:' + IntToStr(Sy.Value)
        else
          Exit;
      end
      else if Sy.Shndx = SHN_ABS then
        Tag := 'A:' + IntToStr(Sy.Value)
      else
      begin
        if Sy.Name = '' then Exit;
        if ImportOverridesDefinition(AObjIdx, Sy.Name) and
           FImportLib.TryGetValue(Sy.Name, Lib) then
          Tag := 'I:' + DllOf(Lib) + ':' + Sy.Name
        else
          Tag := 'G:' + Sy.Name;
      end;
      RelSig := RelSig + IntToStr(Rl.Offset) + ':' + IntToStr(Rl.RelocType) +
        ':' + IntToStr(Rl.Addend) + ':' + Tag + ';';
      Ei := RelNext[Ei];
    end;
    AKey := IntToStr(AStream) + ':' + IntToStr(ASec.AddrAlign) + ':' +
      IntToStr(ASec.Size) + ':' + RelSig + #0 + ASec.Data;
    Result := True;
  end;

begin
  IcfMap := nil;
  if FoldIdentical then
    IcfMap := TDictionary<string, Int>.Create();
  try
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      if FoldIdentical and (Obj.Sections.Count > 0) then
      begin
        SetLength(SecRelHead, Obj.Sections.Count);
        for Si := 0 to Obj.Sections.Count - 1 do
          SecRelHead[Si] := -1;
        SetLength(RelNext, Obj.Relocs.Count);
        for Ri := 0 to Obj.Relocs.Count - 1 do
        begin
          Si := Obj.Relocs[Ri].TargetSection;
          if (Si >= 0) and (Si < Obj.Sections.Count) then
          begin
            RelNext[Ri] := SecRelHead[Si];
            SecRelHead[Si] := Ri;
          end
          else
            RelNext[Ri] := -1;
        end;
      end;
      for Si := 0 to Obj.Sections.Count - 1 do
      begin
        Sec := Obj.Sections[Si];
        Flat := FSecFirst[Oi] + Si;
        St := -1;
        if not FLiveSec[Flat] then
          St := -1
        else if not IsAllocatablePeInputSec(Sec) then
          St := -1
        else
        begin
          St := StreamOfSection(Sec);
          if St < 0 then
            raise EPeLinker.Create(Obj.SourceName + ': section ' + Sec.Name +
              ' has no place in a PE image');
        end;
        if St < 0 then
        begin
          FSecStream.Add(-1);
          FSecOff.Add(0);
          Continue;
        end;
        if FoldIdentical and BuildPeIcfKey(Oi, Si, Flat, St, Sec, IcfKey) then
        begin
          if IcfMap.TryGetValue(IcfKey, CanonFlat) then
          begin
            FFoldedSec[Flat] := True;
            FSecStream.Add(FSecStream[CanonFlat]);
            FSecOff.Add(FSecOff[CanonFlat]);
            Continue;
          end;
        end
        else
          IcfKey := '';

        Align := Sec.AddrAlign;
        if Align < 1 then
          Align := 1;
        if Align > FStreamAlign[St] then
          FStreamAlign[St] := Align;
        Off := PeAlignUp(FStreamSize[St], Align);
        if FStreams[St] <> nil then
        begin
          FStreams[St].PadTo(Off);
          FStreams[St].AppendBytes(Sec.Data);
        end;
        FStreamSize[St] := Off + Sec.Size;
        FSecStream.Add(St);
        FSecOff.Add(Off);
        if IcfKey <> '' then
          IcfMap.Add(IcfKey, Flat);
      end;
    end;
  finally
    IcfMap.Free();
  end;
end;

procedure TPeLinker.CollectDefinitions;
var
  Oi, Si, Flat, D: Int;
  Obj: TElfObjectFile;
  Sym: TRdSymbol;
begin
  for Oi := 0 to FObjs.Count - 1 do
  begin
    Obj := FObjs[Oi];
    for Si := 0 to Obj.Symbols.Count - 1 do
    begin
      Sym := Obj.Symbols[Si];
      if (Sym.Bind <> STB_GLOBAL) and (Sym.Bind <> STB_WEAK) then Continue;
      if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) then Continue;
      if Sym.Shndx = SHN_COMMON then
        raise EPeLinker.Create(Obj.SourceName + ': common symbol ' +
          Sym.Name + ' is not supported');
      if Sym.Shndx = SHN_ABS then Continue;
      Flat := FSecFirst[Oi] + Sym.Shndx;
      if FSecStream[Flat] < 0 then Continue;
      if FDefIndex.TryGetValue(Sym.Name, D) then
      begin
        { strong replaces weak; otherwise the first definition stands }
        if FDefWeak[D] and (Sym.Bind = STB_GLOBAL) then
        begin
          FDefStream[D] := FSecStream[Flat];
          FDefOff[D] := FSecOff[Flat] + Sym.Value;
          FDefWeak[D] := False;
        end;
        Continue;
      end;
      FDefIndex.Add(Sym.Name, FDefStream.Count);
      FDefStream.Add(FSecStream[Flat]);
      FDefOff.Add(FSecOff[Flat] + Sym.Value);
      FDefWeak.Add(Sym.Bind = STB_WEAK);
    end;
  end;
end;

function TPeLinker.ImportOverridesDefinition(AObjIdx: Int;
  const AName: string): Boolean;
begin
  Result := FObjImports.ContainsKey(IntToStr(AObjIdx) + #0 + AName) and
    not FCEntries.ContainsKey(AName);
end;

function TPeLinker.IsSynthName(const AName: string): Boolean;
begin
  Result := (AName = '__start_blaise_unwind') or
    (AName = '__stop_blaise_unwind') or (AName = '__ImageBase') or
    (AName = '_tls_index');
end;

{ Every strong undefined reference that no object defines must be an
  import named by a .blaise.imports pair. }
procedure TPeLinker.CollectImports;
var
  Oi, Ri, D: Int;
  Obj: TElfObjectFile;
  Rel: TRdReloc;
  Sym: TRdSymbol;
  Lib: string;
begin
  for Oi := 0 to FObjs.Count - 1 do
  begin
    Obj := FObjs[Oi];
    for Ri := 0 to Obj.Relocs.Count - 1 do
    begin
      Rel := Obj.Relocs[Ri];
      if FSecStream[FSecFirst[Oi] + Rel.TargetSection] < 0 then Continue;
      Sym := Obj.Symbols[Rel.SymIndex];
      if Sym.Shndx <> SHN_UNDEF then Continue;
      if Sym.Name = '_tls_index' then
        FWantTlsIndex := True;
      if IsSynthName(Sym.Name) then
        Continue;
      if FDefIndex.ContainsKey(Sym.Name) and
         not ImportOverridesDefinition(Oi, Sym.Name) then
        Continue;
      if FImpIndex.TryGetValue(Sym.Name, D) then Continue;
      if not FImportLib.TryGetValue(Sym.Name, Lib) then
      begin
        if Sym.Bind = STB_WEAK then Continue;
        raise EPeLinker.Create(Obj.SourceName + ': undefined symbol ''' +
          Sym.Name + ''': no object defines it and no library is named ' +
          'for it; declare it external ''<dll>'' name ''' + Sym.Name + '''');
      end;
      FImpIndex.Add(Sym.Name, FImpNames.Count);
      FImpNames.Add(Sym.Name);
      FImpTable.Add(DllOf(Lib), Sym.Name);
    end;
  end;
end;

const
  { push %rbp; mov %rsp, %rbp }
  FramePrologue: array[0..3] of Byte = ($55, $48, $89, $E5);
  { UNWIND_INFO: version 1, no handler; a 4-byte prologue; two codes;
    frame register RBP (5) at offset 0.  The codes, last prologue
    instruction first: at 4 UWOP_SET_FPREG (3), at 1 UWOP_PUSH_NONVOL (0)
    of RBP. }
  FrameUnwindInfo: array[0..7] of Byte = ($01, $04, $02, $05,
    $04, $03, $01, $50);
  RuntimeFunctionSize = 12;

{ The .text ranges of the routines that open with the Blaise frame (see the
  unit comment): each runs from its symbol to the next routine or the end
  of its input section. }
procedure TPeLinker.CollectUnwindRanges;
var
  Oi, Si, Flat, I, J: Int;
  Obj: TElfObjectFile;
  Sym: TRdSymbol;
  Bounds, Starts: TList<Int64>;
  S, E: Int64;
  Match: Boolean;
begin
  Bounds := TList<Int64>.Create();
  Starts := TList<Int64>.Create();
  try
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Sections.Count - 1 do
      begin
        Flat := FSecFirst[Oi] + Si;
        if FFoldedSec[Flat] then Continue;
        if FSecStream[Flat] <> stText then Continue;
        Bounds.Add(FSecOff[Flat]);
        Bounds.Add(FSecOff[Flat] + Obj.Sections[Si].Size);
      end;
      for Si := 0 to Obj.Symbols.Count - 1 do
      begin
        Sym := Obj.Symbols[Si];
        if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) or
           (Sym.Shndx = SHN_ABS) or (Sym.Shndx = SHN_COMMON) then Continue;
        { routines only: the backend's .L labels inside them are symbols
          too, for the relocations that name them }
        if Sym.SymType <> STT_FUNC then
          Continue;
        Flat := FSecFirst[Oi] + Sym.Shndx;
        if FFoldedSec[Flat] or (FSecStream[Flat] <> stText) then Continue;
        Bounds.Add(FSecOff[Flat] + Sym.Value);
        Starts.Add(FSecOff[Flat] + Sym.Value);
      end;
    end;
    Bounds.Sort(function(A, B: Int64): Int32
      begin
        if A < B then Result := -1
        else if A > B then Result := 1
        else Result := 0;
      end);
    Starts.Sort(function(A, B: Int64): Int32
      begin
        if A < B then Result := -1
        else if A > B then Result := 1
        else Result := 0;
      end);
    J := 0;
    for I := 0 to Starts.Count - 1 do
    begin
      S := Starts[I];
      if (I > 0) and (Starts[I - 1] = S) then Continue;
      while (J < Bounds.Count) and (Bounds[J] <= S) do
        Inc(J);
      if J >= Bounds.Count then Break;
      E := Bounds[J];
      if E - S <= Length(FramePrologue) then Continue;
      Match := True;
      for Si := 0 to High(FramePrologue) do
        if FStreams[stText].Bytes[S + Si] <> FramePrologue[Si] then
          Match := False;
      if not Match then Continue;
      FUnwStarts.Add(S);
      FUnwEnds.Add(E);
    end;
  finally
    Bounds.Free();
    Starts.Free();
  end;
end;

{ Each import from a DLL that LibDirs holds must be a name the DLL
  exports: a misspelt import otherwise links, and the program dies at load
  with STATUS_ENTRYPOINT_NOT_FOUND.  A DLL that is not there, or that
  cannot be read, is trusted. }
procedure TPeLinker.CheckImportsExported;
var
  Exports: TDictionary<string, TStringList>;
  Missing: TStringList;
  I, D: Int;
  Dll, Key, Path, Lib: string;
  Names: TStringList;
  Img: TPeImage;
begin
  if (LibDirs = nil) or (LibDirs.Count = 0) or (FImpNames.Count = 0) then
    Exit;
  Exports := TDictionary<string, TStringList>.Create();
  Missing := TStringList.Create();
  try
    for I := 0 to FImpNames.Count - 1 do
    begin
      if not FImportLib.TryGetValue(FImpNames[I], Lib) then Continue;
      Dll := DllOf(Lib);
      Key := LowerCase(Dll);
      if not Exports.TryGetValue(Key, Names) then
      begin
        Names := nil;
        for D := 0 to LibDirs.Count - 1 do
        begin
          Path := IncludeTrailingPathDelimiter(LibDirs[D]) + Dll;
          if not FileExists(Path) then Continue;
          try
            Img := ParsePeImage(ReadFile(Path), Path);
            try
              Names := TStringList.Create();
              Names.Sorted := True;
              Names.CaseSensitive := True;
              Names.AddStrings(Img.ExportNames);
            finally
              Img.Free();
            end;
          except
            on E: EPeReader do
              Names := nil;
          end;
          Break;
        end;
        Exports.Add(Key, Names);
      end;
      if (Names <> nil) and (Names.IndexOf(FImpNames[I]) < 0) then
        Missing.Add('''' + FImpNames[I] + ''' (' + Dll + ')');
    end;
    if Missing.Count > 0 then
    begin
      Path := '';
      for I := 0 to Missing.Count - 1 do
      begin
        if I > 0 then Path := Path + ', ';
        Path := Path + Missing[I];
      end;
      raise EPeLinker.Create('imported but not exported: ' + Path +
        '; check the name in its external declaration');
    end;
  finally
    { the name lists go with the dictionary, by reference count }
    Exports.Free();
    Missing.Free();
  end;
end;

{ Lay out the image: append the thunks, the import tables, the TLS
  bookkeeping and the unwind data to their streams, then give each stream
  its RVA. }
procedure TPeLinker.Layout;
var
  I, NumSecs: Int;
  Imports, ExportsBytes, Probe, DllEffName: string;
  Rva, ExpRva: Int64;
  Found: Boolean;
begin
  { the thunks: placeholders, patched in ApplyRelocations }
  if FImpNames.Count > 0 then
  begin
    FThunkOff := PeAlignUp(FStreamSize[stText], 16);
    FStreams[stText].PadTo(FThunkOff);
    for I := 0 to FImpNames.Count - 1 do
    begin
      FStreams[stText].PushByte($FF);
      FStreams[stText].PushByte($25);
      FStreams[stText].PushU32(0);
      FStreams[stText].PushU16($9090);
    end;
    FStreamSize[stText] := FStreams[stText].Count;
  end;

  FHasTls := (FStreamSize[stTdata] > 0) or (FStreamSize[stTbss] > 0);
  if FHasTls or FWantTlsIndex then
  begin
    { the index slot the loader writes, named _tls_index; placed in .bss so
      it occupies zero raw bytes on disk when no initialised data exists }
    FTlsIndexOff := PeAlignUp(FStreamSize[stBss], 8);
    FStreamSize[stBss] := FTlsIndexOff + 8;
    if FStreamAlign[stBss] < 8 then
      FStreamAlign[stBss] := 8;
  end;

  { the import tables' size does not depend on where they go }
  Probe := FImpTable.Build(0);
  if Length(Probe) > 0 then
  begin
    FImpTableOff := PeAlignUp(FStreamSize[stRdata], 8);
    FStreams[stRdata].PadTo(FImpTableOff + Length(Probe));
    FStreamSize[stRdata] := FStreams[stRdata].Count;
  end;
  FExpTableOff := -1;
  DllEffName := DllName;
  if DllEffName = '' then DllEffName := 'library.dll';
  if IsDll and (ExportSyms.Count > 0) then
  begin
    for I := 0 to ExportSyms.Count - 1 do
      FExpTable.Add(ExportSyms[I], 0);
    Probe := FExpTable.Build(0, DllEffName);
    if Length(Probe) > 0 then
    begin
      FExpTableOff := PeAlignUp(FStreamSize[stRdata], 4);
      FStreams[stRdata].PadTo(FExpTableOff + Length(Probe));
      FStreamSize[stRdata] := FStreams[stRdata].Count;
    end;
  end;
  if FHasTls then
  begin
    { the directory, then an empty callback list }
    FTlsDirOff := PeAlignUp(FStreamSize[stRdata], 8);
    FStreams[stRdata].PadTo(FTlsDirOff + PeTlsDirectorySize + 8);
    FStreamSize[stRdata] := FStreams[stRdata].Count;
  end;
  { the unwind data: the UNWIND_INFO now, the entries once .text has its
    RVA }
  CollectUnwindRanges();
  if FUnwStarts.Count > 0 then
  begin
    FXdataOff := PeAlignUp(FStreamSize[stRdata], 4);
    FStreams[stRdata].PadTo(FXdataOff);
    for I := 0 to High(FrameUnwindInfo) do
      FStreams[stRdata].PushByte(FrameUnwindInfo[I]);
    FPdataOff := PeAlignUp(FStreams[stRdata].Count, 4);
    FStreams[stRdata].PadTo(FPdataOff +
      Int64(FUnwStarts.Count) * RuntimeFunctionSize);
    FStreamSize[stRdata] := FStreams[stRdata].Count;
  end;
  if GcSections and FWantUnwindBounds then
  begin
    { Trailing 32-byte catch-all BUW1 block covering the entire .text (0
      routines) so frames without their own blaise_unwind.<sym> block are
      recognised as Blaise frames rather than aborting the unwind walk. }
    FCatchAllUnwOff := PeAlignUp(FStreamSize[stUnwind], 8);
    FStreams[stUnwind].PadTo(FCatchAllUnwOff);
    FStreams[stUnwind].PushU32(827807042); { 'BUW1' }
    FStreams[stUnwind].PushU32(32);
    FStreams[stUnwind].PushU64(0);         { Anchor: patched in ApplyRelocations }
    FStreams[stUnwind].PushU32(FStreamSize[stText]);
    FStreams[stUnwind].PushU32(0);         { NRoutines = 0 }
    FStreams[stUnwind].PushU32(0);         { NPtrs = 0 }
    FStreams[stUnwind].PushU32(0);         { NSlots = 0 }
    FStreamSize[stUnwind] := FStreams[stUnwind].Count;
    if FStreamAlign[stUnwind] < 8 then
      FStreamAlign[stUnwind] := 8;
  end;
  if DebugPdbPath <> '' then
  begin
    FPdbGuid := Copy(Sha256(FStreams[stText].AsString() + '|' +
      ExtractFileName(DebugPdbPath)), 0, 16);
    FDebugDirOff := PeAlignUp(FStreamSize[stRdata], 4);
    FStreams[stRdata].PadTo(FDebugDirOff);
    for I := 0 to 27 do
      FStreams[stRdata].PushByte(0);
    FDebugRsdsOff := PeAlignUp(FStreams[stRdata].Count, 4);
    FStreams[stRdata].PadTo(FDebugRsdsOff);
    FStreams[stRdata].PushByte($52);
    FStreams[stRdata].PushByte($53);
    FStreams[stRdata].PushByte($44);
    FStreams[stRdata].PushByte($53);
    FStreams[stRdata].AppendBytes(FPdbGuid);
    FStreams[stRdata].PushU32(1);
    FStreams[stRdata].AppendBytes(ExtractFileName(DebugPdbPath));
    FStreams[stRdata].PushByte(0);
    FRsdsSize := FStreams[stRdata].Count - FDebugRsdsOff;
    FStreamSize[stRdata] := FStreams[stRdata].Count;
  end;

  { count the image sections, then assign RVAs in address order }
  NumSecs := 1;
  if FStreamSize[stRdata] > 0 then Inc(NumSecs);
  if (FStreamSize[stData] > 0) or (FStreamSize[stBss] > 0) then Inc(NumSecs);
  if FHasTls then Inc(NumSecs);
  if FStreamSize[stUnwind] > 0 then Inc(NumSecs);
  if FStreamSize[stOpdf] > 0 then Inc(NumSecs);
  { .reloc is decided after relocation; reserve its header slot }
  Inc(NumSecs);

  Rva := PeFirstSectionRva(NumSecs);
  FTextRva := Rva;
  FStreamRva[stText] := Rva;
  Rva := PeAlignUp(Rva + FStreamSize[stText], PeSectionAlignment);
  FRdataRva := Rva;
  FStreamRva[stRdata] := Rva;
  if FStreamSize[stRdata] > 0 then
    Rva := PeAlignUp(Rva + FStreamSize[stRdata], PeSectionAlignment);
  FDataRva := Rva;
  FStreamRva[stData] := Rva;
  FStreamRva[stBss] := Rva + PeAlignUp(FStreamSize[stData],
    FStreamAlign[stBss]);
  if (FStreamSize[stData] > 0) or (FStreamSize[stBss] > 0) then
    Rva := PeAlignUp(FStreamRva[stBss] + FStreamSize[stBss],
      PeSectionAlignment);
  FTlsRva := Rva;
  FStreamRva[stTdata] := Rva;
  FStreamRva[stTbss] := Rva + PeAlignUp(FStreamSize[stTdata],
    FStreamAlign[stTbss]);
  if FHasTls then
    Rva := PeAlignUp(FStreamRva[stTbss] + FStreamSize[stTbss],
      PeSectionAlignment);
  FUnwRva := Rva;
  FStreamRva[stUnwind] := Rva;
  if FStreamSize[stUnwind] > 0 then
    Rva := PeAlignUp(Rva + FStreamSize[stUnwind], PeSectionAlignment);
  FOpdfRva := Rva;
  FStreamRva[stOpdf] := Rva;

  for I := 0 to FUnwStarts.Count - 1 do
  begin
    Patch32(stRdata, FPdataOff + Int64(I) * RuntimeFunctionSize,
      FTextRva + FUnwStarts[I]);
    Patch32(stRdata, FPdataOff + Int64(I) * RuntimeFunctionSize + 4,
      FTextRva + FUnwEnds[I]);
    Patch32(stRdata, FPdataOff + Int64(I) * RuntimeFunctionSize + 8,
      FRdataRva + FXdataOff);
  end;
  if (DebugPdbPath <> '') and (FDebugDirOff >= 0) then
  begin
    Patch32(stRdata, FDebugDirOff + 12, PeDebugTypeCodeView);
    Patch32(stRdata, FDebugDirOff + 16, FRsdsSize);
    Patch32(stRdata, FDebugDirOff + 20, FRdataRva + FDebugRsdsOff);
  end;

  { now the import tables and export table can be built where they live }
  if not FImpTable.IsEmpty() then
  begin
    Imports := FImpTable.Build(FRdataRva + FImpTableOff);
    for I := 0 to Length(Imports) - 1 do
      FStreams[stRdata].Bytes[FImpTableOff + I] := Ord(Imports[I]);
  end;
  if FExpTableOff >= 0 then
  begin
    for I := 0 to ExportSyms.Count - 1 do
    begin
      ExpRva := DefinedRva(ExportSyms[I], Found);
      if not Found then
        raise EPeLinker.Create('exported symbol ''' + ExportSyms[I] +
          ''' is not defined');
      FExpTable.Add(ExportSyms[I], ExpRva);
    end;
    ExportsBytes := FExpTable.Build(FRdataRva + FExpTableOff, DllEffName);
    for I := 0 to Length(ExportsBytes) - 1 do
      FStreams[stRdata].Bytes[FExpTableOff + I] := Ord(ExportsBytes[I]);
  end;
end;

function TPeLinker.SynthRva(const AName: string): Int64;
begin
  if AName = '__start_blaise_unwind' then
    Result := FStreamRva[stUnwind]
  else if AName = '__stop_blaise_unwind' then
    Result := FStreamRva[stUnwind] + FStreamSize[stUnwind]
  else if AName = '_tls_index' then
    Result := FStreamRva[stBss] + FTlsIndexOff
  else
    Result := 0;   { __ImageBase }
end;

function TPeLinker.DefinedRva(const AName: string;
  out AFound: Boolean): Int64;
var
  D: Int;
begin
  AFound := FDefIndex.TryGetValue(AName, D);
  if AFound then
    Result := FStreamRva[FDefStream[D]] + FDefOff[D]
  else
    Result := 0;
end;

{ The RVA a relocation against symbol ASymIdx of object AObjIdx resolves
  to.  AAbsolute is set for an SHN_ABS value or an unresolved weak
  reference, which are plain numbers, not image addresses. }
function TPeLinker.SymbolRva(AObjIdx, ASymIdx: Int; out AAbsolute: Boolean;
  const ACtx: string): Int64;
var
  Obj: TElfObjectFile;
  Sym: TRdSymbol;
  Flat, Imp: Int;
  Found: Boolean;
begin
  AAbsolute := False;
  Obj := FObjs[AObjIdx];
  Sym := Obj.Symbols[ASymIdx];
  if Sym.Shndx = SHN_ABS then
  begin
    AAbsolute := True;
    Result := Sym.Value;
    Exit;
  end;
  if Sym.Shndx <> SHN_UNDEF then
  begin
    { a global resolves to its canonical definition, so every reference
      reaches the same copy }
    if Sym.Bind <> STB_LOCAL then
    begin
      Result := DefinedRva(Sym.Name, Found);
      if Found then Exit;
    end;
    Flat := FSecFirst[AObjIdx] + Sym.Shndx;
    if FSecStream[Flat] < 0 then
      raise EPeLinker.Create(ACtx + ': symbol ' + Sym.Name +
        ' is in a section the image does not contain');
    Result := FStreamRva[FSecStream[Flat]] + FSecOff[Flat] + Sym.Value;
    Exit;
  end;
  if not ImportOverridesDefinition(AObjIdx, Sym.Name) then
  begin
    Result := DefinedRva(Sym.Name, Found);
    if Found then Exit;
  end;
  if IsSynthName(Sym.Name) then
  begin
    Result := SynthRva(Sym.Name);
    Exit;
  end;
  if FImpIndex.TryGetValue(Sym.Name, Imp) then
  begin
    Result := FTextRva + FThunkOff + Imp * ThunkSize;
    Exit;
  end;
  { an unresolved weak reference is zero }
  AAbsolute := True;
  Result := 0;
end;

procedure TPeLinker.Patch32(AStream: Int; AOff: Int64; AValue: Int64);
var
  B: TByteBuf;
begin
  B := FStreams[AStream];
  B.Bytes[AOff] := AValue and $FF;
  B.Bytes[AOff + 1] := (AValue shr 8) and $FF;
  B.Bytes[AOff + 2] := (AValue shr 16) and $FF;
  B.Bytes[AOff + 3] := (AValue shr 24) and $FF;
end;

procedure TPeLinker.Patch64(AStream: Int; AOff: Int64; AValue: Int64);
begin
  Patch32(AStream, AOff, AValue and $FFFFFFFF);
  Patch32(AStream, AOff + 4, (AValue shr 32) and $FFFFFFFF);
end;

procedure TPeLinker.ApplyRelocations;
var
  Oi, Ri, St, I: Int;
  Obj: TElfObjectFile;
  Rel: TRdReloc;
  Flat: Int;
  Off, P, S, Val: Int64;
  Abs: Boolean;
  Ctx, SymName: string;
begin
  for Oi := 0 to FObjs.Count - 1 do
  begin
    Obj := FObjs[Oi];
    Ctx := Obj.SourceName;
    for Ri := 0 to Obj.Relocs.Count - 1 do
    begin
      Rel := Obj.Relocs[Ri];
      Flat := FSecFirst[Oi] + Rel.TargetSection;
      St := FSecStream[Flat];
      if (St < 0) or FFoldedSec[Flat] then Continue;
      if IsNoBits(St) then
        raise EPeLinker.Create(Ctx + ': relocation into a NOBITS section');
      Off := FSecOff[Flat] + Rel.Offset;
      P := FStreamRva[St] + Off;
      SymName := Obj.Symbols[Rel.SymIndex].Name;
      case Rel.RelocType of
        R_X86_64_NONE: ;
        R_X86_64_PC32, R_X86_64_PLT32:
          begin
            S := SymbolRva(Oi, Rel.SymIndex, Abs, Ctx);
            Val := S + Rel.Addend - P;
            if (Val < -2147483648) or (Val > 2147483647) then
              raise EPeLinker.Create(Ctx + ': PC-relative relocation ' +
                'against ' + SymName + ' is out of range');
            Patch32(St, Off, Val);
          end;
        R_X86_64_64:
          begin
            S := SymbolRva(Oi, Rel.SymIndex, Abs, Ctx);
            if Abs then
              Patch64(St, Off, S + Rel.Addend)
            else
            begin
              Patch64(St, Off, FImageBase + S + Rel.Addend);
              FBaseRelocs.Add(P);
            end;
          end;
        R_X86_64_TPOFF32:
          begin
            S := SymbolRva(Oi, Rel.SymIndex, Abs, Ctx);
            Patch32(St, Off, S - FTlsRva + Rel.Addend);
          end;
        R_X86_64_32, R_X86_64_32S:
          raise EPeLinker.Create(Ctx + ': R_X86_64_32 relocation against ' +
            SymName + ': a 32-bit absolute address cannot be rebased in a ' +
            'PE image (a code-generation defect: Windows code must be ' +
            'position-independent)');
        R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX:
          raise EPeLinker.Create(Ctx + ': GOT relocation against ' +
            SymName + ' is not supported in a PE image');
      else
        raise EPeLinker.Create(Ctx + ': unsupported relocation type ' +
          IntToStr(Rel.RelocType) + ' against ' + SymName);
      end;
    end;
  end;

  { the thunks: jmp *slot(%rip) }
  for I := 0 to FImpNames.Count - 1 do
  begin
    Off := FThunkOff + I * ThunkSize;
    P := FTextRva + Off + 6;
    S := FImpTable.IatSlotRva(DllOf(FImportLib.GetItem(FImpNames[I])),
      FImpNames[I]);
    Patch32(stText, Off + 2, S - P);
  end;

  { the TLS directory and its four rebased pointers }
  if FHasTls then
  begin
    Off := FTlsDirOff;
    Patch64(stRdata, Off, FImageBase + FTlsRva);
    { The template covers .tbss as well, materialised as zeros, and the
      zero fill is 0: the loader in Windows 11 on ARM sizes the block from
      the raw data range alone, so .tbss counted only as zero fill left
      threadvars outside the allocation (heap corruption at exit). }
    Patch64(stRdata, Off + 8, FImageBase + FStreamRva[stTbss] +
      FStreamSize[stTbss]);
    Patch64(stRdata, Off + 16, FImageBase + FStreamRva[stBss] +
      FTlsIndexOff);
    Patch64(stRdata, Off + 24, FImageBase + FRdataRva + Off +
      PeTlsDirectorySize);
    Patch32(stRdata, Off + 32, 0);
    for I := 0 to 3 do
      FBaseRelocs.Add(FRdataRva + Off + I * 8);
  end;
  if FCatchAllUnwOff >= 0 then
  begin
    Patch64(stUnwind, FCatchAllUnwOff + 8, FImageBase + FTextRva);
    FBaseRelocs.Add(FUnwRva + FCatchAllUnwOff + 8);
  end;
end;

function TPeLinker.Link(const AEntrySym: string): string;
var
  W: TPeImageWriter;
  Found, ObjLive: Boolean;
  Entry, RelocRva: Int64;
  Relocs, RsrcBytes, MergedRes: string;
  Oi, Si: Int;
  Obj: TElfObjectFile;
  Sec: TRdSection;
begin
  if IsDll then
    FImageBase := PeDefaultDllImageBase
  else
    FImageBase := PeDefaultImageBase;
  MarkLiveSections(AEntrySym);
  PlaceSections();
  CollectDefinitions();
  CollectImports();
  CheckImportsExported();
  Layout();
  ApplyRelocations();
  if AEntrySym <> '' then
  begin
    Entry := DefinedRva(AEntrySym, Found);
    if not Found then
    begin
      if IsDll then
        Entry := 0
      else
        raise EPeLinker.Create('entry symbol ' + AEntrySym + ' is not defined');
    end;
  end
  else
  begin
    if IsDll then
      Entry := 0
    else
      raise EPeLinker.Create('entry symbol must be specified');
  end;

  W := TPeImageWriter.Create();
  try
    W.ImageBase := FImageBase;
    W.IsDll := IsDll;
    W.Subsystem := Subsystem;
    W.EntryRva := Entry;
    W.AddSection('.text', FTextRva, FStreamSize[stText],
      FStreams[stText].AsString(),
      PeScnCode or PeScnMemExecute or PeScnMemRead);
    RelocRva := PeAlignUp(FTextRva + FStreamSize[stText], PeSectionAlignment);
    if FStreamSize[stRdata] > 0 then
    begin
      W.AddSection('.rdata', FRdataRva, FStreamSize[stRdata],
        FStreams[stRdata].AsString(), PeScnInitialisedData or PeScnMemRead);
      if (DebugPdbPath <> '') and (FDebugDirOff >= 0) then
        W.SetCodeViewDebugInSection('.rdata', FDebugDirOff, FDebugRsdsOff);
      RelocRva := PeAlignUp(FRdataRva + FStreamSize[stRdata],
        PeSectionAlignment);
    end;
    if (FStreamSize[stData] > 0) or (FStreamSize[stBss] > 0) then
    begin
      if FStreamSize[stData] > 0 then
        W.AddSection('.data', FDataRva,
          FStreamRva[stBss] + FStreamSize[stBss] - FDataRva,
          FStreams[stData].AsString(),
          PeScnInitialisedData or PeScnMemRead or PeScnMemWrite)
      else
        W.AddSection('.data', FDataRva,
          FStreamRva[stBss] + FStreamSize[stBss] - FDataRva,
          '',
          PeScnUninitialisedData or PeScnMemRead or PeScnMemWrite);
      RelocRva := PeAlignUp(FStreamRva[stBss] + FStreamSize[stBss],
        PeSectionAlignment);
    end;
    if FHasTls then
    begin
      { the .tbss bytes follow the .tdata ones as zeros (see the TLS
        directory in ApplyRelocations) }
      FStreams[stTdata].PadTo(FStreamRva[stTbss] + FStreamSize[stTbss] -
        FTlsRva);
      W.AddSection('.tls', FTlsRva,
        FStreamRva[stTbss] + FStreamSize[stTbss] - FTlsRva,
        FStreams[stTdata].AsString(),
        PeScnInitialisedData or PeScnMemRead or PeScnMemWrite);
      RelocRva := PeAlignUp(FStreamRva[stTbss] + FStreamSize[stTbss],
        PeSectionAlignment);
    end;
    if FStreamSize[stUnwind] > 0 then
    begin
      W.AddSection('.blunw', FUnwRva, FStreamSize[stUnwind],
        FStreams[stUnwind].AsString(),
        PeScnInitialisedData or PeScnMemRead or PeScnMemWrite);
      RelocRva := PeAlignUp(FUnwRva + FStreamSize[stUnwind],
        PeSectionAlignment);
    end;
    if FStreamSize[stOpdf] > 0 then
    begin
      W.AddSection('.opdf', FOpdfRva, FStreamSize[stOpdf],
        FStreams[stOpdf].AsString(), PeScnInitialisedData or PeScnMemRead);
      RelocRva := PeAlignUp(FOpdfRva + FStreamSize[stOpdf],
        PeSectionAlignment);
    end;
    if (ManifestXml <> '') or (IconBytes <> '') or (ResBytes <> '') or
       (FObjs.Count > 0) then
    begin
      { Collect any .blaise.res bytes embedded inside live input/archive .o files }
      MergedRes := '';
      for Oi := 0 to FObjs.Count - 1 do
      begin
        Obj := FObjs[Oi];
        ObjLive := not FObjArchive[Oi];
        if not ObjLive then
          for Si := 0 to Obj.Sections.Count - 1 do
            if FLiveSec[FSecFirst[Oi] + Si] then
            begin
              ObjLive := True;
              Break;
            end;
        if not ObjLive then Continue;
        for Si := 0 to Obj.Sections.Count - 1 do
        begin
          Sec := Obj.Sections[Si];
          if (Sec.Name = '.blaise.res') and (Sec.Data <> '') then
          begin
            MergedRes := MergedRes + Sec.Data;
            while (Length(MergedRes) mod 4) <> 0 do
              MergedRes := MergedRes + #0;
          end;
        end;
      end;
      MergedRes := MergedRes + ResBytes;
      if (ManifestXml <> '') or (IconBytes <> '') or (MergedRes <> '') then
      begin
        RsrcBytes := BuildWindowsResourceSectionEx(RelocRva, ManifestXml, IconBytes, MergedRes);
        W.AddSection('.rsrc', RelocRva, Length(RsrcBytes), RsrcBytes,
          PeScnInitialisedData or PeScnMemRead);
        W.SetDirectory(PeDirResource, RelocRva, Length(RsrcBytes));
        RelocRva := PeAlignUp(RelocRva + Length(RsrcBytes),
          PeSectionAlignment);
      end;
    end;
    Relocs := BuildBaseRelocs(FBaseRelocs);
    if Length(Relocs) > 0 then
    begin
      W.AddSection('.reloc', RelocRva, Length(Relocs), Relocs,
        PeScnInitialisedData or PeScnMemRead or PeScnMemDiscardable);
      W.SetDirectory(PeDirBaseReloc, RelocRva, Length(Relocs));
    end;
    if not FImpTable.IsEmpty() then
    begin
      W.SetDirectory(PeDirImport, FImpTable.DirectoryRva,
        FImpTable.DirectorySize);
      W.SetDirectory(PeDirIat, FImpTable.IatRva, FImpTable.IatSize);
    end;
    if FExpTableOff >= 0 then
      W.SetDirectory(PeDirExport, FRdataRva + FExpTableOff,
        FExpTable.DirectorySize);
    if FHasTls then
      W.SetDirectory(PeDirTls, FRdataRva + FTlsDirOff, PeTlsDirectorySize);
    if FUnwStarts.Count > 0 then
      W.SetDirectory(PeDirException, FRdataRva + FPdataOff,
        FUnwStarts.Count * RuntimeFunctionSize);
    Result := W.Finish();
  finally
    W.Free();
  end;
end;

procedure TPeLinker.LinkToFile(const AEntrySym, AOutPath: string);
var
  Bytes, PdbBytes: string;
  FOut: TFileOutputStream;
  Oi, Si, Flat, PubCount: Int;
  Obj: TElfObjectFile;
  Sym: TRdSymbol;
  Pubs: array of TPdbPublicSym;
begin
  Bytes := Link(AEntrySym);
  if FileExists(AOutPath) then
    DeleteFile(AOutPath);
  FOut := TFileOutputStream.Create(AOutPath);
  try
    FOut.Write(PChar(Bytes), Length(Bytes));
    FOut.Flush();
  finally
    FOut.Close();
    FOut.Free();
  end;
  if DebugPdbPath <> '' then
  begin
    PubCount := 0;
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Symbols.Count - 1 do
      begin
        Sym := Obj.Symbols[Si];
        if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) or
           (Sym.Shndx = SHN_ABS) or (Sym.Shndx = SHN_COMMON) then Continue;
        if Sym.SymType <> STT_FUNC then Continue;
        Flat := FSecFirst[Oi] + Sym.Shndx;
        if FFoldedSec[Flat] or (FSecStream[Flat] <> stText) then Continue;
        Inc(PubCount);
      end;
    end;
    SetLength(Pubs, PubCount);
    PubCount := 0;
    for Oi := 0 to FObjs.Count - 1 do
    begin
      Obj := FObjs[Oi];
      for Si := 0 to Obj.Symbols.Count - 1 do
      begin
        Sym := Obj.Symbols[Si];
        if (Sym.Name = '') or (Sym.Shndx = SHN_UNDEF) or
           (Sym.Shndx = SHN_ABS) or (Sym.Shndx = SHN_COMMON) then Continue;
        if Sym.SymType <> STT_FUNC then Continue;
        Flat := FSecFirst[Oi] + Sym.Shndx;
        if FFoldedSec[Flat] or (FSecStream[Flat] <> stText) then Continue;
        Pubs[PubCount].Name := Sym.Name;
        Pubs[PubCount].Offset := FSecOff[Flat] + Sym.Value;
        Inc(PubCount);
      end;
    end;
    PdbBytes := BuildMinimalPdb70(FPdbGuid, Pubs);
    if FileExists(DebugPdbPath) then
      DeleteFile(DebugPdbPath);
    FOut := TFileOutputStream.Create(DebugPdbPath);
    try
      FOut.Write(PChar(PdbBytes), Length(PdbBytes));
      FOut.Flush();
    finally
      FOut.Close();
      FOut.Free();
    end;
  end;
end;

end.
