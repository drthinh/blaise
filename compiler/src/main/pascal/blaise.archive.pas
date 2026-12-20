{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

unit blaise.archive;

{ Deterministic GNU `ar` (`!<arch>`) static library archive writer.
  Emits archives readable by blaise.elfreader.ParseArchive / ReadArchiveFile
  and standard GNU binutils `ar` / `nm`, using the `//` long-name table for
  member names exceeding 15 bytes (or containing spaces). }

interface

uses
  SysUtils, Classes, Generics.Collections, streams,
  blaise.container.writer, blaise.elfreader, uStrCompat;

procedure WriteArchiveFile(const AOutPath: string; AMemberPaths: TStringList);

implementation

function PadRight(const S: string; AWidth: Int): string;
begin
  Result := StrHead(S, AWidth);
  while Length(Result) < AWidth do
    Result := Result + ' ';
end;

procedure PushArHeader(ABuf: TByteBuf; const ANameField: string; ASize: Int64);
var
  Hdr: string;
begin
  Hdr :=
    PadRight(ANameField, 16) +
    PadRight('0', 12) +
    PadRight('0', 6) +
    PadRight('0', 6) +
    PadRight('100644', 8) +
    PadRight(IntToStr(ASize), 10) +
    '`' + #10;
  ABuf.AppendBytes(Hdr);
end;

procedure WriteArchiveFile(const AOutPath: string; AMemberPaths: TStringList);
var
  Buf: TByteBuf;
  LongNames: string;
  MemberNames: TList<string>;
  MemberPayloads: TList<string>;
  MemberFields: TList<string>;
  I, NameOff: Int;
  Base, Payload: string;
  FOut: TFileOutputStream;
begin
  Buf := TByteBuf.Create();
  MemberNames := TList<string>.Create();
  MemberPayloads := TList<string>.Create();
  MemberFields := TList<string>.Create();
  try
    LongNames := '';
    for I := 0 to AMemberPaths.Count - 1 do
    begin
      Base := ExtractFileName(AMemberPaths.Strings[I]);
      if MemberNames.IndexOf(Base) >= 0 then
        Continue;
      Payload := ReadWholeFile(AMemberPaths.Strings[I]);
      MemberNames.Add(Base);
      MemberPayloads.Add(Payload);
      if (Length(Base) <= 15) and (StrPos('/', Base) < 0) and
         (StrPos(' ', Base) < 0) then
        MemberFields.Add(Base + '/')
      else
      begin
        NameOff := Length(LongNames);
        LongNames := LongNames + Base + '/' + #10;
        MemberFields.Add('/' + IntToStr(NameOff));
      end;
    end;

    Buf.AppendBytes('!<arch>' + #10);
    if LongNames <> '' then
    begin
      PushArHeader(Buf, '//', Length(LongNames));
      Buf.AppendBytes(LongNames);
      if (Length(LongNames) and 1) <> 0 then
        Buf.PushByte(10);
    end;
    for I := 0 to MemberPayloads.Count - 1 do
    begin
      Payload := MemberPayloads[I];
      PushArHeader(Buf, MemberFields[I], Length(Payload));
      Buf.AppendBytes(Payload);
      if (Length(Payload) and 1) <> 0 then
        Buf.PushByte(10);
    end;

    if FileExists(AOutPath) then
      DeleteFile(AOutPath);
    FOut := TFileOutputStream.Create(AOutPath);
    try
      Payload := Buf.AsString();
      if Length(Payload) > 0 then
        FOut.Write(PChar(Payload), Length(Payload));
      FOut.Flush();
    finally
      FOut.Close();
      FOut.Free();
    end;
  finally
    MemberFields.Free();
    MemberPayloads.Free();
    MemberNames.Free();
    Buf.Free();
  end;
end;

end.
