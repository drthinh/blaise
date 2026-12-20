{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

unit runtime.start.minimal.windows;

// Minimal Windows x86_64 startup selected by --minimal-startup:
// calls main(0, nil) and exits cleanly via _RunAtExitAndExit without
// registering the VEH fault handler, UTF-8 console code-page switch, or
// TLS-index check.

interface

procedure _start; cdecl;

implementation

function main(Argc: Int32; Argv: Pointer): Int32; external name 'main';
procedure _RunAtExitAndExit(Code: Int32); external name '_RunAtExitAndExit';

procedure _start; cdecl;
begin
  _RunAtExitAndExit(main(0, nil));
end;

end.
