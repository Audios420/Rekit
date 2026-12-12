# Third-party software in rekit

rekit itself is MIT licensed (LICENSE). The built-in decompiler
(`rekit-decomp`, source in engine/) contains:

## Ghidra decompiler and x86 processor specifications

- Source: https://github.com/NationalSecurityAgency/ghidra, release 12.2
  (`Ghidra/Features/Decompiler/src/decompile/cpp`, `Ghidra/Processors/x86/data/languages`),
  unmodified. `x86.sla` and `x86-64.sla` are compiled from the included `.slaspec`
  files with Ghidra's own SLEIGH compiler.
- License: Apache License 2.0. Full text: engine/ghidra/LICENSE (installed as
  licenses/Ghidra-LICENSE.txt). Notice: engine/ghidra/NOTICE (licenses/Ghidra-NOTICE.txt):
  "This product includes software developed at National Security Agency (https://www.nsa.gov)".

## zlib 1.3.1 (subset, as bundled by Ghidra)

- Source: engine/ghidra/zlib, unmodified apart from Ghidra's header comments.
- License: zlib license, reproduced at the top of engine/ghidra/zlib/zlib.h.
  Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler.

## The rekit window (desktop/)

Built with Tauri (MIT or Apache-2.0) and its Rust dependencies, each under its
own license as listed in desktop/Cargo.lock.
