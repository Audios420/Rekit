# rekit-decomp: the built-in decompiler

`rekit decompile` needs no Java and no Ghidra install: this program is
Ghidra's C++ decompiler engine (the part of Ghidra that turns machine code
into C) driven by rekit.

- `ghidra/cpp/`: Ghidra 12.2's decompiler source, unmodified
  (`Ghidra/Features/Decompiler/src/decompile/cpp`). Apache License 2.0:
  see `ghidra/LICENSE` and `ghidra/NOTICE`.
- `ghidra/zlib/`: the zlib 1.3.1 subset Ghidra bundles (zlib license, in `zlib.h`).
- `specs/Ghidra/Processors/x86/data/languages/`: Ghidra's x86 and x86-64
  processor and compiler descriptions (Apache 2.0). `x86.sla` and
  `x86-64.sla` are compiled from the `.slaspec` files with Ghidra's SLEIGH
  compiler (`sleigh_opt x86-64.slaspec x86-64.sla`), built from the same source.
- `rekit_decomp.cc`: rekit's driver. It reads a request file from rekit
  (sections, functions, imports, globals, strings, functions to decompile),
  loads the bytes at their addresses, and prints C for each function.
- `src/main.rs`, `build.rs`: build it with `cargo build --release`
  (needs a C++ compiler: MSVC on Windows, g++ or clang elsewhere).

rekit looks for `rekit-decomp` and a `specs` folder next to itself
(the installer puts them there), or uses `REKIT_DECOMP` / `REKIT_SPECS`.

Compared with full Ghidra there is no whole-program Java analysis first, so
Windows API types and library signatures aren't applied: expect more
`undefined4` and `param_1`. With Ghidra installed, rekit uses it instead
(`--with builtin` / `--with ghidra` choose).
