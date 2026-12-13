# Roadmap

## v0.1: inspect (done)
- [x] PE / PE32+ and ELF32/64 parsing, hostile-input safe
- [x] info, sections, imports, symbols, strings, hexdump, `--json`
- [x] Build hints: .NET, Unity, UPX, Python runtime, VB6, Go, DWARF, stripped
- [x] x86/x86-64 disassembly behind the `disasm` feature

## v0.2: understand code (done)
- [x] Import slots (PE IAT, ELF GOT via relocations); calls named `KERNEL32!ExitProcess`
- [x] Recursive-descent function discovery with tail calls and no-return imports
- [x] Import thunks / PLT stubs named; `main` found in stripped glibc binaries
- [x] PE x64 `.pdata` function starts; prologue scan for uncalled functions
- [x] Cross-references to functions, imports, strings and addresses
- [x] `functions`, `xrefs`, `callgraph` (text / JSON / Graphviz) commands
- [x] PE resources: moved to v0.3

## v0.3: structure (done)
- [x] ELF `.eh_frame` function ranges (all 188 of ls's FDEs, 2,345 of bash's)
- [x] Jump tables: gcc/clang PIC, MSVC RVA, absolute pointers; bounds check required
- [x] No-return inference for internal functions; exact unwind ranges limit the walk
- [x] Basic blocks and control-flow graphs; `rekit cfg` (text / JSON / Graphviz with disassembly)
- [x] Project file `FILE.rekit.json`: `rename`, `comment`, `notes`, applied everywhere
- [x] PE version info (ProductName, CompanyName, FileVersion...) in `info`
- [ ] Moved to v0.4: Mach-O; other PE resources (icons, embedded files)

## v0.4: decompile (done)
- [x] `rekit decompile`: Ghidra headless for native code, ilspycmd for .NET (auto-selected)
- [x] Cached Ghidra project per binary: import/analyze once, then read-only runs in seconds
- [x] rekit's names and your renames applied in Ghidra before decompiling
- [x] Address-offset detection (probe bytes) for files Ghidra rebases
- [x] `--all --out DIR`: one .c per function plus index.json; .NET `--out` writes a C# project
- [x] Timeouts, tool discovery (flags, env vars, PATH, common install folders), clear errors
- [ ] Python: detect PyInstaller archives, extract .pyc

## v0.5: batch mode (done)
- [x] `rekit batch init | plan | run`, ported from the REA automation kit
- [x] JSON rules: pipelines per file type, read-only allowlist, external tools gated
- [x] Steps as isolated subprocesses with deadlines; foreach with pattern-checked values
- [x] Audit log, summaries, per-step JSON outputs, skip-finished state, run lock
- [x] SHA-256 file identity (dependency-free)

## v0.5.1: Windows installer (done)
- [x] Inno Setup installer: per-user or all-users install, optional PATH entry, Start menu shortcuts, clean uninstall
- [x] `installer/build.ps1` (local build) and a GitHub Actions workflow that builds, tests, packages and test-installs
- [x] Fix: decompile passed `\\?\` paths on Windows (now plain absolute paths)

## v0.5.2: localhost web page (done)
- [x] `rekit serve [--port N] [--open]`: the Automatic page on http://localhost (127.0.0.1 only)
- [x] Start menu shortcut "rekit Automatic (web page)"
- [ ] Next: let the page call rekit itself (functions, batch, decompile) through a local API

## v0.6: source you can build (done)
- [x] `rekit export FILE --out DIR`: decompiled code as a project that compiles and runs
- [x] .NET: ILSpy C# project (.csproj), checked with `dotnet build` when the SDK is installed
- [x] Native: `ghidra.h` (every Ghidra type and CONCAT/SUB/ZEXT/SEXT/CARRY macro), `globals.h`/`globals.c` for DAT_/PTR_/s_ placeholders, `types.h` for unknown structs, `functions.h` prototypes, one .c per function
- [x] Start-up/CRT code and import thunks left out; `main` becomes `original_main`, called from `app/main.c`
- [x] Per-function compile check (gcc or clang, flags probed for gcc 14 / clang 16+ strictness) and BUILD_REPORT.md
- [x] Makefile (`make run`, `make test`) and CMakeLists.txt that build only what compiles, plus a test harness
- [x] Initial values of DAT_ globals (numbers, tables, strings, pointers) copied from the file's data sections (built-in engine)
- [x] Recovered structures defined in types.h, fields at their offsets (built-in engine)
- [ ] Next: the same for full Ghidra (export its data types and globals from RekitDecompile.java)

## v0.7: AI assistants (done)
- [x] `rekit mcp`: MCP server over stdio for Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI...
- [x] 16 tools: info, sections, imports, symbols, strings, functions, disasm, xrefs, callgraph, cfg, hexdump, decompile, notes, rename, comment, export
- [x] Folder allowlist (`--root`), argument checking, per-call timeouts, output cap; `--print-config` setup snippets
- [ ] Next: MCP prompts ("explain this function", "find the save-file format"); let the web page talk to an AI

## v0.8: the rekit window (done)
- [x] Desktop app (Tauri) in the dark, blue-accent style: Start, Workspace, Automatic
- [x] Decompile / Disassembly / Graph / Hex views, inspector with rename and comment, callers and callees, go-to
- [x] Automatic runs with per-file results and a summary.md; Settings for Ghidra and ilspycmd
- [x] Installed with a Start menu entry; runs the bundled rekit CLI for every step
- [x] Graph view with real edges: laid-out flow graph (blocks) and call graph, pan/zoom
- [x] Tabs for several open files, restored on the next start
- [x] Live log of long runs (decompile, export, Ghidra analysis) with Cancel; `REKIT_PROGRESS=1` makes rekit report progress

## v0.9: built-in decompiler (done)
- [x] Ghidra's C++ decompiler engine compiled into `rekit-decomp` (engine/): no Java, no Ghidra install
- [x] rekit hands it sections, functions, renames, imports, globals and strings; Ghidra type names in the output
- [x] Default for native x86/x64 when Ghidra isn't installed; `--with builtin|ghidra`; used by decompile, export, the window, MCP
- [x] x86/x64 SLEIGH specs compiled with Ghidra's SLEIGH compiler; Apache 2.0 notices shipped
- [x] Prototypes for ~430 common Windows API and C library functions; no-return imports
- [x] Structure recovery: pointer-parameter accesses joined across calls, second pass with typed parameters
- [x] Globals named DAT_/PTR_ and typed; read-only data folded into constants; tables the code points at named
- [ ] Next: ARM specs; jump-table hints from rekit's own analysis; float globals passed only to varargs calls

## v0.10: get the source back (in progress)
- [x] `rekit recover FILE`: detect the file type and take the right path to its source; `--detect` to only look
- [x] .NET and Unity (Mono) through ILSpy; native code through `export`; UPX unpacked first when `upx` is installed
- [x] Python: PyInstaller (CArchive + PYZ; checked with PyInstaller 6 on Python 3.8 and 3.13, older layouts read but untested), py2exe zips, single .pyc; uncompyle6 / decompyle3 / pycdc
- [x] Python: recompile check with the matching Python marks each module "verified" when the bytecode is identical
- [x] Java: .jar, .class and jars wrapped in an .exe, through Vineflower or CFR
- [x] Scripts packed into an .exe or zip (LÖVE, Lua, JS...): extracted as the original files
- [x] Android: .apk, .aab, .xapk/.apks/.apkm and .dex through jadx (Android Studio project) and apktool; Unity Mono and Xamarin/MAUI assemblies (incl. compressed assembly stores) through ILSpy; React Native bundles (Hermes through hermes-dec); Flutter, IL2CPP and the app's own .so libraries routed to the right tool
- [ ] Next for Android: Dart (Flutter) names via blutter; ARM native code once the built-in decompiler has ARM specs
- [x] RECOVERY.md with how close the result is, per-module results and next steps
- [x] Old programs: MS-DOS (MZ), 16-bit Windows 3.x / OS/2 (NE, with imports, exports and fixups), DOS-extender LE/LX; 16-bit code decompiles through the engine's 16-bit protected-mode model (segment << 16 | offset addresses), with relocations applied and CS/DS tracked
- [x] Installers and archives: Inno Setup (innoextract), NSIS, .7z/.rar/.cab/.msi and self-extractors (7-Zip), self-extracting zips (built in); Recover unpacks and recovers the main program inside, Automatic runs on every program inside
- [ ] Next for old programs: LE/LX fixups; DOS packers (LZEXE, PKLITE, EXEPACK) unpacked first; Borland overlays; InstallShield data1.cab (unshield); Inno Setup 6.4+ once innoextract supports it
- [x] The window: "Get the source back" drop zone, File › Recover source…, a Recover button in the workspace
- [ ] Next: py2exe's main script (PYTHONSCRIPT resource); VB6 forms and P-code; Java compile check; ship pycdc and Vineflower with the installer

## v0.10: first-run help (in progress)
- [x] Update notice: daily check of GitHub Releases, bar with What's new and Download, Skip this version, Settings toggle and Check now (notify only)
- [x] Getting-started tour on first launch (Start, then workspace on the first file), replay from Help

## v0.10: Explain with Claude (in progress)
- [x] Explain button in the window's inspector: summary, suggested name, function comment, instruction comments
- [x] Tick, edit and apply suggestions through `rename` / `comment`; replaced comments are shown first and left unticked
- [x] Settings › AI: API key in the OS credential store (or `ANTHROPIC_API_KEY`), model and effort
- [x] Structured JSON answers, refusal fallback, plain-English errors (bad key, rate limit, busy, offline)
- [ ] Next: explain a whole call chain; MCP prompt "explain this function" for AI clients

## v0.10: Clean up and Make it build with Claude (in progress)
- [x] Claude works through a whole recovered source folder on a copy, with rekit's tools: list, read, search, edit, rename a symbol everywhere, run the build check
- [x] Clean up: names, comments, readable decompiled code; Make it build: fix errors until the build check passes
- [x] Build check per project kind: C/C++ compiler on each file, `dotnet build`, Python's compiler, javac; build files can't be changed by Claude
- [x] Cost estimate before a run (per model, from the source's size), a spend cap it never passes, live cost while it runs, AI_REPORT.md at the end
- [x] Desktop dialog (File › Improve source with Claude, and after Export / Recover); on the web, a server job in Runs that keeps going after the tab closes
- [ ] Next: run it as an Automatic step; apply Claude's renames back into the rekit project file; a real-run check of estimates against actual cost

## v0.10: rekit on a server (website)
- [x] `rekit-web` (server/): the desktop window's screens in a browser, over an HTTP API that runs rekit's own commands
- [x] Password sign-in (session cookie, lockout after 5 wrong tries), only files in the data folder, key kept on the server
- [x] Uploads (file picker and drag-and-drop), folders download as .zip, live progress streamed to the log
- [x] Docker image with the built-in decompiler, ILSpy, Vineflower, pycdc, UPX; Caddy for automatic HTTPS
- [ ] Next: a file manager page (see and delete uploads and results); more than one user

## Later
- [ ] Code-sign the Windows build (removes the SmartScreen warning)
- [ ] Mach-O parsing (headers, segments, symbols, dyld imports)
- [ ] Switch tables without an immediate bounds check; computed gotos
- [ ] Other PE resources (icons, embedded files)

## v0.5: interface
- [ ] `rekit serve`: local HTTP + JSON API
- [x] Tauri desktop app (v0.8)
- [x] MCP server so an AI agent can drive rekit's commands (v0.7)
