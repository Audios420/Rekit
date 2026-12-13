# rekit

A small reverse engineering toolkit in Rust. It opens Windows (.exe/.dll) and
Linux (ELF) executables and tells you what they are and how they were built.
It lists their sections, imports, symbols and strings, and hexdumps raw bytes.
It also **finds every function** in x86 code, even in stripped binaries.
It shows who calls what, and disassembles with real names for calls,
imports and strings.

The core has **zero dependencies**. Disassembly is an optional feature that
uses the pure-Rust [`iced-x86`](https://crates.io/crates/iced-x86) decoder.

## Build

```bash
cargo build --release                    # core only
cargo build --release --features disasm  # with the x86/x86-64 disassembler
cargo test
```

The binary is `target/release/rekit`.

## Install on Windows

Download `rekit-<version>-setup-x64.exe` and run it. It installs for your user
account without admin rights; "install for all users" is offered too. It
offers to add rekit to PATH and adds Start menu shortcuts, including a
**rekit command prompt**. Uninstall from Settings › Apps, which also removes
the PATH entry.

Getting the installer:

- **GitHub Actions** (no setup): push this repo to GitHub. The
  `windows-installer` workflow builds and tests rekit on Windows, makes the
  installer, test-installs and uninstalls it, and uploads it as an artifact.
  Push a tag such as `v0.5.1` and it is also attached to a GitHub Release.
- **On your own PC**: install Rust (https://rustup.rs) and Inno Setup 6
  (`winget install JRSoftware.InnoSetup`), then run
  `powershell -ExecutionPolicy Bypass -File installer\build.ps1`.
  Add `-Test` to run the tests first. The installer lands in `installer\output\`.

The build isn't code-signed, so SmartScreen may show "unknown publisher".

## Use

```bash
rekit info game.exe                  # format, arch, entry, and build hints (.NET, Unity, UPX, Python...)
rekit sections game.exe
rekit imports game.exe --grep d3d    # what it calls from other DLLs
rekit symbols game.exe               # exports / symbol table
rekit strings game.exe --min 6       # ASCII + UTF-16 text, with the section each was found in
rekit hexdump game.exe --addr 0x401000 --len 64
rekit disasm game.exe                # from the entry point, calls/imports/strings named
rekit disasm game --at main --until-ret

# code analysis (needs --features disasm)
rekit functions game.exe --sort size # every function: size, callers, how it was found
rekit xrefs game.exe --to "HIGH SCORE"   # which code uses this string
rekit xrefs game.exe --to MessageBoxA    # who calls this import (directly or via thunks)
rekit callgraph game.exe --at main
rekit callgraph game.exe --dot | dot -Tsvg > calls.svg
rekit cfg game.exe --at main --dot | dot -Tsvg > main.svg   # blocks with their disassembly

# decompile (needs Ghidra or ilspycmd installed; see below)
rekit decompile game.exe --at main          # C via Ghidra, with rekit's names
rekit decompile game.exe --all --out src/   # every function, one .c file each
rekit decompile Game.dll --out csharp/      # .NET: a C# project via ILSpy

# your notes, saved in game.exe.rekit.json and used by every command
rekit rename game.exe 0x401230 update_player
rekit comment game.exe 0x401248 "subtracts a life here"
rekit notes game.exe
```

### How functions are found

1. **Seeds the file vouches for:** entry point, symbols, exports, PE x64 `.pdata` and ELF `.eh_frame`. The last two give exact function ranges and survive stripping.
2. **Recursive descent:** every direct `call` target becomes a function. Every branch is followed. Jumps to another function, or backwards past the start, are tail calls.
3. **Import awareness:** calls through IAT/GOT slots resolve to `KERNEL32!ExitProcess` or `printf`. Stubs that only `jmp [import]` become `j_Name` (PE) or `name@plt` (ELF). Calls to no-return imports (`exit`, `abort`, `ExitProcess`, ...) end the path, so the data that follows isn't decoded as code.
4. **No-return inference:** each callee is analyzed before its call site, so calls to internal functions that never return (`fatal_error`, `die`) end the caller's path too.
5. **Switch statements:** jump tables are recovered from the bounds check plus the table base, in the gcc/clang PIC, MSVC RVA and absolute-pointer layouts.
6. **Pointers:** `lea reg, [code address]` seeds a function (callbacks, vtables, `main`).
7. **`main` in stripped Linux binaries:** the function `_start` hands to `__libc_start_main`.
8. **Prologue scan:** `endbr64` / `push rbp; mov rbp, rsp` after padding finds functions nothing references directly.

Add `--json` to any command for machine-readable output. Errors print
`{"ok": false, "error": ...}` and exit 1. Usage errors exit 2.

## The rekit window

The installer adds **rekit** to the Start menu: a desktop window over the same engine.

- **Start:** drop a program (or browse); recent files; which decompilers are installed.
- **Workspace:** Functions / Imports / Strings on the left; Decompile, Disassembly, Graph
  and Hex in the middle; an inspector on the right to rename, comment, and jump to callers
  and callees. Ctrl K goes to an address or name; 1–4 switch views.
- **Tabs:** open several files at once (Ctrl O takes more than one, or drop several on the
  window). Each tab keeps its own view, selection and results; Ctrl Tab switches, Ctrl W
  closes, and the tabs come back the next time you start rekit.
- **Graph:** *Blocks* lays out the function's control flow as boxes and arrows (green taken,
  red not taken, dashed loops back); *Calls* shows who calls the function and what it calls,
  a few levels deep; click a box to go there. Drag to pan, Ctrl + wheel to zoom, 0 to fit.
- **Log:** every step is logged as the rekit command it ran. Long runs (decompile, export,
  Ghidra's first analysis) stream their progress into it live, with a timer and a Cancel
  button that stops rekit and the tools it started. Ctrl J shows or hides it.
- **Automatic:** drop many files, tick the steps, and get a report (and source projects)
  in `Documents\rekit\runs`.
- **Explain with Claude** (inspector): asks Claude what the selected function does and
  suggests a name, a function comment and a few instruction comments. You tick which to
  keep and edit them; Apply saves them with `rename` / `comment`, like the inspector does.
  Needs your Anthropic API key (Settings › AI; kept in Windows Credential Manager, or set
  `ANTHROPIC_API_KEY`). Default model Claude Opus 5.5 at medium effort; Sonnet, Haiku and
  Fable can be picked there. Only when you click it, the function's decompiled C,
  disassembly and the names of its callers and callees go to Anthropic; nothing else
  leaves the computer.
- **Clean up / Make it build with Claude** (File › Improve source with Claude…, or the
  button after Export source or Recover source): Claude works through a whole recovered
  source folder. *Clean up* renames functions, globals and variables across the project,
  adds comments and makes decompiled code read like source. *Make it build* runs the build
  check, fixes the errors in the source and repeats until it builds or only unfixable
  errors are left. Before it starts you see an **estimated cost** (a range, from the size of
  the source, for each model) and set a **spend cap**: the run stops before a request that
  could take it past the cap, and the dialog shows what it has cost so far. Claude works on a
  copy (`NAME-ai-cleanup` / `NAME-ai-build` next to the folder) and writes `AI_REPORT.md`
  there: its summary, every rename and changed file, the cost, and the build before and
  after. It has a few tools rekit gives it (list, read, search, edit files, rename a symbol
  everywhere, run the build check) and can't run commands of its own; build files
  (Makefile, .csproj...) can't be changed by it. The build check is the C compiler on each
  file (gcc or clang; on Windows install LLVM for clang), `dotnet build` for C#, Python's
  compiler for .py files, or javac. The source folder you pick goes to the agent doing the run.
- **Several AI agents, with handoff** (Settings › AI › Agents): list the models rekit may use,
  in order: Claude through your Anthropic key first, then any others (another Claude model,
  OpenAI, OpenRouter or any OpenAI-compatible service, or a local Ollama / LM Studio model),
  each with its own key, its own spend cap per run and, if rekit doesn't know it, its price.
  Explain asks the next one when one doesn't answer. In Clean up / Make it build, when the
  agent at work runs out (no credit, quota or rate limit, its own cap, an error), rekit
  pauses, writes `HANDOFF.md` in the copy (what's done, the latest build check, what the agent
  said, what's left) and the next agent carries on from there. If every agent runs out, the
  run stops with the handoff saved and **Resume** continues it later. The estimate is shown
  for each agent, the spend cap covers all of them together, and `AI_REPORT.md` lists what
  each did and spent.

- **First launch:** a short tour (four tips on Start, four more when you open your first
  file). Esc skips it; Help › Getting-started tour shows it again.
- **Updates:** once a day the window asks GitHub which rekit release is newest. When a newer
  one is out, a bar under the menu says so, with What's new and a Download link to the
  release page. rekit never downloads or installs anything itself, and it sends no files or
  data. Turn the check off, or check now, in Settings. The repo it checks is set at build
  time: GitHub Actions uses its own repo, `installer\build.ps1` uses the clone's `origin`
  remote, or set `REKIT_UPDATE_REPO=owner/name`. The repo's releases must be public.

It's a Tauri app in `desktop/` (HTML/CSS/JS in `desktop/ui/`), and it runs the `rekit`
program next to it with `--json` for everything, so the window and the command line always
agree. The AI features are the parts that aren't rekit commands: `desktop/src/ai.rs`
(Explain) and `desktop/src/agent_core.rs` (Clean up / Make it build: the tool loop, the
build check, prices and the cost estimate) call the Anthropic Messages API from the Rust
side (the page never sees the key), and their tests run against a fake API server
(`cd desktop && cargo test`). Build: `cd desktop && cargo build --release` (Windows needs WebView2, built into
Windows 11; Linux needs the webkit2gtk packages Tauri lists).

## Web page on localhost

```bash
rekit serve            # http://localhost:8080
rekit serve --port 9000 --open
```

This serves the Automatic page (`web/index.html`, compiled into the binary):
the Analyze ▾ › Automatic… menu, a drop zone, step-by-step progress and
results. It binds to 127.0.0.1 only. Dropped files are read by the browser
itself (format, sections, imports, strings, SHA-256), and nothing is uploaded.
Function discovery and decompiling are marked "desktop" and are still run with
the CLI or `rekit batch`.

## On your own server (a website)

`server/` runs the rekit window as a website on a Linux VPS: the same screens,
in any browser, behind a password and HTTPS. Files are uploaded to your server
and analyzed there; results download as .zip files. One Docker command sets up
rekit, its decompiler, ILSpy, Vineflower and pycdc, with Caddy getting the HTTPS
certificate for your domain. Step-by-step guide: [server/README.md](server/README.md).

## Batch mode

Analyze a whole folder of files unattended, for example overnight from cron.
This carries over the REA automation kit's design, now running rekit's own
commands:

```bash
rekit batch init --dir work        # writes work/rekit-batch.json, work/inbox/, work/runs/
cp old_builds/*.exe work/inbox/
rekit batch plan --dir work        # the exact commands each file will get
rekit batch run  --dir work        # run; finished files are skipped next time (--force redoes them)
```

`rekit-batch.json` decides what runs:

- **Pipelines per file type.** Classification uses rekit's own parse
  (`dotnet`, `PE`, `ELF`, `Mach-O`, `any`). Each pipeline is a list of steps
  (`info`, `strings`, `functions`, ...). Steps can be `optional`, and each can
  have its own `timeout_seconds`.
- **Only read-only commands.** `rename`, `comment` and `batch` are refused, as
  is the `--out` flag. `decompile` starts Ghidra/ILSpy, so it runs only with
  `"allow_external_tools": true`. Tool paths go in `policy.ghidra` /
  `policy.ilspy`.
- **`foreach`** feeds values from one step's JSON into another, e.g.
  disassemble the 10 biggest functions. Values must match a fixed pattern
  (`address`, `symbol`, `decimal`) and may not start with `-`, and nothing
  passes through a shell.
- **Each step is its own process** with a deadline, so a malformed file can only
  fail its own step.

Each run writes `runs/<UTC time>/`: `audit.jsonl` (every step's command, exit
code and time), `summary.md` / `summary.json`, and one folder per file with
each step's JSON output, marked `untrusted_content`. Files are identified by
SHA-256, and a lock stops two runs from colliding.

Example cron line (every night at 2:17):

```
17 2 * * * cd /home/me/work && rekit batch run >> runs/cron.log 2>&1
```

## Decompiling

**Native x86 and x64 code decompiles out of the box.** rekit ships Ghidra's C++
decompiler engine as a small helper program (`rekit-decomp`, in `engine/`): no Java and
no Ghidra install needed.

```
rekit decompile mygame.exe --at main
```

It gets rekit's own knowledge of the file (sections, functions and your names, imports,
globals, strings, the tables the code points at), so the C uses names and string literals.
On top of that the built-in engine adds:

- **Signatures for about 430 common Windows API and C library functions** (kernel32,
  user32, gdi32, advapi32, winmm, msvcrt/ucrt, glibc), so calls read
  `hFile = CreateFileA("save.dat",0x40000000,0,(LPSECURITY_ATTRIBUTES)0x0,2,0x80,(HANDLE)0x0);`
  with typed variables, and functions like `exit` are known never to return. The list is
  plain text in `src/decompile/prototypes.h`; add your own there.
- **Structures** (`decompile --all` and `export`): rekit reads how each function uses its
  pointer parameters (`*(int *)(param_1 + 0x1c)`), joins the ones passed from function
  to function, and decompiles those functions again with a structure type, so the C
  reads `param_1->field_0x1c`.
- **Globals named and typed**: `DAT_00403010` / `PTR_00403020` like Ghidra, with the
  type the code uses them as.

Full Ghidra's whole-program Java analysis can still find more. If Ghidra is installed,
rekit uses it instead; `--with builtin` or `--with ghidra` choose explicitly.
`--no-structs` skips the structure pass; `REKIT_DECOMP_LOG=file` keeps the engine's
request and warnings for debugging.

Full Ghidra and ILSpy, when you want them:

- **Native code (C/C++):** [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases), run headless. Install it (it needs a 64-bit JDK), then pass `--ghidra <install folder>` or set `GHIDRA_INSTALL_DIR`.
  The first `decompile` of a file imports and analyzes it into a cached Ghidra project (`~/.cache/rekit`), which can take a few minutes for a big game. After that each run reuses the cache read-only and takes seconds. `--fresh` rebuilds it.

  rekit's own code analysis (functions, xrefs, CFG) is cached the same way, in `~/.cache/rekit/analysis`, keyed by the file's SHA-256, for any file that takes more than a moment to analyze. Later commands on the same file, each MCP call and each click in the window, load it instead of analyzing again. `--fresh` skips it; the oldest entries are removed past 64 files or 2 GB.
  rekit passes its own function names and your `rename`s to Ghidra, so the C uses them. It also works out the address offset when Ghidra loads the file at a different base (e.g. 0x100000 for Linux PIE).
- **.NET (C#, VB.NET, Unity's Assembly-CSharp.dll):** ILSpy's command-line tool, `dotnet tool install --global ilspycmd`. rekit picks it automatically for .NET files. You get near-original C#, usually with the original names.

`rekit info` tells you which one your file needs.

## Getting the source back (drop in a file)

```
rekit recover mygame.exe            # writes mygame-source/ next to it
rekit recover mygame.exe --detect   # only say what it is and what you'd get
```

In the window: drop the file on **Get the source back** on the Start screen (or File ›
Recover source…). rekit works out what the program was made with and takes the right path:

| What the file is | What comes back | How close |
|---|---|---|
| .NET (C#, VB.NET, XNA, MonoGame) | C# project via ILSpy | near-original |
| Unity (Mono): `Game.exe` + `Game_Data/Managed` | C# project per game DLL via ILSpy | near-original |
| PyInstaller .exe, py2exe zip, .pyc | `.py` files via uncompyle6 / decompyle3 / pycdc | near-original, **verified** per module when the matching Python is installed |
| Java .jar / .class, or a jar wrapped in an .exe (Launch4j) | `.java` files via Vineflower or CFR | near-original |
| Scripts packed into an .exe or zip (LÖVE `.love`, Lua, JS, Python source) | the files themselves | original |
| Native C/C++, VB6 native, Delphi, Go… | C project via the built-in decompiler (as `export`) | reconstruction |
| MS-DOS `.exe` (16-bit real mode), 16-bit Windows 3.x / OS/2 (NE) | C project via the built-in decompiler's 16-bit mode; addresses read as segment:offset (`0x10000234` is 1000:0234), Windows 3.x API calls by name | reconstruction |
| 32-bit DOS-extender programs (DOS/4GW, LE/LX), VxDs | C project via the built-in decompiler (globals can read as 0: LE fixups aren't applied yet) | reconstruction |
| Installers and archives: Inno Setup, NSIS, self-extracting zip/7z/RAR/cabinet (IExpress), `.7z`, `.rar`, `.cab`, `.msi`, DOS self-extractors (PKSFX, LHA, ARJ) | unpacked into `files/`, then the main program inside is recovered into `<name>-source/` | whatever the program inside allows |
| Unity IL2CPP | nothing to recover as C#; says what to use instead | — |
| Android app: `.apk`, `.aab`, `.xapk`/`.apks`/`.apkm`, `.dex` | Android Studio project via jadx (Java source from Java or Kotlin, decoded manifest and resources), plus apktool's smali when installed | near-original |
| Android + Unity (Mono) or Xamarin / .NET MAUI | the Java shell, plus a C# project per app assembly via ILSpy (compressed Xamarin assembly stores are unpacked) | near-original |
| Android + React Native | the JavaScript bundle as is; a Hermes bytecode bundle via hermes-dec | original (JS) / reconstruction (Hermes) |
| Android + Flutter, or Unity IL2CPP | the Java shell and assets, plus libapp.so / libil2cpp.so + global-metadata.dat pulled out for blutter / Il2CppDumper | reconstruction |
| Android + Cordova / Capacitor / Ionic | the web app's HTML, CSS and JavaScript | original |
| Android app's own native `.so` libraries | C project per library via the built-in decompiler (x86/x86_64 copies; ARM copies are pulled out for Ghidra) | reconstruction |

Every run writes `RECOVERY.md`: what the file was, how close the result is to what was
written, a line per module or class (verified / ok / partial / failed), and what to install
or try next. Library code (Python's standard library, pygame...) is saved as bytecode in
`pyc/lib/` but not decompiled unless you add `--all`; bundled data files land in `files/`.

**Verified** means rekit recompiled the recovered Python with the same Python version and
got exactly the original bytecode back. Decompilers can be confidently wrong (a `while`
that comes back as an `if`), so a module that only says **ok** was not checked. Install
the Python version the game used (`py -3.8` on Windows, or `python3.8`) and recover again
to check it.

What each path needs, none of it bundled: `ilspycmd` (.NET, Unity); a Python decompiler,
pycdc (any version; build it from https://github.com/zrax/pycdc and put `pycdc.exe` next to
`rekit.exe`, or pass `--pycdc PATH`) or `pip install uncompyle6 decompyle3` (Python 2.7 to
3.8, cleaner); Java plus the Vineflower or CFR jar (put it next to `rekit.exe`, in its
`tools` folder, or pass `--java-decompiler PATH`); UPX for UPX-packed programs; for
Android apps, Java plus jadx (unzip its release into that `tools` folder, put `jadx` on
PATH, or pass `--jadx PATH`), and optionally apktool (`apktool.jar` in the same places, or
`--apktool PATH`) and hermes-dec (`pip install hermes-dec`, or `--hermes PATH`).
Installers and archives need innoextract (Inno Setup; https://constexpr.org/innoextract)
or 7-Zip (everything else) on PATH; self-extracting zips need nothing. Inno Setup 6.4 and
newer is ahead of innoextract 1.9, so for those, install the program and recover the
installed .exe. Old `INSTALL.EXE` / `SETUP.EXE` files from floppies and CDs are usually the
installer program itself, with the real program in the other files on the disk: zip the
whole disk and drop the zip into Automatic. Automatic unpacks every zip, installer and
archive it's given, then runs on the programs that come out.
`--detect` lists what's found. Without the tool, rekit still extracts everything it can
(the .pyc files, the jar) and `RECOVERY.md` says what to install.

Decompilers for Python 3.9 and newer are still catching up, so expect some **partial**
modules there; the .pyc files stay in `pyc/` for a later try.

## Getting source you can build

```
rekit export mygame.exe --out mygame-src
```

- **.NET:** a C# project (`src/*.csproj`). `cd mygame-src/src && dotnet build` compiles it; this is close to your original code.
- **Native (C/C++):** every function, decompiled by Ghidra and made into a C project:

  ```
  mygame-src/
    BUILD_REPORT.md     which functions compile, and the first error for each that doesn't
    include/ghidra.h    Ghidra's types (undefined4, CONCAT44...) as real C
    include/globals.h   DAT_/PTR_/s_ data the code refers to (the decompiler's types)
    include/types.h     structures rekit recovered (fields by offset), and others it names
    src/globals.c       that data with its starting values from the program
    include/functions.h prototypes
    src/*.c             one file per function
    app/main.c          calls original_main, so `make run` runs the program
    tests/test_main.c   check recovered functions against the original
    Makefile, CMakeLists.txt
  ```

  `make run` builds the functions that compile and runs them; `make test` runs your checks; `make` builds everything, so it shows what's left to fix. Fix a function, rename things with `rekit rename`, export again.

  With the built-in engine, `globals.c` starts every global at the value the program has
  in its data sections (numbers, tables, strings, pointers to functions and strings), and
  calls to Windows and C library functions use their real declarations, so `make run`
  behaves like the program more often. Two limits: a `float`/`double` global the code
  only passes to `printf` keeps an integer type (give it its real type in globals.h), and
  pointers into the middle of other data are left at zero with a comment.

  This is a reconstruction, not your original source: comments, names and struct layouts are gone. Compiling shows a function is valid C; testing it against the real game shows it behaves the same.

  Needs Ghidra (as for `decompile`) and gcc or clang for the compile check (Windows: LLVM or MSYS2). `--no-build` skips the check.

## Getting help from an AI (Claude Code and others)

`rekit mcp` makes rekit an [MCP](https://modelcontextprotocol.io) server: an AI assistant can then
run rekit's commands itself (info, functions, strings, xrefs, disassembly, control-flow graphs,
decompile, export) while it works through a hard function with you. It can also record what it
figures out with `rename` and `comment`, so the names show up in your own later commands and exports.

```
rekit mcp --print-config --root "C:\Games\MyOldGame"
```

prints the setup line for each tool with your real paths. For Claude Code:

```
claude mcp add rekit -- rekit mcp --root "C:\Games\MyOldGame"
```

Then ask, for example: *"Use rekit on MyGame.exe. Find the function that draws the high-score table,
explain it, and rename what you can."*

Claude Desktop, Cursor, Windsurf, Gemini CLI and Codex use the same command in their MCP settings
(`--print-config` shows each). Safety: the AI can only reach files inside the `--root` folders
(default: the folder it was started in, links out of it included); every call is a normal rekit
command with a time limit, and large outputs are cut so they fit the AI's context. Nothing is
uploaded by rekit itself; the AI tool sends what it reads to its own service, as with any file
you show it. Pass `--ghidra DIR` / `--ilspy PATH` so the AI can decompile.

### From Claude, through your rekit website

The web version (see [server/README.md](server/README.md)) is also a remote MCP server at
`https://YOUR.DOMAIN/mcp`. Add it in Claude under **Settings › Connectors › Add custom
connector**, approve it with rekit's password, and Claude can use your rekit server on your
own Claude plan: rekit's tools above, plus recover and export as jobs, reading and editing the
recovered source with the build check, and starting rekit's AI runs.
[server/README.md › Use rekit from Claude](server/README.md#use-rekit-from-claude-custom-connector)
has the steps.

## How it's built

```
src/
  reader.rs        bounds-checked reads; parsing never indexes raw slices
  binary/mod.rs    format-neutral model: Binary, Section, Import, Symbol
  binary/pe.rs     PE/PE32+: headers, sections, imports, exports, .NET detection, hints
  binary/elf.rs    ELF32/64, both endians: sections, symbols, versioned imports
  binary/mz.rs     MS-DOS MZ, 16-bit Windows/OS2 NE (imports, exports, fixups), LE/LX objects
  installer.rs     installers and archives: identify, unpack (innoextract / 7-Zip / own zip reader)
  strings.rs       ASCII and UTF-16LE string scanner
  decode.rs        decoder interface (length, flow, targets) + iced-x86 backend
  analysis.rs      function discovery, no-return inference, jump tables, basic blocks, xrefs
  binary/eh_frame.rs  ELF unwind info (CIE/FDE) -> exact function ranges
  project.rs       FILE.rekit.json: names and comments
  serve.rs         `rekit serve`: tiny std-only HTTP server for the web page (localhost only)
  batch.rs         batch mode: rules, pipelines, foreach checks, runner, audit, summaries
  hash.rs          SHA-256 (dependency-free)
  decompile/builtin.rs  the built-in decompiler backend: request file in, C out
  decompile/prototypes.h/.rs  Windows API and C library signatures for the built-in engine
  decompile/structs.rs  structure recovery from first-pass C
  mcp.rs           `rekit mcp`: MCP server (JSON-RPC over stdio) exposing rekit's commands as AI tools
  export.rs        `rekit export`: compilable C projects from Ghidra output, compile check, report
  recover/         `rekit recover`: detect what a file is, then the right path to its source
    mod.rs           detection, RECOVERY.md, safe output paths, helper-tool discovery
    python.rs        PyInstaller CArchive/PYZ, py2exe zips, .pyc headers, decompilers, recompile check
    java.rs          jars and classes through Vineflower or CFR
    android.rs       APK/AAB/XAPK/DEX: frameworks (Unity, Flutter, React Native, Xamarin...),
                     jadx + apktool, Xamarin assembly stores (XALZ/LZ4), native libraries
    axml.rs          Android binary XML (AndroidManifest.xml) decoder
    stdlib.rs        Python standard-library module names (yours vs. Python's)
  zip.rs           zip reader (also finds a zip glued onto an .exe)
  inflate.rs       DEFLATE / zlib decompression with an output cap
  marshal.rs       just enough Python marshal to read a PYZ table of contents
  decompile/       Ghidra headless + ILSpy runners, tool discovery, cache, timeouts
    RekitDecompile.java  the Ghidra script rekit drives
  disasm.rs        listing with names and string comments
  json.rs          tiny JSON writer and parser
  main.rs          CLI
tests/parse.rs     a hand-built PE, the test binary's own ELF, and a
                   truncation/bit-flip test that every malformed input must survive
tests/analysis.rs  hand-assembled programs run through a mini decoder: every
                   discovery route, tail calls, thunks, no-return imports, xrefs
tests/decompile.rs the real rekit binary against fake analyzeHeadless/ilspycmd
                   scripts that follow the tools' command-line contracts
tests/export.rs    export end to end: realistic Ghidra C, then make run / make test
tests/data/game.c  a small game the built-in engine tests compile (gcc, mingw) and export
                   / CMake with the real gcc and clang
tests/builtin.rs   real x86-64 code decompiled by the built-in engine (when built)
tests/mcp.rs       the MCP server spoken to like an AI client: handshake, tools,
                   folder limits (../, absolute paths, links), bad requests
tests/recover.rs   recover end to end: a PyInstaller bundle built byte for byte, LÖVE and
                   Launch4j-style exes, Unity, fake decompilers, damaged-bundle fuzzing
tests/old_formats.rs  hand-built DOS and NE programs, 16-bit branches, self-extracting zips,
                   .7z archives (when 7-Zip is installed), hostile old headers
tests/batch.rs     batch runs end to end: plan, skip-finished, --force, foreach
                   injection rejection, refused rules, lock, timeouts
engine/             rekit-decomp: Ghidra's C++ decompiler (vendored, Apache 2.0) + rekit_decomp.cc driver
desktop/            the rekit window (Tauri): src/main.rs runs rekit, ui/ draws it
web/index.html      the Automatic web page served by `rekit serve`
installer/          Windows installer: rekit.iss (Inno Setup), build.ps1, GETTING-STARTED.txt
.github/workflows/  windows-installer.yml: build, test, package, test-install on Windows
tests/ghidra-script/check.sh  compiles and runs the Ghidra script against
                   stand-in Ghidra classes (needs a JDK)
```

Every file you open is treated as hostile input. Each read is checked,
loops have hard caps, and malformed tables produce warnings instead of
crashes.

## Status

v0.9. See [ROADMAP.md](ROADMAP.md).

The analysis engine is written against a small `InsnDecoder` trait, so it is
tested without iced-x86. It is also checked against objdump's decoding of real
binaries, using their symbol tables and unwind info as the answer key:

| binary (stripped decoding) | true functions | found | exact size | overruns | code reached |
|---|---|---|---|---|---|
| ls     |   188 | 100% | 97% | 0 | 92% |
| tar    |   609 | 100% | 99% | 0 | 94% |
| bash   | 2,345 | 100% | 80% | 0 | 94% |
| python3 | 11,510 | 100% | 73% | 0 | 88% |

Size misses come out short (an unrecovered path), never too long.

Only analyze software you wrote, own, or are authorized to examine.
