//! rekit command-line interface.

use rekit::analysis::{self, Analysis, RefKind};
use rekit::binary::{self, Binary};
use rekit::decompile::{self, Ghidra, IlspyMode, Request};
use rekit::json::{hex, Json};
use rekit::project::{self, Project};
use rekit::{disasm, hexdump, strings};
use std::collections::BTreeMap;
use std::process::ExitCode;

/// Like println!, but exits quietly when stdout is closed (e.g. piped into `head`).
macro_rules! out {
    ($($t:tt)*) => {{
        use std::io::Write;
        if writeln!(std::io::stdout(), $($t)*).is_err() {
            std::process::exit(0);
        }
    }};
}

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const HELP: &str = "\
rekit - reverse engineering toolkit

USAGE:
    rekit <COMMAND> <FILE> [OPTIONS]

COMMANDS:
    info       Format, architecture, entry point, and what the file was built with
    sections   Section table with addresses, sizes and permissions
    imports    Functions the program calls from other libraries
    symbols    Named functions and data (exports, symbol tables)
    strings    Readable text in the file (ASCII and UTF-16)
    hexdump    Raw bytes at a file offset or virtual address
    disasm     Disassemble x86/x86-64 code, with names for calls, imports and strings
    functions  Find every function by following calls and jumps
    xrefs      Who calls a function, uses a string, or touches an address
    callgraph  What each function calls (text, or Graphviz with --dot)
    cfg        A function's control-flow graph: basic blocks and branches

    decompile  Readable code: Ghidra for native code (C), ILSpy for .NET (C#)
               Needs Ghidra or ilspycmd installed; works without --features disasm.

    recover    Drop in a program, get back the closest thing to its source code:
               rekit recover FILE [--out DIR] [--detect]
               Works out what FILE is and uses the right path: .NET and Unity (C# via
               ILSpy), Python (PyInstaller, py2exe, .pyc via pycdc/uncompyle6), Java
               (.jar/.class/wrapped .exe via Vineflower or CFR), scripts packed into an
               .exe (LÖVE and other zips: the original files), installers and archives
               (unpacked, then the main program inside is recovered), MS-DOS and
               16-bit Windows programs (C, from 16-bit code), Android apps (.apk,
               .aab, .xapk, .dex: Java/Kotlin via jadx as an Android Studio project,
               plus Unity, Xamarin, React Native, Flutter and native .so parts), native
               code (C via the built-in decompiler). Writes RECOVERY.md saying how close it is.
               Default folder: FILE-source next to FILE. --detect only says what FILE is.

    unzip      Take the programs out of a .zip, an installer or an archive, safely:
               rekit unzip FILE [--out DIR] [--json] [--if-archive]
               .zip: only the programs (PE, ELF, Mach-O, DOS) are written; other files
               are listed. Installers and archives (Inno Setup via innoextract; NSIS,
               .7z, .rar, .cab, .msi, self-extractors, DOS ARJ/LHA via 7-Zip) are
               unpacked whole. Default folder: FILE-unzipped next to FILE.
               --if-archive: for any other file, say so instead of failing.
               Automatic does this for every zip, installer and archive you give it.

    export     Source code you can build and test, written to a folder:
               rekit export FILE --out DIR [--no-build] [--no-structs]
               .NET: a C# project (.csproj) from ILSpy; `dotnet build` compiles it.
               Native: Ghidra's C as a project (headers, Makefile, CMake), with
               every function compile-checked and the results in BUILD_REPORT.md.

    batch      Analyze every file in an inbox folder, unattended, by a rules file:
               rekit batch init [--dir D]    create rekit-batch.json, inbox/, runs/
               rekit batch plan [--dir D]    show what would run for each file
               rekit batch run  [--dir D]    run it (finished files are skipped; --force redoes them)

    serve      The Automatic web page on http://localhost:8080 (this computer only)
               rekit serve [--port N] [--open]

    mcp        Let an AI assistant (Claude Code, Claude Desktop, Cursor, Codex...) run
               rekit's commands, over MCP on stdin/stdout:
               rekit mcp [--root DIR]... [--ghidra DIR] [--ilspy PATH]
               rekit mcp --print-config    setup lines for each AI tool
               Only files inside the --root folders (default: current folder) are reachable.

    rename     rekit rename FILE <address|name> <new_name>
    comment    rekit comment FILE <address|name> <text>   (empty text removes it)
               Put -- before text that starts with --:
               rekit comment FILE 0x401000 -- \"--- TODO\"
    notes      List your names and comments for FILE
               Saved in FILE.rekit.json and used by every command.

    disasm, functions, xrefs, callgraph and cfg need a build with --features disasm.

OPTIONS:
    --                     End of options: everything after is FILE or text
    --json                 Machine-readable output
    --min <N>              strings: minimum length (default 4)
    --encoding <E>         strings: ascii | utf16 | all (default all)
    --section <NAME>       strings/hexdump: limit to one section
    --grep <TEXT>          strings/imports/symbols: keep matches only (case-insensitive)
    --offset <N>           hexdump: file offset
    --addr <ADDR>          hexdump: virtual address
    --len <N>              hexdump: byte count (default 256)
    --at <WHERE>           disasm/callgraph: entry | <address> | <function name> (default entry)
    --count <N>            disasm: max instructions (default 64)
    --until-ret            disasm: stop at the first ret
    --limit <N>            cap the number of rows printed
    --to <WHAT>            xrefs: address | function | import | text in a string
    --sort <KEY>           functions: addr | size | calls (default addr)
    --dot                  callgraph/cfg: Graphviz output (`| dot -Tsvg > graph.svg`)
    --no-prologue          skip the prologue scan for uncalled functions
    --no-analysis          disasm: plain listing, no function/xref analysis
    --no-project           ignore FILE.rekit.json
    --all                  decompile: every function; recover: decompile Python libraries too
    --pycdc <PATH>         recover: the pycdc (Decompyle++) program
    --java-decompiler <P>  recover: Vineflower or CFR (.jar), or a launcher for one
    --jadx <PATH>          recover: jadx (its launcher, or jadx-*-all.jar) for Android apps
    --apktool <PATH>       recover: apktool (apktool.jar or its launcher), optional for .apk
    --hermes <PATH>        recover: hermes-dec's hbc-decompiler, for React Native Hermes bundles
    --detect               recover: only say what the file is and what recovery would give
    --out <DIR>            decompile/export/recover: write files there
    --with <TOOL>          decompile: ghidra | ilspy (default: ilspy for .NET, else ghidra)
    --ghidra <PATH>        Ghidra install folder (or set GHIDRA_INSTALL_DIR)
    --ilspy <PATH>         path to ilspycmd
    --fresh                ignore cached results: re-analyze, and (decompile) re-import into Ghidra
    --timeout <SECS>       decompile: limit per tool run (default 1800)
    --dir <DIR>            batch: the batch folder (default: current folder)
    --rules <FILE>         batch: rules file (default: DIR/rekit-batch.json)
    --force                batch: overwrite on init; redo finished files on run

Numbers accept decimal or 0x-prefixed hex.
";

#[derive(Clone)]
struct Args {
    command: String,
    file: String,
    /// Extra positional arguments after FILE (rename/comment).
    rest: Vec<String>,
    flags: BTreeMap<String, Option<String>>,
}

const VALUE_FLAGS: &[&str] = &[
    "--min",
    "--encoding",
    "--section",
    "--grep",
    "--offset",
    "--addr",
    "--len",
    "--at",
    "--count",
    "--limit",
    "--to",
    "--sort",
    "--out",
    "--with",
    "--ghidra",
    "--ilspy",
    "--timeout",
    "--dir",
    "--rules",
    "--pycdc",
    "--java-decompiler",
    "--jadx",
    "--apktool",
    "--hermes",
];
const BOOL_FLAGS: &[&str] = &[
    "--json",
    "--until-ret",
    "--dot",
    "--no-prologue",
    "--no-analysis",
    "--no-project",
    "--no-build",
    "--no-structs",
    "--all",
    "--fresh",
    "--force",
    "--detect",
    "--if-archive",
];

impl Args {
    fn parse(raw: Vec<String>) -> Result<Args, String> {
        let mut it = raw.into_iter();
        let command = it.next().ok_or("missing command")?;
        let mut file = None;
        let mut rest = Vec::new();
        let mut flags = BTreeMap::new();
        let mut only_positional = false;
        while let Some(a) = it.next() {
            if only_positional {
                if file.is_none() {
                    file = Some(a);
                } else {
                    rest.push(a);
                }
            } else if a == "--" {
                // End of options: everything after is FILE / text, even "--json".
                only_positional = true;
            } else if VALUE_FLAGS.contains(&a.as_str()) {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                flags.insert(a, Some(v));
            } else if BOOL_FLAGS.contains(&a.as_str()) {
                flags.insert(a, None);
            } else if a.starts_with("--") {
                return Err(format!("unknown option {a}"));
            } else if file.is_none() {
                file = Some(a);
            } else {
                rest.push(a);
            }
        }
        let takes = match command.as_str() {
            "rename" => 2,
            "comment" => 2,
            _ => 0,
        };
        if rest.len() > takes {
            return Err(format!("unexpected argument {}", rest[takes]));
        }
        Ok(Args {
            command,
            file: file.ok_or("missing FILE")?,
            rest,
            flags,
        })
    }

    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }

    fn str(&self, k: &str) -> Option<&str> {
        self.flags.get(k).and_then(|v| v.as_deref())
    }

    fn num(&self, k: &str) -> Result<Option<u64>, String> {
        self.str(k)
            .map(|v| parse_num(v).ok_or_else(|| format!("{k}: '{v}' is not a number")))
            .transpose()
    }
}

fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim().replace('_', "");
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    match raw.first().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Some("mcp") => {
            // rekit mcp [--root DIR]... [--ghidra DIR] [--ilspy PATH] [--timeout SECS] [--print-config]
            let mut roots = Vec::new();
            let mut pass = Vec::new();
            let mut timeout = 120u64;
            let mut print = false;
            let mut it = raw.iter().skip(1);
            while let Some(a) = it.next() {
                let mut val = |name: &str| match it.next() {
                    Some(v) => Ok(v.clone()),
                    None => Err(format!("{name} needs a value")),
                };
                let r = match a.as_str() {
                    "--root" => val("--root").map(|v| roots.push(std::path::PathBuf::from(v))),
                    "--ghidra" | "--ilspy" => val(a).map(|v| pass.extend([a.clone(), v])),
                    "--timeout" => val("--timeout").and_then(|v| {
                        v.parse().map(|n| timeout = n).map_err(|_| "--timeout needs seconds".to_string())
                    }),
                    "--print-config" => {
                        print = true;
                        Ok(())
                    }
                    other => Err(format!(
                        "unknown option {other} (mcp takes --root DIR, --ghidra DIR, --ilspy PATH, --timeout SECS, --print-config)"
                    )),
                };
                if let Err(e) = r {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            }
            if roots.is_empty() {
                roots.push(std::env::current_dir().unwrap_or_else(|_| ".".into()));
            }
            let exe = std::env::current_exe().unwrap_or_else(|_| "rekit".into());
            if print {
                let root = roots[0].canonicalize().unwrap_or_else(|_| roots[0].clone());
                print!("{}", rekit::mcp::config_help(&exe, &root));
                return ExitCode::SUCCESS;
            }
            let server = match rekit::mcp::Server::new(
                exe,
                roots,
                std::time::Duration::from_secs(timeout.max(1)),
                pass,
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            return match rekit::mcp::serve(&server) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        Some("serve") => {
            // rekit serve [--port N] [--open]: no FILE argument.
            let mut port: u16 = 8080;
            let mut open = false;
            let mut it = raw.iter().skip(1);
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--port" => match it.next().and_then(|v| v.parse().ok()) {
                        Some(p) => port = p,
                        None => {
                            eprintln!("error: --port needs a number");
                            return ExitCode::from(2);
                        }
                    },
                    "--open" => open = true,
                    other => {
                        eprintln!(
                            "error: unknown option {other} (serve takes --port N and --open)"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            return match rekit::serve::run(port, open) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        Some("version" | "-V" | "--version") => {
            out!(
                "rekit {} (disassembler: {})",
                env!("CARGO_PKG_VERSION"),
                if disasm::AVAILABLE { "yes" } else { "no" }
            );
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let args = match Args::parse(raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\nRun `rekit help` for usage.");
            return ExitCode::from(2);
        }
    };
    let result = if args.command == "batch" {
        cmd_batch(&args)
    } else if args.command == "recover" {
        cmd_recover(&args)
    } else if args.command == "unzip" {
        cmd_unzip(&args)
    } else {
        run(&args)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if args.has("--json") {
                out!(
                    "{}",
                    Json::obj()
                        .field("ok", false)
                        .field("error", e)
                        .build()
                        .pretty()
                );
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(1)
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let meta = std::fs::metadata(&args.file).map_err(|e| format!("{}: {e}", args.file))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("file is larger than {} GiB", MAX_FILE_BYTES >> 30));
    }
    let data = std::fs::read(&args.file).map_err(|e| format!("{}: {e}", args.file))?;
    let bin = binary::parse(&data).map_err(|e| e.to_string())?;
    let json = args.has("--json");
    let limit = args
        .num("--limit")?
        .map(|n| n as usize)
        .unwrap_or(usize::MAX);
    let grep = args.str("--grep").map(str::to_lowercase);
    let keep = |s: &str| grep.as_ref().is_none_or(|g| s.to_lowercase().contains(g));

    match args.command.as_str() {
        "info" => cmd_info(&bin, &args.file, json),
        "sections" => cmd_sections(&bin, json),
        "imports" => {
            let rows: Vec<_> = bin
                .imports
                .iter()
                .filter(|i| keep(&i.name) || keep(&i.library))
                .take(limit)
                .collect();
            if json {
                let arr = rows.iter().map(|i| {
                    Json::obj()
                        .field("library", i.library.clone())
                        .field("name", i.name.clone())
                        .field("slot", i.slot.map(hex))
                        .build()
                });
                out!("{}", Json::Arr(arr.collect()).pretty());
            } else {
                let mut by_lib: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
                for i in &rows {
                    by_lib.entry(i.library.as_str()).or_default().push(&i.name);
                }
                for (lib, names) in by_lib {
                    out!(
                        "{} ({})",
                        if lib.is_empty() { "<unversioned>" } else { lib },
                        names.len()
                    );
                    for n in names {
                        out!("    {n}");
                    }
                }
                if rows.is_empty() {
                    out!("no imports found");
                }
            }
            Ok(())
        }
        "symbols" => {
            let rows: Vec<_> = bin
                .symbols
                .iter()
                .filter(|s| keep(&s.name))
                .take(limit)
                .collect();
            if json {
                let arr = rows.iter().map(|s| {
                    Json::obj()
                        .field("name", s.name.clone())
                        .field("addr", hex(s.addr))
                        .field("size", s.size)
                        .field("kind", if s.is_function { "function" } else { "data" })
                        .build()
                });
                out!("{}", Json::Arr(arr.collect()).pretty());
            } else {
                for s in &rows {
                    out!(
                        "{:#018x}  {:>8}  {:<4}  {}",
                        s.addr,
                        s.size,
                        if s.is_function { "func" } else { "data" },
                        s.name
                    );
                }
                if rows.is_empty() {
                    out!("no symbols (stripped binary)");
                }
            }
            Ok(())
        }
        "strings" => cmd_strings(&bin, &data, args, json, limit, &keep),
        "hexdump" => cmd_hexdump(&bin, &data, args, json),
        "disasm" => cmd_disasm(&bin, &data, args, json),
        "functions" => cmd_functions(&bin, &analyze(&bin, &data, args)?, args, json, limit, &keep),
        "xrefs" => cmd_xrefs(&bin, &data, &analyze(&bin, &data, args)?, args, json, limit),
        "callgraph" => cmd_callgraph(&bin, &analyze(&bin, &data, args)?, args, json, limit),
        "cfg" => cmd_cfg(&bin, &data, &analyze(&bin, &data, args)?, args, json),
        "decompile" => cmd_decompile(&bin, &data, args, json, limit),
        "export" => cmd_export(&bin, &data, args, json),
        "rename" => cmd_rename(&bin, &data, args),
        "comment" => cmd_comment(&bin, &data, args),
        "notes" => cmd_notes(&data, args, json),
        other => Err(format!("unknown command '{other}' (run `rekit help`)")),
    }
}

fn cmd_info(bin: &Binary, path: &str, json: bool) -> Result<(), String> {
    if json {
        out!("{}", bin.to_json().pretty());
        return Ok(());
    }
    out!("File        {path}");
    out!("Format      {} {}-bit, {}", bin.format, bin.bits, bin.arch);
    out!("Kind        {}", bin.kind);
    out!("Size        {} bytes", bin.file_size);
    out!("Image base  {:#x}", bin.image_base);
    match bin.entry {
        Some(e) => out!(
            "Entry       {e:#x}{}",
            bin.section_for_addr(e)
                .map(|s| format!(" (in {})", s.name))
                .unwrap_or_default()
        ),
        None => out!("Entry       none"),
    }
    out!("Sections    {}", bin.sections.len());
    let libs: std::collections::BTreeSet<_> = bin
        .imports
        .iter()
        .map(|i| i.library.as_str())
        .filter(|l| !l.is_empty())
        .collect();
    out!(
        "Imports     {} functions from {} libraries",
        bin.imports.len(),
        libs.len()
    );
    out!("Symbols     {}", bin.symbols.len());
    if !bin.version_info.is_empty() {
        out!("Version info");
        for (k, v) in &bin.version_info {
            out!("  {k:<18} {v}");
        }
    }
    for n in &bin.notes {
        out!("  * {n}");
    }
    for w in &bin.warnings {
        out!("  ! {w}");
    }
    Ok(())
}

fn cmd_sections(bin: &Binary, json: bool) -> Result<(), String> {
    if json {
        let arr = bin.sections.iter().map(|s| {
            Json::obj()
                .field("name", s.name.clone())
                .field("addr", hex(s.addr))
                .field("vsize", s.vsize)
                .field("offset", hex(s.offset))
                .field("size", s.size)
                .field("perms", s.perms())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
        return Ok(());
    }
    out!(
        "{:<20} {:>18} {:>10} {:>10} {:>10}  perms",
        "name",
        "address",
        "vsize",
        "offset",
        "file size"
    );
    for s in &bin.sections {
        out!(
            "{:<20} {:>#18x} {:>10} {:>#10x} {:>10}  {}",
            s.name,
            s.addr,
            s.vsize,
            s.offset,
            s.size,
            s.perms()
        );
    }
    Ok(())
}

fn section_range<'a>(bin: &'a Binary, name: &str) -> Result<&'a binary::Section, String> {
    bin.sections
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("no section named {name}. Run `rekit sections` to list them"))
}

fn cmd_strings(
    bin: &Binary,
    data: &[u8],
    args: &Args,
    json: bool,
    limit: usize,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let (ascii, utf16) = match args.str("--encoding").unwrap_or("all") {
        "ascii" => (true, false),
        "utf16" => (false, true),
        "all" => (true, true),
        e => return Err(format!("--encoding must be ascii, utf16 or all (got {e})")),
    };
    let opts = strings::Options {
        min_len: args.num("--min")?.unwrap_or(4).max(1) as usize,
        ascii,
        utf16,
        ..Default::default()
    };
    let (slice, base) = match args.str("--section") {
        Some(name) => {
            let s = section_range(bin, name)?;
            let start = s.offset as usize;
            (
                data.get(start..start + s.size as usize)
                    .ok_or("section outside file")?,
                s.offset,
            )
        }
        None => (data, 0),
    };
    let found: Vec<_> = strings::find(slice, base, opts)
        .into_iter()
        .filter(|s| keep(&s.text))
        .take(limit)
        .collect();
    let sect_of = |off: u64| {
        bin.sections
            .iter()
            .find(|s| off >= s.offset && off < s.offset + s.size)
            .map(|s| s.name.clone())
            .unwrap_or_default()
    };
    if json {
        let arr = found.iter().map(|s| {
            Json::obj()
                .field("offset", hex(s.offset))
                .field("section", sect_of(s.offset))
                .field("encoding", s.encoding.as_str())
                .field("text", s.text.clone())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
    } else {
        for s in &found {
            let tag = if s.encoding == strings::Encoding::Utf16Le {
                "u16"
            } else {
                "   "
            };
            out!(
                "{:#010x} {:<10} {} {}",
                s.offset,
                sect_of(s.offset),
                tag,
                s.text
            );
        }
    }
    Ok(())
}

fn cmd_hexdump(bin: &Binary, data: &[u8], args: &Args, json: bool) -> Result<(), String> {
    let len = args.num("--len")?.unwrap_or(256);
    let offset = if let Some(a) = args.num("--addr")? {
        bin.addr_to_offset(a)
            .ok_or_else(|| format!("address {a:#x} is not backed by file bytes"))?
    } else if let Some(name) = args.str("--section") {
        section_range(bin, name)?.offset
    } else {
        args.num("--offset")?.unwrap_or(0)
    };
    let start = usize::try_from(offset).map_err(|_| "offset too large")?;
    if start >= data.len() {
        return Err(format!("offset {offset:#x} is past the end of the file"));
    }
    let end = start.saturating_add(len as usize).min(data.len());
    let chunk = &data[start..end];
    if json {
        let hexs: String = chunk.iter().map(|b| format!("{b:02x}")).collect();
        out!(
            "{}",
            Json::obj()
                .field("offset", hex(offset))
                .field("len", chunk.len())
                .field("hex", hexs)
                .build()
                .pretty()
        );
    } else {
        for l in hexdump(chunk, offset) {
            out!("{l}");
        }
    }
    Ok(())
}

fn analyze(bin: &Binary, data: &[u8], args: &Args) -> Result<Analysis, String> {
    let dec = rekit::default_decoder().ok_or(disasm::NO_DECODER)?;
    let limits = analysis::Limits {
        prologue_scan: !args.has("--no-prologue"),
        ..Default::default()
    };
    let mut an = analysis_cached(bin, data, dec.as_ref(), limits, !args.has("--fresh"))?;
    for w in &an.warnings {
        eprintln!("warning: {w}");
    }
    if !args.has("--no-project") {
        let p = load_project(args, data)?;
        p.apply(&mut an);
    }
    Ok(an)
}

/// Analyses that took at least this long are saved, so the next command on
/// the same file (each MCP call, each click in the window) loads it instead.
const CACHE_AFTER: std::time::Duration = std::time::Duration::from_millis(300);
/// Most analyses kept in the cache, by count and total size; the oldest go first.
const CACHE_KEEP: usize = 64;
const CACHE_KEEP_BYTES: u64 = 2 << 30;

/// `analysis::analyze`, through a per-user cache keyed by the file's SHA-256,
/// rekit's version and the limits. A damaged or old cache file is ignored.
fn analysis_cached(
    bin: &Binary,
    data: &[u8],
    dec: &dyn rekit::decode::InsnDecoder,
    limits: analysis::Limits,
    use_cache: bool,
) -> Result<Analysis, String> {
    let dir = rekit::decompile::cache_root().join("analysis");
    let key = format!(
        "{}-{}-{}{}-{}-{}.bin",
        rekit::hash::sha256_hex(data),
        env!("CARGO_PKG_VERSION"),
        if limits.prologue_scan { "p" } else { "n" },
        limits.max_functions,
        limits.max_insns_per_function,
        limits.max_total_insns,
    );
    let path = dir.join(key);
    if use_cache {
        if let Some(an) = std::fs::read(&path)
            .ok()
            .and_then(|b| Analysis::from_cache_bytes(&b))
        {
            return Ok(an);
        }
    }
    let start = std::time::Instant::now();
    let an = analysis::analyze(bin, data, dec, limits)?;
    if start.elapsed() >= CACHE_AFTER && std::fs::create_dir_all(&dir).is_ok() {
        // Write then rename, so a reader never sees half a file.
        let tmp = dir.join(format!(
            ".tmp-{}-{:x}",
            std::process::id(),
            start.elapsed().as_nanos()
        ));
        if std::fs::write(&tmp, an.to_cache_bytes()).is_ok() && std::fs::rename(&tmp, &path).is_ok()
        {
            prune_cache(&dir);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    Ok(an)
}

fn prune_cache(dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, u64, std::path::PathBuf)> = rd
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().ok()?, m.len(), e.path()))
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0)); // newest first
    let mut total = 0u64;
    for (i, (_, len, p)) in files.iter().enumerate() {
        total = total.saturating_add(*len);
        if i >= CACHE_KEEP || (i > 0 && total > CACHE_KEEP_BYTES) {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn load_project(args: &Args, data: &[u8]) -> Result<Project, String> {
    let p = Project::load(std::path::Path::new(&args.file), data)?;
    if p.stale {
        eprintln!(
            "warning: {} was made for a different version of this file; addresses may not line up",
            p.path.display()
        );
    }
    Ok(p)
}

/// rename/comment target: a number needs no analysis; a name does.
fn resolve_target(bin: &Binary, data: &[u8], args: &Args, what: &str) -> Result<u64, String> {
    if let Some(n) = parse_num(what) {
        return Ok(n);
    }
    let an = analyze(bin, data, args)?;
    resolve_at(bin, Some(&an), what)
}

fn cmd_rename(bin: &Binary, data: &[u8], args: &Args) -> Result<(), String> {
    let [target, new] = args.rest.as_slice() else {
        return Err("usage: rekit rename FILE <address|name> <new_name>".into());
    };
    if !project::valid_name(new) {
        return Err(format!(
            "'{new}' is not a valid name: start with a letter or _, use letters, digits and _.$@:<>~, and don't use the sub_ prefix"
        ));
    }
    let addr = resolve_target(bin, data, args, target)?;
    let mut p = load_project(args, data)?;
    if let Some((&other, _)) = p
        .names
        .iter()
        .find(|(&a, n)| n.as_str() == new && a != addr)
    {
        return Err(format!("{new} is already the name of {other:#x}"));
    }
    let old = p.names.insert(addr, new.clone());
    p.file_hash = project::fnv1a64(data);
    p.save()?;
    match old {
        Some(o) => out!("{addr:#x}: {o} -> {new}"),
        None => out!("{addr:#x}: named {new}"),
    }
    out!("saved to {}", p.path.display());
    Ok(())
}

fn cmd_comment(bin: &Binary, data: &[u8], args: &Args) -> Result<(), String> {
    let target = args
        .rest
        .first()
        .ok_or("usage: rekit comment FILE <address|name> \"text\"")?;
    let text = args.rest.get(1).map(String::as_str).unwrap_or("");
    let addr = resolve_target(bin, data, args, target)?;
    let mut p = load_project(args, data)?;
    if text.is_empty() {
        p.comments.remove(&addr);
        out!("{addr:#x}: comment removed");
    } else {
        p.comments.insert(addr, text.chars().take(2000).collect());
        out!("{addr:#x}: ; {text}");
    }
    p.file_hash = project::fnv1a64(data);
    p.save()?;
    Ok(())
}

fn cmd_notes(data: &[u8], args: &Args, json: bool) -> Result<(), String> {
    let p = load_project(args, data)?;
    if json {
        out!("{}", p.to_json().pretty());
        return Ok(());
    }
    if p.names.is_empty() && p.comments.is_empty() {
        out!(
            "no names or comments yet. Try: rekit rename {} <address> <name>",
            args.file
        );
        return Ok(());
    }
    for (a, n) in &p.names {
        out!("{a:#014x}  name     {n}");
    }
    for (a, c) in &p.comments {
        out!("{a:#014x}  comment  {}", c.replace('\n', " / "));
    }
    Ok(())
}

/// `--at`: entry, a number, a function name, or a symbol name.
fn resolve_at(bin: &Binary, an: Option<&Analysis>, at: &str) -> Result<u64, String> {
    if at == "entry" {
        return bin
            .entry
            .ok_or_else(|| "file has no entry point; pass --at <address or name>".to_string());
    }
    if let Some(n) = parse_num(at) {
        return Ok(n);
    }
    if let Some(f) = an.and_then(|a| a.function_named(at)) {
        return Ok(f.addr);
    }
    bin.symbol_named(at)
        .map(|s| s.addr)
        .ok_or_else(|| format!("no function named {at}. Try `rekit functions --grep {at}`"))
}

fn cmd_disasm(bin: &Binary, data: &[u8], args: &Args, json: bool) -> Result<(), String> {
    let an = if args.has("--no-analysis") || !disasm::AVAILABLE {
        None
    } else {
        Some(analyze(bin, data, args)?)
    };
    let addr = resolve_at(bin, an.as_ref(), args.str("--at").unwrap_or("entry"))?;
    let opts = disasm::Options {
        max_instructions: args.num("--count")?.unwrap_or(64) as usize,
        stop_at_ret: args.has("--until-ret"),
    };
    let lines = disasm::disassemble(bin, data, addr, opts, an.as_ref())?;
    let notes = if args.has("--no-project") {
        Project::default()
    } else {
        load_project(args, data)?
    };
    let note = |a: u64| notes.comments.get(&a).cloned();
    if json {
        let arr = lines.iter().map(|l| {
            Json::obj()
                .field("addr", hex(l.addr))
                .field(
                    "bytes",
                    l.bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                )
                .field("text", l.text.clone())
                .field("label", l.label.clone())
                .field("comment", l.comment.clone())
                .field("note", note(l.addr))
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
    } else {
        for l in &lines {
            if let Some(lbl) = &l.label {
                out!("\n<{lbl}>:");
            }
            let bytes: String = l.bytes.iter().map(|b| format!("{b:02x} ")).collect();
            let mut comment = l
                .comment
                .as_ref()
                .map(|c| format!("  ; {c}"))
                .unwrap_or_default();
            if let Some(n) = note(l.addr) {
                comment.push_str(&format!("  ; >> {}", n.replace('\n', " / ")));
            }
            out!("  {:#014x}  {:<30} {}{}", l.addr, bytes, l.text, comment);
        }
    }
    Ok(())
}

fn cmd_functions(
    bin: &Binary,
    an: &Analysis,
    args: &Args,
    json: bool,
    limit: usize,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let mut rows: Vec<_> = an.functions.values().filter(|f| keep(&f.name)).collect();
    match args.str("--sort").unwrap_or("addr") {
        "addr" => {}
        "size" => rows.sort_by_key(|f| std::cmp::Reverse(f.size())),
        "calls" => rows
            .sort_by_key(|f| std::cmp::Reverse(an.xrefs.iter().filter(|x| x.to == f.addr).count())),
        s => return Err(format!("--sort must be addr, size or calls (got {s})")),
    }
    rows.truncate(limit);
    let callers = |f: &analysis::Function| {
        an.xrefs
            .iter()
            .filter(|x| x.to == f.addr && matches!(x.kind, RefKind::Call | RefKind::TailCall))
            .count()
    };
    if json {
        let arr = rows.iter().map(|f| {
            Json::obj()
                .field("addr", hex(f.addr))
                .field("name", f.name.clone())
                .field("size", f.size())
                .field("instructions", f.insn_count)
                .field("source", f.source.as_str())
                .field("blocks", f.blocks.len())
                .field("returns", f.may_return)
                .field("callers", callers(f))
                .field(
                    "calls",
                    f.calls
                        .iter()
                        .map(|&c| an.name_of(bin, c).unwrap_or_else(|| format!("{c:#x}")))
                        .collect::<Vec<_>>(),
                )
                .field("imports", f.import_calls.clone())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
        return Ok(());
    }
    out!(
        "{:>18}  {:>7}  {:>6}  {:>7}  {:<8}  name",
        "address",
        "bytes",
        "insns",
        "callers",
        "found by"
    );
    for f in &rows {
        out!(
            "{:>#18x}  {:>7}  {:>6}  {:>7}  {:<8}  {}",
            f.addr,
            f.size(),
            f.insn_count,
            callers(f),
            f.source.as_str(),
            f.name
        );
    }
    out!(
        "\n{} functions, {} instructions analyzed",
        an.functions.len(),
        an.total_insns
    );
    Ok(())
}

fn cmd_xrefs(
    bin: &Binary,
    data: &[u8],
    an: &Analysis,
    args: &Args,
    json: bool,
    limit: usize,
) -> Result<(), String> {
    let query = args
        .str("--to")
        .ok_or("xrefs needs --to <address | function | import | \"string text\">")?;
    let targets = analysis::resolve_query(bin, data, an, query);
    if targets.is_empty() {
        return Err(format!("nothing in the file matches '{query}'"));
    }
    let mut out_rows = Vec::new();
    for t in &targets {
        for x in an.xrefs_to(t.start, t.end) {
            out_rows.push((t, x));
        }
    }
    out_rows.sort_by_key(|(_, x)| x.from);
    out_rows.dedup_by_key(|(_, x)| (x.from, x.to));
    out_rows.truncate(limit);
    let func_name = |a: u64| {
        an.functions
            .get(&a)
            .map(|f| f.name.clone())
            .unwrap_or_default()
    };
    if json {
        let arr = out_rows.iter().map(|(t, x)| {
            Json::obj()
                .field("from", hex(x.from))
                .field("function", func_name(x.func))
                .field("kind", x.kind.as_str())
                .field("to", hex(x.to))
                .field("target", t.label.clone())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
        return Ok(());
    }
    for t in &targets {
        out!("{} at {:#x}", t.label, t.start);
    }
    if out_rows.is_empty() {
        out!("\nno references found (it may only be reached indirectly, e.g. via a pointer table)");
    } else {
        out!("");
        for (_, x) in &out_rows {
            out!(
                "  {:#014x}  {:<12} in {}",
                x.from,
                x.kind.as_str(),
                func_name(x.func)
            );
        }
    }
    Ok(())
}

fn cmd_callgraph(
    bin: &Binary,
    an: &Analysis,
    args: &Args,
    json: bool,
    limit: usize,
) -> Result<(), String> {
    let roots: Vec<&analysis::Function> = match args.str("--at") {
        Some(at) => {
            let a = resolve_at(bin, Some(an), at)?;
            vec![an
                .functions
                .get(&a)
                .ok_or_else(|| format!("no function starts at {a:#x}"))?]
        }
        None => an
            .functions
            .values()
            .filter(|f| f.thunk_of.is_none())
            .take(limit)
            .collect(),
    };
    let name = |a: u64| an.name_of(bin, a).unwrap_or_else(|| format!("{a:#x}"));
    if args.has("--dot") {
        out!("digraph calls {{\n  rankdir=LR;\n  node [shape=box, fontname=\"monospace\"];");
        for f in &roots {
            for &c in &f.calls {
                out!("  \"{}\" -> \"{}\";", f.name, name(c));
            }
            for i in &f.import_calls {
                out!("  \"{}\" -> \"{}\" [style=dashed];", f.name, i);
            }
        }
        out!("}}");
    } else if json {
        let arr = roots.iter().map(|f| {
            Json::obj()
                .field("function", f.name.clone())
                .field("addr", hex(f.addr))
                .field(
                    "calls",
                    f.calls.iter().map(|&c| name(c)).collect::<Vec<_>>(),
                )
                .field("imports", f.import_calls.clone())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
    } else {
        for f in &roots {
            if f.calls.is_empty() && f.import_calls.is_empty() {
                continue;
            }
            out!("{}", f.name);
            for &c in &f.calls {
                out!("  -> {}", name(c));
            }
            for i in &f.import_calls {
                out!("  -> {i}  (import)");
            }
        }
    }
    Ok(())
}

fn dot_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn cmd_cfg(
    bin: &Binary,
    data: &[u8],
    an: &Analysis,
    args: &Args,
    json: bool,
) -> Result<(), String> {
    let addr = resolve_at(bin, Some(an), args.str("--at").unwrap_or("entry"))?;
    let f = an
        .function_containing(addr)
        .ok_or_else(|| format!("no function at {addr:#x}. Try `rekit functions`"))?;
    let listing = |b: &analysis::Block| {
        let opts = disasm::Options {
            max_instructions: b.insn_count,
            stop_at_ret: false,
        };
        disasm::disassemble(bin, data, b.start, opts, Some(an)).unwrap_or_default()
    };
    if json {
        let arr = f.blocks.iter().map(|b| {
            Json::obj()
                .field("start", hex(b.start))
                .field("end", hex(b.end))
                .field("instructions", b.insn_count)
                .field("exit", b.exit.as_str())
                .field("succs", b.succs.iter().map(|&s| hex(s)).collect::<Vec<_>>())
                .build()
        });
        out!(
            "{}",
            Json::obj()
                .field("function", f.name.clone())
                .field("addr", hex(f.addr))
                .field("blocks", Json::Arr(arr.collect()))
                .build()
                .pretty()
        );
    } else if args.has("--dot") {
        out!("digraph \"{}\" {{", dot_escape(&f.name));
        out!("  node [shape=box, fontname=\"monospace\", fontsize=10];");
        for b in &f.blocks {
            let mut label = format!("{:#x}:\\l", b.start);
            for l in listing(b) {
                let c = l.comment.map(|c| format!("  ; {c}")).unwrap_or_default();
                label.push_str(&dot_escape(&format!("{}{}", l.text, c)));
                label.push_str("\\l");
            }
            let style = match b.exit {
                analysis::BlockExit::Return => ", color=\"#2f5bea\"",
                analysis::BlockExit::Leave => ", color=\"#b45309\"",
                _ => "",
            };
            out!("  b{:x} [label=\"{}\"{}];", b.start, label, style);
            for (n, s) in b.succs.iter().enumerate() {
                let attr = match (b.exit, n) {
                    (analysis::BlockExit::CondJump, 0) => {
                        " [color=\"#1f7a4d\", label=\"taken\"]".to_string()
                    }
                    (analysis::BlockExit::CondJump, _) => {
                        " [color=\"#b42318\", style=dashed]".to_string()
                    }
                    (analysis::BlockExit::Switch, _) => " [label=\"case\"]".to_string(),
                    _ => String::new(),
                };
                out!("  b{:x} -> b{:x}{};", b.start, s, attr);
            }
        }
        out!("}}");
    } else {
        out!(
            "{} at {:#x}: {} blocks, {} instructions{}",
            f.name,
            f.addr,
            f.blocks.len(),
            f.insn_count,
            if f.may_return { "" } else { ", never returns" }
        );
        for b in &f.blocks {
            let succ: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
            let arrow = if succ.is_empty() {
                String::new()
            } else {
                format!(" -> {}", succ.join(", "))
            };
            out!(
                "  {:#014x}  {:>4} insns  {:<11}{}",
                b.start,
                b.insn_count,
                b.exit.as_str(),
                arrow
            );
        }
    }
    Ok(())
}

fn file_stem_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect()
}

/// Decompile native code: one function (`--at`) or all. rekit's names and the
/// user's renames are passed along, so the C uses them.
///
/// Backend: `--with ghidra` (Ghidra headless, installed separately), `--with
/// builtin` (Ghidra's C++ decompiler engine shipped with rekit), or by default
/// Ghidra when it's installed and the built-in engine otherwise.
fn native_decompile(
    bin: &Binary,
    data: &[u8],
    args: &Args,
    all: bool,
    limit: usize,
    timeout: std::time::Duration,
) -> Result<decompile::Response, String> {
    // Not canonicalize(): on Windows it returns \\?\C:\... paths, which
    // analyzeHeadless.bat and Java don't accept. The file is known to exist (we read it).
    let file = std::path::absolute(&args.file).map_err(|e| format!("{}: {e}", args.file))?;

    // Names rekit knows: its own discoveries (main, thunks) and your renames.
    let an = if rekit::default_decoder().is_some() {
        Some(analyze(bin, data, args)?)
    } else {
        None
    };
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    if let Some(an) = &an {
        for f in an
            .functions
            .values()
            .filter(|f| !f.name.starts_with("sub_") && f.thunk_of.is_none())
        {
            names.insert(f.addr, f.name.clone());
        }
    }
    if !args.has("--no-project") {
        names.extend(load_project(args, data)?.names);
    }

    let mut functions = Vec::new();
    if !all {
        let addr = resolve_at(bin, an.as_ref(), args.str("--at").unwrap_or("entry"))?;
        let start = an
            .as_ref()
            .and_then(|a| a.function_containing(addr))
            .map_or(addr, |f| f.addr);
        functions.push((start, names.get(&start).cloned()));
    }

    let backend = match args.str("--with") {
        Some("builtin") => "builtin",
        Some("ghidra") => "ghidra",
        // An explicit --ghidra means Ghidra: report a wrong path rather than fall back.
        _ if args.str("--ghidra").is_some() => "ghidra",
        _ => {
            if decompile::find_ghidra(None).is_ok() {
                "ghidra"
            } else {
                "builtin"
            }
        }
    };

    if backend == "builtin" {
        let engine = decompile::builtin::find_engine().ok_or_else(|| {
            "no decompiler found: rekit's built-in engine (rekit-decomp, next to rekit) is missing, \
             and Ghidra isn't installed. Reinstall rekit, or install Ghidra and pass --ghidra <dir>"
                .to_string()
        })?;
        // Every known function goes in, so calls print as names.
        let mut known: BTreeMap<u64, String> = BTreeMap::new();
        let mut thunks: BTreeMap<u64, String> = BTreeMap::new();
        if let Some(an) = &an {
            for f in an.functions.values() {
                known.insert(f.addr, f.name.clone());
                if let Some(i) = f.thunk_of {
                    thunks.insert(f.addr, bin.imports[i].name.clone());
                }
            }
        }
        for s in bin.symbols.iter().filter(|s| s.is_function && s.addr != 0) {
            known.entry(s.addr).or_insert_with(|| s.name.clone());
        }
        for (a, n) in &names {
            known.insert(*a, n.clone());
        }
        let todo: Vec<u64> = if all {
            let mut v: Vec<u64> = known
                .keys()
                .copied()
                .filter(|a| !thunks.contains_key(a))
                .collect();
            if limit != usize::MAX {
                v.truncate(limit);
            }
            v
        } else {
            functions.iter().map(|f| f.0).collect()
        };
        if todo.is_empty() {
            return Err(
                "no functions to decompile (this build has no disassembler to find them; use --at)"
                    .into(),
            );
        }
        eprintln!(
            "decompiling {} function(s) with rekit's built-in engine (Ghidra's decompiler)...",
            todo.len()
        );
        let no_protos = std::collections::BTreeMap::new();
        // Data addresses the code takes (lea, immediates): tables and strings.
        // (address, taken with lea / as an immediate rather than read or written)
        let mut data_refs: Vec<(u64, bool)> = an
            .as_ref()
            .map(|a| {
                a.xrefs
                    .iter()
                    .filter(|x| {
                        matches!(
                            x.kind,
                            rekit::analysis::RefKind::Address | rekit::analysis::RefKind::Data
                        ) && !bin.is_code(x.to)
                    })
                    .map(|x| (x.to, x.kind == rekit::analysis::RefKind::Address))
                    .collect()
            })
            .unwrap_or_default();
        data_refs.sort_unstable();
        // One entry per address; "taken" if any reference takes it.
        data_refs.dedup_by(|b, a| {
            if a.0 == b.0 {
                a.1 |= b.1;
                true
            } else {
                false
            }
        });
        let input = decompile::builtin::Input {
            data_refs: &data_refs,
            bin,
            data,
            file: &file,
            functions: &known,
            thunks: &thunks,
            todo: &todo,
            structs: &[],
            protos: &no_protos,
        };
        let started = std::time::Instant::now();
        let mut resp = decompile::builtin::decompile(&engine, &input, timeout)?;
        // Whole program: recover structures from how the code uses its
        // pointer parameters, then decompile the functions that take them again.
        if all && !args.has("--no-structs") {
            let ptr = if bin.bits == 64 { 8 } else { 4 };
            let rec = decompile::structs::recover(&resp.functions, ptr);
            if !rec.structs.is_empty() {
                let again: Vec<u64> = rec.protos.keys().copied().collect();
                eprintln!(
                    "recovered {} structure(s); decompiling the {} function(s) that use them again...",
                    rec.structs.len(),
                    again.len()
                );
                let input = decompile::builtin::Input {
                    todo: &again,
                    structs: &rec.structs,
                    protos: &rec.protos,
                    ..input
                };
                let left = timeout
                    .saturating_sub(started.elapsed())
                    .max(std::time::Duration::from_secs(30));
                if let Ok(second) = decompile::builtin::decompile(&engine, &input, left) {
                    let better: std::collections::HashMap<u64, decompile::Decompiled> = second
                        .functions
                        .into_iter()
                        .filter(|f| f.code.is_some())
                        .map(|f| (f.addr, f))
                        .collect();
                    for f in resp.functions.iter_mut() {
                        if let Some(b) = better.get(&f.addr) {
                            *f = b.clone();
                        }
                    }
                    // Globals from both passes; the second pass's types win.
                    let mut g: std::collections::BTreeMap<u64, decompile::Global> =
                        resp.globals.drain(..).map(|g| (g.addr, g)).collect();
                    for x in second.globals {
                        g.insert(x.addr, x);
                    }
                    resp.globals = g.into_values().collect();
                    resp.structs = second.structs;
                }
            }
        }
        return Ok(resp);
    }

    let g = Ghidra {
        headless: decompile::find_ghidra(args.str("--ghidra"))?,
        dir: decompile::cache_dir_for(&file, data),
        file,
        timeout,
    };
    if args.has("--fresh") {
        g.reset()?;
    }
    if !g.is_imported() {
        eprintln!(
            "Ghidra: importing and analyzing {} (first time only, can take a few minutes)...",
            args.file
        );
        g.import()?;
    }
    let probe_at = bin.entry.or_else(|| functions.first().map(|f| f.0));
    let probe = probe_at.and_then(|a| {
        let off = bin.addr_to_offset(a)? as usize;
        let end = off.saturating_add(16).min(data.len());
        Some((a, data.get(off..end)?.to_vec()))
    });
    let req = Request {
        image_base: bin.image_base,
        probe,
        functions,
        names: names.into_iter().take(50_000).collect(),
        all,
        limit: if limit == usize::MAX { 100_000 } else { limit },
        timeout_secs: 60,
    };
    g.decompile(&req)
}

fn cmd_export(bin: &Binary, data: &[u8], args: &Args, json: bool) -> Result<(), String> {
    let out_dir = std::path::PathBuf::from(
        args.str("--out")
            .ok_or("export needs --out DIR (a new or empty folder)")?,
    );
    if out_dir.is_dir()
        && std::fs::read_dir(&out_dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        && !args.has("--force")
    {
        return Err(format!(
            "{} is not empty (use --force to write into it anyway)",
            out_dir.display()
        ));
    }
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let (j, lines) = export_into(&args.file, bin, data, args, &out_dir, None)?;
    if json {
        out!("{}", j.pretty());
    } else {
        for l in lines {
            out!("{l}");
        }
    }
    Ok(())
}

/// The work of `rekit export` (also used by `rekit recover`): returns the JSON
/// summary and the human-readable lines. `with` overrides `--with`.
fn export_into(
    file: &str,
    bin: &Binary,
    data: &[u8],
    args: &Args,
    out_dir: &std::path::Path,
    with: Option<&str>,
) -> Result<(Json, Vec<String>), String> {
    use rekit::export;
    let mut lines: Vec<String> = Vec::new();
    let timeout = std::time::Duration::from_secs(args.num("--timeout")?.unwrap_or(3600).max(1));
    let stem = std::path::Path::new(file)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recovered".into());
    let project = export::c_ident(&stem.to_lowercase());

    let use_ilspy = match with.or(args.str("--with")) {
        Some("ilspy") => true,
        Some("ghidra" | "builtin") => false,
        Some(other) => {
            return Err(format!(
                "--with must be ghidra, builtin or ilspy (got {other})"
            ))
        }
        None => bin.is_dotnet,
    };

    if use_ilspy {
        let ilspy = decompile::find_ilspy(args.str("--ilspy"))?;
        let src = out_dir.join("src");
        eprintln!("ILSpy: writing a C# project...");
        decompile::run_ilspy(
            &ilspy,
            std::path::Path::new(file),
            IlspyMode::Project(&src),
            timeout,
        )?;
        let csproj = std::fs::read_dir(&src)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.ends_with(".csproj"));
        let mut build = None;
        if !args.has("--no-build") {
            if let (Some(dotnet), Some(_)) = (decompile::which("dotnet"), &csproj) {
                eprintln!("dotnet build: checking the project compiles...");
                let o = std::process::Command::new(dotnet)
                    .args(["build", "-nologo", "-v", "q"])
                    .current_dir(&src)
                    .output()
                    .map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&o.stdout).into_owned()
                    + &String::from_utf8_lossy(&o.stderr);
                let errors: Vec<String> = text
                    .lines()
                    .filter(|l| l.contains(": error "))
                    .take(200)
                    .map(str::to_string)
                    .collect();
                build = Some((o.status.success(), errors));
            }
        }
        let mut md = format!(
            "# Recovered source: {}\n\nA C# project written by ILSpy (`rekit export`). .NET keeps names, types and\nmethod bodies, so this is close to the original source: comments and local\nvariable names are what's lost.\n\n## Build and test\n\n```\ncd src\ndotnet build\ndotnet run\n```\n\nTo test, add a test project next to it (`dotnet new xunit -o tests`, then\n`dotnet add tests reference src/{}`) and call the game's classes directly.\n",
            file,
            csproj.as_deref().unwrap_or("<project>.csproj")
        );
        match &build {
            Some((true, _)) => md.push_str("\n## Compile check\n\n`dotnet build` succeeded.\n"),
            Some((false, errs)) => {
                md.push_str("\n## Compile check\n\n`dotnet build` failed. First errors:\n\n```\n");
                for e in errs.iter().take(50) {
                    md.push_str(e);
                    md.push('\n');
                }
                md.push_str("```\n\nOld XNA or Unity games reference libraries that aren't on NuGet: copy those DLLs from\nthe game's folder next to the project and add a `<Reference>` with a `<HintPath>` to them.\n");
            }
            None => md.push_str("\n## Compile check\n\nNot run (`dotnet` not found, or --no-build). Install the .NET SDK, then `dotnet build` in `src/`.\n"),
        }
        std::fs::write(out_dir.join("BUILD_REPORT.md"), md).map_err(|e| e.to_string())?;
        {
            let mut j = Json::obj()
                .field("language", "csharp")
                .field("dir", out_dir.display().to_string())
                .field("csproj", csproj.unwrap_or_default());
            if let Some((ok, _)) = &build {
                j = j.field("builds", *ok);
            }
            lines.push(format!("wrote a C# project to {}", src.display()));
            lines.push(match build {
                Some((true, _)) => "dotnet build: OK".to_string(),
                Some((false, e)) => {
                    format!("dotnet build: {} error(s), see BUILD_REPORT.md", e.len())
                }
                None => {
                    "not compiled: install the .NET SDK and run `dotnet build` in src/".to_string()
                }
            });
            return Ok((j.build(), lines));
        }
    }

    // Native: decompile every function, then turn the C into a project.
    let resp = native_decompile(bin, data, args, true, usize::MAX, timeout)?;
    let mut import_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for i in &bin.imports {
        import_names.insert(i.name.clone());
        import_names.insert(format!("_{}", i.name));
        if !i.library.is_empty() {
            import_names.insert(format!("{}::{}", i.library, i.name));
            import_names.insert(format!("{}::{}", i.library.to_uppercase(), i.name));
        }
    }
    let image = export::DataImage {
        bin,
        data,
        functions: resp
            .functions
            .iter()
            .filter(|f| f.code.is_some())
            .filter_map(|f| Some((f.addr, export::c_ident(f.name.as_deref()?))))
            .collect(),
    };
    let extras = export::Extras {
        globals: &resp.globals,
        structs: &resp.structs,
        image: Some(&image),
    };
    let layout =
        export::write_native_project(out_dir, &project, &resp.functions, &import_names, &extras)?;
    let cc = if args.has("--no-build") {
        None
    } else {
        export::find_compiler()
    };
    let checks = match &cc {
        Some(cc) => {
            eprintln!(
                "{cc}: compile-checking {} functions...",
                layout.functions.len()
            );
            Some(export::compile_check(&layout, cc)?)
        }
        None => None,
    };
    let report = export::report(&layout, file, checks.as_ref(), cc.as_deref());
    std::fs::write(out_dir.join("BUILD_REPORT.md"), report).map_err(|e| e.to_string())?;

    let ok = checks.as_ref().map(|c| c.0.iter().filter(|r| r.ok).count());
    {
        let mut j = Json::obj()
            .field("language", "c")
            .field("dir", out_dir.display().to_string())
            .field("functions", layout.functions.len() as u64)
            .field("imports", layout.imports.len() as u64)
            .field("globals", layout.globals as u64)
            .field("not_decompiled", layout.failed.len() as u64);
        if let Some(ok) = ok {
            j = j.field("compile", ok as u64);
        }
        lines.push(format!(
            "wrote a C project to {}: {} functions, {} globals, {} imports declared",
            out_dir.display(),
            layout.functions.len(),
            layout.globals,
            layout.imports.len()
        ));
        lines.push(match ok {
            Some(ok) => format!(
                "{ok} of {} functions compile; the rest are listed in BUILD_REPORT.md",
                layout.functions.len()
            ),
            None => "not compile-checked (no C compiler found); see BUILD_REPORT.md".to_string(),
        });
        Ok((j.build(), lines))
    }
}

// ------------------------------------------------------------------ recover

fn kind_key(k: &rekit::recover::Kind) -> &'static str {
    use rekit::recover::Kind;
    match k {
        Kind::DotNet => "dotnet",
        Kind::Unity { .. } => "unity",
        Kind::Il2Cpp { .. } => "unity-il2cpp",
        Kind::PyInstaller => "pyinstaller",
        Kind::Pyc => "pyc",
        Kind::PythonZip { .. } => "python-zip",
        Kind::Jar => "jar",
        Kind::Class => "class",
        Kind::JavaExe => "java-exe",
        Kind::ScriptZip { .. } => "script-zip",
        Kind::Android(s) => s.container.key(),
        Kind::Installer(_) => "installer",
        Kind::Native => "native",
        Kind::Unknown => "unknown",
    }
}

fn cmd_unzip(args: &Args) -> Result<(), String> {
    let meta = std::fs::metadata(&args.file).map_err(|e| format!("{}: {e}", args.file))?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("file is larger than {} GiB", MAX_FILE_BYTES >> 30));
    }
    let data = std::fs::read(&args.file).map_err(|e| format!("{}: {e}", args.file))?;
    let is_zip = data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06");
    let found = if is_zip {
        None
    } else {
        rekit::installer::identify(&data)
    };
    if !is_zip && found.is_none() {
        // Automatic asks about every program; "no" is an answer, not an error.
        if args.has("--if-archive") {
            if args.has("--json") {
                out!(
                    "{}",
                    Json::obj()
                        .field("ok", true)
                        .field("archive", false)
                        .build()
                        .pretty()
                );
            } else {
                out!("{}: not an archive or installer", args.file);
            }
            return Ok(());
        }
        return Err(format!(
            "{} is not a zip, an installer or an archive rekit can unpack",
            args.file
        ));
    }
    let out = match args.str("--out") {
        Some(o) => std::path::PathBuf::from(o),
        None => {
            let p = std::path::Path::new(&args.file);
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "zip".into());
            p.with_file_name(format!("{stem}-unzipped"))
        }
    };
    type Unpacked = (
        Vec<(String, std::path::PathBuf)>,
        Vec<String>,
        Vec<(String, String)>,
        usize,
        String,
        String,
    );
    let (programs, others, skipped, entries, summary, kind): Unpacked = match &found {
        None => {
            let u = rekit::unpack::unzip_programs(&data, &out)?;
            (
                u.programs
                    .iter()
                    .map(|p| (p.name.clone(), p.path.clone()))
                    .collect(),
                u.others.clone(),
                u.skipped.clone(),
                u.entries,
                u.summary(),
                "zip".into(),
            )
        }
        Some(f) => {
            let timeout =
                std::time::Duration::from_secs(args.num("--timeout")?.unwrap_or(1800).max(1));
            let x = rekit::installer::extract(
                std::path::Path::new(&args.file),
                &data,
                f,
                &out,
                timeout,
            )?;
            let root = std::path::absolute(&out).unwrap_or(out.clone());
            let progs: Vec<(String, std::path::PathBuf)> = x
                .programs
                .iter()
                .map(|p| {
                    (
                        p.strip_prefix(&root)
                            .unwrap_or(p)
                            .to_string_lossy()
                            .replace('\\', "/"),
                        p.clone(),
                    )
                })
                .collect();
            let names: Vec<String> = progs
                .iter()
                .take(6)
                .map(|(n, _)| n.rsplit('/').next().unwrap_or(n).to_string())
                .collect();
            let more = progs.len().saturating_sub(6);
            let summary = if progs.is_empty() {
                format!(
                    "{}: no programs inside ({} file{})",
                    f.what,
                    x.files,
                    if x.files == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "{}: {} program{} ({}{})",
                    f.what,
                    progs.len(),
                    if progs.len() == 1 { "" } else { "s" },
                    names.join(", "),
                    if more > 0 {
                        format!(" and {more} more")
                    } else {
                        String::new()
                    }
                )
            };
            let warn: Vec<(String, String)> = x
                .warnings
                .iter()
                .map(|w| (String::new(), w.clone()))
                .collect();
            (progs, vec![], warn, x.files, summary, f.key.to_string())
        }
    };
    if args.has("--json") {
        let programs: Vec<Json> = programs
            .iter()
            .map(|(n, p)| {
                Json::obj()
                    .field("name", n.as_str())
                    .field("path", p.to_string_lossy().as_ref())
                    .build()
            })
            .collect();
        let skipped: Vec<Json> = skipped
            .iter()
            .map(|(n, why)| {
                Json::obj()
                    .field("name", n.as_str())
                    .field("reason", why.as_str())
                    .build()
            })
            .collect();
        let others: Vec<Json> = others
            .iter()
            .take(200)
            .map(|n| Json::from(n.as_str()))
            .collect();
        out!(
            "{}",
            Json::obj()
                .field("ok", true)
                .field("archive", true)
                .field("kind", kind)
                .field(
                    "out",
                    std::path::absolute(&out)
                        .unwrap_or(out.clone())
                        .to_string_lossy()
                        .as_ref()
                )
                .field("entries", entries as u64)
                .field("programs", Json::Arr(programs))
                .field("others", Json::Arr(others))
                .field("skipped", Json::Arr(skipped))
                .field("summary", summary)
                .build()
                .pretty()
        );
    } else {
        out!("{}: {}", args.file, summary);
        for (_, p) in &programs {
            out!("  {}", p.display());
        }
        for (n, why) in &skipped {
            if n.is_empty() {
                out!("  note: {why}");
            } else {
                out!("  skipped {n}: {why}");
            }
        }
    }
    Ok(())
}

fn cmd_recover(args: &Args) -> Result<(), String> {
    use rekit::recover::{self, android, java, python, Fidelity, Kind, Writer};
    use std::path::{Path, PathBuf};
    let json = args.has("--json");
    let path = Path::new(&args.file);
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", args.file))?;
    if meta.is_dir() {
        return Err(format!(
            "{} is a folder: drop the game's .exe (or .jar, .pyc...) instead",
            args.file
        ));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("file is larger than {} GiB", MAX_FILE_BYTES >> 30));
    }
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", args.file))?;
    let mut det = recover::detect(path, &data);
    let timeout = std::time::Duration::from_secs(args.num("--timeout")?.unwrap_or(3600).max(1));
    let py_tools = python::Tools::find(args.str("--pycdc"));
    let java_tools = java::Tools::find(args.str("--java-decompiler"));
    let android_tools = matches!(det.kind, Kind::Android(_))
        .then(|| {
            android::Tools::find(
                args.str("--jadx"),
                args.str("--apktool"),
                args.str("--hermes"),
            )
        })
        .unwrap_or_default();

    // What each path needs, and whether it's here.
    let needs: Vec<(&str, bool)> = match &det.kind {
        Kind::DotNet | Kind::Unity { .. } => {
            vec![(
                "ilspycmd",
                decompile::find_ilspy(args.str("--ilspy")).is_ok(),
            )]
        }
        Kind::PyInstaller | Kind::Pyc | Kind::PythonZip { .. } => vec![(
            "Python decompiler (pycdc or uncompyle6)",
            py_tools.pycdc.is_some()
                || py_tools.uncompyle6.is_some()
                || py_tools.decompyle3.is_some(),
        )],
        Kind::Jar | Kind::Class | Kind::JavaExe => vec![
            ("Java", java_tools.java.is_some()),
            ("Vineflower or CFR", java_tools.decompiler.is_some()),
        ],
        Kind::Android(scan) => {
            use android::Framework;
            let mut v = vec![
                ("Java", android_tools.java.is_some()),
                ("jadx", android_tools.jadx.is_some()),
            ];
            if matches!(
                scan.container,
                android::Container::Apk | android::Container::Bundle
            ) {
                v.push(("apktool (optional)", android_tools.apktool.is_some()));
            }
            if scan
                .frameworks
                .iter()
                .any(|f| matches!(f, Framework::UnityMono | Framework::Xamarin))
            {
                v.push((
                    "ilspycmd",
                    decompile::find_ilspy(args.str("--ilspy")).is_ok(),
                ));
            }
            if scan
                .frameworks
                .contains(&Framework::ReactNative { hermes: true })
            {
                v.push((
                    "hermes-dec (hbc-decompiler)",
                    android_tools.hermes.is_some(),
                ));
            }
            if !scan.app_libs.is_empty() && scan.abis.iter().any(|a| a.starts_with("x86")) {
                v.push((
                    "decompiler (built-in or Ghidra)",
                    decompile::builtin::find_engine().is_some()
                        || decompile::find_ghidra(args.str("--ghidra")).is_ok(),
                ));
            }
            v
        }
        Kind::Installer(found) => rekit::installer::tool_status(found).into_iter().collect(),
        Kind::Native | Kind::Il2Cpp { .. } => vec![(
            "decompiler (built-in or Ghidra)",
            decompile::builtin::find_engine().is_some()
                || decompile::find_ghidra(args.str("--ghidra")).is_ok(),
        )],
        _ => vec![],
    };
    let needs_json = || {
        Json::Arr(
            needs
                .iter()
                .map(|(n, ok)| Json::obj().field("tool", *n).field("found", *ok).build())
                .collect(),
        )
    };

    if args.has("--detect") {
        if json {
            out!(
                "{}",
                Json::obj()
                    .field("kind", kind_key(&det.kind))
                    .field("what", det.what.clone())
                    .field("language", det.language)
                    .field("fidelity", det.fidelity.key())
                    .field("explain", det.explain())
                    .field("notes", det.notes.clone())
                    .field("needs", needs_json())
                    .build()
                    .pretty()
            );
        } else {
            out!("{}: {}", args.file, det.what);
            out!(
                "Recovers   {} ({})",
                if det.language.is_empty() {
                    "nothing"
                } else {
                    det.language
                },
                det.fidelity.key()
            );
            out!("           {}", det.explain());
            for (n, ok) in &needs {
                out!(
                    "Needs      {n}: {}",
                    if *ok { "found" } else { "NOT FOUND" }
                );
            }
            for n in &det.notes {
                out!("  * {n}");
            }
        }
        return Ok(());
    }

    match &det.kind {
        Kind::Unknown => return Err(format!("can't recover source from {}: {}", args.file, det.what)),
        Kind::Il2Cpp { game_assembly } => {
            return Err(format!(
                "{} is a Unity game built with IL2CPP: its C# was compiled to machine code in {}, so there is no C# to recover. \
                 Il2CppDumper recovers the class and method names; `rekit export {}` gives C for the code.",
                args.file,
                game_assembly.display(),
                game_assembly.display()
            ))
        }
        _ => {}
    }

    let out_dir = match args.str("--out") {
        Some(o) => PathBuf::from(o),
        None => recover::default_out_dir(path),
    };
    if out_dir.is_dir()
        && std::fs::read_dir(&out_dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        && !args.has("--force")
    {
        return Err(format!(
            "{} is not empty (use --force to write into it anyway)",
            out_dir.display()
        ));
    }
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    eprintln!("{}: {}", args.file, det.what);
    eprintln!("writing to {}", out_dir.display());

    let mut layout = String::new();
    let mut lines: Vec<String> = Vec::new();
    let mut exports: Vec<Json> = Vec::new();
    let mut outcome: Option<recover::Outcome> = None;
    let mut cleanup: Option<PathBuf> = None;

    match det.kind.clone() {
        Kind::DotNet | Kind::Native => {
            let mut a = args.clone();
            let mut bytes = data.clone();
            let bin0 = binary::parse(&data).map_err(|e| e.to_string())?;
            let upx = bin0.sections.iter().any(|s| {
                s.name.eq_ignore_ascii_case("UPX0") || s.name.eq_ignore_ascii_case("UPX1")
            });
            if upx {
                match decompile::which("upx") {
                    Some(upx) => {
                        let tmp = rekit::proc::private_temp_dir("rekit-upx")
                            .map_err(|e| e.to_string())?;
                        cleanup = Some(tmp.clone());
                        let unpacked = tmp.join(path.file_name().unwrap_or_default());
                        let _ = std::fs::remove_file(&unpacked);
                        let o = std::process::Command::new(upx)
                            .arg("-d")
                            .arg("-o")
                            .arg(&unpacked)
                            .arg(path)
                            .output()
                            .map_err(|e| e.to_string())?;
                        if o.status.success() {
                            bytes = std::fs::read(&unpacked).map_err(|e| e.to_string())?;
                            a.file = unpacked.to_string_lossy().into_owned();
                            det.notes.push("unpacked with `upx -d` before decompiling.".into());
                        } else {
                            det.notes.push(format!(
                                "`upx -d` failed ({}); decompiling the packed file, which mostly shows the unpacker.",
                                String::from_utf8_lossy(&o.stderr).trim()
                            ));
                        }
                    }
                    None => det.notes.push(
                        "UPX is not installed, so the packed file was decompiled as is: expect mostly the unpacker. \
                         Install UPX (`winget install upx`) and recover again."
                            .into(),
                    ),
                }
            }
            let bin = binary::parse(&bytes).map_err(|e| e.to_string())?;
            let r = export_into(&a.file, &bin, &bytes, &a, &out_dir, None);
            if let Some(t) = &cleanup {
                let _ = std::fs::remove_dir_all(t);
            }
            let (j, l) = r?;
            exports.push(j);
            lines.extend(l);
            layout = if det.kind == Kind::DotNet {
                "- `src/`: a C# project (`.csproj`). `cd src && dotnet build` compiles it.\n- `BUILD_REPORT.md`: whether it compiles, and what to fix if not.\n".into()
            } else {
                "- `src/*.c`: one file per function; `app/main.c` calls the program's `main`.\n- `include/`: Ghidra's types, globals, structs and prototypes.\n- `Makefile`, `CMakeLists.txt`: `make run` builds what compiles and runs it.\n- `BUILD_REPORT.md`: which functions compile, and the first error of each that doesn't.\n".into()
            };
        }
        Kind::Unity { assemblies } => {
            for asm in &assemblies {
                let name = asm
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let adata = std::fs::read(asm).map_err(|e| format!("{}: {e}", asm.display()))?;
                let bin = binary::parse(&adata).map_err(|e| format!("{}: {e}", asm.display()))?;
                let sub = out_dir.join(&name);
                std::fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
                let mut a = args.clone();
                a.file = asm.to_string_lossy().into_owned();
                eprintln!("{name}: decompiling with ILSpy...");
                let (j, l) = export_into(&a.file, &bin, &adata, &a, &sub, Some("ilspy"))?;
                exports.push(j);
                lines.extend(l);
                layout.push_str(&format!(
                    "- `{name}/src/`: {name}.dll as a C# project (`{name}/BUILD_REPORT.md` has the compile check).\n"
                ));
            }
            det.notes.push(
                "Unity scenes, prefabs and assets aren't code; tools like AssetRipper turn the _Data folder back into a Unity project."
                    .into(),
            );
        }
        Kind::PyInstaller | Kind::Pyc | Kind::PythonZip { .. } => {
            let bundle = match &det.kind {
                Kind::PyInstaller => python::read_pyinstaller(&data)?,
                Kind::Pyc => python::single(path, &data),
                _ => python::read_zip(&rekit::zip::Zip::open(&data)?),
            };
            let mut w = Writer::new(&out_dir);
            let o = python::recover(
                &bundle,
                &mut w,
                &py_tools,
                &python::Opts {
                    all: args.has("--all"),
                    timeout: std::time::Duration::from_secs(
                        args.num("--timeout")?.unwrap_or(300).max(1),
                    ),
                },
            );
            layout = "- `src/`: your Python modules as .py files (entry scripts at the top).\n- `pyc/`: the bytecode of every module, as normal .pyc files; library modules are in `pyc/lib/`.\n- `files/`: data files that were bundled (images, sounds, levels).\n".into();
            lines.push(o.summary("Python modules"));
            outcome = Some(o);
        }
        Kind::Jar | Kind::Class | Kind::JavaExe => {
            let input = if det.kind == Kind::JavaExe {
                let z = rekit::zip::Zip::open(&data)?;
                let stem = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "program".into());
                let jar = out_dir.join(format!("{stem}.jar"));
                std::fs::write(&jar, z.bytes()).map_err(|e| e.to_string())?;
                layout.push_str(&format!("- `{stem}.jar`: the jar that was inside the .exe (it runs with `java -jar`).\n"));
                jar
            } else {
                path.to_path_buf()
            };
            let o = java::recover(&input, &out_dir, &java_tools, timeout);
            layout.push_str("- `src/`: the Java source, one .java file per class, in package folders, with the jar's resources.\n");
            lines.push(o.summary("Java classes"));
            outcome = Some(o);
        }
        Kind::ScriptZip { language, .. } => {
            let z = rekit::zip::Zip::open(&data)?;
            let mut w = Writer::new(&out_dir);
            let o = recover::extract_zip(&z, &mut w, "src");
            layout = format!("- `src/`: the {language} source files and assets exactly as they were packed into the program.\n");
            if language.contains("LÖVE") {
                det.notes
                    .push("A LÖVE game: run it with `love src` (https://love2d.org).".into());
            }
            lines.push(format!(
                "{}, plus {} other files",
                o.summary("source files"),
                o.extra_files
            ));
            outcome = Some(o);
        }
        Kind::Android(scan) => {
            let r = android::recover(
                path,
                &data,
                &scan,
                &out_dir,
                &android_tools,
                &android::Opts {
                    all: args.has("--all"),
                    timeout,
                },
            );
            let mut o = r.outcome;
            layout = r.layout;
            let under = if scan.frameworks.contains(&android::Framework::UnityMono) {
                "unity"
            } else {
                "dotnet"
            };
            for (name, asm) in &r.dotnet {
                let res = (|| -> Result<(Json, Vec<String>), String> {
                    let adata = std::fs::read(asm).map_err(|e| e.to_string())?;
                    let bin = binary::parse(&adata).map_err(|e| e.to_string())?;
                    let sub = out_dir.join(under).join(name);
                    std::fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
                    let mut a = args.clone();
                    a.file = asm.to_string_lossy().into_owned();
                    eprintln!("{name}: decompiling with ILSpy...");
                    export_into(&a.file, &bin, &adata, &a, &sub, Some("ilspy"))
                })();
                match res {
                    Ok((j, l)) => {
                        o.items.push(recover::Item {
                            name: format!("{name}.dll"),
                            file: format!("{under}/{name}/src"),
                            status: recover::Status::Ok,
                            note: "C# project from ILSpy (see its BUILD_REPORT.md)".into(),
                        });
                        exports.push(j);
                        lines.extend(l);
                    }
                    Err(e) => o.items.push(recover::Item {
                        name: format!("{name}.dll"),
                        file: asm
                            .strip_prefix(&out_dir)
                            .unwrap_or(asm)
                            .to_string_lossy()
                            .replace('\\', "/"),
                        status: recover::Status::Extracted,
                        note: format!("not decompiled: {e}"),
                    }),
                }
            }
            if !r.dotnet.is_empty() && decompile::find_ilspy(args.str("--ilspy")).is_err() {
                o.next_steps.push(
                    "Install ilspycmd (`dotnet tool install --global ilspycmd`, needs the .NET SDK) and recover again to turn the .NET assemblies into C#."
                        .into(),
                );
            }
            for (name, lib) in &r.native {
                let res = (|| -> Result<(Json, Vec<String>), String> {
                    let bytes = std::fs::read(lib).map_err(|e| e.to_string())?;
                    let bin = binary::parse(&bytes).map_err(|e| e.to_string())?;
                    let sub = lib.with_file_name(format!(
                        "{}-c",
                        lib.file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ));
                    std::fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
                    let mut a = args.clone();
                    a.file = lib.to_string_lossy().into_owned();
                    eprintln!("{name}: decompiling native code...");
                    export_into(&a.file, &bin, &bytes, &a, &sub, None)
                })();
                let file = lib
                    .strip_prefix(&out_dir)
                    .unwrap_or(lib)
                    .to_string_lossy()
                    .replace('\\', "/");
                match res {
                    Ok((j, _)) => {
                        let n = j.get("functions").and_then(|v| v.as_u64()).unwrap_or(0);
                        o.items.push(recover::Item {
                            name: name.clone(),
                            file: format!("{}-c", file.trim_end_matches(".so")),
                            status: recover::Status::Ok,
                            note: format!(
                                "{n} functions as C (a reconstruction; see its BUILD_REPORT.md)"
                            ),
                        });
                        exports.push(j);
                    }
                    Err(e) => o.items.push(recover::Item {
                        name: name.clone(),
                        file,
                        status: recover::Status::Extracted,
                        note: format!("not decompiled: {e}"),
                    }),
                }
            }
            o.items.extend(r.library);
            lines.push(o.summary("source files"));
            outcome = Some(o);
        }
        Kind::Installer(found) => {
            let o = recover_installer(
                args,
                path,
                &data,
                &found,
                &out_dir,
                timeout,
                &mut det,
                &mut layout,
                &mut exports,
            )?;
            lines.push(o.summary("files"));
            outcome = Some(o);
        }
        Kind::Unknown | Kind::Il2Cpp { .. } => unreachable!(),
    }

    // Nothing decompiled at all: say so in the fidelity line.
    if let Some(o) = &outcome {
        if !o.items.is_empty()
            && o.items.iter().all(|i| {
                i.status == recover::Status::Failed || i.status == recover::Status::Extracted
            })
        {
            det.fidelity = Fidelity::None;
        }
    }
    let report = recover::report(&args.file, &det, outcome.as_ref(), &layout, &[]);
    let report_path = out_dir.join("RECOVERY.md");
    std::fs::write(&report_path, report).map_err(|e| e.to_string())?;

    if json {
        let mut j = Json::obj()
            .field("ok", true)
            .field("file", args.file.clone())
            .field("kind", kind_key(&det.kind))
            .field("what", det.what.clone())
            .field("language", det.language)
            .field("fidelity", det.fidelity.key())
            .field("explain", det.explain())
            .field("dir", out_dir.display().to_string())
            .field("report", report_path.display().to_string())
            .field("notes", det.notes.clone())
            .field("needs", needs_json());
        if !exports.is_empty() {
            j = j.field("export", Json::Arr(exports));
        }
        if let Some(o) = &outcome {
            j = j
                .field("result", o.to_json())
                .field("next_steps", o.next_steps.clone())
                .field("result_notes", o.notes.clone());
        }
        out!("{}", j.build().pretty());
    } else {
        out!("{}: {}", args.file, det.what);
        out!("How close: {} ({})", det.fidelity.key(), det.explain());
        for l in &lines {
            out!("{l}");
        }
        if let Some(o) = &outcome {
            for s in &o.next_steps {
                out!("next: {s}");
            }
        }
        out!("wrote {} (see RECOVERY.md)", out_dir.display());
    }
    Ok(())
}

/// Recover for an installer: unpack it into `files/`, then recover the main
/// program inside (by running rekit again on it, into `<name>-source/`).
#[allow(clippy::too_many_arguments)]
fn recover_installer(
    args: &Args,
    path: &std::path::Path,
    data: &[u8],
    found: &rekit::installer::Found,
    out_dir: &std::path::Path,
    timeout: std::time::Duration,
    det: &mut rekit::recover::Detected,
    layout: &mut String,
    exports: &mut Vec<Json>,
) -> Result<rekit::recover::Outcome, String> {
    use rekit::recover::{Fidelity, Item, Outcome, Status};
    let files = out_dir.join("files");
    eprintln!("unpacking the {}...", found.what);
    let x = rekit::installer::extract(path, data, found, &files, timeout)
        .map_err(|e| format!("couldn't unpack {}: {e}", args.file))?;
    let mut o = Outcome {
        extra_files: x.files,
        ..Default::default()
    };
    o.notes.extend(x.warnings.iter().take(20).cloned());
    layout.push_str(&format!(
        "- `files/`: everything the {} held ({} files, {} KiB), as it was packed.
",
        found.what,
        x.files,
        x.bytes.div_ceil(1024)
    ));
    let rel = |p: &std::path::Path| {
        p.strip_prefix(out_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let nested = std::env::var_os("REKIT_NESTED").is_some();
    let main = x.programs.first().cloned();
    det.fidelity = Fidelity::None;
    if let (Some(main), false) = (&main, nested) {
        let stem = main
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program".into());
        let sub = out_dir.join(format!("{stem}-source"));
        eprintln!("recovering {}...", rel(main));
        let mut cmd =
            std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        cmd.arg("recover")
            .arg(main)
            .arg("--out")
            .arg(&sub)
            .arg("--json")
            .arg("--force");
        for (k, v) in &args.flags {
            if ["--out", "--json", "--force", "--detect"].contains(&k.as_str()) {
                continue;
            }
            cmd.arg(k);
            if let Some(v) = v {
                cmd.arg(v);
            }
        }
        cmd.env("REKIT_NESTED", "1");
        let r = rekit::recover::run(
            &mut cmd,
            timeout + std::time::Duration::from_secs(60),
            64 << 20,
        )?;
        let j = rekit::json::parse(&String::from_utf8_lossy(&r.stdout)).ok();
        match j.filter(|_| r.ok) {
            Some(j) => {
                let what = j
                    .get("what")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let fid = j.get("fidelity").and_then(|v| v.as_str()).unwrap_or("none");
                det.fidelity = match fid {
                    "original" => Fidelity::Original,
                    "near-original" => Fidelity::NearOriginal,
                    "reconstruction" => Fidelity::Reconstruction,
                    _ => Fidelity::None,
                };
                det.language = match j.get("language").and_then(|v| v.as_str()).unwrap_or("") {
                    "C#" => "C#",
                    "Python" => "Python",
                    "Java" => "Java",
                    "scripts" => "scripts",
                    "C" => "C",
                    "" => "",
                    _ => "source",
                };
                det.what = format!("{}; main program {} is a {what}", det.what, rel(main));
                if let Some(Json::Arr(a)) = j.get("export") {
                    exports.extend(a.iter().cloned());
                }
                o.items.push(Item {
                    name: rel(main),
                    file: rel(&sub),
                    status: if det.fidelity == Fidelity::None {
                        Status::Failed
                    } else {
                        Status::Ok
                    },
                    note: format!("{what}: recovered (see {}/RECOVERY.md)", rel(&sub)),
                });
                layout.push_str(&format!(
                    "- `{}/`: the source recovered from {} (its own RECOVERY.md says how close it is).
",
                    rel(&sub),
                    rel(main)
                ));
            }
            None => {
                let why = r
                    .stderr
                    .lines()
                    .rev()
                    .find(|l| l.starts_with("error"))
                    .unwrap_or("recover failed")
                    .to_string();
                o.items.push(Item {
                    name: rel(main),
                    file: rel(main),
                    status: Status::Extracted,
                    note: format!("not recovered: {why}"),
                });
            }
        }
    }
    for p in x.programs.iter().skip(if nested { 0 } else { 1 }).take(50) {
        o.items.push(Item {
            name: rel(p),
            file: rel(p),
            status: Status::Extracted,
            note: "another program in the installer: open it in Recover, or drop the installer into Automatic to run on all of them".into(),
        });
    }
    if x.programs.is_empty() {
        o.notes.push("no programs came out: the installer may download its files, or keep them in separate files next to it".into());
    }
    if let Some(n) = &found.note {
        o.next_steps.push(n.clone());
    }
    Ok(o)
}

fn cmd_decompile(
    bin: &Binary,
    data: &[u8],
    args: &Args,
    json: bool,
    limit: usize,
) -> Result<(), String> {
    let timeout = std::time::Duration::from_secs(args.num("--timeout")?.unwrap_or(1800).max(1));
    let use_ilspy = match args.str("--with") {
        Some("ilspy") => true,
        Some("ghidra" | "builtin") => false,
        Some(other) => {
            return Err(format!(
                "--with must be ghidra, builtin or ilspy (got {other})"
            ))
        }
        None => bin.is_dotnet,
    };

    if use_ilspy {
        if !bin.is_dotnet {
            eprintln!("warning: this doesn't look like a .NET assembly; ILSpy will probably fail");
        }
        let ilspy = decompile::find_ilspy(args.str("--ilspy"))?;
        let out_dir = args.str("--out").map(std::path::PathBuf::from);
        let mode = match (&out_dir, args.str("--at")) {
            (Some(d), _) => IlspyMode::Project(d),
            (None, Some(t)) => IlspyMode::Type(t),
            (None, None) => IlspyMode::All,
        };
        let code = decompile::run_ilspy(&ilspy, std::path::Path::new(&args.file), mode, timeout)?;
        if let Some(d) = out_dir {
            out!("wrote a C# project to {}", d.display());
        } else if json {
            out!(
                "{}",
                Json::obj()
                    .field("language", "csharp")
                    .field("code", code)
                    .build()
                    .pretty()
            );
        } else {
            out!("{code}");
        }
        return Ok(());
    }

    if bin.is_dotnet {
        eprintln!(
            "note: this is a .NET assembly; `--with ilspy` gives far better results than Ghidra"
        );
    }
    let resp = native_decompile(bin, data, args, args.has("--all"), limit, timeout)?;

    if let Some(dir) = args.str("--out") {
        let dir = std::path::Path::new(dir);
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut index = Vec::new();
        let mut written = 0;
        for f in &resp.functions {
            let name = f
                .name
                .clone()
                .unwrap_or_else(|| format!("sub_{:x}", f.addr));
            let fname = format!("{:08x}_{}.c", f.addr, file_stem_safe(&name));
            if let Some(code) = &f.code {
                std::fs::write(
                    dir.join(&fname),
                    format!("// {name} @ {:#x}\n{code}", f.addr),
                )
                .map_err(|e| e.to_string())?;
                written += 1;
            }
            index.push(
                Json::obj()
                    .field("addr", hex(f.addr))
                    .field("name", name)
                    .field("file", f.code.as_ref().map(|_| fname))
                    .field("error", f.error.clone())
                    .build(),
            );
        }
        std::fs::write(dir.join("index.json"), Json::Arr(index).pretty() + "\n")
            .map_err(|e| e.to_string())?;
        out!(
            "wrote {written} of {} functions to {}",
            resp.functions.len(),
            dir.display()
        );
        return Ok(());
    }
    if json {
        let arr = resp.functions.iter().map(|f| {
            Json::obj()
                .field("addr", hex(f.addr))
                .field("name", f.name.clone())
                .field("code", f.code.clone())
                .field("error", f.error.clone())
                .build()
        });
        out!("{}", Json::Arr(arr.collect()).pretty());
        return Ok(());
    }
    for f in &resp.functions {
        let name = f.name.clone().unwrap_or_else(|| format!("{:#x}", f.addr));
        match (&f.code, &f.error) {
            (Some(code), _) => out!("// {name} @ {:#x}\n{}\n", f.addr, code.trim_end()),
            (None, Some(e)) => out!("// {name} @ {:#x}: {e}\n", f.addr),
            _ => {}
        }
    }
    if resp.functions.is_empty() {
        return Err("Ghidra returned no functions".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- batch

struct LockGuard(std::path::PathBuf);
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn cmd_batch(args: &Args) -> Result<(), String> {
    use rekit::batch;
    let dir = std::path::PathBuf::from(args.str("--dir").unwrap_or("."));
    let rules_path = args
        .str("--rules")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.join(batch::RULES_FILE));
    match args.file.as_str() {
        "init" => {
            if rules_path.exists() && !args.has("--force") {
                return Err(format!(
                    "{} already exists (use --force to overwrite)",
                    rules_path.display()
                ));
            }
            std::fs::create_dir_all(dir.join("inbox")).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(dir.join("runs")).map_err(|e| e.to_string())?;
            std::fs::write(&rules_path, batch::DEFAULT_RULES)
                .map_err(|e| format!("{}: {e}", rules_path.display()))?;
            out!(
                "created {}, inbox/ and runs/ in {}",
                batch::RULES_FILE,
                dir.display()
            );
            out!("next: copy files into inbox/, then `rekit batch plan` and `rekit batch run`");
            Ok(())
        }
        "plan" => {
            let rules = batch::Rules::load(&rules_path)?;
            let files = batch::inbox_files(&rules);
            if files.is_empty() {
                out!("inbox {} is empty", rules.inbox.display());
            }
            for f in files {
                let data = std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                let sha = rekit::hash::sha256_hex(&data);
                let bin = binary::parse(&data);
                let name = f
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let what = match &bin {
                    Ok(b) => format!(
                        "{} {}-bit{}",
                        b.format,
                        b.bits,
                        if b.is_dotnet { " .NET" } else { "" }
                    ),
                    Err(e) => format!("not an executable ({e})"),
                };
                match (
                    bin.as_ref().ok().and_then(|b| rules.classify(Some(b))),
                    data.len() as u64 > rules.max_file_bytes,
                ) {
                    _ if bin.is_err() => out!(
                        "\n{name}  sha256 {}…  {what}  [skipped]",
                        batch::hex_short(&sha)
                    ),
                    (_, true) => out!(
                        "\n{name}  sha256 {}…  {what}  [skipped: larger than max_file_bytes]",
                        batch::hex_short(&sha)
                    ),
                    (None, _) => out!(
                        "\n{name}  sha256 {}…  {what}  [skipped: no pipeline]",
                        batch::hex_short(&sha)
                    ),
                    (Some(pl), _) => {
                        out!(
                            "\n{name}  sha256 {}…  {what}  pipeline={pl}",
                            batch::hex_short(&sha)
                        );
                        for line in batch::describe_steps(&rules, &pl, &f) {
                            out!("   - {line}");
                        }
                    }
                }
            }
            Ok(())
        }
        "run" => batch_run(&rules_path, args.has("--force")),
        other => Err(format!(
            "unknown batch command '{other}' (use init, plan or run)"
        )),
    }
}

fn batch_run(rules_path: &std::path::Path, force: bool) -> Result<(), String> {
    use rekit::batch::{self, Audit, TargetResult};
    let rules = batch::Rules::load(rules_path)?;
    std::fs::create_dir_all(&rules.output)
        .map_err(|e| format!("{}: {e}", rules.output.display()))?;
    let lock_path = rules.output.join(".lock");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .map_err(|_| {
            format!(
                "another batch run is in progress (if not, delete {})",
                lock_path.display()
            )
        })?;
    let _lock = LockGuard(lock_path);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let run_dir = batch::new_run_dir(&rules)?;
    let audit = Audit::new(run_dir.join("audit.jsonl"));
    audit.log(
        "run_start",
        vec![
            ("rules", Json::from(rules.path.display().to_string())),
            ("rules_digest", Json::from(rules.digest.clone())),
        ],
    );

    let state_path = rules.output.join(".state.json");
    let mut state: BTreeMap<String, String> = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|t| rekit::json::parse(&t).ok())
        .map(|j| {
            j.fields()
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let save_state = |state: &BTreeMap<String, String>| {
        let j = Json::Obj(
            state
                .iter()
                .map(|(k, v)| (k.clone(), Json::from(v.clone())))
                .collect(),
        );
        let _ = std::fs::write(&state_path, j.pretty() + "\n");
    };

    let mut results: Vec<TargetResult> = Vec::new();
    let mut interrupted = false;
    let skipped = |file: &str, sha: &str, why: String| TargetResult {
        file: file.to_string(),
        sha256: sha.to_string(),
        pipeline: String::new(),
        status: why,
        steps: Vec::new(),
    };
    for f in batch::inbox_files(&rules)
        .into_iter()
        .take(rules.max_targets)
    {
        let name = f
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = match std::fs::read(&f) {
            Ok(d) => d,
            Err(e) => {
                results.push(skipped(&name, "", format!("skipped: {e}")));
                continue;
            }
        };
        let sha = rekit::hash::sha256_hex(&data);
        let key = format!("{sha}:{}", rules.digest);
        if !force && matches!(state.get(&key).map(String::as_str), Some("ok" | "partial")) {
            results.push(skipped(
                &name,
                &sha,
                "skipped: already done (--force to redo)".into(),
            ));
            continue;
        }
        if data.len() as u64 > rules.max_file_bytes {
            results.push(skipped(
                &name,
                &sha,
                "skipped: larger than max_file_bytes".into(),
            ));
            continue;
        }
        let bin = match binary::parse(&data) {
            Ok(b) => b,
            Err(e) => {
                audit.log(
                    "skipped",
                    vec![
                        ("file", Json::from(name.clone())),
                        ("reason", Json::from(e.to_string())),
                    ],
                );
                results.push(skipped(
                    &name,
                    &sha,
                    format!("skipped: not an executable ({e})"),
                ));
                continue;
            }
        };
        let Some(pipeline) = rules.classify(Some(&bin)) else {
            results.push(skipped(&name, &sha, "skipped: no pipeline matches".into()));
            continue;
        };
        audit.log(
            "file_start",
            vec![
                ("file", Json::from(name.clone())),
                ("sha256", Json::from(sha.clone())),
                ("pipeline", Json::from(pipeline.clone())),
            ],
        );
        let (res, stop) =
            match batch::run_target(&rules, &exe, &audit, &f, &sha, &pipeline, &run_dir) {
                Ok(r) => (r, false),
                Err(r) => (r, true),
            };
        audit.log(
            "file_end",
            vec![
                ("file", Json::from(name.clone())),
                ("status", Json::from(res.status.clone())),
            ],
        );
        state.insert(key, res.status.clone());
        save_state(&state);
        results.push(res);
        if stop {
            interrupted = true;
            break;
        }
    }
    let summary = batch::write_summary(&run_dir, &rules, &results, interrupted);
    audit.log("run_end", vec![("interrupted", Json::Bool(interrupted))]);
    out!("run folder: {}\n", run_dir.display());
    out!("{summary}");
    if interrupted {
        return Err("run interrupted".into());
    }
    if results.iter().any(|r| r.status == "failed") {
        return Err("some files failed (see summary)".into());
    }
    Ok(())
}
