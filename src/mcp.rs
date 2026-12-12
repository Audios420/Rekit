//! `rekit mcp`: rekit as an MCP (Model Context Protocol) server, so an AI
//! assistant (Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI or any
//! other MCP client) can run rekit's commands itself while it helps you.
//!
//! Transport: JSON-RPC 2.0 over stdin/stdout, one message per line (MCP's
//! "stdio" transport). Nothing but protocol messages goes to stdout; logs go
//! to stderr.
//!
//! Each tool call runs the rekit binary itself as a child process with
//! `--json`, so the AI sees exactly what the CLI gives you, with a timeout and
//! an output cap. Files are only reachable inside the folders given with
//! `--root` (the current folder by default).

use crate::json::{self, Json};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Most tool calls running at once; more wait their turn.
const MAX_CONCURRENT_CALLS: usize = 4;
/// Extra time the MCP server gives decompile/export over rekit's own
/// `--timeout`, so rekit times out first and reports why.
const DEADLINE_MARGIN: Duration = Duration::from_secs(120);

/// Protocol revisions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Longest tool result passed back, in characters: AI context is precious.
const MAX_OUTPUT: usize = 60_000;

const INSTRUCTIONS: &str = "rekit is a reverse-engineering toolkit for the user's own programs (PE .exe/.dll and ELF). \
Start with rekit_info to learn the format, architecture, entry point and what the program was built with \
(.NET, Unity, Python, native C/C++...). For .NET use rekit_decompile with with=ilspy. For native code: \
rekit_functions to list functions, rekit_strings and rekit_xrefs to find the code that uses a message or import, \
rekit_disasm / rekit_cfg to read a function, rekit_decompile (Ghidra) for C. Addresses are hex like 0x401000; \
most tools also accept a function name. When you work out what a function or variable does, record it with \
rekit_rename and rekit_comment: the names are saved in FILE.rekit.json and every later command, decompile \
and export uses them. rekit_export writes a buildable source project.";

#[cfg(test)]
mod tests {
    #[test]
    fn plain_drops_the_verbatim_prefix() {
        use std::path::Path;
        assert_eq!(
            super::plain(Path::new(r"\\?\C:\Games\a.exe")),
            r"C:\Games\a.exe"
        );
        assert_eq!(super::plain(Path::new(r"\\?\UNC\srv\x")), r"\\?\UNC\srv\x");
        assert_eq!(super::plain(Path::new("/tmp/a")), "/tmp/a");
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Ty {
    Str,
    Int,
    Bool,
}

/// One tool argument: JSON name, type, description, required, and how it reaches the CLI.
struct Param {
    name: &'static str,
    ty: Ty,
    desc: &'static str,
    required: bool,
    /// `Some("--flag")`, or `None` for a positional argument (in order).
    flag: Option<&'static str>,
}

struct Tool {
    name: &'static str,
    command: &'static str,
    desc: &'static str,
    params: Vec<Param>,
    /// Changes something on disk (the project file, an export folder).
    writes: bool,
    /// Needs the disassembler build.
    json_flag: bool,
}

fn p(
    name: &'static str,
    ty: Ty,
    desc: &'static str,
    required: bool,
    flag: Option<&'static str>,
) -> Param {
    Param {
        name,
        ty,
        desc,
        required,
        flag,
    }
}

fn file_param() -> Param {
    p(
        "file",
        Ty::Str,
        "Path to the executable (absolute, or relative to the first allowed folder).",
        true,
        None,
    )
}

fn limit_param() -> Param {
    p(
        "limit",
        Ty::Int,
        "Most rows to return (default 200).",
        false,
        Some("--limit"),
    )
}

fn grep_param() -> Param {
    p(
        "grep",
        Ty::Str,
        "Only rows containing this text (case-insensitive).",
        false,
        Some("--grep"),
    )
}

fn tools() -> Vec<Tool> {
    let t = |name, command, desc, params, writes| Tool {
        name,
        command,
        desc,
        params,
        writes,
        json_flag: true,
    };
    vec![
        t("rekit_info", "info", "Format, architecture, entry point, image base, and build hints (.NET, Unity, packer, compiler, Python runtime, version info). Start here.", vec![file_param()], false),
        t("rekit_sections", "sections", "Section table: names, addresses, sizes, permissions.", vec![file_param()], false),
        t("rekit_imports", "imports", "Functions the program calls from other libraries (DLLs / shared objects).", vec![file_param(), grep_param(), limit_param()], false),
        t("rekit_symbols", "symbols", "Named functions and data: exports and symbol tables.", vec![file_param(), grep_param(), limit_param()], false),
        t("rekit_strings", "strings", "Readable text in the file (ASCII and UTF-16) with addresses. Good for finding the code behind a message.", vec![
            file_param(),
            grep_param(),
            p("min", Ty::Int, "Shortest string length (default 4).", false, Some("--min")),
            p("encoding", Ty::Str, "ascii, utf16 or all.", false, Some("--encoding")),
            p("section", Ty::Str, "Only this section, e.g. .rdata.", false, Some("--section")),
            limit_param(),
        ], false),
        t("rekit_functions", "functions", "Every function found by following calls and jumps, with address, size and name.", vec![
            file_param(),
            grep_param(),
            p("sort", Ty::Str, "addr, size or name.", false, Some("--sort")),
            limit_param(),
        ], false),
        t("rekit_disasm", "disasm", "Disassemble x86/x86-64 at an address or function, with names for calls, imports and strings.", vec![
            file_param(),
            p("at", Ty::Str, "Address (0x...) or function name.", true, Some("--at")),
            p("count", Ty::Int, "Number of instructions (default 40).", false, Some("--count")),
            p("until_ret", Ty::Bool, "Stop at the end of the function.", false, Some("--until-ret")),
        ], false),
        t("rekit_xrefs", "xrefs", "Who calls a function, uses an import, references a string or touches an address.", vec![
            file_param(),
            p("to", Ty::Str, "Address, function name, import name, or \"string text\" in quotes.", true, Some("--to")),
            limit_param(),
        ], false),
        t("rekit_callgraph", "callgraph", "What each function calls. With `at`, just that function's callees.", vec![
            file_param(),
            p("at", Ty::Str, "Function address or name.", false, Some("--at")),
            limit_param(),
        ], false),
        t("rekit_cfg", "cfg", "A function's control-flow graph: basic blocks and the branches between them.", vec![
            file_param(),
            p("at", Ty::Str, "Function address or name.", true, Some("--at")),
        ], false),
        t("rekit_hexdump", "hexdump", "Raw bytes at a virtual address or file offset.", vec![
            file_param(),
            p("addr", Ty::Str, "Virtual address (0x...).", false, Some("--addr")),
            p("offset", Ty::Str, "File offset (0x...).", false, Some("--offset")),
            p("len", Ty::Int, "Bytes to show (default 256).", false, Some("--len")),
        ], false),
        t("rekit_decompile", "decompile", "Readable code for one function: C for native x86/x64 code (rekit's built-in Ghidra decompiler engine, or full Ghidra if installed), C# from ILSpy for .NET (where `at` is a type name, or omitted for everything; needs ilspycmd).", vec![
            file_param(),
            p("at", Ty::Str, "Function address or name (native), or fully qualified type name (.NET).", false, Some("--at")),
            p("with", Ty::Str, "builtin, ghidra or ilspy (default: chosen from the file and what's installed).", false, Some("--with")),
        ], false),
        t("rekit_notes", "notes", "The names and comments recorded so far for this file.", vec![file_param()], false),
        Tool {
            name: "rekit_rename",
            command: "rename",
            desc: "Name a function or address (e.g. FUN_00401230 -> update_score). Saved in FILE.rekit.json and used by every later command, decompile and export.",
            params: vec![
                file_param(),
                p("target", Ty::Str, "Address (0x...) or current name.", true, None),
                p("new_name", Ty::Str, "New name: letters, digits, _ (C identifier).", true, None),
            ],
            writes: true,
            json_flag: false,
        },
        Tool {
            name: "rekit_comment",
            command: "comment",
            desc: "Attach a comment to a function or address (empty text removes it). Saved in FILE.rekit.json.",
            params: vec![
                file_param(),
                p("target", Ty::Str, "Address (0x...) or name.", true, None),
                p("text", Ty::Str, "The comment.", true, None),
            ],
            writes: true,
            json_flag: false,
        },
        Tool {
            name: "rekit_export",
            command: "export",
            desc: "Write a buildable source project to a new folder: a C# project for .NET, or Ghidra's C with headers, Makefile and a per-function compile report (BUILD_REPORT.md) for native code. Slow on big programs.",
            params: vec![
                file_param(),
                p("out", Ty::Str, "New or empty folder inside an allowed folder.", true, Some("--out")),
                p("no_build", Ty::Bool, "Skip the compile check.", false, Some("--no-build")),
            ],
            writes: true,
            json_flag: true,
        },
    ]
}

fn schema(tool: &Tool) -> Json {
    let props: Vec<(String, Json)> = tool
        .params
        .iter()
        .map(|p| {
            let ty = match p.ty {
                Ty::Str => "string",
                Ty::Int => "integer",
                Ty::Bool => "boolean",
            };
            (
                p.name.to_string(),
                Json::obj()
                    .field("type", ty)
                    .field("description", p.desc)
                    .build(),
            )
        })
        .collect();
    let required: Vec<Json> = tool
        .params
        .iter()
        .filter(|p| p.required)
        .map(|p| Json::from(p.name))
        .collect();
    let input = Json::obj()
        .field("type", "object")
        .field("properties", Json::Obj(props))
        .field("required", Json::Arr(required))
        .field("additionalProperties", false)
        .build();
    let annotations = Json::obj()
        .field("readOnlyHint", !tool.writes)
        .field("destructiveHint", false)
        .field("openWorldHint", false)
        .build();
    Json::obj()
        .field("name", tool.name)
        .field("description", tool.desc)
        .field("inputSchema", input)
        .field("annotations", annotations)
        .build()
}

pub struct Server {
    exe: PathBuf,
    roots: Vec<PathBuf>,
    timeout: Duration,
    /// Extra flags passed to every call (--ghidra, --ilspy).
    passthrough: Vec<String>,
    tools: Vec<Tool>,
    /// Held by rename/comment, so two edits of FILE.rekit.json never race.
    notes_lock: Mutex<()>,
    /// Held by decompile/export, so two never share a Ghidra project at once.
    /// Read-only calls take neither and run in parallel with everything.
    heavy_lock: Mutex<()>,
}

/// Remove `.` and `..` without touching the disk (for paths that don't exist yet).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The real path, or for a path that doesn't exist yet, its nearest existing
/// ancestor's real path plus the rest.
fn resolve(p: &Path) -> Option<PathBuf> {
    let p = normalize(p);
    let mut existing = p.clone();
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = existing.canonicalize() {
            let mut r = real;
            for part in rest.iter().rev() {
                r.push(part);
            }
            return Some(r);
        }
        rest.push(existing.file_name()?.to_os_string());
        if !existing.pop() {
            return None;
        }
    }
}

/// Windows' canonical paths start with `\\?\`, which Ghidra and .bat files
/// reject; drop it for plain drive paths (`\\?\C:\x` -> `C:\x`).
fn plain(p: &Path) -> String {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => s.into_owned(),
    }
}

impl Server {
    pub fn new(
        exe: PathBuf,
        roots: Vec<PathBuf>,
        timeout: Duration,
        passthrough: Vec<String>,
    ) -> Result<Server, String> {
        let mut real = Vec::new();
        for r in roots {
            let c = r
                .canonicalize()
                .map_err(|e| format!("--root {}: {e}", r.display()))?;
            if !c.is_dir() {
                return Err(format!("--root {} is not a folder", r.display()));
            }
            real.push(c);
        }
        Ok(Server {
            exe,
            roots: real,
            timeout,
            passthrough,
            tools: tools(),
            notes_lock: Mutex::new(()),
            heavy_lock: Mutex::new(()),
        })
    }

    /// A path from the AI, checked to be inside an allowed folder.
    fn allowed(&self, raw: &str, must_exist: bool) -> Result<PathBuf, String> {
        if raw.trim().is_empty() {
            return Err("empty path".into());
        }
        let p = Path::new(raw);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.roots[0].join(p)
        };
        let real = if must_exist {
            abs.canonicalize().map_err(|e| format!("{raw}: {e}"))?
        } else {
            resolve(&abs).ok_or_else(|| format!("{raw}: not a usable path"))?
        };
        if self.roots.iter().any(|r| real.starts_with(r)) {
            Ok(real)
        } else {
            Err(format!(
                "{raw} is outside the folders rekit was allowed to read ({}). Start `rekit mcp` with --root for that folder.",
                self.roots.iter().map(|r| r.display().to_string()).collect::<Vec<_>>().join(", ")
            ))
        }
    }

    /// Build the CLI arguments for a tool call.
    fn argv(&self, tool: &Tool, args: &Json) -> Result<Vec<String>, String> {
        for (k, _) in args.fields() {
            if !tool.params.iter().any(|p| p.name == k) {
                return Err(format!("unknown argument '{k}' for {}", tool.name));
            }
        }
        let mut positional = Vec::new();
        let mut flags = Vec::new();
        for prm in &tool.params {
            let v = args.get(prm.name).filter(|v| !matches!(v, Json::Null));
            let Some(v) = v else {
                if prm.required {
                    return Err(format!("{} needs '{}'", tool.name, prm.name));
                }
                continue;
            };
            let text = match (prm.ty, v) {
                (Ty::Str, Json::Str(s)) => s.clone(),
                (Ty::Int, j) => match j.as_u64() {
                    Some(n) => n.to_string(),
                    None => match j.as_str().and_then(|s| s.parse::<u64>().ok()) {
                        Some(n) => n.to_string(),
                        None => return Err(format!("'{}' must be a whole number", prm.name)),
                    },
                },
                (Ty::Bool, Json::Bool(b)) => {
                    if *b {
                        flags.push(prm.flag.unwrap_or_default().to_string());
                    }
                    continue;
                }
                (Ty::Bool, _) => return Err(format!("'{}' must be true or false", prm.name)),
                (Ty::Str, _) => return Err(format!("'{}' must be a string", prm.name)),
            };
            let text = match prm.name {
                "file" => plain(&self.allowed(&text, true)?),
                "out" => plain(&self.allowed(&text, false)?),
                _ => text,
            };
            if text.len() > 4096 || text.contains('\0') {
                return Err(format!("'{}' is too long", prm.name));
            }
            match prm.flag {
                Some(f) => {
                    flags.push(f.to_string());
                    flags.push(text);
                }
                None => positional.push(text),
            }
        }
        let mut argv = vec![tool.command.to_string()];
        argv.extend(flags);
        let lists = tool.params.iter().any(|p| p.name == "limit");
        if lists && args.get("limit").is_none() {
            argv.extend(["--limit".into(), "200".into()]);
        }
        if tool.json_flag {
            argv.push("--json".into());
        }
        if matches!(tool.command, "decompile" | "export") {
            argv.extend(self.passthrough.iter().cloned());
        }
        // Positional values (file, address, new name, comment text) go after
        // "--" so text the AI wrote that starts with "--" stays text, rather
        // than being read as an option (a comment of "--json" used to delete
        // the existing comment).
        argv.push("--".into());
        argv.extend(positional);
        Ok(argv)
    }

    /// Run rekit with a deadline; None if `cancel` was set while it ran.
    fn run(
        &self,
        argv: &[String],
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<(bool, String)> {
        let child = Command::new(&self.exe)
            .args(argv)
            .current_dir(&self.roots[0])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => return Some((false, format!("could not start rekit: {e}"))),
        };
        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        let t_out = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = out_pipe.as_mut() {
                let _ = p.take(16 << 20).read_to_end(&mut b);
            }
            b
        });
        let t_err = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                let _ = p.take(1 << 20).read_to_end(&mut b);
            }
            b
        });
        let start = Instant::now();
        let mut cancelled = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Some(s),
                Ok(None) if cancel.load(Ordering::Relaxed) => {
                    crate::proc::kill_tree(&mut child);
                    cancelled = true;
                    break None;
                }
                Ok(None) if start.elapsed() > timeout => {
                    crate::proc::kill_tree(&mut child);
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => break None,
            }
        };
        let out = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned();
        let err = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
        if cancelled {
            return None;
        }
        let Some(status) = status else {
            return Some((
                false,
                format!("timed out after {}s: {}", timeout.as_secs(), argv.join(" ")),
            ));
        };
        let mut text = out.trim_end().to_string();
        let err = err.trim();
        if !status.success() {
            text = if text.is_empty() {
                err.to_string()
            } else {
                format!("{text}\n{err}")
            };
            if text.is_empty() {
                text = format!("rekit exited with {status}");
            }
        } else if !err.is_empty() && err.len() < 2000 {
            // Warnings and progress notes are useful context; keep them short.
            text.push_str(&format!("\n\n[notes]\n{err}"));
        }
        if text.chars().count() > MAX_OUTPUT {
            let cut: String = text.chars().take(MAX_OUTPUT).collect();
            text = format!(
                "{cut}\n\n[output cut at {MAX_OUTPUT} characters: narrow it with grep, limit, or a specific address]"
            );
        }
        Some((status.success(), text))
    }

    /// Run one tools/call. None if it was cancelled (no reply is sent then).
    fn call(&self, params: &Json, cancel: &AtomicBool) -> Option<Json> {
        let name = params.get("name").and_then(Json::as_str).unwrap_or("");
        let empty = Json::Obj(vec![]);
        let args = params.get("arguments").unwrap_or(&empty);
        let result = |ok: bool, text: String| {
            Json::obj()
                .field(
                    "content",
                    Json::Arr(vec![Json::obj()
                        .field("type", "text")
                        .field("text", text)
                        .build()]),
                )
                .field("isError", !ok)
                .build()
        };
        let Some(tool) = self.tools.iter().find(|t| t.name == name) else {
            return Some(result(false, format!("unknown tool '{name}'")));
        };
        let argv = match self.argv(tool, args) {
            Ok(a) => a,
            Err(e) => return Some(result(false, e)),
        };
        let timeout = self.timeout_for(tool.command);
        let lock = match tool.command {
            "decompile" | "export" => Some(&self.heavy_lock),
            _ if tool.writes => Some(&self.notes_lock),
            _ => None,
        };
        let _guard = lock.map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        eprintln!("rekit mcp: {}", argv.join(" "));
        let (ok, text) = self.run(&argv, timeout, cancel)?;
        Some(result(ok, text))
    }

    /// How long a call may run. Decompile and export get rekit's own
    /// `--timeout` default plus a margin, so rekit's limit fires first and
    /// the AI gets its explanation rather than a bare "timed out".
    fn timeout_for(&self, command: &str) -> Duration {
        let own = match command {
            "decompile" => Duration::from_secs(1800),
            "export" => Duration::from_secs(3600),
            _ => return self.timeout,
        };
        self.timeout.max(own + DEADLINE_MARGIN)
    }

    /// Answer one JSON-RPC message; None for notifications.
    pub fn handle(&self, msg: &Json) -> Option<Json> {
        // No id: a notification (initialized, cancelled...), which gets no reply.
        let id = Some(msg.get("id").cloned()?);
        let method = msg.get("method").and_then(Json::as_str).unwrap_or("");
        let empty = Json::Obj(vec![]);
        let params = msg.get("params").unwrap_or(&empty);
        let reply = |result: Json| {
            Some(
                Json::obj()
                    .field("jsonrpc", "2.0")
                    .field("id", id.clone().unwrap_or(Json::Null))
                    .field("result", result)
                    .build(),
            )
        };
        match method {
            "initialize" => {
                let asked = params
                    .get("protocolVersion")
                    .and_then(Json::as_str)
                    .unwrap_or("");
                let version = if PROTOCOL_VERSIONS.contains(&asked) {
                    asked
                } else {
                    PROTOCOL_VERSIONS[0]
                };
                reply(
                    Json::obj()
                        .field("protocolVersion", version)
                        .field(
                            "capabilities",
                            Json::obj()
                                .field("tools", Json::obj().field("listChanged", false).build())
                                .build(),
                        )
                        .field(
                            "serverInfo",
                            Json::obj()
                                .field("name", "rekit")
                                .field("version", env!("CARGO_PKG_VERSION"))
                                .build(),
                        )
                        .field("instructions", INSTRUCTIONS)
                        .build(),
                )
            }
            "ping" => reply(Json::Obj(vec![])),
            "tools/list" => reply(
                Json::obj()
                    .field("tools", Json::Arr(self.tools.iter().map(schema).collect()))
                    .build(),
            ),
            "tools/call" => reply(self.call(params, &AtomicBool::new(false))?),
            "resources/list" => reply(Json::obj().field("resources", Json::Arr(vec![])).build()),
            "prompts/list" => reply(Json::obj().field("prompts", Json::Arr(vec![])).build()),
            _ => Some(error(id, -32601, &format!("method not found: {method}"))),
        }
    }
}

fn error(id: Option<Json>, code: i64, message: &str) -> Json {
    Json::obj()
        .field("jsonrpc", "2.0")
        .field("id", id.unwrap_or(Json::Null))
        .field(
            "error",
            Json::obj()
                .field("code", Json::Int(code))
                .field("message", message)
                .build(),
        )
        .build()
}

/// Serve on stdin/stdout until the client closes stdin.
///
/// Each tools/call runs on its own thread (at most MAX_CONCURRENT_CALLS at
/// once), so a long decompile doesn't block ping, tools/list or quick reads,
/// and `notifications/cancelled` stops the call's rekit process (and anything
/// it started). Replies go through one locked stdout, one line each.
pub fn serve(server: &Server) -> Result<(), String> {
    eprintln!(
        "rekit mcp {}: ready (allowed: {})",
        env!("CARGO_PKG_VERSION"),
        server
            .roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let out = Mutex::new(std::io::stdout());
    let send = |r: &Json| -> Result<(), String> {
        let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
        writeln!(o, "{}", r.compact()).map_err(|e| e.to_string())?;
        o.flush().map_err(|e| e.to_string())
    };
    // Request id (compact JSON) -> its cancel flag, while the call runs.
    let running: Mutex<HashMap<String, Arc<AtomicBool>>> = Mutex::new(HashMap::new());
    let slots = (Mutex::new(0usize), Condvar::new());
    let stdin = std::io::stdin();
    std::thread::scope(|scope| -> Result<(), String> {
        for line in stdin.lock().lines() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            let msg = match json::parse(&line) {
                Ok(Json::Arr(_)) => {
                    send(&error(None, -32600, "batches are not supported"))?;
                    continue;
                }
                Ok(m) => m,
                Err(e) => {
                    send(&error(None, -32700, &format!("parse error: {e}")))?;
                    continue;
                }
            };
            let method = msg.get("method").and_then(Json::as_str).unwrap_or("");
            if method == "notifications/cancelled" {
                let id = msg
                    .get("params")
                    .and_then(|p| p.get("requestId"))
                    .map(Json::compact);
                if let Some(flag) = id.and_then(|id| running.lock().unwrap().get(&id).cloned()) {
                    flag.store(true, Ordering::Relaxed);
                }
                continue;
            }
            let id = msg.get("id").cloned();
            match (method, id) {
                ("tools/call", Some(id)) => {
                    let key = id.compact();
                    let flag = Arc::new(AtomicBool::new(false));
                    running.lock().unwrap().insert(key.clone(), flag.clone());
                    let (running, slots, send) = (&running, &slots, &send);
                    scope.spawn(move || {
                        {
                            let mut n = slots.0.lock().unwrap();
                            while *n >= MAX_CONCURRENT_CALLS {
                                n = slots.1.wait(n).unwrap();
                            }
                            *n += 1;
                        }
                        let empty = Json::Obj(vec![]);
                        let params = msg.get("params").unwrap_or(&empty);
                        let result = server.call(params, &flag);
                        running.lock().unwrap().remove(&key);
                        *slots.0.lock().unwrap() -= 1;
                        slots.1.notify_one();
                        if let Some(result) = result {
                            let reply = Json::obj()
                                .field("jsonrpc", "2.0")
                                .field("id", id)
                                .field("result", result)
                                .build();
                            if let Err(e) = send(&reply) {
                                eprintln!("rekit mcp: could not write a reply: {e}");
                            }
                        }
                    });
                }
                _ if msg.get("method").is_some() => {
                    if let Some(r) = server.handle(&msg) {
                        send(&r)?;
                    }
                }
                _ => {} // a response to a request we never sent
            }
        }
        // stdin closed: stop whatever is still running, then let the scope join.
        for flag in running.lock().unwrap().values() {
            flag.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
}

/// Setup snippets for common AI tools, with this rekit's real path.
pub fn config_help(exe: &Path, root: &Path) -> String {
    let exe_s = exe.display().to_string();
    let root_s = root.display().to_string();
    let j = |s: &str| {
        let mut o = String::new();
        for c in s.chars() {
            match c {
                '\\' => o.push_str("\\\\"),
                '"' => o.push_str("\\\""),
                c => o.push(c),
            }
        }
        o
    };
    format!(
        r#"Connect an AI assistant to rekit (MCP, stdio). Allowed folder: {root_s}

Claude Code (terminal):
  claude mcp add rekit -- "{exe_s}" mcp --root "{root_s}"
  (add --scope user to have it in every project; check with: claude mcp list)

Claude Desktop: Settings > Developer > Edit Config, add to claude_desktop_config.json:
  {{
    "mcpServers": {{
      "rekit": {{ "command": "{ej}", "args": ["mcp", "--root", "{rj}"] }}
    }}
  }}
  then restart Claude Desktop.

Cursor (.cursor/mcp.json), Windsurf, Gemini CLI (settings.json), and most others use the
same "mcpServers" block. Codex CLI (~/.codex/config.toml):
  [mcp_servers.rekit]
  command = "{ej}"
  args = ["mcp", "--root", "{rj}"]

Options: --root DIR (repeatable; files outside are refused), --ghidra DIR, --ilspy PATH,
--timeout SECS (per call, default 120; decompile gets at least 32 minutes and export 62, a
little more than their own limits).
"#,
        ej = j(&exe_s),
        rj = j(&root_s),
    )
}
