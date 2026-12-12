//! Decompilation through external tools.
//!
//! - **Ghidra** (native code) runs headless as a separate program. The first
//!   run imports and analyzes the binary into a cached Ghidra project; later
//!   runs reuse it read-only, so they take seconds rather than minutes. A small
//!   Ghidra script ([`SCRIPT`]) receives rekit's function names (including the
//!   user's renames), decompiles the requested functions and returns JSON.
//! - **ILSpy** (`ilspycmd`) handles .NET assemblies and recovers near-original C#.
//!
//! - **Built-in** ([`builtin`]): Ghidra's C++ decompiler engine, shipped with
//!   rekit as `rekit-decomp` (engine/). No Java, no Ghidra install. Used for
//!   native x86/x64 code when Ghidra isn't installed, or with `--with builtin`.
//!
//! Ghidra and ILSpy are not bundled. rekit finds them via flags, environment
//! variables, `PATH`, or common install locations.

pub mod builtin;
pub mod prototypes;
pub mod structs;

use crate::json::{self, Json};
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The Ghidra script rekit drives. Written into the cache on every run, so
/// upgrading rekit upgrades the script.
pub const SCRIPT: &str = include_str!("RekitDecompile.java");
pub const SCRIPT_NAME: &str = "RekitDecompile.java";
const PROJECT: &str = "rekit";

// ------------------------------------------------------------------ tool discovery

/// Find an executable on PATH (with Windows extensions).
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".bat", ".cmd"]
    } else {
        &[""]
    };
    std::env::split_paths(&path)
        .flat_map(|dir| exts.iter().map(move |e| dir.join(format!("{name}{e}"))))
        .find(|p| p.is_file())
}

fn headless_in(dir: &Path) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["analyzeHeadless.bat"]
    } else {
        &["analyzeHeadless"]
    };
    for n in names {
        for p in [dir.join("support").join(n), dir.join(n)] {
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Locate Ghidra's `analyzeHeadless`. Order: `--ghidra` (install dir or the
/// script itself), `GHIDRA_INSTALL_DIR`, `PATH`, then common install folders
/// (newest version first).
pub fn find_ghidra(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(e) = explicit {
        let p = Path::new(e);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return headless_in(p).ok_or_else(|| {
            format!("no analyzeHeadless under {e} (expected {e}/support/analyzeHeadless)")
        });
    }
    if let Some(d) = std::env::var_os("GHIDRA_INSTALL_DIR") {
        if let Some(p) = headless_in(Path::new(&d)) {
            return Ok(p);
        }
    }
    if let Some(p) = which("analyzeHeadless") {
        return Ok(p);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let mut roots: Vec<PathBuf> = vec![
        "/opt".into(),
        "/usr/share".into(),
        "/usr/local".into(),
        "/Applications".into(),
        "C:\\".into(),
    ];
    if let Some(h) = &home {
        roots.insert(0, h.clone());
        roots.insert(1, h.join("tools"));
        roots.insert(2, h.join("Downloads"));
    }
    let mut found: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| fs::read_dir(r).ok())
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_lowercase()
                .starts_with("ghidra")
        })
        .filter_map(|e| headless_in(&e.path()))
        .collect();
    found.sort();
    found.pop().ok_or_else(|| {
        "Ghidra not found. Install it (https://github.com/NationalSecurityAgency/ghidra/releases, needs a 64-bit JDK), \
         then pass --ghidra <install dir> or set GHIDRA_INSTALL_DIR"
            .to_string()
    })
}

/// Locate `ilspycmd` (installed with `dotnet tool install --global ilspycmd`).
pub fn find_ilspy(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(e) = explicit {
        let p = Path::new(e);
        return if p.is_file() {
            Ok(p.to_path_buf())
        } else {
            Err(format!("{e} is not a file"))
        };
    }
    if let Some(p) = which("ilspycmd") {
        return Ok(p);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(h) = home {
        for n in ["ilspycmd", "ilspycmd.exe"] {
            let p = h.join(".dotnet").join("tools").join(n);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err("ilspycmd not found. Install it with `dotnet tool install --global ilspycmd`, or pass --ilspy <path>".into())
}

// ------------------------------------------------------------------ cache

/// Per-user cache: REKIT_CACHE, else XDG_CACHE_HOME/rekit, else ~/.cache/rekit
/// (LOCALAPPDATA\rekit on Windows).
pub fn cache_root() -> PathBuf {
    if let Some(d) = std::env::var_os("REKIT_CACHE") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(d).join("rekit");
    }
    if cfg!(windows) {
        if let Some(d) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(d).join("rekit");
        }
    }
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h).join(".cache").join("rekit"),
        None => std::env::temp_dir().join("rekit-cache"),
    }
}

/// Cache folder for one binary: its name plus a hash of its bytes, so a
/// changed file gets a fresh analysis.
pub fn cache_dir_for(file: &Path, data: &[u8]) -> PathBuf {
    let name: String = file
        .file_name()
        .map(|n| {
            n.to_string_lossy()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        })
        .unwrap_or_else(|| "binary".into());
    cache_root()
        .join("ghidra")
        .join(format!("{name}-{:016x}", crate::project::fnv1a64(data)))
}

// ------------------------------------------------------------------ requests / responses

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub image_base: u64,
    /// Known bytes at an address so the script can match Ghidra's addresses to ours.
    pub probe: Option<(u64, Vec<u8>)>,
    /// Functions to decompile, with the name rekit knows them by (None = keep Ghidra's).
    pub functions: Vec<(u64, Option<String>)>,
    /// Extra names to apply (callees, globals) so they show up in the output.
    pub names: Vec<(u64, String)>,
    pub all: bool,
    pub limit: usize,
    pub timeout_secs: u32,
}

/// Names must not contain tabs or newlines (the request is line/tab separated).
fn clean(s: &str) -> Option<&str> {
    (!s.is_empty() && !s.contains(['\t', '\n', '\r'])).then_some(s)
}

impl Request {
    pub fn render(&self) -> String {
        let mut s = format!(
            "base\t{:#x}\ntimeout\t{}\nlimit\t{}\n",
            self.image_base,
            self.timeout_secs.max(1),
            self.limit.max(1)
        );
        if let Some((a, b)) = &self.probe {
            let hexb: String = b.iter().map(|x| format!("{x:02x}")).collect();
            s.push_str(&format!("probe\t{a:#x}\t{hexb}\n"));
        }
        if self.all {
            s.push_str("all\n");
        }
        for (a, n) in &self.names {
            if let Some(n) = clean(n) {
                s.push_str(&format!("name\t{a:#x}\t{n}\n"));
            }
        }
        for (a, n) in &self.functions {
            let n = n.as_deref().and_then(clean).unwrap_or("-");
            s.push_str(&format!("func\t{a:#x}\t{n}\n"));
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decompiled {
    pub addr: u64,
    pub name: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    /// Ghidra address minus rekit address.
    pub delta: u64,
    pub functions: Vec<Decompiled>,
    /// Globals the code refers to, with the type the decompiler gave them
    /// (built-in engine only; empty for Ghidra).
    pub globals: Vec<Global>,
    /// Structures recovered from how the code uses pointers (built-in engine).
    pub structs: Vec<structs::Struct>,
}

/// A global variable as the decompiler sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Global {
    pub addr: u64,
    pub size: u64,
    pub name: String,
    /// C type before the name (`int`, `char *`, `undefined4`).
    pub ty: String,
    /// Array suffix after the name (`[16]`), or empty.
    pub suffix: String,
}

fn hex_field(j: &Json, k: &str) -> Option<u64> {
    let s = j.get(k)?.as_str()?;
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

pub fn parse_response(text: &str) -> Result<Response, String> {
    let j = json::parse(text).map_err(|e| format!("bad response from Ghidra script: {e}"))?;
    let mut r = Response {
        delta: hex_field(&j, "delta").unwrap_or(0),
        ..Default::default()
    };
    if let Some(Json::Arr(items)) = j.get("functions") {
        for it in items {
            let s = |k: &str| it.get(k).and_then(Json::as_str).map(str::to_string);
            r.functions.push(Decompiled {
                addr: hex_field(it, "addr").ok_or("function entry without addr")?,
                name: s("name"),
                code: s("c"),
                error: s("error"),
            });
        }
    }
    Ok(r)
}

// ------------------------------------------------------------------ running tools

/// Run a command with a deadline, sending its output to `log`. Never deadlocks
/// on a chatty child: output goes to a file, not a pipe.
pub fn run_logged(
    cmd: &mut Command,
    log: &Path,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    let mut lf = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("{}: {e}", log.display()))?;
    let _ = writeln!(lf, "\n$ {cmd:?}");
    let out = lf.try_clone().map_err(|e| e.to_string())?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(lf))
        .spawn()
        .map_err(|e| format!("could not start {:?}: {e}", cmd.get_program()))?;
    let start = Instant::now();
    let mut tail = progress().then(|| LogTail::new(log));
    loop {
        if let Some(t) = tail.as_mut() {
            t.echo();
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            if let Some(t) = tail.as_mut() {
                t.echo();
            }
            return Ok(status);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "timed out after {}s (raise it with --timeout)",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether to report progress on stderr while long runs go on. The rekit window
/// sets REKIT_PROGRESS=1 so its live log can show what Ghidra or the built-in
/// decompiler is doing; on the command line the output stays as it was.
pub fn progress() -> bool {
    std::env::var_os("REKIT_PROGRESS").is_some_and(|v| !v.is_empty() && v != "0")
}

/// Echoes the lines a tool appends to its log file to stderr, as they arrive.
struct LogTail {
    path: PathBuf,
    pos: u64,
    partial: Vec<u8>,
}

impl LogTail {
    fn new(path: &Path) -> LogTail {
        // Start at the end: earlier runs' lines are already in the file.
        let pos = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        LogTail {
            path: path.to_path_buf(),
            pos,
            partial: Vec::new(),
        }
    }

    fn echo(&mut self) {
        use std::io::{Seek, SeekFrom};
        let Ok(mut f) = fs::File::open(&self.path) else {
            return;
        };
        if f.seek(SeekFrom::Start(self.pos)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        let Ok(n) = f.take(1 << 20).read_to_end(&mut buf) else {
            return;
        };
        self.pos += n as u64;
        self.partial.extend_from_slice(&buf);
        while let Some(i) = self.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=i).collect();
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end();
            if !text.is_empty() {
                eprintln!("{text}");
            }
        }
    }
}

/// Last lines of a log, for error messages.
pub fn log_tail(log: &Path, lines: usize) -> String {
    let text = fs::read_to_string(log).unwrap_or_default();
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

pub struct Ghidra {
    pub headless: PathBuf,
    /// Cache folder holding the Ghidra project for this binary.
    pub dir: PathBuf,
    pub file: PathBuf,
    /// Deadline for each analyzeHeadless run.
    pub timeout: Duration,
}

impl Ghidra {
    fn project_file(&self) -> PathBuf {
        self.dir.join(format!("{PROJECT}.gpr"))
    }

    /// Present while an import runs; left behind if it was stopped part way.
    fn importing_marker(&self) -> PathBuf {
        self.dir.join("importing")
    }

    /// A finished import. One that was cancelled or killed part way (the window's
    /// Cancel button) leaves its marker, so the next run imports again.
    pub fn is_imported(&self) -> bool {
        self.project_file().is_file() && !self.importing_marker().exists()
    }

    /// Delete the cached project (after the binary or analysis options changed).
    pub fn reset(&self) -> Result<(), String> {
        if self.dir.exists() {
            fs::remove_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        }
        Ok(())
    }

    /// Import and auto-analyze the binary into the cached project. Slow (minutes
    /// for a big game), but done once per binary.
    pub fn import(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let log = self.dir.join("import.log");
        let marker = self.importing_marker();
        fs::write(&marker, b"").map_err(|e| format!("{}: {e}", marker.display()))?;
        let mut cmd = Command::new(&self.headless);
        cmd.arg(&self.dir)
            .arg(PROJECT)
            .arg("-import")
            .arg(&self.file)
            .arg("-overwrite")
            .arg("-analysisTimeoutPerFile")
            .arg(self.timeout.as_secs().to_string());
        let status = run_logged(&mut cmd, &log, self.timeout + Duration::from_secs(120))?;
        if status.success() {
            let _ = fs::remove_file(&marker);
        }
        if !status.success() || !self.is_imported() {
            return Err(format!(
                "Ghidra import failed ({status}). Last log lines:\n{}",
                log_tail(&log, 15)
            ));
        }
        Ok(())
    }

    /// Run the decompile script against the cached project (read-only, no re-analysis).
    pub fn decompile(&self, req: &Request) -> Result<Response, String> {
        let scripts = self.dir.join("scripts");
        fs::create_dir_all(&scripts).map_err(|e| e.to_string())?;
        fs::write(scripts.join(SCRIPT_NAME), SCRIPT).map_err(|e| e.to_string())?;
        let req_path = self.dir.join("request.tsv");
        let resp_path = self.dir.join("response.json");
        fs::write(&req_path, req.render()).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&resp_path);
        let log = self.dir.join("decompile.log");
        let program = self.file.file_name().ok_or("bad file name")?;
        let mut cmd = Command::new(&self.headless);
        cmd.arg(&self.dir)
            .arg(PROJECT)
            .arg("-process")
            .arg(program)
            .arg("-noanalysis")
            .arg("-readOnly")
            .arg("-scriptPath")
            .arg(&scripts)
            .arg("-postScript")
            .arg(SCRIPT_NAME)
            .arg(&req_path)
            .arg(&resp_path);
        let status = run_logged(&mut cmd, &log, self.timeout)?;
        let text = fs::read_to_string(&resp_path).map_err(|_| {
            format!(
                "the Ghidra script produced no output ({status}). Last log lines:\n{}",
                log_tail(&log, 15)
            )
        })?;
        parse_response(&text)
    }
}

/// What to ask ILSpy for.
pub enum IlspyMode<'a> {
    /// Whole assembly as C# to stdout.
    All,
    /// One type (fully qualified name) to stdout.
    Type(&'a str),
    /// A compilable project written to a folder.
    Project(&'a Path),
}

/// Run ilspycmd; returns its output (the C#, or a summary for project mode).
pub fn run_ilspy(
    ilspy: &Path,
    file: &Path,
    mode: IlspyMode,
    timeout: Duration,
) -> Result<String, String> {
    let work = std::env::temp_dir().join(format!("rekit-ilspy-{}", std::process::id()));
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let log = work.join("ilspy.log");
    let _ = fs::remove_file(&log);
    let mut cmd = Command::new(ilspy);
    match mode {
        IlspyMode::All => {}
        IlspyMode::Type(t) => {
            cmd.arg("-t").arg(t);
        }
        IlspyMode::Project(dir) => {
            cmd.arg("-p").arg("-o").arg(dir);
        }
    }
    cmd.arg(file);
    let status = run_logged(&mut cmd, &log, timeout);
    let text = fs::read_to_string(&log).unwrap_or_default();
    let _ = fs::remove_dir_all(&work);
    let status = status?;
    // Drop the "$ command" line run_logged writes first.
    let body: String = text
        .lines()
        .skip_while(|l| l.trim().is_empty() || l.starts_with("$ "))
        .collect::<Vec<_>>()
        .join("\n");
    if !status.success() {
        return Err(format!(
            "ilspycmd failed ({status}):\n{}",
            body.lines()
                .rev()
                .take(15)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_format() {
        let r = Request {
            image_base: 0x400000,
            probe: Some((0x401000, vec![0x55, 0x8b, 0xec])),
            functions: vec![
                (0x401000, Some("main".into())),
                (0x401100, None),
                (0x401200, Some("bad\tname".into())),
            ],
            names: vec![(0x402000, "score".into())],
            all: false,
            limit: 10,
            timeout_secs: 30,
        };
        assert_eq!(
            r.render(),
            "base\t0x400000\ntimeout\t30\nlimit\t10\nprobe\t0x401000\t558bec\nname\t0x402000\tscore\n\
             func\t0x401000\tmain\nfunc\t0x401100\t-\nfunc\t0x401200\t-\n"
        );
    }

    #[test]
    fn response_parsing() {
        let text = r#"{
  "delta": "0x100000",
  "program_base": "0x100000",
  "functions": [
    {"addr": "0x9999", "name": null, "c": null, "error": "no function at this address"},
    {"addr": "0x1149", "name": "add_points", "c": "void add_points(int p) {\n\tputs(\"a \\\"q\\\"\");\n}\n", "error": null}
  ]
}"#;
        let r = parse_response(text).unwrap();
        assert_eq!(r.delta, 0x100000);
        assert_eq!(r.functions.len(), 2);
        assert_eq!(
            r.functions[0].error.as_deref(),
            Some("no function at this address")
        );
        assert_eq!(r.functions[1].name.as_deref(), Some("add_points"));
        assert!(r.functions[1]
            .code
            .as_ref()
            .unwrap()
            .contains("puts(\"a \\\"q\\\"\");"));
        assert!(parse_response("not json").is_err());
        assert!(parse_response(r#"{"functions":[{"name":"x"}]}"#).is_err());
    }

    #[test]
    fn finds_headless_in_install_dir() {
        let d = std::env::temp_dir().join(format!("rekit-ghidra-find-{}", std::process::id()));
        let support = d.join("ghidra_12.2_PUBLIC").join("support");
        fs::create_dir_all(&support).unwrap();
        let name = if cfg!(windows) {
            "analyzeHeadless.bat"
        } else {
            "analyzeHeadless"
        };
        fs::write(support.join(name), "").unwrap();
        let install = d.join("ghidra_12.2_PUBLIC");
        assert_eq!(
            find_ghidra(Some(install.to_str().unwrap())).unwrap(),
            support.join(name)
        );
        assert!(find_ghidra(Some(d.to_str().unwrap())).is_err());
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn timeout_kills_the_child() {
        if cfg!(windows) {
            return;
        }
        let log = std::env::temp_dir().join(format!("rekit-timeout-{}.log", std::process::id()));
        let start = Instant::now();
        let r = run_logged(
            Command::new("sleep").arg("30"),
            &log,
            Duration::from_millis(300),
        );
        assert!(r.unwrap_err().contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(5));
        fs::remove_file(&log).ok();
    }

    #[test]
    fn stopped_import_is_not_reused() {
        let dir = std::env::temp_dir().join(format!("rekit-marker-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let g = Ghidra {
            headless: PathBuf::from("analyzeHeadless"),
            dir: dir.clone(),
            file: PathBuf::from("game.exe"),
            timeout: Duration::from_secs(1),
        };
        fs::write(g.project_file(), b"").unwrap();
        assert!(g.is_imported(), "a v0.9 cache (no marker) still counts");
        fs::write(g.importing_marker(), b"").unwrap();
        assert!(
            !g.is_imported(),
            "an import that was cancelled part way is redone"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn log_tail_echoes_only_new_whole_lines() {
        let log = std::env::temp_dir().join(format!("rekit-tail-{}.log", std::process::id()));
        fs::write(&log, "old line\n").unwrap();
        let mut t = LogTail::new(&log);
        let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
        write!(f, "INFO one\nINFO tw").unwrap();
        t.echo();
        assert_eq!(t.pos, fs::metadata(&log).unwrap().len());
        assert_eq!(t.partial, b"INFO tw");
        write!(f, "o\n").unwrap();
        t.echo();
        assert!(t.partial.is_empty());
        fs::remove_file(&log).ok();
    }
}
