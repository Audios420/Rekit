//! Unattended analysis of many files, governed by a rules file.
//!
//! Ported from the REA automation kit's design (rules.yaml + rea_auto.py), now
//! driving rekit's own commands:
//!
//! - **Allowlist**: only read-only rekit commands may run. `rename`/`comment`
//!   (which write) and `batch` itself never may. Commands that start external
//!   programs (`decompile`) need `allow_external_tools`.
//! - **Isolation**: each step runs as its own `rekit` process with a deadline,
//!   so a hostile file can at worst fail its own step.
//! - **Untrusted output**: values carried from one step into another (`foreach`)
//!   must pass a fixed pattern, may not start with `-`, and never touch a shell.
//! - **Records**: an audit log of every step, a summary per run, and a state
//!   file so finished files are skipped next time.

use crate::json::{self, Json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const RULES_FILE: &str = "rekit-batch.json";

/// Commands a pipeline may use. All are read-only.
pub const ALLOWED: &[&str] = &[
    "info",
    "sections",
    "imports",
    "symbols",
    "strings",
    "hexdump",
    "disasm",
    "functions",
    "xrefs",
    "callgraph",
    "cfg",
    "decompile",
    "notes",
];
/// Allowed, but they start other programs (Ghidra, ILSpy).
pub const EXTERNAL: &[&str] = &["decompile"];
/// Never allowed in a pipeline, whatever the rules say.
pub const DENIED: &[&str] = &["rename", "comment", "batch", "help", "version"];
/// Flags a step may not pass.
pub const DENIED_FLAGS: &[&str] = &["--out", "--fresh"];

// ------------------------------------------------------------------ dates

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// UTC timestamp for logs: `2026-12-12T05:40:00Z`.
pub fn timestamp() -> String {
    let s = now_secs();
    let (y, m, d) = civil(s.div_euclid(86_400));
    let t = s.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

// ------------------------------------------------------------------ untrusted values

/// Patterns a value from a step's output must match before another step may use it.
pub fn value_ok(pattern: &str, v: &str) -> Result<bool, String> {
    if v.starts_with('-') || v.is_empty() || v.len() > 200 {
        return Ok(false);
    }
    Ok(match pattern {
        "address" => v.strip_prefix("0x").is_some_and(|h| {
            !h.is_empty() && h.len() <= 16 && h.chars().all(|c| c.is_ascii_hexdigit())
        }),
        "symbol" => {
            let mut cs = v.chars();
            cs.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || "_.$?@".contains(c))
                && cs.all(|c| c.is_ascii_alphanumeric() || "_.$?@:<>~".contains(c))
        }
        "decimal" => v.len() <= 20 && v.chars().all(|c| c.is_ascii_digit()),
        other => {
            return Err(format!(
                "unknown pattern '{other}' (use address, symbol or decimal)"
            ))
        }
    })
}

/// `"[*].addr"`, `"functions[*].name"`: walk a JSON value, `[*]` fanning out over arrays.
pub fn select(data: &Json, path: &str) -> Vec<String> {
    let mut cur: Vec<&Json> = vec![data];
    let tokens: Vec<String> = path
        .replace("[*]", ".[*]")
        .split('.')
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect();
    for t in &tokens {
        let mut next = Vec::new();
        for node in cur {
            if t == "[*]" {
                if let Json::Arr(items) = node {
                    next.extend(items.iter());
                }
            } else if let Some(v) = node.get(t) {
                next.push(v);
            }
        }
        cur = next;
    }
    cur.into_iter()
        .filter_map(|v| match v {
            Json::Str(s) => Some(s.clone()),
            Json::UInt(u) => Some(u.to_string()),
            Json::Int(i) => Some(i.to_string()),
            _ => None,
        })
        .collect()
}

// ------------------------------------------------------------------ rules

#[derive(Debug, Clone)]
pub struct Foreach {
    pub from: String,
    pub select: String,
    pub pattern: String,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct Step {
    pub id: String,
    pub command: String,
    pub args: Vec<String>,
    pub optional: bool,
    pub timeout: Option<u64>,
    pub foreach: Option<Foreach>,
}

#[derive(Debug, Clone)]
pub struct Rules {
    pub path: PathBuf,
    pub base: PathBuf,
    pub digest: String,
    pub inbox: PathBuf,
    pub output: PathBuf,
    pub max_file_bytes: u64,
    pub max_targets: usize,
    pub step_timeout: u64,
    pub target_timeout: u64,
    pub allow_external: bool,
    pub ghidra: Option<String>,
    pub ilspy: Option<String>,
    /// (condition, pipeline): condition is "dotnet", a format ("PE", "ELF", "Mach-O") or "any".
    pub classification: Vec<(String, String)>,
    pub pipelines: BTreeMap<String, Vec<Step>>,
}

fn s<'a>(j: &'a Json, k: &str) -> Option<&'a str> {
    j.get(k).and_then(Json::as_str)
}
fn n(j: &Json, k: &str) -> Option<u64> {
    j.get(k).and_then(Json::as_u64)
}
fn b(j: &Json, k: &str) -> Option<bool> {
    match j.get(k) {
        Some(Json::Bool(v)) => Some(*v),
        _ => None,
    }
}

impl Rules {
    pub fn load(path: &Path) -> Result<Rules, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let j = json::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let base = if base.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            base
        };
        if n(&j, "version") != Some(1) {
            return Err(format!("{}: \"version\": 1 is required", path.display()));
        }
        let empty = Json::Obj(vec![]);
        let paths = j.get("paths").unwrap_or(&empty);
        let policy = j.get("policy").unwrap_or(&empty);
        let p = |k: &str, d: &str| base.join(s(paths, k).unwrap_or(d));
        let mut r = Rules {
            path: path.to_path_buf(),
            digest: format!("{:016x}", crate::project::fnv1a64(text.as_bytes())),
            inbox: p("inbox", "inbox"),
            output: p("output", "runs"),
            base: base.clone(),
            max_file_bytes: n(policy, "max_file_bytes").unwrap_or(512 << 20),
            max_targets: n(policy, "max_targets_per_run").unwrap_or(50) as usize,
            step_timeout: n(policy, "step_timeout_seconds").unwrap_or(900).max(1),
            target_timeout: n(policy, "target_timeout_seconds").unwrap_or(3600).max(1),
            allow_external: b(policy, "allow_external_tools").unwrap_or(false),
            ghidra: s(policy, "ghidra").map(String::from),
            ilspy: s(policy, "ilspy").map(String::from),
            classification: Vec::new(),
            pipelines: BTreeMap::new(),
        };
        if let Some(Json::Arr(cs)) = j.get("classification") {
            for c in cs {
                let (Some(w), Some(pl)) = (s(c, "when"), s(c, "pipeline")) else {
                    return Err("classification entries need \"when\" and \"pipeline\"".into());
                };
                r.classification.push((w.to_string(), pl.to_string()));
            }
        }
        for (name, steps) in j.get("pipelines").map(Json::fields).unwrap_or_default() {
            let Json::Arr(steps) = steps else {
                return Err(format!("pipeline {name} must be a list"));
            };
            let mut out: Vec<Step> = Vec::new();
            for st in steps {
                let id = s(st, "id")
                    .ok_or_else(|| format!("pipeline {name}: a step has no \"id\""))?
                    .to_string();
                let command = s(st, "command")
                    .ok_or_else(|| format!("{name}/{id}: no \"command\""))?
                    .to_string();
                let args: Vec<String> = match st.get("args") {
                    Some(Json::Arr(a)) => a
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect(),
                    _ => Vec::new(),
                };
                let foreach = match st.get("foreach") {
                    Some(fe) => Some(Foreach {
                        from: s(fe, "from")
                            .ok_or_else(|| format!("{name}/{id}: foreach needs \"from\""))?
                            .into(),
                        select: s(fe, "select")
                            .ok_or_else(|| format!("{name}/{id}: foreach needs \"select\""))?
                            .into(),
                        pattern: s(fe, "pattern")
                            .ok_or_else(|| format!("{name}/{id}: foreach needs \"pattern\""))?
                            .into(),
                        limit: n(fe, "limit").unwrap_or(10).min(1000) as usize,
                    }),
                    None => None,
                };
                out.push(Step {
                    id,
                    command,
                    args,
                    optional: b(st, "optional").unwrap_or(false),
                    timeout: n(st, "timeout_seconds"),
                    foreach,
                });
            }
            r.pipelines.insert(name.clone(), out);
        }
        r.validate()?;
        Ok(r)
    }

    fn validate(&self) -> Result<(), String> {
        if self.pipelines.is_empty() {
            return Err("rules define no pipelines".into());
        }
        for (_, pl) in &self.classification {
            if !self.pipelines.contains_key(pl) {
                return Err(format!("classification names unknown pipeline '{pl}'"));
            }
        }
        for (name, steps) in &self.pipelines {
            let mut seen: Vec<&str> = Vec::new();
            for st in steps {
                let at = format!("{name}/{}", st.id);
                if DENIED.contains(&st.command.as_str()) {
                    return Err(format!(
                        "{at}: '{}' is never allowed in a pipeline",
                        st.command
                    ));
                }
                if !ALLOWED.contains(&st.command.as_str()) {
                    return Err(format!("{at}: '{}' is not an allowed command", st.command));
                }
                for a in &st.args {
                    let flag = a.split('=').next().unwrap_or("");
                    if DENIED_FLAGS.contains(&flag) {
                        return Err(format!("{at}: flag {flag} is not allowed in a pipeline"));
                    }
                    if a.contains("{item}") && st.foreach.is_none() {
                        return Err(format!("{at}: uses {{item}} without foreach"));
                    }
                }
                if seen.contains(&st.id.as_str()) {
                    return Err(format!("{at}: duplicate step id"));
                }
                if let Some(fe) = &st.foreach {
                    if !seen.contains(&fe.from.as_str()) {
                        return Err(format!("{at}: foreach.from must name an earlier step"));
                    }
                    value_ok(&fe.pattern, "0x0").map_err(|e| format!("{at}: {e}"))?;
                }
                seen.push(&st.id);
            }
        }
        Ok(())
    }

    /// Pipeline for a file, from rekit's own parse.
    pub fn classify(&self, bin: Option<&crate::binary::Binary>) -> Option<String> {
        for (when, pl) in &self.classification {
            let hit = match (when.as_str(), bin) {
                ("any", _) => true,
                ("dotnet", Some(b)) => b.is_dotnet,
                (fmt, Some(b)) => b.format.to_string().eq_ignore_ascii_case(fmt),
                _ => false,
            };
            if hit {
                return Some(pl.clone());
            }
        }
        None
    }
}

/// The starter rules `rekit batch init` writes (converted from the REA kit's rules.yaml).
pub const DEFAULT_RULES: &str = r#"{
  "version": 1,
  "paths": {
    "inbox": "inbox",
    "output": "runs"
  },
  "policy": {
    "max_file_bytes": 536870912,
    "max_targets_per_run": 50,
    "step_timeout_seconds": 900,
    "target_timeout_seconds": 3600,
    "allow_external_tools": false
  },
  "classification": [
    { "when": "dotnet", "pipeline": "dotnet" },
    { "when": "PE",     "pipeline": "native" },
    { "when": "ELF",    "pipeline": "native" },
    { "when": "any",    "pipeline": "basic" }
  ],
  "pipelines": {
    "native": [
      { "id": "info",      "command": "info" },
      { "id": "sections",  "command": "sections" },
      { "id": "imports",   "command": "imports" },
      { "id": "symbols",   "command": "symbols", "optional": true },
      { "id": "strings",   "command": "strings", "args": ["--min", "6", "--limit", "5000"], "optional": true },
      { "id": "functions", "command": "functions", "args": ["--sort", "size"], "optional": true },
      { "id": "biggest",   "command": "disasm", "args": ["--at", "{item}", "--until-ret", "--count", "2000"],
        "optional": true,
        "foreach": { "from": "functions", "select": "[*].addr", "pattern": "address", "limit": 10 } },
      { "id": "decompile", "command": "decompile", "args": ["--at", "entry"], "optional": true, "timeout_seconds": 3600 }
    ],
    "dotnet": [
      { "id": "info",      "command": "info" },
      { "id": "strings",   "command": "strings", "args": ["--min", "6", "--limit", "5000"], "optional": true },
      { "id": "decompile", "command": "decompile", "optional": true, "timeout_seconds": 1800 }
    ],
    "basic": [
      { "id": "info", "command": "info" }
    ]
  }
}
"#;

// ------------------------------------------------------------------ running

pub struct StepRun {
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub seconds: f64,
    pub stdout: String,
    pub stderr: String,
}

/// Run one rekit step with a deadline, output captured through files (no pipe deadlocks).
pub fn run_step(
    exe: &Path,
    argv: &[String],
    timeout: Duration,
    scratch: &Path,
) -> Result<StepRun, String> {
    let out_p = scratch.join("stdout.tmp");
    let err_p = scratch.join("stderr.tmp");
    let out_f = fs::File::create(&out_p).map_err(|e| e.to_string())?;
    let err_f = fs::File::create(&err_p).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let mut child = Command::new(exe)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", exe.display()))?;
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break Some(st);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let read = |p: &Path| String::from_utf8_lossy(&fs::read(p).unwrap_or_default()).into_owned();
    let r = StepRun {
        exit: status.and_then(|s| s.code()),
        timed_out,
        seconds: (start.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        stdout: read(&out_p),
        stderr: read(&err_p),
    };
    let _ = fs::remove_file(&out_p);
    let _ = fs::remove_file(&err_p);
    Ok(r)
}

/// Files in the inbox (recursively), skipping dot-files, sorted.
pub fn inbox_files(rules: &Rules) -> Vec<PathBuf> {
    fn walk(d: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            match e.file_type() {
                Ok(t) if t.is_dir() && depth < 8 => walk(&p, out, depth + 1),
                Ok(t) if t.is_file() => out.push(p),
                _ => {}
            }
        }
    }
    let mut v = Vec::new();
    walk(&rules.inbox, &mut v, 0);
    v.sort();
    v
}

/// argv for a step (after the rekit executable): command, file, --json, args, tool paths.
pub fn step_argv(rules: &Rules, st: &Step, file: &Path, item: Option<&str>) -> Vec<String> {
    let mut v = vec![
        st.command.clone(),
        file.to_string_lossy().into_owned(),
        "--json".into(),
    ];
    for a in &st.args {
        v.push(match item {
            Some(i) => a.replace("{item}", i),
            None => a.clone(),
        });
    }
    if st.command == "decompile" {
        if let (Some(g), false) = (&rules.ghidra, st.args.iter().any(|a| a == "--ghidra")) {
            v.extend(["--ghidra".to_string(), g.clone()]);
        }
        if let (Some(i), false) = (&rules.ilspy, st.args.iter().any(|a| a == "--ilspy")) {
            v.extend(["--ilspy".to_string(), i.clone()]);
        }
    }
    v
}

pub fn safe_file_part(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect()
}

/// One step's outcome in the summary.
#[derive(Debug, Clone)]
pub struct StepResult {
    pub id: String,
    pub status: String,
    pub exit: Option<i32>,
    pub seconds: f64,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct TargetResult {
    pub file: String,
    pub sha256: String,
    pub pipeline: String,
    pub status: String,
    pub steps: Vec<StepResult>,
}

impl TargetResult {
    pub fn to_json(&self) -> Json {
        let steps = self.steps.iter().map(|s| {
            Json::obj()
                .field("id", s.id.clone())
                .field("status", s.status.clone())
                .field(
                    "exit",
                    s.exit.map(|e| Json::Int(e.into())).unwrap_or(Json::Null),
                )
                .field("seconds", Json::Str(format!("{:.2}", s.seconds)))
                .field("note", s.note.clone())
                .build()
        });
        Json::obj()
            .field("file", self.file.clone())
            .field("sha256", self.sha256.clone())
            .field("pipeline", self.pipeline.clone())
            .field("status", self.status.clone())
            .field("steps", Json::Arr(steps.collect()))
            .build()
    }
}

pub struct Audit {
    path: PathBuf,
}

impl Audit {
    pub fn new(path: PathBuf) -> Audit {
        Audit { path }
    }
    pub fn log(&self, event: &str, fields: Vec<(&str, Json)>) {
        let mut o = vec![
            ("ts".to_string(), Json::from(timestamp())),
            ("event".to_string(), Json::from(event)),
        ];
        o.extend(fields.into_iter().map(|(k, v)| (k.to_string(), v)));
        let line = compact(&Json::Obj(o));
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Single-line JSON for JSONL logs.
pub fn compact(j: &Json) -> String {
    j.pretty()
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Run one file through its pipeline. Returns Err(()) only if the run must stop (interrupted).
#[allow(clippy::result_unit_err)]
pub fn run_target(
    rules: &Rules,
    exe: &Path,
    audit: &Audit,
    file: &Path,
    sha: &str,
    pipeline: &str,
    run_dir: &Path,
) -> Result<TargetResult, TargetResult> {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tdir = run_dir.join(format!("{}.{}", safe_file_part(&name), &sha[..12]));
    let mut res = TargetResult {
        file: name,
        sha256: sha.to_string(),
        pipeline: pipeline.to_string(),
        status: "ok".into(),
        steps: Vec::new(),
    };
    if let Err(e) = fs::create_dir_all(&tdir) {
        res.status = format!("failed: {e}");
        return Ok(res);
    }
    let deadline = Instant::now() + Duration::from_secs(rules.target_timeout);
    let mut outputs: BTreeMap<String, Json> = BTreeMap::new();

    'steps: for st in &rules.pipelines[pipeline] {
        if EXTERNAL.contains(&st.command.as_str()) && !rules.allow_external_tools() {
            res.steps.push(StepResult {
                id: st.id.clone(),
                status: "skipped".into(),
                exit: None,
                seconds: 0.0,
                note: "external tools are disabled (policy.allow_external_tools)".into(),
            });
            continue;
        }
        let mut items: Vec<Option<String>> = vec![None];
        let mut note = String::new();
        if let Some(fe) = &st.foreach {
            let values = outputs
                .get(&fe.from)
                .map(|d| select(d, &fe.select))
                .unwrap_or_default();
            let mut ok: Vec<String> = Vec::new();
            let mut rejected = 0;
            for v in values {
                if value_ok(&fe.pattern, &v).unwrap_or(false) {
                    if !ok.contains(&v) {
                        ok.push(v);
                    }
                } else {
                    rejected += 1;
                }
                if ok.len() >= fe.limit {
                    break;
                }
            }
            note = format!(
                "{} items, {rejected} rejected by pattern '{}'",
                ok.len(),
                fe.pattern
            );
            if ok.is_empty() {
                res.steps.push(StepResult {
                    id: st.id.clone(),
                    status: "skipped".into(),
                    exit: None,
                    seconds: 0.0,
                    note,
                });
                continue;
            }
            items = ok.into_iter().map(Some).collect();
        }
        for (idx, item) in items.iter().enumerate() {
            let sid = if item.is_some() {
                format!("{}.{idx:03}", st.id)
            } else {
                st.id.clone()
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                res.status = "timeout".into();
                res.steps.push(StepResult {
                    id: sid,
                    status: "skipped".into(),
                    exit: None,
                    seconds: 0.0,
                    note: "file time limit reached".into(),
                });
                break 'steps;
            }
            let timeout = Duration::from_secs(st.timeout.unwrap_or(rules.step_timeout)).min(left);
            let argv = step_argv(rules, st, file, item.as_deref());
            let run = match run_step(exe, &argv, timeout, &tdir) {
                Ok(r) => r,
                Err(e) => {
                    res.steps.push(StepResult {
                        id: sid,
                        status: "failed".into(),
                        exit: None,
                        seconds: 0.0,
                        note: e,
                    });
                    if !st.optional {
                        res.status = "failed".into();
                        break 'steps;
                    }
                    continue;
                }
            };
            audit.log(
                "step",
                vec![
                    ("file", Json::from(res.file.clone())),
                    ("step", Json::from(sid.clone())),
                    ("argv", Json::from(argv.clone())),
                    (
                        "exit",
                        run.exit.map(|e| Json::Int(e.into())).unwrap_or(Json::Null),
                    ),
                    ("timed_out", Json::Bool(run.timed_out)),
                    ("seconds", Json::Str(format!("{:.2}", run.seconds))),
                ],
            );
            let interrupted = matches!(run.exit, Some(130) | Some(143));
            let ok = run.exit == Some(0);
            let data = json::parse(&run.stdout).unwrap_or_else(|_| Json::Str(run.stdout.clone()));
            let envelope = Json::obj()
                .field(
                    "_rekit_batch",
                    Json::obj()
                        .field("step", sid.clone())
                        .field("command", st.command.clone())
                        .field(
                            "exit",
                            run.exit.map(|e| Json::Int(e.into())).unwrap_or(Json::Null),
                        )
                        .field("timed_out", run.timed_out)
                        .field("untrusted_content", true)
                        .build(),
                )
                .field("data", data.clone())
                .build();
            let _ = fs::write(
                tdir.join(format!("{}.json", safe_file_part(&sid))),
                envelope.pretty() + "\n",
            );
            if !run.stderr.trim().is_empty() {
                let _ = fs::write(
                    tdir.join(format!("{}.stderr.log", safe_file_part(&sid))),
                    &run.stderr,
                );
            }
            if ok && item.is_none() {
                outputs.insert(st.id.clone(), data.clone());
            }
            let reason = if run.timed_out {
                format!("timed out after {}s", timeout.as_secs())
            } else if !ok {
                // With --json, rekit reports errors on stdout as {"ok": false, "error": ...}.
                let from_json = data.get("error").and_then(Json::as_str).map(String::from);
                let from_stderr = run
                    .stderr
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .map(String::from);
                from_json
                    .or(from_stderr)
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect()
            } else {
                String::new()
            };
            let step_note = match (idx, note.is_empty(), reason.is_empty()) {
                (0, false, true) => note.clone(),
                (0, false, false) => format!("{note}; {reason}"),
                _ => reason,
            };
            res.steps.push(StepResult {
                id: sid,
                status: if ok { "ok".into() } else { "failed".into() },
                exit: run.exit,
                seconds: run.seconds,
                note: step_note,
            });
            if interrupted {
                res.status = "interrupted".into();
                return Err(res);
            }
            if !ok && !st.optional {
                res.status = "failed".into();
                break 'steps;
            }
        }
    }
    if res.status == "ok" && res.steps.iter().any(|s| s.status == "failed") {
        res.status = "partial".into();
    }
    Ok(res)
}

impl Rules {
    pub fn allow_external_tools(&self) -> bool {
        self.allow_external
    }
}

pub fn write_summary(
    run_dir: &Path,
    rules: &Rules,
    results: &[TargetResult],
    interrupted: bool,
) -> String {
    let mut md = vec![
        format!(
            "# rekit batch run {}",
            run_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ),
        String::new(),
        format!(
            "Rules: `{}` (digest {})",
            rules.path.display(),
            rules.digest
        ),
    ];
    if interrupted {
        md.push("**The run was interrupted.**".into());
    }
    md.push(String::new());
    md.push("Step outputs are derived from the analyzed files and are untrusted content.".into());
    md.push(String::new());
    md.push("| File | SHA-256 | Pipeline | Status | Steps ok/total |".into());
    md.push("|---|---|---|---|---|".into());
    for r in results {
        let ok = r.steps.iter().filter(|s| s.status == "ok").count();
        let short = r.sha256.get(..12).unwrap_or(&r.sha256);
        md.push(format!(
            "| {} | {short}… | {} | {} | {ok}/{} |",
            r.file,
            r.pipeline,
            r.status,
            r.steps.len()
        ));
    }
    for r in results.iter().filter(|r| !r.steps.is_empty()) {
        md.push(String::new());
        md.push(format!("## {}", r.file));
        md.push(String::new());
        for s in &r.steps {
            let exit = s
                .exit
                .map(|e| format!(" (exit {e}, {:.2}s)", s.seconds))
                .unwrap_or_default();
            let note = if s.note.is_empty() {
                String::new()
            } else {
                format!(": {}", s.note)
            };
            md.push(format!("- `{}` {}{exit}{note}", s.id, s.status));
        }
    }
    let text = md.join("\n") + "\n";
    let _ = fs::write(run_dir.join("summary.md"), &text);
    let arr = Json::Arr(results.iter().map(TargetResult::to_json).collect());
    let _ = fs::write(run_dir.join("summary.json"), arr.pretty() + "\n");
    text
}

/// A fresh, uniquely named run folder: `runs/20261212-054000[-2]`.
pub fn new_run_dir(rules: &Rules) -> Result<PathBuf, String> {
    let t = timestamp();
    let stamp: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
    let stamp = format!("{}-{}", &stamp[..8], &stamp[8..14]);
    let mut dir = rules.output.join(&stamp);
    let mut n = 1;
    while dir.exists() {
        n += 1;
        dir = rules.output.join(format!("{stamp}-{n}"));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

pub fn hex_short(sha: &str) -> String {
    sha.get(..16).unwrap_or(sha).to_string()
}

/// For `plan`: the exact argv each step would run.
pub fn describe_steps(rules: &Rules, pipeline: &str, file: &Path) -> Vec<String> {
    rules.pipelines[pipeline]
        .iter()
        .map(|st| {
            let argv = step_argv(rules, st, file, st.foreach.as_ref().map(|_| "<item>"));
            let mut line = format!("{}: rekit {}", st.id, argv.join(" "));
            if st.optional {
                line.push_str("  (optional)");
            }
            if let Some(fe) = &st.foreach {
                line.push_str(&format!(
                    "  foreach {}:{} [{}] max {}",
                    fe.from, fe.select, fe.pattern, fe.limit
                ));
            }
            if EXTERNAL.contains(&st.command.as_str()) && !rules.allow_external {
                line.push_str("  [skipped: external tools disabled]");
            }
            line
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_434), (2025, 12, 12));
        assert_eq!(civil(11_016), (2000, 2, 29));
        assert_eq!(civil(-1), (1969, 12, 31));
    }

    #[test]
    fn patterns_reject_injection() {
        assert!(value_ok("address", "0x401000").unwrap());
        assert!(!value_ok("address", "--evil").unwrap());
        assert!(!value_ok("address", "0x402000; rm -rf /").unwrap());
        assert!(!value_ok("address", "0x").unwrap());
        assert!(value_ok("symbol", "Game::Tick").unwrap());
        assert!(!value_ok("symbol", "a b").unwrap());
        assert!(!value_ok("symbol", "$(reboot)").unwrap());
        assert!(value_ok("nope", "x").is_err());
    }

    #[test]
    fn select_paths() {
        let j = json::parse(r#"[{"addr":"0x1","n":2},{"addr":"0x2"},{"x":1}]"#).unwrap();
        assert_eq!(select(&j, "[*].addr"), vec!["0x1", "0x2"]);
        let j = json::parse(r#"{"functions":[{"name":"a"},{"name":"b"}]}"#).unwrap();
        assert_eq!(select(&j, "functions[*].name"), vec!["a", "b"]);
    }

    fn rules_from(text: &str) -> Result<Rules, String> {
        let dir = std::env::temp_dir().join(format!(
            "rekit-rules-{}-{}",
            std::process::id(),
            crate::project::fnv1a64(text.as_bytes())
        ));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join(RULES_FILE);
        fs::write(&p, text).unwrap();
        let r = Rules::load(&p);
        fs::remove_dir_all(&dir).ok();
        r
    }

    #[test]
    fn default_rules_load() {
        let r = rules_from(DEFAULT_RULES).unwrap();
        assert_eq!(r.pipelines.len(), 3);
        assert!(!r.allow_external);
    }

    #[test]
    fn policy_violations_are_rejected() {
        let bad =
            |from: &str, to: &str| rules_from(&DEFAULT_RULES.replacen(from, to, 1)).unwrap_err();
        assert!(
            bad("\"command\": \"sections\"", "\"command\": \"rename\"").contains("never allowed")
        );
        assert!(bad("\"command\": \"sections\"", "\"command\": \"rm\"")
            .contains("not an allowed command"));
        assert!(bad("[\"--min\", \"6\"", "[\"--out\", \"/tmp\"").contains("--out"));
        assert!(bad("\"from\": \"functions\"", "\"from\": \"later\"").contains("earlier step"));
        assert!(
            bad("\"pattern\": \"address\"", "\"pattern\": \"regex\"").contains("unknown pattern")
        );
        assert!(bad("\"pipeline\": \"basic\"", "\"pipeline\": \"missing\"")
            .contains("unknown pipeline"));
        assert!(bad("\"version\": 1", "\"version\": 2").contains("version"));
    }
}
