//! `rekit batch` end to end with the real rekit binary.

mod common;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn setup(tag: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("rekit-batch-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn rekit(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let mut full = vec!["batch"];
    full.extend_from_slice(args);
    full.extend_from_slice(&["--dir", dir.to_str().unwrap()]);
    let o = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(&full)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

fn add_inputs(dir: &Path) {
    std::fs::copy(std::env::current_exe().unwrap(), dir.join("inbox/game")).unwrap();
    std::fs::write(dir.join("inbox/game.exe"), common::build_pe_with_version()).unwrap();
    std::fs::write(dir.join("inbox/readme.txt"), "not a program").unwrap();
}

fn runs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir.join("runs"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    v.sort();
    v
}

#[test]
fn init_plan_run_and_skip_finished_files() {
    let d = setup("flow");
    let (ok, out, err) = rekit(&d.0, &["init"]);
    assert!(ok, "{err}");
    assert!(out.contains("created rekit-batch.json"));
    assert!(!rekit(&d.0, &["init"]).0, "init refuses to overwrite");
    add_inputs(&d.0);

    let (ok, plan, _) = rekit(&d.0, &["plan"]);
    assert!(ok);
    assert!(plan.contains("pipeline=native"), "{plan}");
    assert!(plan.contains("[skipped: external tools disabled]"));
    assert!(plan.contains("readme.txt") && plan.contains("not an executable"));

    let (ok, out, err) = rekit(&d.0, &["run"]);
    assert!(ok, "{out}\n{err}");
    let run = &runs(&d.0)[0];
    let summary = std::fs::read_to_string(run.join("summary.md")).unwrap();
    assert!(summary.contains("| readme.txt |") && summary.contains("skipped: not an executable"));
    assert!(summary.contains("`decompile` skipped: external tools are disabled"));
    assert!(summary.contains("`info` ok"));
    // every step's output saved, marked untrusted
    let sections = std::fs::read_dir(run)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("game.exe."));
    let info = std::fs::read_to_string(sections.unwrap().path().join("info.json")).unwrap();
    assert!(
        info.contains("\"untrusted_content\": true")
            && info.contains("\"ProductName\": \"My Game\""),
        "{info}"
    );
    let audit = std::fs::read_to_string(run.join("audit.jsonl")).unwrap();
    assert!(
        audit.lines().all(|l| rekit::json::parse(l).is_ok()),
        "audit lines are JSON"
    );
    assert!(audit.contains("\"event\": \"run_end\""));

    let (ok, out, _) = rekit(&d.0, &["run"]);
    assert!(ok);
    assert_eq!(out.matches("skipped: already done").count(), 2, "{out}");

    let (ok, out, _) = rekit(&d.0, &["run", "--force"]);
    assert!(ok);
    assert!(!out.contains("already done"));
    assert_eq!(runs(&d.0).len(), 3);
}

const RULES: &str = r#"{
  "version": 1,
  "policy": { "allow_external_tools": false },
  "classification": [ { "when": "any", "pipeline": "p" } ],
  "pipelines": { "p": [
    { "id": "symbols", "command": "symbols" },
    { "id": "strings", "command": "strings", "args": ["--min", "8", "--limit", "50"] },
    { "id": "dump", "command": "hexdump", "args": ["--addr", "{item}", "--len", "16"],
      "foreach": { "from": "symbols", "select": "[*].addr", "pattern": "address", "limit": 3 } },
    { "id": "inject", "command": "hexdump", "args": ["--addr", "{item}"],
      "foreach": { "from": "strings", "select": "[*].text", "pattern": "address", "limit": 5 } }
  ] }
}"#;

#[test]
fn foreach_passes_checked_values_and_rejects_the_rest() {
    let d = setup("foreach");
    std::fs::create_dir_all(d.0.join("inbox")).unwrap();
    std::fs::write(d.0.join("rekit-batch.json"), RULES).unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), d.0.join("inbox/game")).unwrap();
    // The sample is this test program. Linux builds carry a symbol table; MSVC
    // builds keep symbols in a separate .pdb, so there may be nothing to loop over.
    let syms = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["symbols", "--json"])
        .arg(d.0.join("inbox/game"))
        .output()
        .unwrap();
    let has_symbols = String::from_utf8_lossy(&syms.stdout)
        .matches("\"addr\"")
        .count()
        >= 4;
    let (ok, out, err) = rekit(&d.0, &["run"]);
    assert!(ok, "{out}\n{err}");
    if has_symbols {
        assert!(out.contains("`dump.000` ok"), "{out}");
        assert!(out.contains("`dump.002` ok"));
        assert!(!out.contains("`dump.003`"), "limit respected");
    } else {
        assert!(out.contains("`dump` skipped: 0 items"), "{out}");
    }
    assert!(
        out.contains("`inject` skipped: 0 items,"),
        "string text never passes as an address: {out}"
    );
    assert!(out.contains("rejected by pattern 'address'"));
}

#[test]
fn bad_rules_lock_and_timeouts() {
    let d = setup("policy");
    std::fs::create_dir_all(d.0.join("inbox")).unwrap();
    std::fs::copy(std::env::current_exe().unwrap(), d.0.join("inbox/game")).unwrap();

    std::fs::write(
        d.0.join("rekit-batch.json"),
        RULES.replace("\"command\": \"symbols\"", "\"command\": \"rename\""),
    )
    .unwrap();
    let (ok, _, err) = rekit(&d.0, &["run"]);
    assert!(!ok && err.contains("never allowed"), "{err}");

    let slow = RULES.replace(
        "{ \"id\": \"symbols\", \"command\": \"symbols\" }",
        "{ \"id\": \"symbols\", \"command\": \"symbols\", \"timeout_seconds\": 0 }",
    );
    std::fs::write(d.0.join("rekit-batch.json"), slow).unwrap();
    std::fs::create_dir_all(d.0.join("runs")).unwrap();
    std::fs::write(d.0.join("runs/.lock"), "").unwrap();
    let (ok, _, err) = rekit(&d.0, &["run"]);
    assert!(
        !ok && err.contains("another batch run is in progress"),
        "{err}"
    );
    std::fs::remove_file(d.0.join("runs/.lock")).unwrap();

    let (ok, out, err) = rekit(&d.0, &["run"]);
    assert!(!ok, "a required step that times out fails the run");
    assert!(err.contains("some files failed"), "{err}");
    assert!(out.contains("timed out after 0s"), "{out}");
    assert!(!d.0.join("runs/.lock").exists(), "lock released");
}
