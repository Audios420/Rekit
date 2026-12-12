//! Java: .jar and .class files (and jars glued onto an .exe by Launch4j and
//! friends), decompiled by Vineflower or CFR. Both run on Java, so a JDK or JRE
//! is needed. Class, method and field names survive compilation; local
//! variable names survive only when the code was compiled with `-g`.

use super::{find_tool, Item, Outcome, Status};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Tools {
    pub java: Option<PathBuf>,
    /// The decompiler: a .jar (run with `java -jar`) or a launcher program.
    pub decompiler: Option<PathBuf>,
}

impl Tools {
    pub fn find(explicit: Option<&str>) -> Tools {
        let java = std::env::var_os("JAVA_HOME")
            .map(|h| {
                PathBuf::from(h)
                    .join("bin")
                    .join(if cfg!(windows) { "java.exe" } else { "java" })
            })
            .filter(|p| p.is_file())
            .or_else(|| crate::decompile::which("java"));
        let decompiler = find_tool(
            explicit,
            "REKIT_JAVA_DECOMPILER",
            &["vineflower", "cfr"],
            &["vineflower", "quiltflower", "cfr"],
        );
        Tools { java, decompiler }
    }

    fn is_cfr(&self) -> bool {
        self.decompiler.as_ref().is_some_and(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_lowercase().starts_with("cfr"))
                .unwrap_or(false)
        })
    }

    pub fn name(&self) -> &'static str {
        if self.is_cfr() {
            "CFR"
        } else {
            "Vineflower"
        }
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    if depth > 64 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => walk(&p, out, depth + 1),
            Ok(t) if t.is_file() => out.push(p),
            _ => {}
        }
    }
}

/// Decompile `input` (a .jar or .class on disk) into `out/src`.
pub fn recover(input: &Path, out: &Path, tools: &Tools, timeout: Duration) -> Outcome {
    let mut o = Outcome::default();
    let src = out.join("src");
    let (Some(java), Some(dec)) = (&tools.java, &tools.decompiler) else {
        if tools.java.is_none() {
            o.next_steps.push(
                "Install Java (any JDK or JRE 11 or newer, e.g. `winget install EclipseAdoptium.Temurin.21.JRE`) and run recover again."
                    .into(),
            );
        }
        if tools.decompiler.is_none() {
            o.next_steps.push(
                "Download Vineflower (https://github.com/Vineflower/vineflower/releases, one .jar file) \
                 and put it next to rekit.exe or in a tools folder there, or pass --java-decompiler PATH. \
                 CFR's jar works too."
                    .into(),
            );
        }
        o.items.push(Item {
            name: input
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            file: String::new(),
            status: Status::Extracted,
            note: "no Java decompiler available".into(),
        });
        return o;
    };
    if let Err(e) = fs::create_dir_all(&src) {
        o.notes.push(format!("{}: {e}", src.display()));
        return o;
    }
    let is_jar = dec
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("jar"));
    let mut cmd = if is_jar {
        let mut c = Command::new(java);
        c.arg("-jar").arg(dec);
        c
    } else {
        Command::new(dec)
    };
    if tools.is_cfr() {
        cmd.arg(input)
            .arg("--outputdir")
            .arg(&src)
            .arg("--silent")
            .arg("true");
    } else {
        cmd.arg(input).arg(&src);
    }
    o.tool = Some(tools.name().into());
    let ran = match super::run(&mut cmd, timeout, 1 << 20) {
        Ok(r) => r,
        Err(e) => {
            o.notes.push(e);
            return o;
        }
    };
    let mut files = Vec::new();
    walk(&src, &mut files, 0);
    files.sort();
    let mut resources = 0;
    for f in &files {
        let rel = f
            .strip_prefix(out)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        if f.extension().is_some_and(|e| e == "java") {
            let text = fs::read_to_string(f).unwrap_or_default();
            let partial = text.contains("Couldn't be decompiled")
                || text.contains("Exception decompiling")
                || text.contains("has failed to decompile");
            let class = f
                .strip_prefix(&src)
                .unwrap_or(f)
                .with_extension("")
                .to_string_lossy()
                .replace(['/', '\\'], ".");
            o.items.push(Item {
                name: class,
                file: rel,
                status: if partial { Status::Partial } else { Status::Ok },
                note: if partial {
                    "some methods couldn't be decompiled (marked in the file)".into()
                } else {
                    String::new()
                },
            });
        } else if !f.ends_with("summary.txt") {
            resources += 1;
        }
    }
    o.extra_files = resources;
    if o.items.is_empty() {
        o.items.push(Item {
            name: input
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            file: String::new(),
            status: Status::Failed,
            note: format!(
                "{} wrote no Java files{}",
                tools.name(),
                ran.stderr
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty() && !l.starts_with("Picked up"))
                    .map(|l| format!(": {}", l.trim()))
                    .unwrap_or_default()
            ),
        });
    }
    if resources > 0 {
        o.notes.push(format!("{resources} resource files (images, sounds, config) from the jar are in src/ next to the code."));
    }
    o.notes.push(
        "Local variable names come back only if the game was compiled with debug info (`javac -g`); otherwise they read var1, var2."
            .into(),
    );
    o
}
