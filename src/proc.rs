//! Stopping a child process together with everything it started.
//!
//! `Child::kill` stops only the direct child. Rekit's children start their own
//! children (rekit -> analyzeHeadless -> java, rekit -> rekit-decomp, a .bat
//! inside cmd.exe), and those kept running after a timeout, holding the Ghidra
//! project lock. `kill_tree` stops the whole tree.

use std::process::Child;

/// Kill `child` and all of its descendants, then reap it.
pub fn kill_tree(child: &mut Child) {
    let pid = child.id();
    kill_descendants(pid);
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn kill_descendants(pid: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // taskkill /T walks the parent/child tree (including the JVM a .bat
    // started inside cmd.exe) and /F stops each process.
    let _ = std::process::Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(unix)]
fn kill_descendants(pid: u32) {
    // Children stay in rekit's process group (so Ctrl-C in a terminal still
    // reaches them), so find them by parent pid instead of with killpg.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGSTOP: i32 = 19;
    const SIGKILL: i32 = 9;
    // Stop the tree top-down first so nothing starts new children while we
    // walk it, then kill everything.
    let mut found = Vec::new();
    let mut frontier = vec![pid];
    while let Some(p) = frontier.pop() {
        for c in children_of(p) {
            if !found.contains(&c) && c != pid {
                // SAFETY: plain syscall on a pid we just read from /proc.
                unsafe {
                    kill(c as i32, SIGSTOP);
                }
                found.push(c);
                frontier.push(c);
            }
        }
    }
    for c in found {
        // SAFETY: as above.
        unsafe {
            kill(c as i32, SIGKILL);
        }
    }
}

/// Direct children of `pid`, from /proc (Linux). Empty elsewhere.
#[cfg(unix)]
fn children_of(pid: u32) -> Vec<u32> {
    // Fast path (Linux 3.5+ with CONFIG_PROC_CHILDREN).
    let mut out = Vec::new();
    if let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        let mut any = false;
        for t in tasks.flatten() {
            if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
                any = true;
                out.extend(s.split_whitespace().filter_map(|x| x.parse::<u32>().ok()));
            }
        }
        if any {
            return out;
        }
    }
    // Slow path: scan every process's parent pid.
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in procs.flatten() {
        let Some(child) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) {
            // "pid (comm) state ppid ...": comm can hold spaces and ')'.
            if let Some(after) = stat.rsplit_once(')').map(|(_, a)| a) {
                if after
                    .split_whitespace()
                    .nth(1)
                    .and_then(|p| p.parse::<u32>().ok())
                    == Some(pid)
                {
                    out.push(child);
                }
            }
        }
    }
    out
}

#[cfg(not(any(unix, windows)))]
fn kill_descendants(_pid: u32) {}

/// Create a new, empty, private folder in the temp directory: a random name,
/// created with "fail if it exists" (so nobody else can have made it first,
/// on a shared /tmp), and on Unix readable by this user only. The caller
/// removes it when done.
pub fn private_temp_dir(prefix: &str) -> std::io::Result<std::path::PathBuf> {
    use std::hash::{BuildHasher, Hasher};
    let base = std::env::temp_dir();
    let mut last = None;
    for attempt in 0..16u32 {
        // RandomState is seeded from the OS's random source.
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u32(attempt);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        let dir = base.join(format!("{prefix}-{:016x}", h.finish()));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        match b.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("could not create a temp folder")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn private_temp_dirs_are_new_and_distinct() {
        let a = super::private_temp_dir("rekit-test").unwrap();
        let b = super::private_temp_dir("rekit-test").unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir() && std::fs::read_dir(&a).unwrap().next().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir(&a);
        let _ = std::fs::remove_dir(&b);
    }
}
