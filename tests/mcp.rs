//! `rekit mcp` end to end: the real binary, spoken to over stdin/stdout the way
//! Claude Code and other MCP clients do.

mod common;
use rekit::json::{self, Json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Client {
    fn start(root: &std::path::Path) -> Client {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rekit"))
            .args(["mcp", "--root"])
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Client {
            child,
            stdin,
            stdout,
            next: 1,
        }
    }
    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }
    fn read(&mut self) -> Json {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.trim().is_empty(), "server closed the stream");
        assert!(!line.trim_end().contains('\n'));
        json::parse(&line).unwrap()
    }
    fn request(&mut self, method: &str, params: &str) -> Json {
        let id = self.next;
        self.next += 1;
        self.send_raw(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#
        ));
        let r = self.read();
        assert_eq!(r.get("id").and_then(Json::as_u64), Some(id));
        r
    }
    fn call(&mut self, tool: &str, args: &str) -> (bool, String) {
        let r = self.request(
            "tools/call",
            &format!(r#"{{"name":"{tool}","arguments":{args}}}"#),
        );
        let res = r.get("result").expect("result");
        let is_error = matches!(res.get("isError"), Some(Json::Bool(true)));
        let text = match res.get("content") {
            Some(Json::Arr(items)) => items[0]
                .get("text")
                .and_then(Json::as_str)
                .unwrap()
                .to_string(),
            _ => panic!("no content"),
        };
        (!is_error, text)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn setup(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rekit-mcp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("games")).unwrap();
    std::fs::write(dir.join("games/mygame.exe"), common::build_pe()).unwrap();
    std::fs::write(dir.join("secret.exe"), common::build_pe()).unwrap();
    dir
}

fn handshake(c: &mut Client) -> Json {
    let r = c.request(
        "initialize",
        r#"{"protocolVersion":"2025-06-18","capabilities":{"sampling":{}},"clientInfo":{"name":"test","version":"1.0"},"temperature":0.7}"#,
    );
    c.send_raw(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    r
}

#[test]
fn handshake_and_tool_list() {
    let dir = setup("list");
    let mut c = Client::start(&dir.join("games"));
    let r = handshake(&mut c);
    let res = r.get("result").unwrap();
    assert_eq!(
        res.get("protocolVersion").and_then(Json::as_str),
        Some("2025-06-18")
    );
    assert_eq!(
        res.get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(Json::as_str),
        Some("rekit")
    );
    assert!(res
        .get("instructions")
        .and_then(Json::as_str)
        .unwrap()
        .contains("rekit_rename"));

    // The notification got no reply: the next line answers the ping.
    let pong = c.request("ping", "{}");
    assert!(pong.get("result").is_some());

    let list = c.request("tools/list", "{}");
    let Some(Json::Arr(tools)) = list.get("result").and_then(|r| r.get("tools")) else {
        panic!()
    };
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Json::as_str))
        .collect();
    for want in [
        "rekit_info",
        "rekit_functions",
        "rekit_disasm",
        "rekit_xrefs",
        "rekit_decompile",
        "rekit_rename",
        "rekit_export",
    ] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    for t in tools {
        let schema = t.get("inputSchema").unwrap();
        assert_eq!(schema.get("type").and_then(Json::as_str), Some("object"));
        assert!(t.get("description").and_then(Json::as_str).unwrap().len() > 20);
    }
    // An older client gets its own protocol version back.
    let mut old = Client::start(&dir.join("games"));
    let r = old.request(
        "initialize",
        r#"{"protocolVersion":"2024-11-05","capabilities":{}}"#,
    );
    assert_eq!(
        r.get("result")
            .unwrap()
            .get("protocolVersion")
            .and_then(Json::as_str),
        Some("2024-11-05")
    );
}

#[test]
fn tools_run_rekit() {
    let dir = setup("run");
    let mut c = Client::start(&dir.join("games"));
    handshake(&mut c);

    let (ok, text) = c.call("rekit_info", r#"{"file":"mygame.exe"}"#);
    assert!(ok, "{text}");
    let info = json::parse(&text).unwrap();
    assert_eq!(
        info.get("format").and_then(Json::as_str),
        Some("PE"),
        "{text}"
    );
    assert_eq!(
        info.get("entry").and_then(Json::as_str),
        Some("0x140001000")
    );

    let (ok, text) = c.call("rekit_imports", r#"{"file":"mygame.exe","grep":"exit"}"#);
    assert!(
        ok && text.contains("ExitProcess") && !text.contains("USER32"),
        "{text}"
    );

    // Names recorded by the AI persist in the project file, and later calls see them.
    let (ok, text) = c.call(
        "rekit_comment",
        r#"{"file":"mygame.exe","target":"0x140001000","text":"game loop starts here"}"#,
    );
    assert!(ok, "{text}");
    let (ok, text) = c.call("rekit_notes", r#"{"file":"mygame.exe"}"#);
    assert!(ok && text.contains("game loop starts here"), "{text}");
    assert!(dir.join("games/mygame.exe.rekit.json").is_file());
}

#[test]
fn files_outside_the_root_are_refused() {
    let dir = setup("root");
    let mut c = Client::start(&dir.join("games"));
    handshake(&mut c);
    let secret = dir
        .join("secret.exe")
        .to_string_lossy()
        .replace('\\', "\\\\");
    for args in [
        format!(r#"{{"file":"{secret}"}}"#),
        r#"{"file":"../secret.exe"}"#.to_string(),
    ] {
        let (ok, text) = c.call("rekit_info", &args);
        assert!(!ok, "{args} should be refused: {text}");
        assert!(text.contains("outside"), "{text}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(dir.join("secret.exe"), dir.join("games/link.exe")).unwrap();
        let (ok, text) = c.call("rekit_info", r#"{"file":"link.exe"}"#);
        assert!(
            !ok && text.contains("outside"),
            "a link out of the folder is refused: {text}"
        );
    }
    // Export may only write inside the root, even to a folder that doesn't exist yet.
    let (ok, text) = c.call(
        "rekit_export",
        r#"{"file":"mygame.exe","out":"../stolen/src"}"#,
    );
    assert!(!ok && text.contains("outside"), "{text}");
    assert!(!dir.join("stolen").exists());
}

#[test]
fn bad_requests_get_clear_errors() {
    let dir = setup("bad");
    let mut c = Client::start(&dir.join("games"));
    handshake(&mut c);
    let (ok, text) = c.call("rekit_info", r#"{"file":"mygame.exe","shell":"rm -rf /"}"#);
    assert!(!ok && text.contains("unknown argument 'shell'"), "{text}");
    let (ok, text) = c.call("rekit_disasm", r#"{"file":"mygame.exe"}"#);
    assert!(!ok && text.contains("needs 'at'"), "{text}");
    let (ok, text) = c.call("rekit_strings", r#"{"file":"mygame.exe","min":"lots"}"#);
    assert!(!ok && text.contains("whole number"), "{text}");
    let (ok, text) = c.call("rekit_format_disk", "{}");
    assert!(!ok && text.contains("unknown tool"), "{text}");
    let r = c.request("no/such/method", "{}");
    assert!(
        matches!(
            r.get("error").and_then(|e| e.get("code")),
            Some(Json::Int(-32601))
        ),
        "{r:?}"
    );
    c.send_raw("this is not json");
    let r = c.read();
    assert!(
        matches!(
            r.get("error").and_then(|e| e.get("code")),
            Some(Json::Int(-32700))
        ),
        "{r:?}"
    );
    // Still serving after all that.
    assert!(c.request("ping", "{}").get("result").is_some());
}

#[test]
fn print_config_names_this_binary() {
    let dir = setup("cfg");
    let out = Command::new(env!("CARGO_BIN_EXE_rekit"))
        .args(["mcp", "--print-config", "--root"])
        .arg(dir.join("games"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(text.contains("claude mcp add rekit --"), "{text}");
    assert!(
        text.contains("mcpServers") && text.contains("[mcp_servers.rekit]"),
        "{text}"
    );
}
