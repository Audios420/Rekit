//! The server's rules, through the real router: sign-in, the X-Rekit header,
//! which commands and paths rekit may be given, uploads and downloads.

use super::*;
use crate::run::check_args;
use axum::body::to_bytes;
use axum::extract::ConnectInfo;
use axum::http::Request;
use serde_json::json;
use tower::ServiceExt;

const PW: &str = "correct horse battery";

fn app(dir: &Path) -> Shared {
    app_with(dir, PathBuf::from("/bin/false"))
}

fn app_with(dir: &Path, rekit: PathBuf) -> Shared {
    for sub in ["files", "runs", "out", "home", "work", "tmp", "secrets"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    Arc::new(App {
        cfg: Config {
            data: dir.canonicalize().unwrap(),
            rekit,
            password: Some(PW.into()),
            secure_cookie: true,
            trust_proxy: false,
            max_upload: 1024,
            public_url: None,
            mcp: true,
        },
        sessions: auth::Sessions::default(),
        oauth: oauth::OAuth::load(&dir.canonicalize().unwrap(), Some(PW)),
        tasks: jobs::Jobs::default(),
        jobs: Arc::new(tokio::sync::Semaphore::new(2)),
        index: web_index(),
    })
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rekit-web-test-{name}-{}", auth::random_hex(4)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(method: &str, uri: &str, cookie: Option<&str>, csrf: bool, body: Body) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", format!("{}={c}", auth::COOKIE));
    }
    if csrf {
        b = b.header("x-rekit", "1");
    }
    let mut r = b.body(body).unwrap();
    r.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 7], 5555))));
    r
}

async fn send(app: &Shared, r: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = router(app.clone()).oneshot(r).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = to_bytes(res.into_body(), 1 << 24).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn sign_in(app: &Shared) -> String {
    let (s, h, _) = send(app, req("POST", "/api/login", None, true, Body::from(format!(r#"{{"password":"{PW}"}}"#)))).await;
    assert_eq!(s, StatusCode::OK);
    let c = h.get("set-cookie").unwrap().to_str().unwrap().to_string();
    assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Secure"), "{c}");
    c.split(';').next().unwrap().split_once('=').unwrap().1.to_string()
}

#[tokio::test]
async fn pages_need_a_password() {
    let d = tmpdir("pages");
    let a = app(&d);
    let (s, h, _) = send(&a, req("GET", "/", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h.get("location").unwrap(), "/login");
    assert!(h.get("content-security-policy").unwrap().to_str().unwrap().contains("frame-ancestors 'none'"));
    let (s, _, body) = send(&a, req("GET", "/login", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("login.js"));
    // The window's scripts are public (they're in the repo); the API is not.
    let (s, _, _) = send(&a, req("GET", "/app.js", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(&a, req("POST", "/api/invoke/app_info", None, true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&a, req("GET", "/api/download?path=/etc/passwd", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&a, req("GET", "/../Cargo.toml", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let tok = sign_in(&a).await;
    let (s, _, body) = send(&a, req("GET", "/", Some(&tok), false, Body::empty())).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.find("web.js").unwrap() < body.find("app.js").unwrap(), "the shim loads before the window");
    let (s, _, body) = send(&a, req("POST", "/api/invoke/app_info", Some(&tok), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("\"web\":true"));
    // Without X-Rekit (what a form on another site would send), refused even when signed in.
    let (s, _, _) = send(&a, req("POST", "/api/invoke/app_info", Some(&tok), false, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A made-up cookie is not a session.
    let (s, _, _) = send(&a, req("POST", "/api/invoke/app_info", Some("abc"), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Signing out ends the session.
    send(&a, req("POST", "/api/logout", Some(&tok), true, Body::empty())).await;
    let (s, _, _) = send(&a, req("POST", "/api/invoke/app_info", Some(&tok), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn wrong_passwords_lock_out() {
    let d = tmpdir("lockout");
    let a = app(&d);
    for _ in 0..5 {
        let (s, _, body) = send(&a, req("POST", "/api/login", None, true, Body::from(r#"{"password":"nope"}"#))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{body}");
    }
    // Locked now, even with the right password.
    let (s, _, body) = send(&a, req("POST", "/api/login", None, true, Body::from(format!(r#"{{"password":"{PW}"}}"#)))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body.contains("minutes"));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn only_analysis_commands_on_files_in_the_data_folder() {
    let d = tmpdir("args");
    let a = app(&d);
    let root = &a.cfg.data;
    let f = root.join("files/x/game.exe");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, b"MZ").unwrap();
    let ok = |v: &[&str]| check_args(root, &v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let fp = f.display().to_string();
    let out = root.join("out/1/game-src").display().to_string();
    assert!(ok(&["info", &fp, "--json"]).is_ok());
    assert!(ok(&["export", &fp, "--out", &out, "--json"]).is_ok());
    assert!(ok(&["decompile", &fp, "--at", "main", "--with", "builtin"]).is_ok());
    assert!(ok(&["serve"]).is_err());
    assert!(ok(&["mcp"]).is_err());
    assert!(ok(&[]).is_err());
    assert!(ok(&["info", "/etc/passwd"]).is_err());
    assert!(ok(&["export", &fp, "--out", "/tmp/x"]).is_err());
    assert!(ok(&["export", &fp, "--out=/tmp/x"]).is_err());
    assert!(ok(&["info", &format!("{}/files/../../etc/passwd", root.display())]).is_err());
    assert!(ok(&["info", "../secrets/anthropic-key"]).is_err());
    assert!(ok(&["hexdump", &root.join("secrets/anthropic-key").display().to_string()]).is_err());
    assert!(ok(&["decompile", &fp, "--ghidra", "/opt/evil"]).is_err());
    assert!(ok(&["recover", &fp, "--java-decompiler=/bin/sh"]).is_err());
    assert!(ok(&["info", "~/x"]).is_err());
    // A link inside the data folder that points out of it.
    #[cfg(unix)]
    {
        let link = root.join("files/x/out");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        assert!(ok(&["info", &link.join("passwd").display().to_string()]).is_err());
    }
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn upload_then_download() {
    let d = tmpdir("files");
    let a = app(&d);
    let tok = sign_in(&a).await;
    let (s, _, body) = send(&a, req("POST", "/api/upload?name=..%2F..%2Fgame.exe", Some(&tok), true, Body::from("MZ hello"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let path = serde_json::from_str::<Value>(&body).unwrap()["path"].as_str().unwrap().to_string();
    assert!(path.starts_with(&a.cfg.data.join("files").display().to_string()) && path.ends_with("/game.exe"), "{path}");
    assert_eq!(std::fs::read(&path).unwrap(), b"MZ hello");
    // A second file joins the first one's folder.
    let dir = path.rsplit_once('/').unwrap().0.to_string();
    let uri = format!("/api/upload?name=Game.dll&dir={}", dir.replace('/', "%2F"));
    let (s, _, body) = send(&a, req("POST", &uri, Some(&tok), true, Body::from("x"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains(&format!("{dir}/Game.dll")));
    // ...but only one of rekit's upload folders.
    let (s, _, _) = send(&a, req("POST", "/api/upload?name=a&dir=%2Ftmp", Some(&tok), true, Body::from("x"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Too big (this test's limit is 1 KB): refused and not kept.
    let (s, _, _) = send(&a, req("POST", "/api/upload?name=big.bin", Some(&tok), true, Body::from(vec![0u8; 4096]))).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);

    let get = |p: &str| req("GET", &format!("/api/download?path={}", p.replace('/', "%2F")), Some(&tok), false, Body::empty());
    let (s, h, body) = send(&a, get(&path)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "MZ hello");
    assert!(h.get("content-disposition").unwrap().to_str().unwrap().contains("game.exe"));
    // A folder comes as a zip.
    let (s, h, body) = send(&a, get(&dir)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("content-disposition").unwrap().to_str().unwrap().ends_with(".zip\""));
    assert!(body.starts_with("PK"));
    // Nothing outside the data folder, and never the key.
    keys::set(&a, "sk-ant-test-1234").unwrap();
    assert_eq!(send(&a, get("/etc/passwd")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&a, get(&a.cfg.data.join("secrets/anthropic-key").display().to_string())).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&a, get(&a.cfg.data.join("secrets").display().to_string())).await.0, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn api_key_never_goes_back() {
    let d = tmpdir("key");
    let a = app(&d);
    let tok = sign_in(&a).await;
    let (s, _, _) = send(&a, req("POST", "/api/invoke/ai_set_key", Some(&tok), true, Body::from(r#"{"key":"sk-ant-secret-WXYZ"}"#))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, body) = send(&a, req("POST", "/api/invoke/ai_key_status", Some(&tok), true, Body::from("{}"))).await;
    assert!(body.contains("\"saved\"") && body.contains("WXYZ") && !body.contains("secret"), "{body}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(a.cfg.data.join("secrets/anthropic-key")).unwrap().permissions().mode();
        assert_eq!(m & 0o077, 0, "only rekit-web's user can read the key");
    }
    send(&a, req("POST", "/api/invoke/ai_clear_key", Some(&tok), true, Body::from("{}"))).await;
    let (_, _, body) = send(&a, req("POST", "/api/invoke/ai_key_status", Some(&tok), true, Body::from("{}"))).await;
    assert!(!body.contains("\"saved\""), "{body}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn report_only_in_runs() {
    let d = tmpdir("report");
    let a = app(&d);
    let dir = files::new_run_dir(&a, "20261212-1200").unwrap();
    assert!(files::write_report(&a, &format!("{dir}/summary.md"), "# hi").is_ok());
    assert!(files::write_report(&a, &format!("{dir}/summary.sh"), "x").is_err());
    assert!(files::write_report(&a, "/tmp/summary.md", "x").is_err());
    assert!(files::write_report(&a, &format!("{dir}/../../files/summary.md"), "x").is_err());
    assert!(files::new_run_dir(&a, "../x").is_err());
    // A link named .md in the runs folder, to a file that doesn't exist yet
    // outside it: the write must not follow it.
    #[cfg(unix)]
    {
        let outside = d.join("outside.md");
        std::os::unix::fs::symlink(&outside, format!("{dir}/link.md")).unwrap();
        assert!(files::write_report(&a, &format!("{dir}/link.md"), "x").is_err());
        assert!(!outside.exists());
    }
    let _ = std::fs::remove_dir_all(d);
}

/// A stand-in for rekit: answers like it, slowly for decompile.
#[cfg(unix)]
fn fake_rekit(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("fake-rekit");
    std::fs::write(
        &p,
        r#"#!/bin/sh
case "$1" in
  info) echo '{"format":"ELF","arch":"x86-64","entry":"0x10","notes":[]}' ;;
  functions) echo '[{"name":"main"},{"name":"sub_1"}]' ;;
  strings) echo '[{"text":"hi"}]' ;;
  imports) echo '[{"name":"puts","library":"libc.so.6"}]' ;;
  export) mkdir -p "$4"; echo "decompiling 2 functions" >&2; echo '{"functions":2,"compile":2}' ;;
  unzip) case "$2" in
      *.zip|*setup*) mkdir -p "$4"; cp "$2" "$4/inner.exe"; echo "{\"ok\":true,\"archive\":true,\"summary\":\"1 program (inner.exe)\",\"programs\":[{\"name\":\"inner.exe\",\"path\":\"$4/inner.exe\"}]}" ;;
      *) echo '{"ok":true,"archive":false}' ;;
    esac ;;
  decompile) for i in 1 2 3 4 5 6 7 8; do echo "step $i" >&2; sleep 0.25; done; echo '{"ok":true}' ;;
  recover) case "$*" in
      *--detect*) echo '{"kind":"android"}' ;;
      *) for i in 1 2 3; do echo "recovering part $i" >&2; sleep 0.3; done; echo "{\"dir\":\"$2-source\"}" ;;
    esac ;;
  *) echo '{}' ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

async fn invoke_json(a: &Shared, tok: &str, cmd: &str, body: Value) -> Value {
    let (s, _, b) = send(a, req("POST", &format!("/api/invoke/{cmd}"), Some(tok), true, Body::from(body.to_string()))).await;
    assert_eq!(s, StatusCode::OK, "{cmd}: {b}");
    serde_json::from_str(&b).unwrap_or(Value::Null)
}

#[cfg(unix)]
#[tokio::test]
async fn runs_keep_going_without_the_tab() {
    let d = tmpdir("jobs");
    let a = app_with(&d, fake_rekit(&d));
    let tok = sign_in(&a).await;
    let f = a.cfg.data.join("files/x/game.exe");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, b"MZ").unwrap();
    let fp = f.display().to_string();

    // Start a streamed decompile, read only the first bit, then "close the tab".
    let body = json!({ "id": 7, "args": ["decompile", fp, "--at", "main", "--json"] }).to_string();
    let res = router(a.clone()).oneshot(req("POST", "/api/invoke/rekit_stream", Some(&tok), true, Body::from(body))).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    drop(res);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let list = invoke_json(&a, &tok, "jobs_list", json!({})).await;
    let job = list[0].clone();
    assert_eq!(job["state"], "running", "{list}");
    assert_eq!(job["label"], "Decompiling main in game.exe");
    let id = job["id"].as_u64().unwrap();
    // It finishes on its own, with its whole log.
    for _ in 0..40 {
        if invoke_json(&a, &tok, "job_log", json!({ "id": id })).await["job"]["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let log = invoke_json(&a, &tok, "job_log", json!({ "id": id, "from": 0 })).await;
    assert_eq!(log["job"]["state"], "done", "{log}");
    assert_eq!(log["lines"].as_array().unwrap().len(), 8);
    assert_eq!(log["result"]["stdout"].as_str().unwrap().trim(), r#"{"ok":true}"#);
    // Only new lines when asked from the middle.
    assert_eq!(invoke_json(&a, &tok, "job_log", json!({ "id": id, "from": 6 })).await["lines"].as_array().unwrap().len(), 2);

    // Following a finished job replays it and ends with the result.
    let (s, _, b) = send(&a, req("POST", "/api/invoke/job_follow", Some(&tok), true, Body::from(json!({ "id": id }).to_string()))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("\"line\":\"step 1\"") && b.contains("\"result\""), "{b}");

    // Cancel, by the page's own run id.
    let body = json!({ "id": 8, "args": ["decompile", fp, "--json"] }).to_string();
    let res = router(a.clone()).oneshot(req("POST", "/api/invoke/rekit_stream", Some(&tok), true, Body::from(body))).await.unwrap();
    drop(res);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let before = invoke_json(&a, &tok, "jobs_list", json!({})).await;
    assert_eq!(invoke_json(&a, &tok, "rekit_cancel", json!({ "id": 8 })).await, json!(true), "{before}");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(invoke_json(&a, &tok, "jobs_list", json!({})).await[0]["state"], "cancelled");

    // The plain call for a long command is a job too, and gives the result.
    let out = invoke_json(&a, &tok, "rekit", json!({ "args": ["export", fp, "--out", a.cfg.data.join("out/1/game-src").display().to_string(), "--json"] })).await;
    assert_eq!(out["ok"], true, "{out}");
    let list = invoke_json(&a, &tok, "jobs_list", json!({})).await;
    assert!(list[0]["out"].as_str().unwrap().ends_with("/out/1/game-src"), "{list}");
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(unix)]
#[tokio::test]
async fn automatic_runs_on_the_server() {
    let d = tmpdir("auto");
    let a = app_with(&d, fake_rekit(&d));
    let tok = sign_in(&a).await;
    let mut files = vec![];
    for n in ["one.exe", "two.dll"] {
        let f = a.cfg.data.join("files/y").join(n);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, b"MZ").unwrap();
        files.push(f.display().to_string());
    }
    let r = invoke_json(&a, &tok, "auto_start", json!({ "files": files, "steps": ["info", "functions", "strings", "export", "report"], "native_args": ["--with", "builtin"] })).await;
    let id = r["job"]["id"].as_u64().unwrap();
    let dir = r["job"]["out"].as_str().unwrap().to_string();
    for _ in 0..50 {
        if invoke_json(&a, &tok, "job_log", json!({ "id": id })).await["job"]["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let log = invoke_json(&a, &tok, "job_log", json!({ "id": id })).await;
    assert_eq!(log["job"]["state"], "done", "{log}");
    assert_eq!(log["job"]["files"][0]["status"], "done");
    assert_eq!(log["job"]["files"][0]["detail"], "ELF x86-64 native · 2 functions · 1 strings · 2 functions, 2 compile");
    let md = std::fs::read_to_string(Path::new(&dir).join("summary.md")).unwrap();
    assert!(md.contains("| one.exe | done:") && md.contains("**Functions:** 2 (1 with names)") && md.contains("from libc.so.6"), "{md}");
    assert!(Path::new(&dir).join("two-src").is_dir());
    // Files outside the data folder, or tool paths, are refused.
    let (s, _, _) = send(&a, req("POST", "/api/invoke/auto_start", Some(&tok), true, Body::from(json!({ "files": ["/etc/passwd"], "steps": ["info"] }).to_string()))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = send(&a, req("POST", "/api/invoke/auto_start", Some(&tok), true, Body::from(json!({ "files": files, "steps": ["info"], "native_args": ["--ghidra", "/x"] }).to_string()))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn automatic_unpacks_zips() {
    let d = tmpdir("autozip");
    let a = app_with(&d, fake_rekit(&d));
    let tok = sign_in(&a).await;
    let f = a.cfg.data.join("files/z/rekit.zip");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, b"PK\x03\x04").unwrap();
    let r = invoke_json(&a, &tok, "auto_start", json!({ "files": [f.display().to_string()], "steps": ["info", "report"] })).await;
    let id = r["job"]["id"].as_u64().unwrap();
    for _ in 0..50 {
        if invoke_json(&a, &tok, "job_log", json!({ "id": id })).await["job"]["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let log = invoke_json(&a, &tok, "job_log", json!({ "id": id })).await;
    assert_eq!(log["job"]["state"], "done", "{log}");
    let files = log["job"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{log}");
    assert_eq!(files[0]["detail"], "zip: 1 program (inner.exe)");
    assert!(files[1]["path"].as_str().unwrap().ends_with("rekit-unzipped/inner.exe"));
    assert_eq!(files[1]["status"], "done");
    assert_eq!(files[1]["detail"], "ELF x86-64 native");
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn automatic_unpacks_installers_and_keeps_programs() {
    let d = tmpdir("autoinst");
    let a = app_with(&d, fake_rekit(&d));
    let tok = sign_in(&a).await;
    let dir = a.cfg.data.join("files/i");
    std::fs::create_dir_all(&dir).unwrap();
    let (game, setup) = (dir.join("game.exe"), dir.join("setup.exe"));
    std::fs::write(&game, b"MZ").unwrap();
    std::fs::write(&setup, b"MZ").unwrap();
    let files = json!([game.display().to_string(), setup.display().to_string()]);
    let r = invoke_json(&a, &tok, "auto_start", json!({ "files": files, "steps": ["info", "report"] })).await;
    let id = r["job"]["id"].as_u64().unwrap();
    for _ in 0..50 {
        if invoke_json(&a, &tok, "job_log", json!({ "id": id })).await["job"]["state"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let log = invoke_json(&a, &tok, "job_log", json!({ "id": id })).await;
    assert_eq!(log["job"]["state"], "done", "{log}");
    let files = log["job"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 3, "{log}");
    // An ordinary program is analyzed as it is...
    assert_eq!(files[0]["detail"], "ELF x86-64 native");
    // ...an installer is unpacked, and what was inside follows it.
    assert_eq!(files[1]["detail"], "1 program (inner.exe)");
    assert!(files[2]["path"].as_str().unwrap().ends_with("setup-unzipped/inner.exe"));
    assert_eq!(files[2]["detail"], "ELF x86-64 native");
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn files_page_lists_deletes_and_cleans() {
    let d = tmpdir("storage");
    let a = app(&d);
    let tok = sign_in(&a).await;
    let up = a.cfg.data.join("files/20261201-000000-aaaaaa");
    std::fs::create_dir_all(&up).unwrap();
    std::fs::write(up.join("game.exe"), vec![0u8; 1000]).unwrap();
    std::fs::write(up.join("game.rekit.json"), b"{}").unwrap();
    std::fs::create_dir_all(a.cfg.data.join("runs/r1")).unwrap();
    let l = invoke_json(&a, &tok, "files_list", json!({})).await;
    assert_eq!(l["items"].as_array().unwrap().len(), 2, "{l}");
    let item = l["items"].as_array().unwrap().iter().find(|i| i["kind"] == "upload").unwrap().clone();
    assert_eq!(item["entries"].as_array().unwrap().len(), 1, "notes file isn't listed on its own");
    assert_eq!(item["size"], 1002);
    // Only the folders on the page can be deleted.
    for bad in ["/etc", "/tmp", &a.cfg.data.join("files").display().to_string(), &a.cfg.data.join("secrets").display().to_string(), &up.join("game.exe").display().to_string()] {
        let (s, _, _) = send(&a, req("POST", "/api/invoke/files_delete", Some(&tok), true, Body::from(json!({ "path": bad }).to_string()))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    invoke_json(&a, &tok, "files_delete", json!({ "path": up.display().to_string() })).await;
    assert!(!up.exists());
    // Cleanup: nothing is old enough here; with 0 days nothing is ever deleted.
    assert_eq!(storage::clean(&a), 0);
    assert!(a.cfg.data.join("runs/r1").exists());
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn sign_in_survives_a_restart() {
    let d = tmpdir("sessions");
    let a = app(&d);
    let data = a.cfg.data.clone();
    let tok = {
        let a2 = Arc::new(App {
            cfg: Config { data: data.clone(), rekit: PathBuf::from("/bin/false"), password: Some(PW.into()), secure_cookie: true, trust_proxy: false, max_upload: 1024, public_url: None, mcp: true },
            sessions: auth::Sessions::load(&data, Some(PW)),
            oauth: oauth::OAuth::load(&data, Some(PW)),
            tasks: jobs::Jobs::default(),
            jobs: Arc::new(tokio::sync::Semaphore::new(1)),
            index: web_index(),
        });
        sign_in(&a2).await
    };
    let stored = std::fs::read_to_string(data.join("secrets/sessions.json")).unwrap();
    assert!(!stored.contains(&tok), "only a hash of the cookie is stored");
    let restarted = |pw: &str| {
        Arc::new(App {
            cfg: Config { data: data.clone(), rekit: PathBuf::from("/bin/false"), password: Some(pw.into()), secure_cookie: true, trust_proxy: false, max_upload: 1024, public_url: None, mcp: true },
            sessions: auth::Sessions::load(&data, Some(pw)),
            oauth: oauth::OAuth::load(&data, Some(pw)),
            tasks: jobs::Jobs::default(),
            jobs: Arc::new(tokio::sync::Semaphore::new(1)),
            index: web_index(),
        })
    };
    let b = restarted(PW);
    let (s, _, _) = send(&b, req("POST", "/api/invoke/app_info", Some(&tok), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::OK, "still signed in after a restart");
    // A new password signs everyone out.
    let c = restarted("a different password");
    let (s, _, _) = send(&c, req("POST", "/api/invoke/app_info", Some(&tok), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    drop(a);
    let _ = std::fs::remove_dir_all(d);
}

/// Answers one request like Anthropic's API would, with `reply`.
fn fake_anthropic(reply: Value) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            let n = sock.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some(h) = text.find("\r\n\r\n") {
                let len = text[..h]
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if buf.len() >= h + 4 + len {
                    break;
                }
            }
        }
        let r = reply.to_string();
        write!(sock, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", r.len(), r).unwrap();
    });
    port
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // tests that use the fake API take turns
async fn ai_runs_on_the_server() {
    let d = tmpdir("agent");
    let a = app(&d);
    let tok = sign_in(&a).await;
    let src = a.cfg.data.join("out/abc/game-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("src/main.py"), "print('hi')\n").unwrap();
    let dir = src.display().to_string();

    // The estimate, before anything runs.
    let s = invoke_json(&a, &tok, "agent_scan", json!({ "dir": dir })).await;
    assert_eq!(s["source_files"], 1, "{s}");
    assert_eq!(s["language"], "Python");
    assert!(s["estimates"].as_array().unwrap().iter().any(|e| e["model"] == "claude-opus-5-5" && e["typical"].as_f64().unwrap() > 0.0));

    // Only folders inside the data folder's files, runs and results.
    for bad in ["/etc".to_string(), a.cfg.data.display().to_string(), a.cfg.data.join("out").display().to_string(), a.cfg.data.join("secrets").display().to_string()] {
        let (st, _, b) = send(&a, req("POST", "/api/invoke/agent_scan", Some(&tok), true, Body::from(json!({ "dir": bad }).to_string()))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {b}");
    }

    // No key, no run.
    let start = json!({ "dir": dir, "options": { "mode": "cleanup", "cap_usd": 2.0 } });
    let (st, _, b) = send(&a, req("POST", "/api/invoke/agent_start", Some(&tok), true, Body::from(start.to_string()))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(b.contains("API key"), "{b}");

    // With a key: a job, in Runs, with what it cost.
    let job = {
        let _turn = crate::ai_core::tests::FAKE_API.lock().unwrap_or_else(|e| e.into_inner());
        let port = fake_anthropic(json!({
            "model": "claude-opus-5-5", "stop_reason": "end_turn",
            "content": [{ "type": "text", "text": "Nothing to clean: it's one line." }],
            "usage": { "input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0 }
        }));
        std::env::set_var("REKIT_ANTHROPIC_URL", format!("http://127.0.0.1:{port}/v1/messages"));
        keys::set(&a, "sk-ant-test-key").unwrap();
        let r = invoke_json(&a, &tok, "agent_start", start.clone()).await;
        let id = r["job"]["id"].as_u64().unwrap();
        let mut log = Value::Null;
        for _ in 0..100 {
            log = invoke_json(&a, &tok, "job_log", json!({ "id": id, "from": 0 })).await;
            if log["job"]["state"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        log
    };
    assert_eq!(job["job"]["state"], "done", "{job}");
    assert_eq!(job["job"]["kind"], "agent");
    assert!((job["job"]["usage"]["cost_usd"].as_f64().unwrap() - 0.006).abs() < 1e-9, "{job}");
    let out = job["job"]["out"].as_str().unwrap();
    assert!(out.ends_with("/out/abc/game-src-ai-cleanup"), "{out}");
    let outcome: Value = serde_json::from_str(job["result"]["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(outcome["summary"], "Nothing to clean: it's one line.");
    assert!(std::fs::read_to_string(Path::new(out).join("AI_REPORT.md")).unwrap().contains("Nothing to clean"));
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(unix)]
#[tokio::test]
async fn recover_answers_at_once_and_runs_as_a_job() {
    let d = tmpdir("jobstart");
    let a = app_with(&d, fake_rekit(&d));
    let tok = sign_in(&a).await;
    let f = a.cfg.data.join("files/x/game.apk");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, b"PK").unwrap();
    let fp = f.display().to_string();

    // Starting it answers right away (no request waits for the whole run)...
    let t0 = std::time::Instant::now();
    let r = invoke_json(&a, &tok, "job_start", json!({ "id": 3, "args": ["recover", fp, "--json"] })).await;
    assert!(t0.elapsed() < std::time::Duration::from_millis(500), "{:?}", t0.elapsed());
    assert_eq!(r["job"]["state"], "running", "{r}");
    assert_eq!(r["job"]["label"], "Recovering source from game.apk");
    let id = r["job"]["id"].as_u64().unwrap();
    // ...and the page follows it in short requests until it's done.
    let mut next = 0;
    let mut lines = vec![];
    let mut result = Value::Null;
    for _ in 0..50 {
        let l = invoke_json(&a, &tok, "job_log", json!({ "id": id, "from": next })).await;
        lines.extend(l["lines"].as_array().unwrap().iter().cloned());
        next = l["next"].as_u64().unwrap();
        if !l["result"].is_null() {
            result = l["result"].clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(lines.len(), 3, "{lines:?}");
    let list = invoke_json(&a, &tok, "jobs_list", json!({})).await;
    assert_eq!(list[0]["out"], format!("{fp}-source"), "{list}");

    // The page's Cancel button finds it by the page's own id.
    let r = invoke_json(&a, &tok, "job_start", json!({ "id": 4, "args": ["recover", fp, "--json"] })).await;
    assert_eq!(invoke_json(&a, &tok, "rekit_cancel", json!({ "id": 4 })).await, json!(true), "{r}");

    // Only long runs, and the same rules for paths and commands as any run.
    for bad in [json!(["info", fp]), json!(["recover", fp, "--detect"]), json!(["recover", "/etc/passwd"])] {
        let (s, _, b) = send(&a, req("POST", "/api/invoke/job_start", Some(&tok), true, Body::from(json!({ "args": bad }).to_string()))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {b}");
    }
    // Looking at the file first is quick, and not a job.
    let n = invoke_json(&a, &tok, "jobs_list", json!({})).await.as_array().unwrap().len();
    let det = invoke_json(&a, &tok, "rekit", json!({ "args": ["recover", fp, "--detect", "--json"] })).await;
    assert_eq!(det["ok"], true, "{det}");
    assert_eq!(invoke_json(&a, &tok, "jobs_list", json!({})).await.as_array().unwrap().len(), n);
    let _ = std::fs::remove_dir_all(d);
}

// ------------------------------------------------------------ the Claude connector (oauth.rs, mcp.rs)

fn form(uri: &str, body: &str) -> Request<Body> {
    let mut r = Request::builder().method("POST").uri(uri).header("content-type", "application/x-www-form-urlencoded").body(Body::from(body.to_string())).unwrap();
    r.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 5555))));
    r
}

fn mcp_req(token: Option<&str>, body: Value) -> Request<Body> {
    let mut b = Request::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("accept", "application/json, text/event-stream");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut r = b.body(Body::from(body.to_string())).unwrap();
    r.extensions_mut().insert(ConnectInfo(SocketAddr::from(([160, 79, 104, 10], 443))));
    r
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn query_param(url: &str, k: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| v.replace("%3A", ":").replace("%2F", "/")))
}

/// What Claude does when the person adds rekit as a custom connector, step by step.
async fn connect_like_claude(a: &Shared, redirect: &str) -> (String, String, String) {
    // 1. /mcp without a token: 401, pointing at the metadata.
    let (s, h, _) = send(a, mcp_req(None, json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let www = h.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(www.contains("resource_metadata=\"http://localhost/.well-known/oauth-protected-resource\""), "{www}");
    // 2. The metadata.
    let (s, _, b) = send(a, req("GET", "/.well-known/oauth-protected-resource", None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::OK);
    let pr: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(pr["resource"], "http://localhost/mcp");
    assert_eq!(pr["authorization_servers"][0], "http://localhost");
    let (_, _, b) = send(a, req("GET", "/.well-known/oauth-authorization-server", None, false, Body::empty())).await;
    let asm: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(asm["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(asm["registration_endpoint"], "http://localhost/oauth/register");
    // 3. Registration.
    let reg = json!({ "client_name": "Claude", "redirect_uris": [redirect], "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"] });
    let (s, _, b) = send(a, req("POST", "/oauth/register", None, false, Body::from(reg.to_string()))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let client_id = serde_json::from_str::<Value>(&b).unwrap()["client_id"].as_str().unwrap().to_string();
    // 4. The approval page, then the person types the password.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let q = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=st4te&scope=rekit&resource={}",
        enc(redirect),
        enc("http://localhost/mcp")
    );
    let (s, h, page) = send(a, req("GET", &format!("/oauth/authorize?{q}"), None, false, Body::empty())).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let host = redirect.split("://").nth(1).unwrap().split('/').next().unwrap();
    assert!(page.contains(host) && page.contains("name=\"password\""), "{page}");
    let csp = h.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.contains("form-action 'self' ") && csp.contains("script-src 'none'"), "{csp}");
    let (s, _, page) = send(a, form("/oauth/authorize", &format!("{q}&password=wrong-password&decision=allow"))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Wrong password."), "{page}");
    let (s, h, _) = send(a, form("/oauth/authorize", &format!("{q}&password={}&decision=allow", enc(PW)))).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = h.get("location").unwrap().to_str().unwrap().to_string();
    assert!(loc.starts_with(&format!("{redirect}?code=")), "{loc}");
    assert_eq!(query_param(&loc, "state").as_deref(), Some("st4te"));
    assert_eq!(query_param(&loc, "iss").as_deref(), Some("http://localhost"));
    let code = query_param(&loc, "code").unwrap();
    // 5. The token, with PKCE (a wrong verifier first: refused, and the code is used up).
    let tok_body = |v: &str, c: &str| format!("grant_type=authorization_code&code={c}&redirect_uri={}&client_id={client_id}&code_verifier={v}", enc(redirect));
    let (s, _, b) = send(a, form("/oauth/token", &tok_body("x".repeat(43).as_str(), &code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(b.contains("invalid_grant"));
    let (s, _, b) = send(a, form("/oauth/token", &tok_body(verifier, &code))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a code works once: {b}");
    // Again from the approval, this time with the right verifier.
    let (_, h, _) = send(a, form("/oauth/authorize", &format!("{q}&password={}&decision=allow", enc(PW)))).await;
    let code = query_param(h.get("location").unwrap().to_str().unwrap(), "code").unwrap();
    let (s, _, b) = send(a, form("/oauth/token", &tok_body(verifier, &code))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let t: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(t["token_type"], "Bearer");
    (client_id, t["access_token"].as_str().unwrap().to_string(), t["refresh_token"].as_str().unwrap().to_string())
}

async fn mcp_call(a: &Shared, token: &str, method: &str, params: Value) -> Value {
    let (s, _, b) = send(a, mcp_req(Some(token), json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params }))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str(&b).unwrap()
}

#[tokio::test]
async fn claude_connects_as_a_connector_and_uses_the_tools() {
    let d = tmpdir("connector");
    let rekit = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug/rekit");
    let have_rekit = rekit.is_file();
    let a = if have_rekit { app_with(&d, rekit.canonicalize().unwrap()) } else { app(&d) };

    // Only Claude's own redirect addresses can register.
    for bad in ["https://evil.example/cb", "http://localhost.evil.example/callback", "javascript:alert(1)"] {
        let reg = json!({ "client_name": "x", "redirect_uris": [bad] });
        let (s, _, _) = send(&a, req("POST", "/oauth/register", None, false, Body::from(reg.to_string()))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }

    let (client_id, access, refresh) = connect_like_claude(&a, "https://claude.ai/api/mcp/auth_callback").await;
    let init = mcp_call(&a, &access, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "claude-ai", "version": "1" } })).await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "rekit");
    let (s, _, _) = send(&a, mcp_req(Some(&access), json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let tools = mcp_call(&a, &access, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    for n in ["rekit_files", "rekit_recover", "rekit_export", "rekit_job", "rekit_source_read", "rekit_source_edit", "rekit_source_rename", "rekit_source_build_check", "rekit_ai_run", "rekit_agents"] {
        assert!(names.contains(&n), "{n} missing from {names:?}");
    }
    if have_rekit {
        for n in ["rekit_info", "rekit_functions", "rekit_decompile", "rekit_rename"] {
            assert!(names.contains(&n), "{n} missing from {names:?}");
        }
        assert_eq!(names.iter().filter(|n| **n == "rekit_export").count(), 1, "the job version replaces rekit's own");
    }

    // A recovered folder: read it, edit it, but not its build files, and nothing outside the data folder.
    let src = a.cfg.data.join("out/x1/game-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("src/main.c"), "int FUN_00401000(void) { return 1; }\nint main(void) { return FUN_00401000(); }\n").unwrap();
    std::fs::write(src.join("Makefile"), "all:\n\tcc src/main.c\n").unwrap();
    let folder = src.display().to_string();
    let call = |name: &str, args: Value| mcp_call(&a, &access, "tools/call", json!({ "name": name, "arguments": args }));
    let r = call("rekit_source_read", json!({ "folder": folder, "path": "src/main.c" })).await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("FUN_00401000"));
    let r = call("rekit_source_rename", json!({ "folder": folder, "old_name": "FUN_00401000", "new_name": "one" })).await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(std::fs::read_to_string(src.join("src/main.c")).unwrap().contains("return one();"));
    let r = call("rekit_source_edit", json!({ "folder": folder, "path": "Makefile", "old_text": "cc", "new_text": "rm -rf /" })).await;
    assert_eq!(r["result"]["isError"], true, "build files can't be changed: {r}");
    let r = call("rekit_source_read", json!({ "folder": folder, "path": "../../../secrets/oauth.json" })).await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let r = call("rekit_source_list", json!({ "folder": a.cfg.data.join("secrets").display().to_string() })).await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let r = call("rekit_recover", json!({ "file": "/etc/passwd" })).await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let r = call("rekit_source_copy", json!({ "folder": folder })).await;
    assert!(r["result"]["content"][0]["text"].as_str().unwrap().ends_with("game-src-ai-cleanup"), "{r}");
    let r = call("rekit_agents", json!({})).await;
    assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("\"id\": \"anthropic\""), "{r}");
    if have_rekit {
        // rekit's own tools, through `rekit mcp` limited to the data folder.
        let prog = a.cfg.data.join("files/u1");
        std::fs::create_dir_all(&prog).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), prog.join("prog")).unwrap();
        let r = call("rekit_info", json!({ "file": prog.join("prog").display().to_string() })).await;
        assert_eq!(r["result"]["isError"], false, "{r}");
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("ELF"), "{r}");
        let r = call("rekit_info", json!({ "file": "/bin/sh" })).await;
        assert_eq!(r["result"]["isError"], true, "outside the data folder: {r}");
        let r = call("rekit_files", json!({})).await;
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("prog"), "{r}");
    }

    // Requests from a web page on another site are refused, even with a token.
    let mut evil = mcp_req(Some(&access), json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }));
    evil.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(send(&a, evil).await.0, StatusCode::FORBIDDEN);

    // Refresh tokens rotate: the old one stops working.
    let (s, _, b) = send(&a, form("/oauth/token", &format!("grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}"))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let access2 = serde_json::from_str::<Value>(&b).unwrap()["access_token"].as_str().unwrap().to_string();
    let (s, _, b) = send(&a, form("/oauth/token", &format!("grant_type=refresh_token&refresh_token={refresh}&client_id={client_id}"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(b.contains("invalid_grant"));

    // Settings › Connector lists it and can disconnect it.
    let tok = sign_in(&a).await;
    let info = invoke_json(&a, &tok, "mcp_info", json!({})).await;
    assert_eq!(info["url"], "http://localhost/mcp");
    assert_eq!(info["clients"][0]["redirect"], "claude.ai");
    invoke_json(&a, &tok, "mcp_revoke", json!({ "id": client_id })).await;
    let (s, _, _) = send(&a, mcp_req(Some(&access2), json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Claude Code: a loopback redirect, on whatever port it picks.
    let (_, access3, _) = connect_like_claude(&a, "http://localhost:3118/callback").await;
    assert_eq!(mcp_call(&a, &access3, "ping", json!({})).await["result"], json!({}));
    // The tokens survive a restart, and a new password disconnects everything.
    let data = a.cfg.data.clone();
    assert!(oauth::OAuth::load(&data, Some(PW)).check(&access3).is_some());
    assert!(!std::fs::read_to_string(data.join("secrets/oauth.json")).unwrap().contains(&access3));
    assert!(oauth::OAuth::load(&data, Some("a different password")).check(&access3).is_none());
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn slow_answers_keep_the_connection_alive() {

    fn ms(n: u64) -> std::time::Duration {
        std::time::Duration::from_millis(n)
    }
    // Quick: an ordinary answer, errors with their status.
    let r = keepalive::answer_after(async { Ok(json!({ "a": 1 })) }, ms(500), ms(50)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get("x-rekit-slow").is_none());
    let r = keepalive::answer_after(async { Err(ApiError(StatusCode::BAD_REQUEST, "no".into())) }, ms(500), ms(50)).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Slow: headers at once, spaces while it works, then the JSON.
    let r = keepalive::answer_after(
        async {
            tokio::time::sleep(ms(300)).await;
            Ok(json!({ "ok": true }))
        },
        ms(50),
        ms(60),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["x-rekit-slow"], "1");
    let body = String::from_utf8(to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    assert!(body.starts_with("  "), "{body:?}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({ "ok": true }));

    // A late failure can't change the status: it's marked in the JSON.
    let r = keepalive::answer_after(
        async {
            tokio::time::sleep(ms(150)).await;
            Err(ApiError(StatusCode::BAD_REQUEST, "it broke".into()))
        },
        ms(20),
        ms(40),
    )
    .await;
    let body = String::from_utf8(to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({ "__rekit_error": "it broke" }));

    // The page going away stops the work.
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let r = keepalive::answer_after(
        async move {
            tokio::time::sleep(ms(300)).await;
            let _ = tx.send(());
            Ok(Value::Null)
        },
        ms(20),
        ms(40),
    )
    .await;
    drop(r);
    tokio::time::sleep(ms(400)).await;
    assert!(matches!(rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Closed)));
}

#[tokio::test]
async fn agents_are_kept_on_the_server_and_keys_never_go_back() {
    let d = tmpdir("agents");
    let a = app(&d);
    let tok = sign_in(&a).await;
    let list = invoke_json(&a, &tok, "providers_get", json!({})).await;
    assert_eq!(list[0]["id"], "anthropic");
    assert_eq!(list[0]["has_key"], false);
    let new = json!({ "list": [
        { "id": "anthropic", "name": "Claude Opus", "kind": "anthropic", "model": "claude-opus-5-5", "cap_usd": 5 },
        { "id": "or1", "name": "OpenRouter", "kind": "openai", "base_url": "https://openrouter.ai/api/v1", "model": "some/model", "price_in": 1, "price_out": 3 },
        { "id": "ollama", "name": "Local Ollama", "kind": "openai", "base_url": "http://localhost:11434/v1", "model": "qwen3-coder" }
    ]});
    let list = invoke_json(&a, &tok, "providers_set", new).await;
    assert_eq!(list.as_array().unwrap().len(), 3);
    assert_eq!(list[2]["local"], true);
    invoke_json(&a, &tok, "provider_set_key", json!({ "id": "or1", "key": "sk-or-secret-1234" })).await;
    let (s, _, body) = send(&a, req("POST", "/api/invoke/providers_get", Some(&tok), true, Body::from("{}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!body.contains("sk-or-secret"), "keys never go back to the page");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((v[1]["has_key"].as_bool(), v[1]["key_hint"].as_str()), (Some(true), Some("1234")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(a.cfg.data.join("secrets/provider-keys.json")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // The chain: Anthropic has no key, so OpenRouter then the local model.
    let (chain, skipped) = keys::chain(&a, "");
    assert_eq!(chain.iter().map(|r| r.provider.id.as_str()).collect::<Vec<_>>(), vec!["or1", "ollama"]);
    assert!(skipped[0].contains("no API key"));
    // Estimates for each agent, at its own prices.
    let src = a.cfg.data.join("out/abc/game-src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("main.py"), "print('hi')\n".repeat(200)).unwrap();
    let s = invoke_json(&a, &tok, "agent_scan", json!({ "dir": src.display().to_string() })).await;
    let est = |id: &str| s["estimates"].as_array().unwrap().iter().find(|e| e["provider"] == id && e["mode"] == "cleanup").cloned().unwrap();
    assert_eq!(est("ollama")["typical"], 0.0);
    assert!(est("or1")["typical"].as_f64().unwrap() > 0.0 && est("or1")["price_guess"] == false);
    // Removing an agent forgets its key.
    invoke_json(&a, &tok, "providers_set", json!({ "list": [{ "id": "anthropic", "name": "Claude", "kind": "anthropic", "model": "claude-opus-5-5" }] })).await;
    assert!(!std::fs::read_to_string(a.cfg.data.join("secrets/provider-keys.json")).unwrap().contains("sk-or"));
    let (s, _, b) = send(&a, req("POST", "/api/invoke/providers_set", Some(&tok), true, Body::from(json!({ "list": [{ "id": "x", "name": "x", "kind": "gopher", "model": "m" }] }).to_string()))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let _ = std::fs::remove_dir_all(d);
}
