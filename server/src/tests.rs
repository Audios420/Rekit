//! The server's rules, through the real router: sign-in, the X-Rekit header,
//! which commands and paths rekit may be given, uploads and downloads.

use super::*;
use crate::run::check_args;
use axum::body::to_bytes;
use axum::extract::ConnectInfo;
use axum::http::Request;
use tower::ServiceExt;

const PW: &str = "correct horse battery";

fn app(dir: &Path) -> Shared {
    for sub in ["files", "runs", "out", "home", "work", "tmp", "secrets"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    Arc::new(App {
        cfg: Config {
            data: dir.canonicalize().unwrap(),
            rekit: PathBuf::from("/bin/false"),
            password: Some(PW.into()),
            secure_cookie: true,
            trust_proxy: false,
            max_upload: 1024,
        },
        sessions: auth::Sessions::default(),
        runs: run::Runs::default(),
        jobs: tokio::sync::Semaphore::new(2),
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
    let _ = std::fs::remove_dir_all(d);
}
