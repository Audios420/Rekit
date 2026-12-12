//! `rekit serve`: the Automatic-analysis web page on http://localhost.
//!
//! A deliberately tiny HTTP server: standard library only, GET only, one
//! embedded page, bound to 127.0.0.1 so nothing else on the network can reach
//! it. The page itself reads dropped files in the browser; nothing is uploaded
//! to this server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Most connections handled at once; more are closed straight away.
const MAX_CONNECTIONS: usize = 32;
/// Ports tried after the asked-for one is taken.
const PORT_TRIES: u16 = 20;

/// Content-Security-Policy for the page: only its own inline scripts (by
/// hash), its stylesheet and fonts, and nothing it can send data to. Like the
/// desktop window's, so text from a binary can never run as script even if
/// escaping is missed somewhere.
pub fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let mut hashes = String::new();
        let mut rest = PAGE;
        while let Some(open) = rest.find("<script") {
            let Some(gt) = rest[open..].find('>') else { break };
            let body_start = open + gt + 1;
            let Some(close) = rest[body_start..].find("</script>") else { break };
            let body = &rest[body_start..body_start + close];
            hashes.push_str(&format!(" 'sha256-{}'", base64(&sha256_bytes(body.as_bytes()))));
            rest = &rest[body_start + close..];
        }
        format!(
            "default-src 'none'; script-src{hashes}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
             font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'none'; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
    })
}

fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    let hex = crate::hash::sha256_hex(data);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
        .collect()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(T[(n >> shift) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The web UI, compiled into the rekit binary.
pub const PAGE: &str = include_str!("../web/index.html");

/// Build the HTTP response for a request line like `GET / HTTP/1.1`.
pub fn respond(request_line: &str) -> Vec<u8> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts
        .next()
        .unwrap_or("")
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let (status, ctype, body): (&str, &str, &[u8]) = match (method, path) {
        ("GET" | "HEAD", "/" | "/index.html") => {
            ("200 OK", "text/html; charset=utf-8", PAGE.as_bytes())
        }
        ("GET" | "HEAD", "/favicon.ico") => ("204 No Content", "text/plain", b""),
        ("GET" | "HEAD", _) => ("404 Not Found", "text/plain; charset=utf-8", b"not found\n"),
        _ => (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"only GET\n",
        ),
    };
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Content-Security-Policy: {}\r\nX-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len(),
        csp()
    )
    .into_bytes();
    if method != "HEAD" {
        out.extend_from_slice(body);
    }
    out
}

fn handle(stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    // Read at most 8 KB of request line; ignore headers beyond draining a few.
    if reader.by_ref().take(8192).read_line(&mut line).is_err() || line.is_empty() {
        return;
    }
    let mut header = String::new();
    for _ in 0..100 {
        header.clear();
        match reader.by_ref().take(8192).read_line(&mut header) {
            Ok(0) | Err(_) => break,
            Ok(_) if header == "\r\n" || header == "\n" => break,
            _ => {}
        }
    }
    let mut s = &stream;
    let _ = s.write_all(&respond(line.trim_end()));
    let _ = s.flush();
}

/// Try to open the default browser; failure is fine (the URL is printed).
fn open_browser(url: &str) {
    let r = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if r.is_err() {
        eprintln!("(could not open a browser; open the address above yourself)");
    }
}

/// Listen on 127.0.0.1:`port`, or if that's taken, the next free port after
/// it (the Start-menu shortcut always asks for 8080).
pub fn bind(port: u16) -> Result<TcpListener, String> {
    let mut first_err = None;
    for p in (0..PORT_TRIES).filter_map(|i| port.checked_add(i)) {
        match TcpListener::bind(("127.0.0.1", p)) {
            Ok(l) => return Ok(l),
            Err(e) => {
                first_err.get_or_insert(e);
                if port == 0 {
                    break;
                }
            }
        }
    }
    let e = first_err.map(|e| e.to_string()).unwrap_or_default();
    Err(format!(
        "could not listen on localhost:{port} or the {} ports after it: {e} (try another with --port)",
        PORT_TRIES - 1
    ))
}

/// Serve until killed. Binds 127.0.0.1 only.
pub fn run(port: u16, open: bool) -> Result<(), String> {
    let listener = bind(port)?;
    let asked = port;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    if asked != 0 && port != asked {
        println!("(port {asked} is in use, so using {port})");
    }
    let url = format!("http://localhost:{port}/");
    println!("rekit web UI: {url}");
    println!("Only this computer can open it. Press Ctrl+C to stop.");
    if open {
        open_browser(&url);
    }
    let busy = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            busy.fetch_sub(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        let busy = busy.clone();
        std::thread::spawn(move || {
            handle(stream);
            busy.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(r: &[u8]) -> String {
        String::from_utf8_lossy(r).into_owned()
    }

    #[test]
    fn routes() {
        let ok = text(&respond("GET / HTTP/1.1"));
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok.contains(&format!("Content-Length: {}\r\n", PAGE.len())));
        assert!(ok.ends_with("</html>\n"));
        assert!(text(&respond("GET /index.html?x=1 HTTP/1.1")).starts_with("HTTP/1.1 200"));
        assert!(text(&respond("GET /../../etc/passwd HTTP/1.1")).starts_with("HTTP/1.1 404"));
        assert!(text(&respond("POST / HTTP/1.1")).starts_with("HTTP/1.1 405"));
        let head = text(&respond("HEAD / HTTP/1.1"));
        assert!(
            head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"),
            "HEAD has no body"
        );
        assert!(text(&respond("")).starts_with("HTTP/1.1 405"));
    }

    #[test]
    fn page_has_a_csp_that_allows_its_own_scripts_only() {
        let r = text(&respond("GET / HTTP/1.1"));
        let line = r
            .lines()
            .find(|l| l.starts_with("Content-Security-Policy: "))
            .expect("CSP header");
        assert!(line.contains("default-src 'none'") && line.contains("connect-src 'none'"));
        let scripts = PAGE.matches("<script").count();
        assert_eq!(line.matches("'sha256-").count(), scripts);
        assert!(!line.contains("script-src 'unsafe-inline'"));
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        // sha256("") in base64, as browsers compute it.
        assert_eq!(
            base64(&sha256_bytes(b"")),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn bind_falls_back_to_the_next_free_port() {
        let a = bind(0).unwrap();
        let taken = a.local_addr().unwrap().port();
        let b = bind(taken).unwrap();
        let got = b.local_addr().unwrap().port();
        assert_ne!(got, taken);
        assert!(got > taken && got < taken.saturating_add(PORT_TRIES));
    }

    #[test]
    fn page_is_the_automatic_ui() {
        assert!(PAGE.contains("Automatic analysis"));
        assert!(PAGE.contains("id=\"analyzer\""));
    }
}
