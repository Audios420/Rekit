//! `rekit serve`: the Automatic-analysis web page on http://localhost.
//!
//! A deliberately tiny HTTP server: standard library only, GET only, one
//! embedded page, bound to 127.0.0.1 so nothing else on the network can reach
//! it. The page itself reads dropped files in the browser; nothing is uploaded
//! to this server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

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
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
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

/// Serve until killed. Binds 127.0.0.1 only.
pub fn run(port: u16, open: bool) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
        format!("could not listen on localhost:{port}: {e} (try another with --port)")
    })?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let url = format!("http://localhost:{port}/");
    println!("rekit web UI: {url}");
    println!("Only this computer can open it. Press Ctrl+C to stop.");
    if open {
        open_browser(&url);
    }
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || handle(stream));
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
    fn page_is_the_automatic_ui() {
        assert!(PAGE.contains("Automatic analysis"));
        assert!(PAGE.contains("id=\"analyzer\""));
    }
}
