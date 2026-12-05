//! pqc-check-api: HTTP API that reports which TLS protocol versions and
//! post-quantum key-exchange groups a server accepts.
//!
//! `GET /check?domain=example.com[:port]` returns a JSON report.
//! `GET /health` returns `ok`.
//!
//! Probing hand-crafts a ClientHello per protocol version (no TLS library), so
//! legacy versions are probed reliably. Only the standard library is used.
//!
//! Config (environment):
//!   BIND           listen address              (default 127.0.0.1:8080)
//!   MAX_CONNS      concurrent requests allowed (default 16)
//!   ALLOW_PRIVATE  set to 1 to allow probing private/loopback addresses
//!                  (blocked by default to prevent SSRF)

use pqc_check_api::{CheckError, check, jstr, parse_target};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

// ---------- HTTP server ----------

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn respond(s: &mut TcpStream, code: u16, reason: &str, ctype: &str, body: &str) {
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(msg.as_bytes());
}

fn json_error(s: &mut TcpStream, code: u16, reason: &str, msg: &str) {
    respond(s, code, reason, "application/json", &format!("{{\"error\":{}}}", jstr(msg)));
}

fn handle(mut s: TcpStream, allow_private: bool) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    // Read until end of headers (request bodies are ignored).
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method != "GET" {
        return json_error(&mut s, 405, "Method Not Allowed", "only GET is supported");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/health" => respond(&mut s, 200, "OK", "text/plain", "ok"),
        "/check" => {
            let domain = query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "domain")
                .and_then(|(_, v)| percent_decode(v));
            let Some(domain) = domain.filter(|d| !d.trim().is_empty()) else {
                return json_error(&mut s, 400, "Bad Request", "missing or invalid 'domain' query parameter");
            };
            let (host, port) = match parse_target(&domain) {
                Ok(t) => t,
                Err(e) => return json_error(&mut s, 400, "Bad Request", &e),
            };
            match check(&host, port, allow_private) {
                Ok(json) => respond(&mut s, 200, "OK", "application/json", &json),
                Err(CheckError::Blocked) => json_error(
                    &mut s,
                    403,
                    "Forbidden",
                    "target resolves to a private or reserved address",
                ),
                Err(CheckError::Resolve(e)) => json_error(&mut s, 422, "Unprocessable Entity", &e),
            }
        }
        _ => json_error(&mut s, 404, "Not Found", "use GET /check?domain=<host[:port]>"),
    }
}

fn main() {
    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let max_conns: usize = std::env::var("MAX_CONNS").ok().and_then(|v| v.parse().ok()).unwrap_or(16);
    let allow_private = std::env::var("ALLOW_PRIVATE").is_ok_and(|v| v == "1");
    let listener = match TcpListener::bind(&bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: cannot bind {bind}: {e}");
            std::process::exit(2);
        }
    };
    eprintln!("listening on http://{bind}  (GET /check?domain=example.com)");

    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        if active.fetch_add(1, Ordering::SeqCst) >= max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            json_error(&mut s, 503, "Service Unavailable", "too many concurrent requests");
            continue;
        }
        let active = Arc::clone(&active);
        thread::spawn(move || {
            handle(s, allow_private);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
