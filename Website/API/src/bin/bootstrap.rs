//! AWS Lambda entry point (custom runtime, `provided.al2023`).
//!
//! Handles API Gateway REST (v1), HTTP API / Lambda Function URL (v2) events:
//!   GET /check?domain=example.com[:port]  -> JSON report
//!   GET /health                           -> ok
//!
//! Talks to the Lambda Runtime API directly over HTTP (std only, no runtime crate).
//!
//! Config (environment):
//!   ALLOW_PRIVATE  set to 1 to allow probing private/loopback addresses (default: blocked)

use pqc_check_api::{CheckError, check, jstr, parse_target};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::panic::{AssertUnwindSafe, catch_unwind};

// ---------- Lambda Runtime API client ----------

struct Http {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Http {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn decode_chunked(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = b.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&b[..pos]).ok().and_then(|s| {
            usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok()
        });
        let Some(size) = size.filter(|&n| n > 0 && pos + 2 + n <= b.len()) else { break };
        out.extend_from_slice(&b[pos + 2..pos + 2 + size]);
        b = b.get(pos + 2 + size + 2..).unwrap_or(&[]);
    }
    out
}

fn runtime_request(api: &str, method: &str, path: &str, body: &[u8]) -> Result<Http, String> {
    let mut s = TcpStream::connect(api).map_err(|e| format!("connect {api}: {e}"))?;
    // /next long-polls, so no read timeout.
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {api}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| format!("read: {e}"))?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed runtime API response")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("malformed status line")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut body = raw[split + 4..].to_vec();
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked"));
    if chunked {
        body = decode_chunked(&body);
    }
    Ok(Http { status, headers, body })
}

// ---------- request handling ----------

fn reply(code: u16, ctype: &str, body: String) -> Value {
    json!({
        "statusCode": code,
        "headers": { "Content-Type": ctype, "Cache-Control": "no-store" },
        "body": body,
    })
}

fn error(code: u16, msg: &str) -> Value {
    reply(code, "application/json", format!("{{\"error\":{}}}", jstr(msg)))
}

fn handle(event: &Value, allow_private: bool) -> Value {
    // v2 (Function URL / HTTP API) vs v1 (REST API)
    let method = event
        .pointer("/requestContext/http/method")
        .or_else(|| event.get("httpMethod"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let path = event
        .get("rawPath")
        .or_else(|| event.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if method != "GET" {
        return error(405, "only GET is supported");
    }
    // Strip an API Gateway stage prefix such as /prod if present.
    let route = path.rsplit_once('/').map_or(path, |(_, last)| last);
    match route {
        "health" => reply(200, "text/plain", "ok".into()),
        "check" => {
            let domain = event
                .pointer("/queryStringParameters/domain")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|d| !d.is_empty());
            let Some(domain) = domain else {
                return error(400, "missing or invalid 'domain' query parameter");
            };
            let (host, port) = match parse_target(domain) {
                Ok(t) => t,
                Err(e) => return error(400, &e),
            };
            match check(&host, port, allow_private) {
                Ok(json) => reply(200, "application/json", json),
                Err(CheckError::Blocked) => {
                    error(403, "target resolves to a private or reserved address")
                }
                Err(CheckError::Resolve(e)) => error(422, &e),
            }
        }
        _ => error(404, "use GET /check?domain=<host[:port]>"),
    }
}

fn main() {
    let api = std::env::var("AWS_LAMBDA_RUNTIME_API").unwrap_or_else(|_| {
        eprintln!("AWS_LAMBDA_RUNTIME_API is not set; this binary only runs inside AWS Lambda");
        std::process::exit(1);
    });
    let allow_private = std::env::var("ALLOW_PRIVATE").is_ok_and(|v| v == "1");

    loop {
        let next = match runtime_request(&api, "GET", "/2018-06-01/runtime/invocation/next", b"") {
            Ok(r) if r.status == 200 => r,
            Ok(r) => {
                eprintln!("next: unexpected status {}", r.status);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("next: {e}");
                std::process::exit(1);
            }
        };
        let Some(id) = next.header("Lambda-Runtime-Aws-Request-Id").map(str::to_string) else {
            eprintln!("next: missing request id");
            std::process::exit(1);
        };

        let outcome = serde_json::from_slice::<Value>(&next.body)
            .map_err(|e| format!("bad event JSON: {e}"))
            .and_then(|ev| {
                catch_unwind(AssertUnwindSafe(|| handle(&ev, allow_private)))
                    .map_err(|_| "handler panicked".to_string())
            });

        let sent = match outcome {
            Ok(resp) => runtime_request(
                &api,
                "POST",
                &format!("/2018-06-01/runtime/invocation/{id}/response"),
                resp.to_string().as_bytes(),
            ),
            Err(msg) => runtime_request(
                &api,
                "POST",
                &format!("/2018-06-01/runtime/invocation/{id}/error"),
                json!({ "errorMessage": msg, "errorType": "HandlerError" }).to_string().as_bytes(),
            ),
        };
        if let Err(e) = sent {
            eprintln!("post result: {e}");
            std::process::exit(1);
        }
    }
}
