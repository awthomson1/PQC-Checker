//! tls-probe: detect which TLS/SSL protocol versions and post-quantum
//! key-exchange groups a server accepts.
//!
//! Works by hand-crafting a ClientHello for each protocol version and
//! checking whether the server answers with a ServerHello for that version.
//! No TLS library is used, so legacy versions (SSLv3, TLS 1.0/1.1) are probed
//! just as reliably as TLS 1.2/1.3. Only the standard library is required.
//!
//! Usage: `tls-probe <url|host[:port]>` or `tls-probe -f <file|->` to check a
//! list of domains (one per line) and write a `domain,result` CSV (`-o <file>` is required with `-f`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

const ALL: [Proto; 5] = [Proto::Ssl3, Proto::Tls10, Proto::Tls11, Proto::Tls12, Proto::Tls13];

impl Proto {
    fn wire(self) -> u16 {
        match self {
            Proto::Ssl3 => 0x0300,
            Proto::Tls10 => 0x0301,
            Proto::Tls11 => 0x0302,
            Proto::Tls12 => 0x0303,
            Proto::Tls13 => 0x0304,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Proto::Ssl3 => "SSLv3",
            Proto::Tls10 => "TLS 1.0",
            Proto::Tls11 => "TLS 1.1",
            Proto::Tls12 => "TLS 1.2",
            Proto::Tls13 => "TLS 1.3",
        }
    }
    fn deprecated(self) -> bool {
        matches!(self, Proto::Ssl3 | Proto::Tls10 | Proto::Tls11)
    }
}

fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSLv3".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{v:04x}"),
    }
}

enum Outcome {
    Supported { cipher: u16 },
    /// Server answered, but with a different version or an alert.
    Rejected(String),
    Error(String),
}

// ---------- URL parsing ----------

fn parse_target(input: &str) -> Result<(String, u16), String> {
    let mut s = input.trim();
    let mut port = 443;
    if let Some((scheme, rest)) = s.split_once("://") {
        match scheme.to_ascii_lowercase().as_str() {
            "https" | "tls" | "ssl" => {}
            "http" => port = 80,
            other => return Err(format!("unsupported scheme '{other}'")),
        }
        s = rest;
    }
    // strip path / query / fragment
    s = s.split(['/', '?', '#']).next().unwrap_or("");
    // strip userinfo
    if let Some((_, h)) = s.rsplit_once('@') {
        s = h;
    }
    let host;
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or("unterminated IPv6 literal")?;
        host = h.to_string();
        if let Some(p) = after.strip_prefix(':') {
            port = p.parse().map_err(|_| format!("bad port '{p}'"))?;
        }
    } else if let Some((h, p)) = s.rsplit_once(':') {
        host = h.to_string();
        port = p.parse().map_err(|_| format!("bad port '{p}'"))?;
    } else {
        host = s.to_string();
    }
    // FQDNs from DNS tools carry a trailing dot
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty() {
        return Err("missing host".into());
    }
    if host.contains('*') {
        return Err("wildcard names can't be probed".into());
    }
    Ok((host, port))
}

// ---------- ClientHello construction ----------

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    put_u16(out, ty);
    put_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn random_bytes(n: usize) -> Vec<u8> {
    let rs = RandomState::new();
    let mut out = Vec::with_capacity(n);
    let mut counter = 0u64;
    while out.len() < n {
        let mut h = rs.build_hasher();
        h.write_u64(counter);
        counter += 1;
        out.extend_from_slice(&h.finish().to_le_bytes());
    }
    out.truncate(n);
    out
}

/// Build a ClientHello. With `group_probe = Some(g)` (TLS 1.3 only) the hello
/// offers just group `g` and an empty key_share list. A server that supports `g`
/// must answer with a HelloRetryRequest selecting it, so no real (e.g. ML-KEM)
/// key material is needed; otherwise it aborts with an alert.
fn client_hello(proto: Proto, host: &str, group_probe: Option<u16>) -> Vec<u8> {
    // Broad cipher list so we don't miss servers with restricted configs.
    let mut suites: Vec<u16> = Vec::new();
    if proto == Proto::Tls13 {
        suites.extend([0x1301, 0x1302, 0x1303]);
    }
    suites.extend([
        0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca9, 0xcca8, // ECDHE AEAD
        0xc023, 0xc024, 0xc027, 0xc028, // ECDHE SHA256/384
        0xc009, 0xc00a, 0xc013, 0xc014, // ECDHE SHA1
        0x009e, 0x009f, 0x0067, 0x006b, 0x0033, 0x0039, // DHE
        0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035, // RSA
        0x000a, 0xc012, 0x0016, // 3DES
    ]);

    let mut exts = Vec::new();

    if host.parse::<IpAddr>().is_err() {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        put_u16(&mut sni, (name.len() + 3) as u16);
        sni.push(0);
        put_u16(&mut sni, name.len() as u16);
        sni.extend_from_slice(name);
        ext(&mut exts, 0x0000, &sni);
    }

    if proto != Proto::Ssl3 {
        // supported_groups
        let default_groups = [0x001d, 0x0017, 0x0018, 0x0019];
        let probe_group = group_probe.map(|g| [g]);
        let groups: &[u16] = match &probe_group {
            Some(g) => g,
            None => &default_groups,
        };
        let mut g = Vec::new();
        put_u16(&mut g, (groups.len() * 2) as u16);
        groups.iter().for_each(|x| put_u16(&mut g, *x));
        ext(&mut exts, 0x000a, &g);
        // ec_point_formats: uncompressed
        ext(&mut exts, 0x000b, &[1, 0]);
    }

    if matches!(proto, Proto::Tls12 | Proto::Tls13) {
        let algs: [u16; 12] = [
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
            0x0202,
        ];
        let mut s = Vec::new();
        put_u16(&mut s, (algs.len() * 2) as u16);
        algs.iter().for_each(|x| put_u16(&mut s, *x));
        ext(&mut exts, 0x000d, &s);
    }

    if proto == Proto::Tls13 {
        ext(&mut exts, 0x002b, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
        let mut ks = Vec::new();
        if group_probe.is_some() {
            put_u16(&mut ks, 0); // empty client_shares -> forces HelloRetryRequest
        } else {
            put_u16(&mut ks, 36); // client_shares length
            put_u16(&mut ks, 0x001d); // x25519
            put_u16(&mut ks, 32);
            ks.extend(random_bytes(32)); // any 32 bytes are a valid x25519 public key
        }
        ext(&mut exts, 0x0033, &ks);
    }

    // Handshake body
    let mut body = Vec::new();
    // legacy_version: capped at TLS 1.2 (TLS 1.3 uses supported_versions)
    put_u16(&mut body, proto.wire().min(0x0303));
    body.extend(random_bytes(32));
    if proto == Proto::Tls13 {
        body.push(32); // legacy session id (middlebox compat)
        body.extend(random_bytes(32));
    } else {
        body.push(0);
    }
    put_u16(&mut body, (suites.len() * 2) as u16);
    suites.iter().for_each(|s| put_u16(&mut body, *s));
    body.extend([1, 0]); // compression: null only
    if !exts.is_empty() && proto != Proto::Ssl3 {
        put_u16(&mut body, exts.len() as u16);
        body.extend(&exts);
    } else if proto == Proto::Ssl3 && host.parse::<IpAddr>().is_err() {
        // SSLv3 has no extensions formally, but SNI is harmless and widely tolerated.
        put_u16(&mut body, exts.len() as u16);
        body.extend(&exts);
    }

    let mut hs = vec![0x01, 0, 0, 0];
    let l = body.len();
    hs[1] = (l >> 16) as u8;
    hs[2] = (l >> 8) as u8;
    hs[3] = l as u8;
    hs.extend(body);

    // Record layer. Use TLS 1.0 record version for TLS 1.x, as real clients do.
    let rec_ver: u16 = if proto == Proto::Ssl3 { 0x0300 } else { 0x0301 };
    let mut rec = vec![0x16];
    put_u16(&mut rec, rec_ver);
    put_u16(&mut rec, hs.len() as u16);
    rec.extend(hs);
    rec
}

// ---------- ServerHello parsing ----------

fn alert_name(d: u8) -> &'static str {
    match d {
        40 => "handshake_failure",
        47 => "illegal_parameter",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        112 => "unrecognized_name",
        _ => "other",
    }
}

struct ServerHello {
    version: u16,
    cipher: u16,
    /// key_share group: the selected group in a HelloRetryRequest, or the server's share.
    group: Option<u16>,
}

fn parse_server_hello(data: &[u8]) -> Result<ServerHello, String> {
    if data.len() < 5 {
        return Err("connection closed without response".into());
    }
    match data[0] {
        0x15 => {
            let d = data.get(6).copied().unwrap_or(0);
            return Err(format!("alert {d} ({})", alert_name(d)));
        }
        0x16 => {}
        t => return Err(format!("unexpected record type {t}")),
    }
    let hs = &data[5..];
    if hs.len() < 4 || hs[0] != 0x02 {
        return Err("first handshake message is not ServerHello".into());
    }
    let b = &hs[4..];
    let parse = || -> Option<ServerHello> {
        let mut version = u16::from_be_bytes([*b.first()?, *b.get(1)?]);
        let sid_len = *b.get(34)? as usize;
        let p = 35 + sid_len;
        let cipher = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
        let mut p = p + 3; // cipher(2) + compression(1)
        let mut group = None;
        if b.len() >= p + 2 {
            let ext_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
            p += 2;
            let end = (p + ext_len).min(b.len());
            while p + 4 <= end {
                let ty = u16::from_be_bytes([b[p], b[p + 1]]);
                let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
                if ty == 0x002b && l == 2 && p + 6 <= b.len() {
                    version = u16::from_be_bytes([b[p + 4], b[p + 5]]);
                }
                if ty == 0x0033 && l >= 2 && p + 6 <= b.len() {
                    group = Some(u16::from_be_bytes([b[p + 4], b[p + 5]]));
                }
                p += 4 + l;
            }
        }
        Some(ServerHello { version, cipher, group })
    };
    parse().ok_or_else(|| "malformed ServerHello".into())
}

fn probe(host: &str, port: u16, proto: Proto) -> Outcome {
    match exchange(host, port, &client_hello(proto, host, None)) {
        Err(e) => Outcome::Error(e),
        Ok(data) => match parse_server_hello(&data) {
            Ok(sh) if sh.version == proto.wire() => Outcome::Supported { cipher: sh.cipher },
            Ok(sh) => {
                Outcome::Rejected(format!("server negotiated {} instead", version_name(sh.version)))
            }
            Err(e) => Outcome::Rejected(e),
        },
    }
}

/// Returns Ok(true) if the server selects `group` for TLS 1.3 key exchange.
fn probe_group(host: &str, port: u16, group: u16) -> Result<bool, String> {
    let data = exchange(host, port, &client_hello(Proto::Tls13, host, Some(group)))?;
    Ok(matches!(parse_server_hello(&data),
        Ok(sh) if sh.version == 0x0304 && sh.group == Some(group)))
}

/// Connect, send `hello`, and return the first TLS record (header + start of payload).
fn exchange(host: &str, port: u16, hello: &[u8]) -> Result<Vec<u8>, String> {
    let addr = match (host, port).to_socket_addrs().map(|mut a| a.next()) {
        Ok(Some(a)) => a,
        Ok(None) => return Err("no address".into()),
        Err(e) => return Err(format!("resolve: {e}")),
    };
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_read_timeout(Some(TIMEOUT));
    let _ = s.set_write_timeout(Some(TIMEOUT));
    s.write_all(hello).map_err(|e| format!("write: {e}"))?;
    let mut buf = vec![0u8; 5];
    let mut got = 0;
    while got < 5 {
        match s.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if got == 0 => return Err(format!("read: {e}")),
            Err(_) => break,
        }
    }
    buf.truncate(got);
    if got == 5 {
        let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let mut payload = vec![0u8; len.min(16384)];
        let mut n = 0;
        // ServerHello is at the start; 300 bytes is plenty even if the record is larger.
        while n < payload.len().min(300) {
            match s.read(&mut payload[n..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => n += k,
            }
        }
        buf.extend_from_slice(&payload[..n]);
    }
    Ok(buf)
}

const PQ_GROUPS: [(u16, &str, &str); 8] = [
    (0x11ec, "X25519MLKEM768", "hybrid, standard (FIPS 203)"),
    (0x11eb, "SecP256r1MLKEM768", "hybrid, standard"),
    (0x11ed, "SecP384r1MLKEM1024", "hybrid, standard"),
    (0x0201, "MLKEM768", "pure ML-KEM"),
    (0x0202, "MLKEM1024", "pure ML-KEM"),
    (0x0200, "MLKEM512", "pure ML-KEM"),
    (0x6399, "X25519Kyber768Draft00", "legacy pre-standard draft"),
    (0x639a, "SecP256r1Kyber768Draft00", "legacy pre-standard draft"),
];

fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0xc013 => "ECDHE-RSA-AES128-SHA",
        0xc014 => "ECDHE-RSA-AES256-SHA",
        0xc009 => "ECDHE-ECDSA-AES128-SHA",
        0xc00a => "ECDHE-ECDSA-AES256-SHA",
        0x009c => "AES128-GCM-SHA256",
        0x009d => "AES256-GCM-SHA384",
        0x002f => "AES128-SHA",
        0x0035 => "AES256-SHA",
        0x000a => "DES-CBC3-SHA",
        _ => return format!("0x{c:04x}"),
    }
    .to_string()
}

/// Write a line to the report sink, ignoring I/O errors.
macro_rules! outln {
    ($w:expr) => {{ let _ = writeln!($w); }};
    ($w:expr, $($a:tt)*) => {{ let _ = writeln!($w, $($a)*); }};
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Supported,
    LegacyOnly,
    NotQuantum,
    Unreachable,
}

impl Verdict {
    /// Result column for the CSV output.
    fn result(self) -> &'static str {
        match self {
            Verdict::Supported => "supported",
            Verdict::LegacyOnly | Verdict::NotQuantum => "not supported",
            Verdict::Unreachable => "unreachable",
        }
    }
}

const USAGE: &str = "usage: tls-probe <url | host[:port]>\n       tls-probe -f <input file | -> -o <output.csv>\n\n  -f, --file    list of domains/URLs, one per line ('#' comments; '-' = stdin)\n  -o, --output  CSV file to write (required with -f)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut input, mut output, mut target) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "-f" | "--file" => &mut input,
            "-o" | "--output" => &mut output,
            _ if a.starts_with('-') && a != "-" => {
                eprintln!("error: unknown option '{a}'\n{USAGE}");
                return ExitCode::from(2);
            }
            _ => {
                if target.replace(a.clone()).is_some() {
                    eprintln!("error: only one target allowed\n{USAGE}");
                    return ExitCode::from(2);
                }
                continue;
            }
        };
        match it.next() {
            Some(v) => *slot = Some(v.clone()),
            None => {
                eprintln!("error: {a} needs a value\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    match (input, output, target) {
        (Some(i), Some(o), None) => run_list(&i, &o),
        (Some(_), None, _) => {
            eprintln!("error: an output file is required when using an input file (-o <output.csv>)\n{USAGE}");
            ExitCode::from(2)
        }
        (None, Some(_), _) => {
            eprintln!("error: -o/--output can only be used with -f/--file\n{USAGE}");
            ExitCode::from(2)
        }
        (Some(_), Some(_), Some(_)) => {
            eprintln!("error: give either a target or -f, not both\n{USAGE}");
            ExitCode::from(2)
        }
        (None, None, Some(arg)) => {
            let (host, port) = match parse_target(&arg) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            if check(&host, port, &mut std::io::stdout()) == Verdict::Unreachable {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        (None, None, None) => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_list(path: &str, out_path: &str) -> ExitCode {
    let text = if path == "-" {
        let mut t = String::new();
        std::io::stdin().read_to_string(&mut t).map(|_| t)
    } else {
        std::fs::read_to_string(path)
    };
    let text = match text {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read {path}: {e}");
            return ExitCode::from(2);
        }
    };

    let mut out = match std::fs::File::create(out_path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(e) => {
            eprintln!("error: cannot create {out_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let mut seen = std::collections::HashSet::new();
    let mut failed = false;
    outln!(out, "domain,result");
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (name, result) = match parse_target(line) {
            Ok((host, port)) => {
                if !seen.insert((host.to_ascii_lowercase(), port)) {
                    continue; // duplicate
                }
                eprintln!("checking {host}:{port} ...");
                let v = check(&host, port, &mut std::io::sink());
                let name = if port == 443 { host } else { format!("{host}:{port}") };
                (name, v.result())
            }
            Err(e) => {
                eprintln!("skipping '{line}': {e}");
                (line.to_string(), "unreachable")
            }
        };
        failed |= result == "unreachable";
        outln!(out, "{},{result}", csv_field(&name));
        let _ = out.flush();
    }
    eprintln!("wrote {out_path}");
    if failed { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Probe one target, printing a report, and return the overall verdict.
fn check(host: &str, port: u16, w: &mut dyn Write) -> Verdict {
    let host = host.to_string();
    outln!(w, "Probing {host}:{port}\n");

    let handles: Vec<_> = ALL
        .iter()
        .map(|&p| {
            let h = host.clone();
            thread::spawn(move || (p, probe(&h, port, p)))
        })
        .collect();

    let mut supported = 0;
    let mut errors = 0;
    let mut deprecated_on = false;
    let mut tls13_ok = false;
    for h in handles {
        let (p, out) = h.join().expect("probe thread panicked");
        match out {
            Outcome::Supported { cipher } => {
                supported += 1;
                tls13_ok |= p == Proto::Tls13;
                deprecated_on |= p.deprecated();
                let warn = if p.deprecated() { "  (deprecated)" } else { "" };
                outln!(w, "  {:<8} supported    [{}]{warn}", p.name(), cipher_name(cipher));
            }
            Outcome::Rejected(why) => outln!(w, "  {:<8} not supported ({why})", p.name()),
            Outcome::Error(e) => {
                errors += 1;
                outln!(w, "  {:<8} error: {e}", p.name());
            }
        }
    }
    outln!(w);
    if errors == ALL.len() {
        outln!(w, "could not reach server");
        return Verdict::Unreachable;
    }
    if supported == 0 {
        outln!(w, "No TLS protocol versions detected.");
    } else if deprecated_on {
        outln!(w, "Warning: server accepts deprecated protocol versions.\n");
    }

    outln!(w, "Post-quantum key exchange (TLS 1.3 groups):");
    if !tls13_ok {
        outln!(w, "  skipped: server does not support TLS 1.3, so it cannot negotiate PQ groups\n");
        outln!(w, "Result: NOT quantum-resistant for key exchange.");
        return Verdict::NotQuantum;
    }
    let handles: Vec<_> = PQ_GROUPS
        .iter()
        .map(|&(id, ..)| {
            let h = host.clone();
            thread::spawn(move || probe_group(&h, port, id))
        })
        .collect();
    let (mut standard, mut legacy) = (false, false);
    for (h, (id, name, note)) in handles.into_iter().zip(PQ_GROUPS) {
        match h.join().expect("probe thread panicked") {
            Ok(true) => {
                if id >= 0x6399 { legacy = true } else { standard = true }
                outln!(w, "  {name:<26} supported      ({note}, 0x{id:04x})");
            }
            Ok(false) => outln!(w, "  {name:<26} not supported"),
            Err(e) => outln!(w, "  {name:<26} error: {e}"),
        }
    }
    outln!(w);
    if standard {
        outln!(w, "Result: post-quantum key exchange SUPPORTED.");
        Verdict::Supported
    } else if legacy {
        outln!(w, "Result: only legacy pre-standard Kyber drafts; modern clients won't use them.");
        Verdict::LegacyOnly
    } else {
        outln!(w, "Result: NOT quantum-resistant for key exchange (harvest-now-decrypt-later risk).");
        Verdict::NotQuantum
    }
}
