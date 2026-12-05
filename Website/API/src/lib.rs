//! Probing logic for pqc-check-api: reports which TLS protocol versions and
//! post-quantum key-exchange groups a server accepts. Shared by the HTTP server
//! binary (`pqc-check-api`) and the AWS Lambda binary (`bootstrap`).
//!
//! Probing hand-crafts a ClientHello per protocol version (no TLS library), so
//! legacy versions are probed reliably.

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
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

// ---------- target parsing ----------

pub fn parse_target(input: &str) -> Result<(String, u16), String> {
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
    s = s.split(['/', '?', '#']).next().unwrap_or("");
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
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty() {
        return Err("missing host".into());
    }
    if host.len() > 253 {
        return Err("host too long".into());
    }
    if host.contains('*') {
        return Err("wildcard names can't be probed".into());
    }
    if port == 0 {
        return Err("bad port '0'".into());
    }
    Ok((host, port))
}

/// True for addresses a public scanner must not touch (SSRF protection).
fn is_restricted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => restricted_v4(a),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return restricted_v4(v4);
            }
            let seg = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || (seg[0] == 0x64 && seg[1] == 0xff9b) // NAT64: embeds IPv4
                || (seg[0] == 0x2002) // 6to4: embeds IPv4
                || a == Ipv6Addr::LOCALHOST
        }
    }
}

fn restricted_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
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
        ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats: uncompressed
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
            put_u16(&mut ks, 36);
            put_u16(&mut ks, 0x001d); // x25519
            put_u16(&mut ks, 32);
            ks.extend(random_bytes(32)); // any 32 bytes are a valid x25519 public key
        }
        ext(&mut exts, 0x0033, &ks);
    }

    let mut body = Vec::new();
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
    if !exts.is_empty() {
        put_u16(&mut body, exts.len() as u16);
        body.extend(&exts);
    }

    let mut hs = vec![0x01, 0, 0, 0];
    let l = body.len();
    hs[1] = (l >> 16) as u8;
    hs[2] = (l >> 8) as u8;
    hs[3] = l as u8;
    hs.extend(body);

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

fn probe(addr: SocketAddr, host: &str, proto: Proto) -> Outcome {
    match exchange(addr, &client_hello(proto, host, None)) {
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
fn probe_group(addr: SocketAddr, host: &str, group: u16) -> Result<bool, String> {
    let data = exchange(addr, &client_hello(Proto::Tls13, host, Some(group)))?;
    Ok(matches!(parse_server_hello(&data),
        Ok(sh) if sh.version == 0x0304 && sh.group == Some(group)))
}

/// Connect, send `hello`, and return the first TLS record (header + start of payload).
fn exchange(addr: SocketAddr, hello: &[u8]) -> Result<Vec<u8>, String> {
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

// ---------- JSON ----------

pub fn jstr(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub enum CheckError {
    Resolve(String),
    Blocked,
}

/// Probe one target and return the JSON report.
pub fn check(host: &str, port: u16, allow_private: bool) -> Result<String, CheckError> {
    // Resolve once and connect only to the vetted address (no DNS rebinding).
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| CheckError::Resolve(format!("could not resolve host: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(CheckError::Resolve("no address for host".into()));
    }
    let addr = if allow_private {
        addrs[0]
    } else {
        *addrs.iter().find(|a| !is_restricted(a.ip())).ok_or(CheckError::Blocked)?
    };

    let handles: Vec<_> = ALL
        .iter()
        .map(|&p| {
            let h = host.to_string();
            thread::spawn(move || (p, probe(addr, &h, p)))
        })
        .collect();

    let (mut supported, mut errors) = (0, 0);
    let (mut deprecated_on, mut tls13_ok) = (false, false);
    let mut protos = Vec::new();
    for h in handles {
        let (p, out) = h.join().expect("probe thread panicked");
        let (status, cipher, detail) = match out {
            Outcome::Supported { cipher } => {
                supported += 1;
                tls13_ok |= p == Proto::Tls13;
                deprecated_on |= p.deprecated();
                ("supported", Some(cipher_name(cipher)), None)
            }
            Outcome::Rejected(why) => ("not_supported", None, Some(why)),
            Outcome::Error(e) => {
                errors += 1;
                ("error", None, Some(e))
            }
        };
        protos.push(format!(
            "{{\"name\":{},\"status\":\"{status}\",\"deprecated\":{},\"cipher\":{},\"detail\":{}}}",
            jstr(p.name()),
            p.deprecated(),
            cipher.map_or("null".into(), |c| jstr(&c)),
            detail.map_or("null".into(), |d| jstr(&d)),
        ));
    }

    let head = format!(
        "\"domain\":{},\"port\":{port},\"address\":{}",
        jstr(host),
        jstr(&addr.ip().to_string())
    );
    let protocols = format!("[{}]", protos.join(","));

    if errors == ALL.len() {
        return Ok(format!(
            "{{{head},\"result\":\"unreachable\",\"summary\":\"could not reach server\",\"protocols\":{protocols},\"deprecated_protocols_enabled\":false,\"pq_groups\":[]}}"
        ));
    }

    let mut groups = Vec::new();
    let (mut standard, mut legacy) = (false, false);
    let summary;
    let result;
    if !tls13_ok {
        result = "not supported";
        summary = "Server does not support TLS 1.3, so it cannot negotiate PQ groups; NOT quantum-resistant for key exchange.";
    } else {
        let handles: Vec<_> = PQ_GROUPS
            .iter()
            .map(|&(id, ..)| {
                let h = host.to_string();
                thread::spawn(move || probe_group(addr, &h, id))
            })
            .collect();
        for (h, (id, name, note)) in handles.into_iter().zip(PQ_GROUPS) {
            let (status, detail) = match h.join().expect("probe thread panicked") {
                Ok(true) => {
                    if id >= 0x6399 { legacy = true } else { standard = true }
                    ("supported", None)
                }
                Ok(false) => ("not_supported", None),
                Err(e) => ("error", Some(e)),
            };
            groups.push(format!(
                "{{\"name\":{},\"id\":\"0x{id:04x}\",\"note\":{},\"status\":\"{status}\",\"detail\":{}}}",
                jstr(name),
                jstr(note),
                detail.map_or("null".into(), |d| jstr(&d)),
            ));
        }
        (result, summary) = if standard {
            ("supported", "Post-quantum key exchange SUPPORTED.")
        } else if legacy {
            ("not supported", "Only legacy pre-standard Kyber drafts; modern clients won't use them.")
        } else {
            ("not supported", "NOT quantum-resistant for key exchange (harvest-now-decrypt-later risk).")
        };
    }
    let _ = supported;

    Ok(format!(
        "{{{head},\"result\":\"{result}\",\"summary\":{},\"protocols\":{protocols},\"deprecated_protocols_enabled\":{deprecated_on},\"pq_groups\":[{}]}}",
        jstr(summary),
        groups.join(",")
    ))
}

