# tls-probe

A small command-line tool that checks which TLS/SSL protocol versions a server accepts and whether it supports **post-quantum key exchange** (ML-KEM hybrid groups) in TLS 1.3.

It hand-crafts a ClientHello for each protocol version and inspects the server's reply. No TLS library is used, so legacy versions (SSLv3, TLS 1.0/1.1) are probed as reliably as TLS 1.2/1.3. It has **no dependencies** beyond the Rust standard library.

## What it checks

- **Protocol versions:** SSLv3, TLS 1.0, 1.1, 1.2 and 1.3. Deprecated versions are flagged.
- **Negotiated cipher suite** for each supported version.
- **Post-quantum groups** (TLS 1.3 only):

  | Group | Notes |
  |---|---|
  | `X25519MLKEM768` | hybrid, standard (FIPS 203) |
  | `SecP256r1MLKEM768` | hybrid, standard |
  | `SecP384r1MLKEM1024` | hybrid, standard |
  | `MLKEM512` / `MLKEM768` / `MLKEM1024` | pure ML-KEM |
  | `X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00` | legacy pre-standard drafts |

Group support is detected without generating real ML-KEM keys. The probe offers a single group with an empty key share, and a server that supports the group must reply with a HelloRetryRequest selecting it.

## Build

Requires a recent Rust toolchain (edition 2024).

```sh
cargo build --release
# binary: target/release/tls-probe
```

## Usage

Check a single target (a URL or `host[:port]`; the port defaults to 443):

```sh
tls-probe example.com
tls-probe https://example.com:8443/path
```

Check a list of domains (one per line, `#` comments allowed, `-` reads stdin) and write a CSV:

```sh
tls-probe -f domains.txt -o results.csv
```

The CSV has the columns `domain,result`, where `result` is one of:

| Result | Meaning |
|---|---|
| `supported` | A standard post-quantum key exchange group is accepted |
| `not supported` | No standard PQ group (including legacy-draft-only servers and servers without TLS 1.3) |
| `unreachable` | The server could not be reached or the target was invalid |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | List mode: at least one domain was unreachable |
| `2` | Usage error, I/O error, or (single mode) target unreachable |

## Responsible use

This tool opens several connections to the target and sends crafted handshakes. Only scan systems you own or are authorised to test.

## License

Copyright (C) 2026 Alex Thomson

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE) for the full text.
