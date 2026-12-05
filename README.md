# PQC Checker

Check whether a server is ready for the post-quantum era: which TLS protocol versions it accepts, and whether it supports **post-quantum key exchange** (ML-KEM hybrid groups such as `X25519MLKEM768`) in TLS 1.3.

Traffic recorded today can be decrypted by a future quantum computer ("harvest now, decrypt later"). Servers that negotiate a post-quantum hybrid key exchange are protected against that.

The probes hand-craft a TLS ClientHello for each protocol version and inspect the server's reply. **No TLS library is used**, so legacy versions (SSLv3, TLS 1.0/1.1) are probed as reliably as TLS 1.2/1.3. Group support is detected without generating real ML-KEM keys: the probe offers a single group with an empty key share, and a server that supports the group must answer with a HelloRetryRequest selecting it.

## What's in this repository

| Directory | What it is |
|---|---|
| [`Stand-Alone/`](Stand-Alone) | `tls-probe`, a command-line tool. Checks one target or a list of domains and writes a CSV. No dependencies beyond the Rust standard library. |
| [`Website/API/`](Website/API) | A Rust HTTP API (`GET /check?domain=…`). Runs as a normal server or as an AWS Lambda function. |
| [`Website/FrontEnd/`](Website/FrontEnd) | A React + TypeScript (Vite) web UI for the API. |

## What it checks

- **Protocol versions:** SSLv3, TLS 1.0, 1.1, 1.2 and 1.3. Deprecated versions are flagged.
- **Negotiated cipher suite** for each supported version.
- **Post-quantum groups** (TLS 1.3 only): `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, and the legacy pre-standard `X25519Kyber768Draft00` / `SecP256r1Kyber768Draft00`.

Overall result: `supported` (a standard PQ group is accepted), `not supported`, or `unreachable`.

## Quick start

Requires a recent Rust toolchain (edition 2024). The frontend also needs Node.js 20.19+.

### Command-line tool

```sh
cd Stand-Alone
cargo build --release
./target/release/tls-probe example.com
./target/release/tls-probe -f domains.txt -o results.csv
```

See [`Stand-Alone/README.md`](Stand-Alone/README.md) for all options and exit codes.

### Website (local)

```sh
# terminal 1: the API on 127.0.0.1:8080
cd Website/API
cargo run --release

# terminal 2: the UI on http://localhost:5173 (proxies /check to the API)
cd Website/FrontEnd
npm install
npm run dev
```

## API

```
GET /check?domain=example.com[:port]   JSON report
GET /health                            "ok"
```

`domain` accepts a hostname, `host:port`, or a URL (port defaults to 443). Errors are returned as `{"error": "..."}` with status 400 (bad input), 403 (private target), 422 (unresolvable host), 405 or 503 (too many concurrent requests).

Example response (abridged):

```json
{
  "domain": "example.com",
  "port": 443,
  "address": "203.0.113.10",
  "result": "supported",
  "summary": "Post-quantum key exchange SUPPORTED.",
  "protocols": [
    { "name": "TLS 1.3", "status": "supported", "deprecated": false,
      "cipher": "TLS_AES_128_GCM_SHA256", "detail": null }
  ],
  "deprecated_protocols_enabled": false,
  "pq_groups": [
    { "name": "X25519MLKEM768", "id": "0x11ec",
      "note": "hybrid, standard (FIPS 203)", "status": "supported", "detail": null }
  ]
}
```

Server configuration (environment variables):

| Variable | Default | Meaning |
|---|---|---|
| `BIND` | `127.0.0.1:8080` | Listen address |
| `MAX_CONNS` | `16` | Concurrent requests allowed |
| `ALLOW_PRIVATE` | unset | Set to `1` to allow probing private/loopback addresses |

**SSRF protection:** by default the API refuses targets that resolve to loopback, private, link-local, CGNAT, multicast, reserved, NAT64 or 6to4 addresses. It resolves the name once and connects only to the vetted address, so DNS rebinding can't bypass the check. Leave `ALLOW_PRIVATE` unset on anything exposed to the internet.

## Deploying the website

### API on AWS Lambda

`Website/API/src/bin/bootstrap.rs` is a Lambda entry point that talks to the Lambda Runtime API directly (no runtime crate). It accepts Function URL, HTTP API and REST API events.

```sh
cd Website/API
./deploy-lambda.sh            # build, then create or update role, function and Function URL
./deploy-lambda.sh destroy    # remove everything it created
```

Needs the AWS CLI with credentials. Options are environment variables, e.g. `AWS_PROFILE`, `AWS_REGION`, `FUNCTION_NAME`, `ARCH` (`x86_64`/`arm64`), `AUTH_TYPE` (`NONE`/`AWS_IAM`) and `CORS_ORIGIN`. See the header of [`deploy-lambda.sh`](Website/API/deploy-lambda.sh) for the full list. To only build the zip, run `./package-lambda.sh` (output in `dist/`).

Things to know:

- The default `AUTH_TYPE=NONE` makes the URL **public**, so anyone can make your function probe third-party hosts. Consider `AWS_IAM`, CloudFront with WAF rate limiting, or reserved concurrency.
- Don't attach the function to a VPC without a NAT; it must reach arbitrary public hosts.
- Set `CORS_ORIGIN` to your site's origin rather than the default `*` if you can.

### Frontend

```sh
cd Website/FrontEnd
npm install
npm run build        # static site in dist/
```

Host `dist/` anywhere that serves static files (S3 + CloudFront, nginx, …). The browser must be able to reach the API, either:

- **same origin:** route `/check` on the site's host to the API, or
- **cross origin:** build with `VITE_API_BASE=https://your-api-url` and make sure the API sends CORS headers (the Lambda deploy script sets them on the Function URL).

## Responsible use

These tools open several connections to the target and send crafted handshakes. Only scan systems you own or are authorised to test. If you host the website publicly, you are running a scanning service: rate-limit it and be prepared to handle abuse reports.

## License

Copyright (C) 2026 Alex Thomson

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE) for the full text.
