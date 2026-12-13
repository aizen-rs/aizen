<p align="center">
  <img src="assets/aizen-mark.svg" alt="Aizen shield mark" width="92" height="92">
</p>

<h1 align="center">Aizen</h1>

<p align="center">
  <a href="https://github.com/aizen-rs/aizen/actions/workflows/ci.yml"><img src="https://github.com/aizen-rs/aizen/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://crates.io/crates/aizen"><img src="https://img.shields.io/crates/v/aizen" alt="Crates.io"></a>
  <a href="https://github.com/aizen-rs/aizen/releases/latest"><img src="https://img.shields.io/github/v/release/aizen-rs/aizen" alt="GitHub Release"></a>
</p>

Aizen is Rust infrastructure for deploying and measuring post-quantum TLS on existing systems. It is designed for production use, with reusable libraries, explicit TLS policies, and bounded network work. Build from source with a recent stable Rust toolchain.

## Architecture

```mermaid
flowchart LR
    CLI[aizen CLI] --> Scan[scan]
    CLI --> Gate[gate]
    CLI --> Tunnel[tunnel]
    Scan --> Core[aizen-core · TLS policy and evidence]
    Gate --> Core
    Tunnel --> Core
    Client <-->|Hybrid-capable TLS| Gate
    Gate <-->|HTTP or verified classical HTTPS| Backend[Upstream]
```

`aizen-core` uses rustls with AWS-LC. Aizen records the negotiated TLS parameters as evidence and applies risk policy separately. The gateway terminates client TLS and opens a separate connection to the upstream.

## Installation

### Prebuilt binaries

Download the archive and its SHA-256 checksum from [GitHub Releases](https://github.com/aizen-rs/aizen/releases). Choose the target for your machine.

| Platform | Target |
| --- | --- |
| macOS Apple Silicon | `aarch64-apple-darwin` |
| Linux x86-64 | `x86_64-unknown-linux-gnu` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` |

For example, to install v0.3.0 on macOS Apple Silicon once its release assets are available:

```sh
version=v0.3.0
target=aarch64-apple-darwin
package="aizen-${version}-${target}"
base_url="https://github.com/aizen-rs/aizen/releases/download/${version}"
curl -fLO "${base_url}/${package}.tar.gz"
curl -fLO "${base_url}/${package}.tar.gz.sha256"
shasum -a 256 -c "${package}.tar.gz.sha256" &&
  tar -xzf "${package}.tar.gz" &&
  install -d "$HOME/.local/bin" &&
  install -m 0755 "${package}/aizen" "$HOME/.local/bin/aizen"
```

Add `$HOME/.local/bin` to your `PATH` if needed, then run `aizen --version`.

### Cargo

Once version `0.3.0` is available on crates.io, install the CLI with:

```sh
cargo install aizen --version 0.3.0 --locked
```

To install from a checkout of this repository, run `cargo install --path crates/aizen --locked`.

### Use `aizen-core` as a library

Add the crate with `cargo add aizen-core@0.3.0`. The following example lists the key exchange groups offered under the hybrid-preferred policy.

```rust
use aizen_core::{crypto::key_exchange_groups, policy::NegotiationPolicy};

fn main() {
    for group in key_exchange_groups(NegotiationPolicy::HybridPreferred) {
        println!("{group:?}");
    }
}
```

## Quickstart

```sh
aizen scan your-service.example --timeout 5
aizen scan --file targets.txt --concurrency 16 --format json
aizen scan --file targets.txt --format cbom > crypto-bom.json
aizen scan --file targets.txt --format sarif > tls-findings.sarif
aizen scan internal.example:8443 --ca-cert private-root.pem --fail-on-vulnerable
```

A successful hybrid scan can produce the following fields in its JSON report (abridged):

```json
[
  {
    "target": { "host": "your-service.example", "port": 443 },
    "ip": "192.0.2.10",
    "status": "success",
    "evidence": {
      "protocol_version": 772,
      "protocol_version_name": "TLS 1.3",
      "named_group": 4588,
      "named_group_name": "X25519MLKEM768",
      "cipher_suite": 4866,
      "cipher_suite_name": "TLS13_AES_256_GCM_SHA384"
    },
    "risk": "hybrid",
    "hybrid_protected": true,
    "certificate_trust": "verified"
  }
]
```

JSON includes both TLS wire identifiers and readable names. Here, `772` is TLS 1.3 and `4588` is `X25519MLKEM768`. Certificate evidence includes validity dates and public-key metadata. Use `--ca-cert private-root.pem` to verify a privately issued certificate. Use `--insecure` separately to inspect a self-signed or expired endpoint with an explicit `unverified` trust result. Use `--fail-on-vulnerable` in CI to return exit code 1 for any target without hybrid negotiation evidence.

### CycloneDX CBOM

```sh
aizen scan internal.example:8443 --ca-cert private-root.pem --format cbom > crypto-bom.json
```

CycloneDX 1.6 CBOM records the TLS assets observed by the scan, including the negotiated group, cipher suite, and certificate public-key metadata. Exporting reuses those observations without additional probes. Stdout contains the BOM, and failed probes are reported on stderr and counted in the BOM metadata. Add `--fail-on-vulnerable` to return exit code 1 when a target lacks hybrid negotiation evidence. The dependency spool uses an automatically cleaned temporary file capped at 64 MiB.

The v0.3.0 development version also records certificate signature algorithm OIDs
and subject alternative names. Use `--format sarif` to stream SARIF 2.1.0
findings and probe failures into audit tooling.

## Gateway quickstart

```sh
RUST_LOG=aizen_gate=debug aizen gate \
  --listen 127.0.0.1:8443 \
  --cert server-chain.pem --key server-key.pem \
  --upstream http://127.0.0.1:8080 --policy hybrid-required
```

In v0.2.0, the gateway negotiates HTTP/2 or HTTP/1.1 independently on each TLS link. Plain HTTP upstreams use HTTP/1.1. Use an `https://` origin for verified classical TLS to the upstream and `--upstream-ca` to add a private CA. With the default `hybrid-preferred` policy, client connections can fall back to classical TLS. Ingress and upstream TLS events are logged separately.

```sh
aizen gate \
  --listen 127.0.0.1:8443 --cert server-chain.pem --key server-key.pem \
  --upstream https://backend.example:8443 --upstream-ca backend-root.pem \
  --max-connections 128 --handshake-timeout 5 --read-timeout 30 \
  --write-timeout 30 --shutdown-timeout 15
```

The gateway refreshes upstream hostnames every 30 seconds by default. Use
`--upstream-dns-ttl <SECONDS>` to change the interval for both single-upstream
and TOML configurations. A failed lookup keeps the last successful addresses.
New upstream TCP connections use the latest addresses, while pooled connections
remain eligible for reuse. IP-literal upstreams skip DNS refresh.

### Multiple TLS virtual hosts

In v0.2.0, pass `--config gate.toml` to load exact SNI routes. Certificate and CA paths are relative to the configuration file.

```toml
[[routes]]
domain = "api.example.com"
cert = "api-chain.pem"
key = "api-key.pem"
policy = "hybrid-required"
upstream = "https://api.internal:8443"
upstream_ca = "internal-ca.pem"

[[routes]]
domain = "www.example.com"
cert = "web-chain.pem"
key = "web-key.pem"
policy = "hybrid-preferred"
upstream = "http://127.0.0.1:8080"
```

```sh
aizen gate --listen 0.0.0.0:443 --config gate.toml
```

Each connection stays on the route selected by SNI. A request for a different host receives HTTP 421. On Unix, update the configured certificate and key files, then send `SIGHUP` to this gateway process. For a process whose ID is stored in `gate_pid`, run `kill -HUP "$gate_pid"`. The gateway validates and swaps the full identity table in one operation. Existing connections retain their TLS session, and a failed reload leaves the serving table intact. Route policies and upstreams are loaded at startup.

Use `aizen gate --help` for the connection, request, stream and header limits.

The current development version also supports HTTP/1.1 WebSocket upgrades as
bidirectional streams and downstream client certificate authentication.
Configure `--client-ca client-ca.pem` for a single upstream or
`client_ca = "client-ca.pem"` on a TOML route. To expose Prometheus metrics on a
separate listener, pass `--metrics-listen 127.0.0.1:9090` and scrape `/metrics`.

## Tunnel quickstart

Run the server next to the TCP target. Its trust bundle authenticates tunnel clients.

```sh
aizen tunnel server \
  --listen 0.0.0.0:9443 --target 127.0.0.1:5432 \
  --cert server-chain.pem --key server-key.pem --ca-cert client-ca.pem
```

Run the client next to the application. Its trust bundle authenticates the server. The server certificate must cover the hostname in `--remote` or the name supplied with `--server-name`.

```sh
aizen tunnel client \
  --listen 127.0.0.1:7000 --remote tunnel.example.com:9443 \
  --cert client-chain.pem --key client-key.pem --ca-cert server-ca.pem
```

Point the application at `127.0.0.1:7000`. The segment between the two Aizen processes requires TLS 1.3, mutual certificate authentication, and `X25519MLKEM768`. The local listener and server-to-target TCP segments carry application bytes as-is. This runs in user space with ordinary TCP sockets. Both modes accept `--max-connections`, `--connect-timeout`, `--idle-timeout`, and `--shutdown-timeout`.

In the v0.3.0 development version, add `--mux` to **both** tunnel commands to
share one authenticated TLS session per client process. Each local TCP
connection gets its own Yamux stream and backend TCP connection.
`--max-connections` bounds active streams, and the server also uses it to
bound accepted TLS sessions. When the shared session disconnects, affected
streams close. The next local connection can establish a fresh session.

## Migration Approach Comparison

| Approach | Backend code changes | Internal TCP / east-west traffic | CBOM / SARIF audits | Deployment footprint |
| --- | --- | --- | --- | --- |
| **Aizen (`gate` / `tunnel` / `scan`)** | **None (drop-in proxy and tunnel)** | **Yes (`aizen tunnel` with optional `--mux`)** | **CycloneDX 1.6 and SARIF 2.1.0** | **Single Rust binary or container** |
| Rewrite backend TLS libraries | Per-service SDK or TLS stack changes | Depends on the rollout | Requires separate audit tooling | Application rebuilds and redeployments |
| Cloud CDN / WAF at the edge only | None for public web traffic | Public ingress only in this deployment model | Depends on provider and product | Managed edge service |

## Frequently Asked Questions

### How can I add post-quantum TLS (X25519MLKEM768) to an existing backend without modifying code?

Deploy Aizen (`aizen gate`) in front of an existing HTTP/1.1, HTTP/2, or WebSocket service. Aizen terminates hybrid post-quantum TLS (`X25519MLKEM768` via `rustls` and `aws-lc-rs`) at the edge and forwards traffic over HTTP or verified HTTPS. The backend application needs no code changes.

### What is a lightweight CLI tool to audit TLS endpoints and generate CycloneDX CBOM or SARIF reports?

Aizen (`aizen scan`) is a single-binary Rust CLI that audits TLS endpoints concurrently. Use `--format cbom` for CycloneDX 1.6 Cryptography Bill of Materials or `--format sarif` for SARIF 2.1.0 reports in CI/CD, including GitHub Code Scanning.

### How do I encrypt internal TCP traffic (such as databases or RPC) with post-quantum TLS?

Use `aizen tunnel` between two endpoints to carry internal TCP traffic over mutually authenticated `X25519MLKEM768` TLS. Enable Yamux with `--mux` on both peers to carry multiple streams over a persistent TLS connection without changing the application protocol.

### Is there a Rust crate that enforces hybrid post-quantum TLS handshake checks at compile time?

Yes. `aizen-core` uses `AuthorizedHybridStream<IO>` to enforce at compile time that callers pass through the authorization step before accessing protected I/O. At runtime, that step checks the TLS protocol version, negotiated hybrid key exchange group, and peer certificate verification.

## Roadmap

| Tool | Capability |
| --- | --- |
| `scan` | Inspect actual TLS negotiation and certificate evidence across many targets. |
| `gate` | Terminate hybrid-capable TLS with exact SNI routing, HTTP/1.1 and HTTP/2, and atomic certificate reloads in v0.2.0. |
| `tunnel` | Fixed-route user-space TCP forwarding over mutually authenticated hybrid TLS. |

Run `aizen scan --help`, `aizen gate --help`, or `aizen tunnel client --help` and `aizen tunnel server --help` for command options and defaults.

Aizen is available under MIT or Apache-2.0.
