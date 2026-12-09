# Aizen

Aizen is Rust infrastructure for deploying and measuring post-quantum TLS on existing systems. It is designed for production use, with reusable libraries, explicit TLS policies, and bounded network work. Build from source with a recent stable Rust toolchain.

## Architecture

```mermaid
flowchart LR
    CLI[aizen CLI] --> Scan[scan]
    CLI --> Gate[gate]
    CLI --> Tunnel[tunnel · planned]
    Scan --> Core[aizen-core · TLS policy and evidence]
    Gate --> Core
    Tunnel --> Core
    Client <-->|Hybrid-capable TLS| Gate
    Gate <-->|HTTP or verified classical HTTPS| Backend[Upstream]
```

`aizen-core` uses rustls with AWS-LC. Aizen records the negotiated TLS parameters as evidence and applies risk policy separately. The gateway terminates client TLS and opens a separate connection to the upstream.

## Quickstart

```sh
cargo build --release --locked -p aizen
./target/release/aizen scan your-service.example --timeout 5
./target/release/aizen scan --file targets.txt --concurrency 16 --format json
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
      "named_group": 4588,
      "cipher_suite": 4866
    },
    "risk": "hybrid",
    "hybrid_protected": true,
    "certificate_trust": "verified"
  }
]
```

TLS values in JSON are wire identifiers. Here, `772` is TLS 1.3 and `4588` is `X25519MLKEM768`. Certificate evidence includes validity dates and public-key metadata. Use `--insecure` to inspect a self-signed or expired endpoint with an explicit `unverified` trust result. Use `--fail-on-vulnerable` in CI to return exit code 1 for any target without hybrid negotiation evidence.

## Gateway quickstart

```sh
RUST_LOG=aizen_gate=debug ./target/release/aizen gate \
  --listen 127.0.0.1:8443 \
  --cert server-chain.pem --key server-key.pem \
  --upstream http://127.0.0.1:8080 --policy hybrid-required
```

The gateway serves HTTP/1.1 over TLS and streams to one upstream origin. Use an `https://` origin for verified classical TLS to the upstream and `--upstream-ca` to add a private CA. With the default `hybrid-preferred` policy, client connections can fall back to classical TLS. Ingress and upstream TLS events are logged separately.

## Roadmap

| Tool | Capability |
| --- | --- |
| `scan` | Inspect actual TLS negotiation and certificate evidence across many targets. |
| `gate` | Terminate hybrid-capable TLS for HTTP/1.1 services. HTTP/2 and multiple routes are planned. |
| `tunnel` | Planned point-to-point transport with mandatory hybrid TLS and mutual authentication. |

See [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the library and TLS contracts. Aizen is available under MIT or Apache-2.0.
