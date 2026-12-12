//! Post-Quantum Cryptography (PQC) security infrastructure in Rust.
//!
//! `aizen` provides the unified command-line interface for auditing TLS endpoints,
//! terminating hybrid-capable TLS traffic, and establishing mutually authenticated
//! L4 tunnels using `X25519MLKEM768` (`aws-lc-rs`).
//!
//! # CLI Quick Start
//!
//! ```bash
//! # Audit TLS endpoints; JSON, CycloneDX 1.6 CBOM, and SARIF 2.1.0 are supported
//! aizen scan example.com --format cbom
//! aizen scan example.com --format sarif
//!
//! # Run the SNI multi-routing HTTP/1.1 and HTTP/2 reverse proxy
//! aizen gate --listen 0.0.0.0:8443 --config gate.toml
//! # Optional upstream DNS refresh interval, metrics listener, and client CA
//! aizen gate --upstream-dns-ttl 30 --metrics-listen 127.0.0.1:9090 \
//!   --client-ca client-ca.pem
//!
//! # Forward TCP traffic over mutually authenticated hybrid TLS
//! aizen tunnel server --listen 0.0.0.0:9443 --target 127.0.0.1:8080 \
//!   --cert server.pem --key server.key --ca-cert ca.pem
//! # Optional Yamux multiplexing (enable on both tunnel client and server)
//! aizen tunnel client --mux --listen 127.0.0.1:7000 --remote tunnel.example.com:9443 \
//!   --cert client.pem --key client.key --ca-cert ca.pem
//! ```
//!
//! The gateway also supports HTTP/1.1 WebSocket upgrades as bidirectional streams.
//! For TOML virtual-host routes, configure `client_ca = "client-ca.pem"` on a
//! route to require and validate downstream client certificates. `--client-ca`
//! applies the same check to the single-upstream CLI configuration.
//!
//! # Library Crates
//!
//! If you are embedding Aizen's primitives into your own Rust service, see the
//! dedicated library documentation:
//!
//! - [`aizen-core`](https://docs.rs/aizen-core): Typestate hybrid TLS authorization
//!   (`AuthorizedHybridStream`), negotiation policies, and handshake evidence.
//! - [`aizen-scan`](https://docs.rs/aizen-scan): Bounded concurrent TLS scanner and
//!   streaming CycloneDX 1.6 CBOM writer.
//! - [`aizen-gate`](https://docs.rs/aizen-gate): SNI-routed TLS termination proxy with
//!   bidirectional HTTP/2 and atomic `SIGHUP` certificate reload.
//! - [`aizen-tunnel`](https://docs.rs/aizen-tunnel): Fixed-route TCP relay over
//!   mutually authenticated `X25519MLKEM768` TLS.
