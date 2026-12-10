//! Post-Quantum Cryptography (PQC) security infrastructure in Rust.
//!
//! `aizen` provides the unified command-line interface for auditing TLS endpoints,
//! terminating hybrid-capable TLS traffic, and establishing mutually authenticated
//! L4 tunnels using `X25519MLKEM768` (`aws-lc-rs`).
//!
//! # CLI Quick Start
//!
//! ```bash
//! # Audit TLS endpoints and export a CycloneDX 1.6 CBOM
//! aizen scan example.com --format cbom
//!
//! # Run the SNI multi-routing HTTP/1.1 & HTTP/2 reverse proxy
//! aizen gate --listen 0.0.0.0:8443 --config gate.toml
//!
//! # Forward TCP traffic over mutually authenticated hybrid TLS
//! aizen tunnel server --listen 0.0.0.0:9443 --target 127.0.0.1:8080 \
//!   --cert server.pem --key server.key --ca-cert ca.pem
//! ```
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
