<p align="center">
  <img src="assets/logo.png" alt="RustBeam Logo" width="128" />
</p>

# RustBeam

[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)

A clean-sheet, ultra-low-latency wireless display and screen-casting protocol written in Rust.

## Goals

- **Zero-browser pairing:** QR code (`vb://pair?...`) and 6-digit PIN pairing directly in native apps, plus mDNS LAN discovery (`_rustbeam._udp.local.`).
- **Second-monitor first:** Extend your desktop to a TV, projector, or another computer at native resolution, refresh rate, and DPI scale with virtual display negotiation and audio routing.
- **Post-quantum-ready security:** Ephemeral X25519 key exchange, optional hybrid **X25519 + ML-KEM-768** (`SecurityMode::QuantumSafe`), Ed25519 device identities, and ChaCha20-Poly1305 per-shard AEAD encryption.
- **Resilient low-latency transport:** Independently parseable `VM` media datagrams, adaptive XOR / Reed-Solomon FEC, adaptive bitrate & idle-FPS scaling (`BitrateController`), NTP-style `ClockSync`, and a `WebShareServer` Browser Link fallback.
- **Open core:** Protocol specification and core Rust crates licensed under `MPL-2.0`.

## Workspace Layout

- [`crates/rustbeam`](crates/rustbeam) — Core protocol crate (`rustbeam` on crates.io): discovery, pairing, crypto, `VB` control frames, `VM` media packetization/reassembly, XOR & Reed-Solomon FEC, ABR, and clock sync.
- [`crates/rustbeam-media`](crates/rustbeam-media) — Media capture, encoding/decoding, and audio pipeline adapters.
- [`crates/rustbeam-net`](crates/rustbeam-net) — Async TCP/UDP transport, mDNS integration, `WebShareServer` (Browser Link), and CLI test tools (`vb-sender`, `vb-receiver`).

## Protocol Specification

See [PROTOCOL.md](PROTOCOL.md) for the complete v1 wire format, pairing handshake, control frame envelope, media packet header, FEC, ABR, and Browser Link specification.

## Quick Start

Run the workspace test suite:

```sh
cargo test --workspace
```

Run the CLI receiver and sender in separate terminals:

```sh
cargo run -p rustbeam-net --bin vb-receiver
cargo run -p rustbeam-net --bin vb-sender
```

## Related

- [rustbeam-client](https://github.com/zfgf11/rustbeam-client) — Open-source Wayland-first desktop client (`MIT`).
