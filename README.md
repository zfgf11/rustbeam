<p align="center">
  <img src="assets/logo.png" alt="RustBeam Logo" width="128" />
</p>

# RustBeam

[![Crates.io](https://img.shields.io/crates/v/rustbeam.svg)](https://crates.io/crates/rustbeam)
[![CI](https://github.com/zfgf11/rustbeam/actions/workflows/ci.yml/badge.svg)](https://github.com/zfgf11/rustbeam/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)

A clean-sheet, ultra-low-latency **network display** and remote-control protocol written in Rust.

## Goals

- **Zero-browser pairing:** QR code (`vb://pair?...`) and 6-digit PIN pairing directly in native apps, plus mDNS LAN discovery (v1 wire service `_vectorbeam._udp.local.`).
- **Second-monitor & split-screen:** Extend your desktop to a TV, projector, or another computer at native resolution, refresh rate, and DPI scale with virtual display negotiation, audio routing, and **multi-client split-screen sessions** (iProjection-style `Single`, `SideBySide`, `Grid2x2`, `FocusPlusStrip`, and `Custom` layouts).
- **Post-quantum-ready security:** Ephemeral X25519 key exchange (`x25519-dalek 3` / `curve25519-dalek 5.1+`), optional hybrid **X25519 + ML-KEM-768** (`SecurityMode::QuantumSafe`), Ed25519 device identities (`ed25519-dalek 3`), and ChaCha20-Poly1305 per-shard AEAD encryption.
- **Resilient low-latency transport:** Independently parseable `VM` media datagrams, adaptive XOR / Reed-Solomon FEC, adaptive bitrate & idle-FPS scaling (`BitrateController`), NTP-style `ClockSync`, and a rate-limited `WebShareServer` Browser Link fallback.
- **Remote control contract:** Separate `rustbeam-ctrl` crate so open-source and proprietary remote desktop clients remain wire-compatible.
- **Open core:** Protocol specification and core Rust crates licensed under `MPL-2.0`.

## Workspace Layout

| Crate | Description |
| :--- | :--- |
| [`crates/rustbeam`](crates/rustbeam) | Core protocol (`rustbeam` on crates.io): discovery, pairing, crypto, `VB` control frames, `VM` media packetization/reassembly, XOR & Reed-Solomon FEC, ABR, clock sync, and `session` multi-client split-screen (`VS` frames). |
| [`crates/rustbeam-media`](crates/rustbeam-media) | Media capture, encoding/decoding, and audio pipeline adapters. |
| [`crates/rustbeam-net`](crates/rustbeam-net) | Async TCP/UDP transport, mDNS integration, `WebShareServer` (Browser Link), and CLI test tools (`vb-sender`, `vb-receiver`). |
| [`crates/rustbeam-ctrl`](crates/rustbeam-ctrl) | Low-latency remote-control message definitions and wire framing (`InputEvent`, permissions, replay-safe encrypted transport contract). |

## Protocol Specification

See [PROTOCOL.md](PROTOCOL.md) for the complete v1 wire format, pairing handshake, control frame envelope, media packet header, FEC, ABR, and Browser Link specification.

## Quick Start

Run the workspace checks and test suite (including fuzzing, FSM chaos, security, loopback, and Wi-Fi soak tests):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the CLI receiver and sender in separate terminals:

```sh
cargo run -p rustbeam-net --bin vb-receiver
cargo run -p rustbeam-net --bin vb-sender
```

## Using the Crates

```toml
[dependencies]
rustbeam = "0.1.3"
rustbeam-media = "0.1.3"
rustbeam-net = "0.1.3"
rustbeam-ctrl = "0.1.3"
```

## Related

- [rustbeam-cast](https://github.com/zfgf11/rustbeam-cast) — Open-source Wayland-first Linux desktop client (`MIT`).
- [homebrew-rustbeam](https://github.com/zfgf11/homebrew-rustbeam) — Homebrew tap for **RustBeam Cast** and **BeamDesk** macOS casks.
