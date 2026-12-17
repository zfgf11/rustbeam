# VectorBeam

A clean-sheet, ultra-low-latency wireless display and screen-casting protocol written in Rust.

## Goals

- **Zero-browser pairing:** QR code and short PIN pairing directly in native apps.
- **Second-monitor first:** Extend your desktop to a TV, projector, or another computer at native resolution and refresh rate.
- **Low latency & crisp text:** Hardware-accelerated capture/encode/decode with a modern transport stack.
- **Open core:** Protocol specification and core Rust crate licensed under `MPL-2.0`.

## Workspace Layout

- `crates/vectorbeam` — Core protocol crate (`vectorbeam` on crates.io).
