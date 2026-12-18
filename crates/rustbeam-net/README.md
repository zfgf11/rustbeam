# rustbeam-net

Async Tokio TCP/UDP transport, mDNS discovery, CLI test tools, and Browser Link server for the [RustBeam](https://github.com/zfgf11/rustbeam) network & wireless display protocol.

## Features

- **Async Transport:** Framed `VB` TCP control channel (64 KiB cap) and `VM` UDP media transport with FEC & post-quantum encryption.
- **mDNS Discovery (`mdns`):** Advertise and browse `_rustbeam._udp.local.` receivers without leaking pairing PINs.
- **Browser Link (`web_share`):** Lightweight HTTP + WebSocket server (`WebShareServer`) streaming H.264 + 48 kHz Web Audio to Firefox, Chrome, and Safari (WebCodecs + automatic MSE fMP4 fallback) with Slowloris and PIN brute-force protection.
- **CLI Tools:** `vb-receiver` and `vb-sender` for terminal testing.

## License

Licensed under **MPL-2.0**.
