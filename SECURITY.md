# Security Policy & Threat Model

## Reporting a Vulnerability

If you discover a security vulnerability in VectorBeam, please report it privately via **GitHub Security Advisories** on `zfgf11/vectorbeam` instead of opening a public issue. Include:
- Affected crate/module and version
- Reproduction steps or proof-of-concept
- Potential impact

---

## Threat Model

VectorBeam is designed for low-latency wireless display streaming over local networks (Wi-Fi, Ethernet, peer-to-peer).

### Protected Assets & Guarantees

| Threat | Mitigation in VectorBeam v1 |
|---|---|
| **Passive eavesdropping on LAN/Wi-Fi** | Media payloads (`VM` packets) are encrypted with **ChaCha20-Poly1305** AEAD (`SecurityMode::Encrypted` and `SecurityMode::QuantumSafe`). |
| **"Harvest now, decrypt later" (quantum adversaries)** | `SecurityMode::QuantumSafe` (default) combines **X25519** + **ML-KEM-768** (FIPS 203) hybrid key encapsulation via HKDF-SHA256. |
| **Active MITM during pairing** | Peers exchange **Ed25519** identity signatures and verify a **6-digit PIN** via HKDF-SHA256 confirmation tag (`PairChallenge` / `PairVerify`). |
| **mDNS PIN sniffing** | Receivers advertise `_vectorbeam._udp.local.` with `uri_base` (`host`, `port`, `pk`) and **never** broadcast the 6-digit PIN over mDNS. |
| **Packet tampering / spoofing** | The 24-byte `VM` media header is bound as **AEAD Additional Authenticated Data (AAD)**; tampered headers or ciphertexts fail Poly1305 verification before reassembly or FEC. |
| **Browser Link unauthorized viewers** | `WebShareServer` rejects `/ws` upgrades without the matching 6-digit PIN (`403 Forbidden`). |

### Explicit Non-Goals & Caveats

- **`SecurityMode::Unencrypted`:** Disables `ChaCha20-Poly1305` media encryption (though pairing/PIN verification still runs). Intended only for trusted wired/loopback links.
- **Browser Link (`http://`):** Uses plain HTTP + WebSocket on the local LAN so Firefox/Chrome/Safari can connect without self-signed certificate warnings. Anyone on the same untrusted Wi-Fi segment could observe unencrypted LAN HTTP/WS traffic; use the native VectorBeam client on untrusted networks.
- **Denial of Service:** On-path attackers can drop UDP packets; `FrameReassembler` bounds memory with `max_incomplete_frames = 8` and `MAX_COMPLETED_FRAMES = 64`.
