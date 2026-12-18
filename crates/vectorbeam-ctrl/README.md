# vectorbeam-ctrl

Low-latency remote control input protocol (mouse, keyboard, touch, gamepad, clipboard) for [VectorBeam](https://github.com/zfgf11/vectorbeam).

`vectorbeam-ctrl` keeps remote input completely decoupled from the core `vectorbeam` display protocol so display-only receivers carry zero remote-control bloat, while remote-desktop hosts and clients can share a compact, encrypted, replay-protected input channel.

## Wire Format

Every packet uses a 16-byte big-endian header followed by the binary-encoded `InputEvent` payload (or ChaCha20-Poly1305 AEAD ciphertext when encrypted):

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Magic "VC" (2B)             |  Version (1B) |   Flags (1B)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Sequence Number (4B)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                        Timestamp us (8B)                      +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Payload / AEAD Ciphertext + Tag                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Magic:** `0x56 0x43` (`"VC"`)
- **Version:** `1`
- **Flags:** bit `0x01` = `FLAG_ENCRYPTED`
- **Encryption:** `vectorbeam::crypto::PacketCipher` (ChaCha20-Poly1305) with domain `0x02` (`CTRL_CRYPTO_DOMAIN`), stream `0`, `frame_id = seq`, `shard_index = 0`, and the 16-byte header bound as AAD.
- **Replay protection:** 64-packet sliding-window filter (`ReplayWindow`).
- **Permissions:** Explicit default-deny `ControlPermissions` (`ControlGate`) requiring the receiver to opt into mouse, keyboard, touch, gamepad, or clipboard events.

## Quick Example

```rust
use vectorbeam::crypto::PacketCipher;
use vectorbeam_ctrl::{
    ControlGate, ControlPermissions, CtrlPacket, InputEvent, InputInjector, RecordingInjector,
};

let cipher = PacketCipher::new(&[0x42; 32]);
let packet = CtrlPacket::new(
    1,
    123_456,
    InputEvent::MouseMoveRel { dx: 12, dy: -4 },
);

let wire = packet.encode(Some(&cipher)).unwrap();

let mut gate = ControlGate::new(ControlPermissions::desktop());
let accepted = gate.accept_packet(&wire, Some(&cipher)).unwrap();

let mut injector = RecordingInjector::default();
injector.inject(&accepted.event).unwrap();
assert_eq!(injector.events(), &[accepted.event]);
```
