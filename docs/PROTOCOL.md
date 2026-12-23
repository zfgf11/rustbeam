# RustBeam v1 Protocol Specification

## 1. Overview and design goals

RustBeam v1 is a peer-to-peer network & wireless display protocol intended to make a
phone, tablet, or computer act as a second display without requiring a browser.
Its design goals are:

- **Zero-browser pairing:** discover a receiver or scan its QR code, then confirm
  a short PIN.
- **Virtual display negotiation:** negotiate display dimensions, frame rate,
  codec, chroma format, HDR, and audio, including a request for a virtual
  second-monitor display.
- **Low-latency media:** carry audio/video media as independently parseable
  datagrams, encrypt data shards, tolerate reordering, and recover one lost data
  shard per frame with XOR forward error correction (FEC).

The Rust crate defines discovery metadata, pairing and key derivation, control
frames, and media packetization/reassembly. The wire encodings described below
are those implemented by the crate; this document does not prescribe a network
connection setup beyond those formats.

## 2. Discovery

Receivers advertise the mDNS service type:

```text
_rustbeam._udp.local.
```

The service's TXT records are UTF-8 key/value strings. `DeviceInfo` emits and
parses these keys:

| Key | Value |
| --- | --- |
| `id` | Stable device identifier |
| `name` | Human-readable device name |
| `role` | `sender` or `receiver` |
| `protocol_version` | Decimal protocol version (`1` for this specification) |
| `port` | Decimal UDP port |
| `pubkey_fingerprint` | Device public-key fingerprint |
| `max_width` | Decimal maximum display width in pixels |
| `max_height` | Decimal maximum display height in pixels |
| `max_fps` | Decimal maximum frame rate |
| `hdr` | Rust boolean spelling: `true` or `false` |
| `chroma_444` | Rust boolean spelling: `true` or `false` |
| `codecs` | Comma-separated video codec names: `h264`, `hevc`, `av1` |

All fields are required by the parser, including `codecs` (which can be an
empty string). Duplicate keys, missing fields, and invalid values are rejected.
The codec list represents video codecs only. Audio codecs are not included in
these TXT records.

## 3. QR/PIN pairing

### 3.1 Pairing URI

The QR payload is a UTF-8 URI with this exact scheme and parameter set:

```text
vb://pair?v=1&h=<host>&p=<port>&id=<receiver-id>&pin=<six-digits>&pk=<receiver-key>
```

The six required query keys are `v`, `h`, `p`, `id`, `pin`, and `pk`; unknown,
missing, or duplicate keys are rejected. Version `v` must be `1`; `p` must be a
nonzero decimal `u16`; `pin` is exactly six ASCII digits, including leading
zeroes; `h` and `id` must be nonempty. The host and receiver ID are percent
encoded as UTF-8 bytes when emitted. The receiver Ed25519 public key `pk` is 32
bytes encoded using URL-safe Base64 without padding. The URI parser expects the
`vb://pair?` prefix and rejects a fragment.

### 3.2 Identity and ephemeral exchange

Each peer has a persistent Ed25519 signing identity. Pairing uses fresh
X25519 ephemeral keys and a random 16-byte salt to derive a shared secret. The
messages in the crate's pairing API are:

1. Sender creates `SenderStart` containing its X25519 ephemeral public key.
2. Receiver creates `ReceiverHello`, containing both ephemeral public keys, the
   salt, and an Ed25519 signature from the receiver identity. The receiver
   signs the concatenation, in order, of sender ephemeral public key,
   receiver ephemeral public key, and salt.
3. Sender verifies that signature against the receiver identity key from the
   QR URI. It then signs the concatenation of receiver ephemeral public key,
   sender ephemeral public key, and salt. `SenderFinish` includes that
   signature, the sender identity public key, sender ID/name metadata, and the
   PIN confirmation tag.
4. Receiver verifies the sender signature, derives the same X25519 shared
   secret, and verifies the PIN confirmation tag. Successful completion yields
   `PairedDevice` metadata for the sender and receiver-side session keys.

The confirmation tag is HKDF-SHA256 with the 16-byte salt and X25519 shared
secret: expand with `PIN bytes || "sender-confirm"` as the info string to 32
bytes. The receiver compares the tag in constant time. A wrong PIN or invalid
identity signature fails pairing.

### 3.3 Security modes and directional session keys

`SecurityMode` defines how the paired session protects media and whether the
handshake includes post-quantum key encapsulation:

- `Unencrypted`: no media-packet encryption and no ML-KEM exchange.
- `Encrypted`: ChaCha20-Poly1305 media-packet encryption using the X25519-derived
  session keys.
- `QuantumSafe`: ChaCha20-Poly1305 media-packet encryption with an X25519 +
  ML-KEM-768 hybrid key exchange.

For `Encrypted` and `Unencrypted`, the handshake derives an X25519 shared secret
and uses it as the session secret. For `QuantumSafe`, the receiver generates an
ML-KEM-768 encapsulation/decapsulation key pair and includes the encapsulation
key in `ReceiverHello` as `pq_encap_key`. The sender encapsulates against that
key and includes the resulting ciphertext in `SenderFinish` as `pq_ciphertext`.
The receiver decapsulates it to obtain the same 32-byte ML-KEM shared secret.
The hybrid input keying material is:

```text
ikm = x25519_shared || pq_shared
```

where `||` denotes byte concatenation. HKDF-SHA256 with the 16-byte pairing
salt derives the final 32-byte directional keys. For an X25519-only session,
it expands `vectorbeam-v1-init-tx` and `vectorbeam-v1-resp-tx`; for a hybrid
session, it expands `vectorbeam-v1-pq-init-tx` and
`vectorbeam-v1-pq-resp-tx`.

> **Wire-compatibility note:** The literal `vectorbeam-v1-*` HKDF `info` labels,
> the `vb://pair` URI scheme, and the `VB` / `VM` / `VBOP` / `VBAD` magic bytes
> are intentionally preserved from the original protocol draft so all v1 clients
> remain wire-compatible.

`SessionKeys` contains separate 32-byte transmit and receive keys. The
sender/initiator uses the initiator expansion as `tx_key` and the responder
expansion as `rx_key`; the receiver/responder uses the reverse assignment.
Therefore sender TX equals receiver RX, and sender RX equals receiver TX.

## 4. Control channel

### 4.1 Frame envelope

A control frame consists of an 8-byte header followed by one `postcard`
serialized `ControlMessage` payload:

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 2 | ASCII magic `VB` |
| 2 | 1 | Protocol version, `1` |
| 3 | 1 | Message kind |
| 4 | 4 | Payload byte length, unsigned big-endian `u32` |
| 8 | variable | `postcard` payload |

The encoded frame length must equal 8 plus the declared payload length. Decode
rejects a bad magic, unsupported version, length mismatch, malformed payload,
or a kind byte inconsistent with the decoded message.

### 4.2 Message kinds

The kind byte is assigned as follows:

| Kind | `ControlMessage` variant |
| ---: | --- |
| 0 | `Hello` |
| 1 | `PairRequest` |
| 2 | `PairChallenge` |
| 3 | `PairVerify` |
| 4 | `PairAck` |
| 5 | `DisplayConfigRequest` |
| 6 | `DisplayConfigAck` |
| 7 | `StreamStart` |
| 8 | `StreamStop` |
| 9 | `KeyframeRequest` |
| 10 | `Ping` |
| 11 | `Pong` |
| 12 | `NetworkFeedback` |
| 13 | `InputEvent` |
| 14 | `Error` |
| 15 | `AudioControl` |

`DisplayConfigRequest` carries width, height, FPS, DPI scale, `VideoCodec`,
`ChromaSubsampling`, HDR, `virtual_display`, audio-enabled, `AudioCodec`, and
`security_mode` fields. Video codecs are `H264`, `Hevc`, and `Av1`; chroma
formats are `Yuv420` and `Yuv444`; audio codecs are `Opus` and `Pcm`.
`security_mode` is `Unencrypted`, `Encrypted`, or `QuantumSafe` and must agree
with the negotiated mode of the pairing session. `DisplayConfigAck` carries
acceptance, negotiated width/height/FPS, and an optional reason. Other message
field layouts are the public Rust enum variants in `control.rs`; all payloads
use `postcard` serialization, not JSON.

For backwards-compatible audio codec negotiation without changing the `postcard`
schema:

- Senders set `DisplayConfigRequest.audio_codec` to `AudioCodec::Opus` when
  Opus-capable, otherwise `AudioCodec::Pcm`.
- Opus-capable receivers include the semicolon-separated token `audio=opus` in
  `DisplayConfigAck.reason` when `accepted` is `true` and `AudioCodec::Opus`
  was requested.
- When `reason` is `None` or lacks `audio=opus`, senders fall back to `VBAD`
  (ADPCM) or raw PCM instead of sending `VBOP`.

Current RustBeam Cast apps default to TCP control port `4242` (or the port from
`vb://pair`) and UDP media port `4243`.

## 5. Media transport

### 5.1 Packet header and wire encoding

A media datagram is a 24-byte header followed by exactly `payload_len` bytes.
All multi-byte header fields are unsigned big-endian values.

| Offset | Size | Field |
| --- | ---: | --- |
| 0 | 2 | Magic `VM` |
| 2 | 1 | Flags |
| 3 | 1 | Stream ID |
| 4 | 4 | Frame ID |
| 8 | 8 | Timestamp in microseconds |
| 16 | 2 | Shard index |
| 18 | 2 | Number of data shards |
| 20 | 2 | Number of parity shards |
| 22 | 2 | Payload length in bytes |

Defined flag bits are:

| Bit | Constant | Meaning |
| ---: | --- | --- |
| `0x01` | `KEYFRAME` | Packet belongs to a keyframe |
| `0x02` | `END_OF_FRAME` | Last data shard, or parity packet marking frame end |
| `0x04` | `FEC_PARITY` | This packet carries an FEC parity shard |
| `0x08` | `ENCRYPTED` | Data-shard payload is ChaCha20-Poly1305 ciphertext |

Stream ID `0` is video and stream ID `1` is audio. The media parser checks the
magic, exact payload length, nonzero data-shard count, and data/parity index
ranges. Data shard indexes range from zero to `data_shards - 1`; parity indexes
start at `data_shards`.

### 5.2 Data sharding, encryption, and nonce

`FramePacketizer` splits frame data into data shards. Its configured maximum
shard payload is a wire-payload limit: when encryption is enabled, 16 bytes are
reserved for the ChaCha20-Poly1305 authentication tag, so plaintext chunks are
up to that limit minus 16 bytes. An empty frame is represented by one empty data
shard. The final data shard has `END_OF_FRAME` set.

When a `PacketCipher` is supplied, each data shard is encrypted independently
with ChaCha20-Poly1305. The 96-bit nonce is laid out as:

```text
byte 0: domain (0x01 for media data)
byte 1: stream ID
bytes 2..6: frame ID, big-endian u32
bytes 6..8: shard index, big-endian u16
bytes 8..12: zero
```

The complete 24-byte serialized media header is the AEAD additional
authenticated data (AAD). The ciphertext includes the 16-byte authentication
tag, and `payload_len` includes that tag. A nonce tuple must not be reused with
the same key; callers must ensure frame/shard identifiers do not repeat under a
key for a given stream/domain.

### 5.3 XOR FEC and recovery

With FEC enabled, the packetizer emits one parity packet per frame (`parity_shards`
is 1). It computes bytewise XOR parity over the **data shard wire payloads**;
when data shards are encrypted, the parity therefore covers ciphertext and
authentication tags. Shorter shards are implicitly zero-padded to the longest
shard for the XOR operation.

The parity payload is not itself encrypted. Its format is:

```text
u16 data_shard_count (big-endian)
u16 length_of_data_shard_0 (big-endian)
...
u16 length_of_data_shard_N-1 (big-endian)
XOR parity bytes
```

The parity packet uses `shard_index == data_shards`, sets `FEC_PARITY` and
`END_OF_FRAME`, and carries the keyframe/encrypted flag bits as metadata. The
`ENCRYPTED` flag on a parity packet indicates the associated data shards are
encrypted; it does not mean the parity payload is encrypted. The per-shard
length table lets the receiver trim a recovered encrypted shard without
ambiguity.

`FrameReassembler` accepts packets out of order and can recover exactly one
missing data shard when the parity packet is available. It reconstructs the
missing wire payload using XOR and the advertised length, then authenticates and
decrypts the data shards with the same nonce and 24-byte-header AAD. More than
one missing data shard cannot be recovered by this XOR scheme. Reassembled
frames expose stream ID, frame ID, timestamp, keyframe status, and concatenated
plaintext frame data. The reassembler retains at most eight incomplete frames;
evicting an incomplete frame sets a consumable `needs_keyframe` indication.

### 5.4 Audio payload framing (`stream_id = 1`)

After reassembly and decryption, each audio frame payload uses a 4-byte ASCII
magic prefix (or untagged raw PCM as fallback):

| Prefix | Codec | Format |
| --- | --- | --- |
| `VBOP` | Opus | Single Opus packet for 48 kHz stereo float audio (`480` frames / 10 ms or `960` frames / 20 ms). Arbitrary capture chunks are re-framed to 960 frames. Sent only after negotiating `audio=opus`. |
| `VBAD` | IMA-ADPCM (`CompressedAudioCodec`) | Compressed 48 kHz stereo payload used when `audio=opus` is not negotiated. |
| *(none)* | Raw PCM | Interleaved 48 kHz stereo `f32` little-endian samples. |

Receivers built without Opus support drop `VBOP` frames instead of crashing.
