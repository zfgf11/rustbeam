# rustbeam-media

Media framing and audio/video codec adapters for the [RustBeam](https://github.com/zfgf11/rustbeam) network & wireless display protocol.

## Features

- **Audio Codecs (`audio`):**
  - `CompressedAudioCodec`: pure-Rust 8:1 IMA ADPCM 48 kHz stereo compression with zero C dependencies.
  - `PcmAudioCodec`: raw 48 kHz stereo `f32` PCM passthrough.
  - Optional `opus` feature (`OpusAudioCodec`).
- **Video Framing:** `PassthroughCodec` and `EncodedFrame` wrappers for H.264 / HEVC Annex-B streams.

## License

Licensed under **MPL-2.0**.
