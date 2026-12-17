//! Core protocol types and transport primitives for VectorBeam v1.
//!
//! VectorBeam is a clean-sheet, low-latency wireless display and screen-casting
//! protocol designed for zero-browser QR/PIN pairing, virtual second-monitor
//! negotiation, and encrypted UDP/QUIC media transport with Forward Error
//! Correction (FEC).

/// Protocol major version.
pub const PROTOCOL_VERSION: u16 = 1;

pub mod abr;
pub mod control;
pub mod crypto;
pub mod discovery;
pub mod error;
pub mod fec;
pub mod media;
pub mod pairing;
pub mod sync;

pub use abr::{BitrateConfig, BitrateController, StreamTargets};
pub use control::{
    AudioOutputTarget, ControlFrame, ControlMessage, InputEventKind, CONTROL_MAGIC,
};
pub use crypto::{PacketCipher, SecurityMode, SessionKeys};
pub use discovery::{
    AudioCodec, ChromaSubsampling, DeviceInfo, DeviceRole, DisplayCapabilities, VideoCodec,
    MDNS_SERVICE_TYPE,
};
pub use error::{Error, Result};
pub use fec::{FecScheme, ReedSolomonFec, XorFec};
pub use media::{
    flags, stream_id, FramePacketizer, FrameReassembler, MediaPacket, MediaPacketHeader,
    ReassembledFrame, DEFAULT_MAX_SHARD_PAYLOAD, MEDIA_MAGIC,
};
pub use pairing::{
    DeviceIdentity, PairedDevice, PairingUri, PinCode, ReceiverHello, ReceiverPairing,
    SenderFinish, SenderPairing, SenderStart,
};
pub use sync::ClockSync;
