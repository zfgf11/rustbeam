use thiserror::Error;

/// Error type for `vectorbeam-ctrl` wire decoding, encryption, replay, and permission checks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CtrlError {
    #[error("invalid control packet magic")]
    InvalidMagic,
    #[error("unsupported control protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("truncated control packet")]
    Truncated,
    #[error("oversized control payload ({len} bytes, max {max})")]
    Oversized { len: usize, max: usize },
    #[error("invalid input event tag: 0x{0:02x}")]
    InvalidEventTag(u8),
    #[error("invalid field value: {0}")]
    InvalidValue(&'static str),
    #[error("permission denied for {0} input")]
    PermissionDenied(&'static str),
    #[error("replayed or stale sequence number: {0}")]
    ReplayDetected(u32),
    #[error("control crypto error: {0}")]
    Crypto(String),
    #[error("input injector error: {0}")]
    Injector(String),
}

pub type Result<T> = std::result::Result<T, CtrlError>;
