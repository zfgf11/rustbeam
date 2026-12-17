//! Error types shared by VectorBeam protocol modules.

/// Errors that can occur while processing VectorBeam data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The input does not begin with the expected protocol magic bytes.
    #[error("invalid magic bytes")]
    InvalidMagic,
    /// The input uses a protocol version that is not supported.
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u16),
    /// The input packet is malformed or otherwise invalid.
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
    /// Serialization or deserialization failed.
    #[error("serialization failed: {0}")]
    Serialization(String),
    /// A cryptographic operation failed.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    /// Pairing could not be completed.
    #[error("pairing failed: {0}")]
    PairingFailed(String),
    /// A device URI is invalid.
    #[error("invalid URI: {0}")]
    InvalidUri(String),
    /// Forward error correction could not recover the requested data.
    #[error("FEC recovery failed: {0}")]
    FecRecoveryFailed(String),
    /// A destination buffer is smaller than the required size.
    #[error("buffer too small: needed {needed} bytes, got {actual}")]
    BufferTooSmall {
        /// The number of bytes required.
        needed: usize,
        /// The number of bytes available.
        actual: usize,
    },
}

/// A result whose error type is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

impl From<postcard::Error> for Error {
    fn from(err: postcard::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}
