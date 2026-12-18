use vectorbeam::crypto::PacketCipher;

use crate::error::{CtrlError, Result};
use crate::events::InputEvent;

/// Wire magic bytes (`"VC"`).
pub const CTRL_MAGIC: [u8; 2] = *b"VC";

/// Current `vectorbeam-ctrl` wire protocol version.
pub const CTRL_VERSION: u8 = 1;

/// Distinct AEAD nonce domain byte separating control packets from media packets.
pub const CTRL_CRYPTO_DOMAIN: u8 = 0x02;

/// Fixed 16-byte control packet header length.
pub const CTRL_HEADER_LEN: usize = 16;

/// Maximum accepted wire packet length (header + max clipboard + AEAD overhead).
pub const MAX_CTRL_PACKET_LEN: usize = 70 * 1024;

/// Header flag indicating the payload is encrypted with ChaCha20-Poly1305.
pub const FLAG_ENCRYPTED: u8 = 0x01;

/// Envelope carrying a sequenced, timestamped [`InputEvent`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CtrlPacket {
    pub seq: u32,
    pub timestamp_us: u64,
    pub event: InputEvent,
}

impl CtrlPacket {
    pub fn new(seq: u32, timestamp_us: u64, event: InputEvent) -> Self {
        Self {
            seq,
            timestamp_us,
            event,
        }
    }

    /// Encode this control packet, encrypting the payload when `cipher` is `Some`.
    pub fn encode(&self, cipher: Option<&PacketCipher>) -> Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(32);
        self.event.encode(&mut payload)?;

        let flags = if cipher.is_some() { FLAG_ENCRYPTED } else { 0 };
        let mut header = [0u8; CTRL_HEADER_LEN];
        header[0..2].copy_from_slice(&CTRL_MAGIC);
        header[2] = CTRL_VERSION;
        header[3] = flags;
        header[4..8].copy_from_slice(&self.seq.to_be_bytes());
        header[8..16].copy_from_slice(&self.timestamp_us.to_be_bytes());

        let body = match cipher {
            Some(c) => c
                .encrypt(CTRL_CRYPTO_DOMAIN, 0, self.seq, 0, &header, &payload)
                .map_err(|e| CtrlError::Crypto(e.to_string()))?,
            None => payload,
        };

        let total_len = CTRL_HEADER_LEN + body.len();
        if total_len > MAX_CTRL_PACKET_LEN {
            return Err(CtrlError::Oversized {
                len: total_len,
                max: MAX_CTRL_PACKET_LEN,
            });
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode and authenticate a control packet from wire bytes.
    ///
    /// Rejects cleartext packets when `cipher` is `Some`, and rejects encrypted
    /// packets when `cipher` is `None`.
    pub fn decode(bytes: &[u8], cipher: Option<&PacketCipher>) -> Result<Self> {
        if bytes.len() > MAX_CTRL_PACKET_LEN {
            return Err(CtrlError::Oversized {
                len: bytes.len(),
                max: MAX_CTRL_PACKET_LEN,
            });
        }
        if bytes.len() < CTRL_HEADER_LEN {
            return Err(CtrlError::Truncated);
        }

        let (header, body) = bytes.split_at(CTRL_HEADER_LEN);
        if header[0..2] != CTRL_MAGIC {
            return Err(CtrlError::InvalidMagic);
        }
        if header[2] != CTRL_VERSION {
            return Err(CtrlError::UnsupportedVersion(header[2]));
        }

        let flags = header[3];
        if flags & !FLAG_ENCRYPTED != 0 {
            return Err(CtrlError::InvalidValue("packet flags"));
        }
        let is_encrypted = (flags & FLAG_ENCRYPTED) != 0;

        let seq = u32::from_be_bytes(header[4..8].try_into().expect("4 bytes"));
        let timestamp_us = u64::from_be_bytes(header[8..16].try_into().expect("8 bytes"));

        let plaintext = match (is_encrypted, cipher) {
            (true, Some(c)) => c
                .decrypt(CTRL_CRYPTO_DOMAIN, 0, seq, 0, header, body)
                .map_err(|e| CtrlError::Crypto(e.to_string()))?,
            (false, None) => body.to_vec(),
            (false, Some(_)) => {
                return Err(CtrlError::Crypto(
                    "received unencrypted control packet on encrypted session".into(),
                ));
            }
            (true, None) => {
                return Err(CtrlError::Crypto(
                    "received encrypted control packet without cipher".into(),
                ));
            }
        };

        let event = InputEvent::decode(&plaintext)?;
        Ok(Self {
            seq,
            timestamp_us,
            event,
        })
    }
}

/// 64-packet sliding-window anti-replay filter for `u32` sequence numbers.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    initialized: bool,
    max_seq: u32,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify `seq` has not been seen and is within the 64-packet replay window.
    pub fn check_and_accept(&mut self, seq: u32) -> Result<()> {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }

        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
            return Ok(());
        }

        let delta = self.max_seq - seq;
        if delta >= 64 {
            return Err(CtrlError::ReplayDetected(seq));
        }

        let mask = 1u64 << delta;
        if (self.bitmap & mask) != 0 {
            return Err(CtrlError::ReplayDetected(seq));
        }

        self.bitmap |= mask;
        Ok(())
    }
}
