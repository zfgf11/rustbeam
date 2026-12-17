use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

/// Directional keys derived from a shared session secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
}

impl SessionKeys {
    /// Derive directional transmit and receive keys using HKDF-SHA256.
    pub fn derive(
        shared_secret: &[u8; 32],
        salt: &[u8],
        is_initiator: bool,
    ) -> crate::error::Result<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret);
        let mut initiator_tx = [0u8; 32];
        let mut responder_tx = [0u8; 32];
        hkdf.expand(b"vectorbeam-v1-init-tx", &mut initiator_tx)
            .map_err(|e| crate::error::Error::Crypto(e.to_string()))?;
        hkdf.expand(b"vectorbeam-v1-resp-tx", &mut responder_tx)
            .map_err(|e| crate::error::Error::Crypto(e.to_string()))?;

        let (tx_key, rx_key) = if is_initiator {
            (initiator_tx, responder_tx)
        } else {
            (responder_tx, initiator_tx)
        };
        Ok(Self { tx_key, rx_key })
    }
}

/// ChaCha20-Poly1305 packet encryption with deterministic packet nonces.
pub struct PacketCipher {
    cipher: ChaCha20Poly1305,
}

impl PacketCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
        }
    }

    /// Construct a 96-bit nonce from the packet's domain and identifiers.
    ///
    /// The fields occupy the first eight bytes in network byte order; the
    /// remaining bytes are zero. Callers must never reuse the same tuple with
    /// the same key.
    pub fn derive_nonce(domain: u8, stream_id: u8, frame_id: u32, shard_index: u16) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0] = domain;
        nonce[1] = stream_id;
        nonce[2..6].copy_from_slice(&frame_id.to_be_bytes());
        nonce[6..8].copy_from_slice(&shard_index.to_be_bytes());
        nonce
    }

    pub fn encrypt(
        &self,
        domain: u8,
        stream_id: u8,
        frame_id: u32,
        shard_index: u16,
        aad: &[u8],
        plaintext: &[u8],
    ) -> crate::error::Result<Vec<u8>> {
        let nonce_bytes = Self::derive_nonce(domain, stream_id, frame_id, shard_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| crate::error::Error::Crypto(e.to_string()))
    }

    pub fn decrypt(
        &self,
        domain: u8,
        stream_id: u8,
        frame_id: u32,
        shard_index: u16,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> crate::error::Result<Vec<u8>> {
        let nonce_bytes = Self::derive_nonce(domain, stream_id, frame_id, shard_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| crate::error::Error::Crypto(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::{PacketCipher, SessionKeys};

    #[test]
    fn directional_keys_match_between_peers() {
        let secret = [0x42; 32];
        let salt = b"session salt";
        let initiator = SessionKeys::derive(&secret, salt, true).unwrap();
        let responder = SessionKeys::derive(&secret, salt, false).unwrap();

        assert_eq!(initiator.tx_key, responder.rx_key);
        assert_eq!(initiator.rx_key, responder.tx_key);
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = [0x17; 32];
        let cipher = PacketCipher::new(&key);
        let aad = b"packet header";
        let plaintext = b"video shard payload";
        let ciphertext = cipher.encrypt(1, 2, 3, 4, aad, plaintext).unwrap();

        assert_eq!(
            cipher.decrypt(1, 2, 3, 4, aad, &ciphertext).unwrap(),
            plaintext
        );
    }

    #[test]
    fn aad_and_ciphertext_tampering_fail() {
        let key = [0x29; 32];
        let cipher = PacketCipher::new(&key);
        let ciphertext = cipher.encrypt(1, 2, 3, 4, b"valid aad", b"secret").unwrap();

        assert!(cipher
            .decrypt(1, 2, 3, 4, b"different aad", &ciphertext)
            .is_err());

        let mut tampered = ciphertext;
        tampered[0] ^= 1;
        assert!(cipher.decrypt(1, 2, 3, 4, b"valid aad", &tampered).is_err());
    }
}
