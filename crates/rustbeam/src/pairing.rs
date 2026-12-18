use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::Rng;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

use crate::crypto::{SecurityMode, SessionKeys};
use crate::error::{Error, Result};

/// A six-digit, zero-padded pairing PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinCode(String);

const MAX_PAIRING_URI_LEN: usize = 4096;

impl PinCode {
    /// Generate a uniformly distributed six-digit PIN.
    pub fn generate() -> Self {
        let value = rand::thread_rng().gen_range(0..1_000_000_u32);
        Self(format!("{value:06}"))
    }

    /// Parse a six-character ASCII numeric PIN.
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() != 6 || !s.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::PairingFailed(
                "PIN must contain exactly six ASCII digits".into(),
            ));
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Information encoded in a `vb://pair` QR URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingUri {
    pub version: u16,
    pub host: String,
    pub port: u16,
    pub receiver_id: String,
    pub pin: PinCode,
    pub pubkey: [u8; 32],
}

impl PairingUri {
    pub fn encode(&self) -> String {
        format!(
            "vb://pair?v={}&h={}&p={}&id={}&pin={}&pk={}",
            self.version,
            percent_encode(&self.host),
            self.port,
            percent_encode(&self.receiver_id),
            self.pin.as_str(),
            URL_SAFE_NO_PAD.encode(self.pubkey),
        )
    }

    pub fn parse(uri: &str) -> Result<Self> {
        if uri.len() > MAX_PAIRING_URI_LEN {
            return Err(Error::InvalidUri(
                "pairing URI exceeds maximum length".into(),
            ));
        }
        let query = uri
            .strip_prefix("vb://pair?")
            .ok_or_else(|| Error::InvalidUri("expected vb://pair URI".into()))?;
        if query.is_empty() || query.contains('#') {
            return Err(Error::InvalidUri("missing or malformed query".into()));
        }
        let mut params = std::collections::HashMap::new();
        for entry in query.split('&') {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| Error::InvalidUri("malformed query parameter".into()))?;
            if key.is_empty() || params.insert(key, value).is_some() {
                return Err(Error::InvalidUri(
                    "empty or duplicate query parameter".into(),
                ));
            }
        }
        if params.len() != 6
            || !["v", "h", "p", "id", "pin", "pk"]
                .iter()
                .all(|k| params.contains_key(k))
        {
            return Err(Error::InvalidUri(
                "unexpected or missing query parameters".into(),
            ));
        }
        let version = parse_num::<u16>(params["v"])?;
        if version != 1 {
            return Err(Error::InvalidUri("unsupported pairing URI version".into()));
        }
        let host = percent_decode(params["h"])?;
        let receiver_id = percent_decode(params["id"])?;
        if host.is_empty() || receiver_id.is_empty() {
            return Err(Error::InvalidUri(
                "host and receiver id must not be empty".into(),
            ));
        }
        let port = parse_num::<u16>(params["p"])?;
        if port == 0 {
            return Err(Error::InvalidUri("port must be non-zero".into()));
        }
        let pin = PinCode::parse(params["pin"])
            .map_err(|_| Error::InvalidUri("invalid pairing PIN".into()))?;
        let key = URL_SAFE_NO_PAD
            .decode(params["pk"])
            .map_err(|_| Error::InvalidUri("invalid public key encoding".into()))?;
        let pubkey: [u8; 32] = key
            .try_into()
            .map_err(|_| Error::InvalidUri("public key must be 32 bytes".into()))?;
        Ok(Self {
            version,
            host,
            port,
            receiver_id,
            pin,
            pubkey,
        })
    }
}

fn parse_num<T: std::str::FromStr>(value: &str) -> Result<T> {
    value
        .parse()
        .map_err(|_| Error::InvalidUri("invalid numeric parameter".into()))
}

fn percent_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b'[' | b']')
        {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn percent_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(Error::InvalidUri("incomplete percent escape".into()));
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| Error::InvalidUri("invalid percent escape".into()))?;
            decoded.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| Error::InvalidUri("invalid percent escape".into()))?,
            );
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| Error::InvalidUri("URI parameter is not UTF-8".into()))
}

/// A persistent Ed25519 device identity.
#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self {
            signing_key: SigningKey::from_bytes(&secret),
        }
    }

    pub fn from_bytes(secret: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&secret),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// A short, URL-safe prefix of the SHA-256 public-key digest.
    pub fn fingerprint(&self) -> String {
        URL_SAFE_NO_PAD.encode(&Sha256::digest(self.public_key_bytes())[..12])
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg).to_bytes().to_vec()
    }

    pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<()> {
        let key = VerifyingKey::from_bytes(pubkey)
            .map_err(|_| Error::PairingFailed("invalid Ed25519 public key".into()))?;
        let signature = Signature::from_slice(sig)
            .map_err(|_| Error::PairingFailed("invalid Ed25519 signature".into()))?;
        key.verify(msg, &signature)
            .map_err(|_| Error::PairingFailed("signature verification failed".into()))
    }
}

/// A remote device accepted during pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    pub pubkey: [u8; 32],
    pub fingerprint: String,
}

#[derive(Clone, Debug)]
pub struct SenderStart {
    pub sender_eph_pub: [u8; 32],
    pub security_mode: SecurityMode,
}

#[derive(Clone, Debug)]
pub struct ReceiverHello {
    pub sender_eph_pub: [u8; 32],
    pub receiver_eph_pub: [u8; 32],
    pub salt: [u8; 16],
    pub pq_encap_key: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SenderFinish {
    pub signature: Vec<u8>,
    pub confirmation_tag: [u8; 32],
    pub pq_ciphertext: Option<Vec<u8>>,
    pub sender_pubkey: [u8; 32],
    pub sender_id: String,
    pub sender_name: String,
}

/// Receiver side of the three-message authenticated pairing exchange.
pub struct ReceiverPairing {
    pin: PinCode,
    sender_eph_pub: [u8; 32],
    receiver_eph_secret: EphemeralSecret,
    receiver_eph_pub: [u8; 32],
    salt: [u8; 16],
    security_mode: SecurityMode,
    pq_decapsulation_key: Option<DecapsulationKey<MlKem768Params>>,
}

impl ReceiverPairing {
    pub fn respond(
        start: &SenderStart,
        identity: DeviceIdentity,
        pin: PinCode,
    ) -> Result<(Self, ReceiverHello)> {
        let mut rng = rand::rngs::OsRng;
        let receiver_eph_secret = EphemeralSecret::random();
        let receiver_eph_pub = X25519PublicKey::from(&receiver_eph_secret).to_bytes();
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rng, &mut salt);
        let (pq_decapsulation_key, pq_encapsulation_key) =
            if start.security_mode == SecurityMode::QuantumSafe {
                let (dk, ek) = MlKem768::generate(&mut rng);
                (Some(dk), Some(ek))
            } else {
                (None, None)
            };
        let pq_encap_key = pq_encapsulation_key
            .as_ref()
            .map(|ek| ek.as_bytes().as_slice().to_vec());
        let mut transcript =
            Vec::with_capacity(81 + pq_encap_key.as_ref().map_or(0, |key| key.len()));
        transcript.push(security_mode_tag(start.security_mode));
        transcript.extend_from_slice(&start.sender_eph_pub);
        transcript.extend_from_slice(&receiver_eph_pub);
        transcript.extend_from_slice(&salt);
        if let Some(key) = &pq_encap_key {
            transcript.extend_from_slice(key);
        }
        let hello = ReceiverHello {
            sender_eph_pub: start.sender_eph_pub,
            receiver_eph_pub,
            salt,
            pq_encap_key,
            signature: identity.sign(&transcript),
        };
        Ok((
            Self {
                pin,
                sender_eph_pub: start.sender_eph_pub,
                receiver_eph_secret,
                receiver_eph_pub,
                salt,
                security_mode: start.security_mode,
                pq_decapsulation_key,
            },
            hello,
        ))
    }

    pub fn finish(self, finish: SenderFinish) -> Result<(SessionKeys, PairedDevice)> {
        let mut transcript =
            Vec::with_capacity(81 + finish.pq_ciphertext.as_ref().map_or(0, |ct| ct.len()));
        transcript.push(security_mode_tag(self.security_mode));
        transcript.extend_from_slice(&self.receiver_eph_pub);
        transcript.extend_from_slice(&self.sender_eph_pub);
        transcript.extend_from_slice(&self.salt);
        if let Some(ciphertext) = &finish.pq_ciphertext {
            transcript.extend_from_slice(ciphertext);
        }
        DeviceIdentity::verify(&finish.sender_pubkey, &transcript, &finish.signature)?;
        let sender_public = X25519PublicKey::from(self.sender_eph_pub);
        let x25519_shared = self
            .receiver_eph_secret
            .diffie_hellman(&sender_public)
            .to_bytes();
        if constant_time_eq(&x25519_shared, &[0u8; 32]) {
            return Err(Error::PairingFailed("invalid X25519 public key".into()));
        }

        let pq_shared = match (
            self.security_mode,
            self.pq_decapsulation_key,
            finish.pq_ciphertext,
        ) {
            (SecurityMode::QuantumSafe, Some(dk), Some(ciphertext)) => {
                let encoded_ct = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext.as_slice())
                    .map_err(|_| Error::PairingFailed("invalid ML-KEM ciphertext length".into()))?;
                let shared = dk
                    .decapsulate(&encoded_ct)
                    .map_err(|_| Error::PairingFailed("ML-KEM decapsulation failed".into()))?;
                Some(
                    shared
                        .as_slice()
                        .try_into()
                        .expect("ML-KEM shared key is 32 bytes"),
                )
            }
            (SecurityMode::QuantumSafe, _, _) => {
                return Err(Error::PairingFailed("missing ML-KEM ciphertext".into()));
            }
            (_, None, None) => None,
            _ => return Err(Error::PairingFailed("unexpected ML-KEM ciphertext".into())),
        };

        let confirmation_secret = combined_secret(&x25519_shared, pq_shared.as_ref());
        let expected = confirmation_tag(
            &confirmation_secret,
            &self.salt,
            &self.pin,
            self.security_mode,
        );
        if !constant_time_eq(&expected, &finish.confirmation_tag) {
            return Err(Error::PairingFailed("PIN confirmation failed".into()));
        }
        let keys = match pq_shared {
            Some(pq_shared) => {
                SessionKeys::derive_hybrid(&x25519_shared, &pq_shared, &self.salt, false)?
            }
            None => SessionKeys::derive(&x25519_shared, &self.salt, false)?,
        };
        let fingerprint = fingerprint(&finish.sender_pubkey);
        Ok((
            keys,
            PairedDevice {
                id: finish.sender_id,
                name: finish.sender_name,
                pubkey: finish.sender_pubkey,
                fingerprint,
            },
        ))
    }
}

/// Sender side of the three-message authenticated pairing exchange.
pub struct SenderPairing {
    identity: DeviceIdentity,
    sender_eph_secret: EphemeralSecret,
    sender_eph_pub: [u8; 32],
    security_mode: SecurityMode,
}

impl SenderPairing {
    pub fn new(identity: DeviceIdentity) -> (Self, SenderStart) {
        Self::new_with_mode(identity, SecurityMode::Encrypted)
    }

    pub fn new_with_mode(
        identity: DeviceIdentity,
        security_mode: SecurityMode,
    ) -> (Self, SenderStart) {
        let sender_eph_secret = EphemeralSecret::random();
        let sender_eph_pub = X25519PublicKey::from(&sender_eph_secret).to_bytes();
        (
            Self {
                identity,
                sender_eph_secret,
                sender_eph_pub,
                security_mode,
            },
            SenderStart {
                sender_eph_pub,
                security_mode,
            },
        )
    }

    pub fn finish(
        self,
        hello: &ReceiverHello,
        expected_receiver_pubkey: &[u8; 32],
        pin: &PinCode,
        sender_id: impl Into<String>,
        sender_name: impl Into<String>,
    ) -> Result<(SenderFinish, SessionKeys)> {
        if hello.sender_eph_pub != self.sender_eph_pub {
            return Err(Error::PairingFailed(
                "receiver hello is for a different sender".into(),
            ));
        }
        let pq_encap_key = match (self.security_mode, hello.pq_encap_key.as_ref()) {
            (SecurityMode::QuantumSafe, Some(key)) => Some(key),
            (SecurityMode::QuantumSafe, None) => {
                return Err(Error::PairingFailed(
                    "missing ML-KEM encapsulation key".into(),
                ));
            }
            (_, None) => None,
            (_, Some(_)) => {
                return Err(Error::PairingFailed(
                    "unexpected ML-KEM encapsulation key".into(),
                ));
            }
        };
        let mut receiver_transcript =
            Vec::with_capacity(81 + pq_encap_key.map_or(0, |key| key.len()));
        receiver_transcript.push(security_mode_tag(self.security_mode));
        receiver_transcript.extend_from_slice(&self.sender_eph_pub);
        receiver_transcript.extend_from_slice(&hello.receiver_eph_pub);
        receiver_transcript.extend_from_slice(&hello.salt);
        if let Some(key) = pq_encap_key {
            receiver_transcript.extend_from_slice(key);
        }
        DeviceIdentity::verify(
            expected_receiver_pubkey,
            &receiver_transcript,
            &hello.signature,
        )?;
        let receiver_public = X25519PublicKey::from(hello.receiver_eph_pub);
        let x25519_shared = self
            .sender_eph_secret
            .diffie_hellman(&receiver_public)
            .to_bytes();
        if constant_time_eq(&x25519_shared, &[0u8; 32]) {
            return Err(Error::PairingFailed("invalid X25519 public key".into()));
        }

        let pq_result = if let Some(key) = pq_encap_key {
            let encoded_key = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(key.as_slice())
                .map_err(|_| {
                    Error::PairingFailed("invalid ML-KEM encapsulation key length".into())
                })?;
            let encapsulation_key = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded_key);
            let (ciphertext, shared) = encapsulation_key
                .encapsulate(&mut rand::rngs::OsRng)
                .map_err(|_| Error::PairingFailed("ML-KEM encapsulation failed".into()))?;
            let ciphertext = ciphertext.as_slice().to_vec();
            let shared: [u8; 32] = shared
                .as_slice()
                .try_into()
                .expect("ML-KEM shared key is 32 bytes");
            Some((ciphertext, shared))
        } else {
            None
        };
        let pq_ciphertext = pq_result.as_ref().map(|(ciphertext, _)| ciphertext.clone());
        let mut sender_transcript =
            Vec::with_capacity(81 + pq_ciphertext.as_ref().map_or(0, |ct| ct.len()));
        sender_transcript.push(security_mode_tag(self.security_mode));
        sender_transcript.extend_from_slice(&hello.receiver_eph_pub);
        sender_transcript.extend_from_slice(&self.sender_eph_pub);
        sender_transcript.extend_from_slice(&hello.salt);
        if let Some(ciphertext) = &pq_ciphertext {
            sender_transcript.extend_from_slice(ciphertext);
        }
        let confirmation_secret =
            combined_secret(&x25519_shared, pq_result.as_ref().map(|(_, shared)| shared));
        let finish = SenderFinish {
            signature: self.identity.sign(&sender_transcript),
            confirmation_tag: confirmation_tag(
                &confirmation_secret,
                &hello.salt,
                pin,
                self.security_mode,
            ),
            pq_ciphertext,
            sender_pubkey: self.identity.public_key_bytes(),
            sender_id: sender_id.into(),
            sender_name: sender_name.into(),
        };
        let keys = match pq_result {
            Some((_, pq_shared)) => {
                SessionKeys::derive_hybrid(&x25519_shared, &pq_shared, &hello.salt, true)?
            }
            None => SessionKeys::derive(&x25519_shared, &hello.salt, true)?,
        };
        Ok((finish, keys))
    }
}

fn combined_secret(x25519_shared: &[u8; 32], pq_shared: Option<&[u8; 32]>) -> Vec<u8> {
    let mut secret = x25519_shared.to_vec();
    if let Some(pq_shared) = pq_shared {
        secret.extend_from_slice(pq_shared);
    }
    secret
}

fn security_mode_tag(mode: SecurityMode) -> u8 {
    match mode {
        SecurityMode::Unencrypted => 0,
        SecurityMode::Encrypted => 1,
        SecurityMode::QuantumSafe => 2,
    }
}

fn confirmation_tag(shared: &[u8], salt: &[u8; 16], pin: &PinCode, mode: SecurityMode) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut info = Vec::with_capacity(pin.as_str().len() + 15);
    info.push(security_mode_tag(mode));
    info.extend_from_slice(pin.as_str().as_bytes());
    info.extend_from_slice(b"sender-confirm");
    let mut tag = [0u8; 32];
    // HKDF expansion to 32 bytes cannot fail for SHA-256.
    hkdf.expand(&info, &mut tag)
        .expect("valid HKDF output length");
    tag
}

fn fingerprint(pubkey: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(pubkey)[..12])
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_validation_and_generation() {
        let pin = PinCode::generate();
        assert_eq!(pin.as_str().len(), 6);
        assert!(pin.as_str().bytes().all(|byte| byte.is_ascii_digit()));
        assert_eq!(PinCode::parse("001234").unwrap().as_str(), "001234");
        assert!(PinCode::parse("12345").is_err());
        assert!(PinCode::parse("１２３４５６").is_err());
    }

    #[test]
    fn pairing_uri_round_trip_and_invalid_inputs() {
        let uri = PairingUri {
            version: 1,
            host: "[::1] /receiver".into(),
            port: 4321,
            receiver_id: "device & one".into(),
            pin: PinCode::parse("004219").unwrap(),
            pubkey: [7; 32],
        };
        assert_eq!(PairingUri::parse(&uri.encode()).unwrap(), uri);
        for bad in [
            "https://pair?v=1",
            "vb://pair?v=1",
            "vb://pair?v=1&h=x&p=1&id=y&pin=123456&pk=bad",
            "vb://pair?v=2&h=x&p=1&id=y&pin=123456&pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(
                matches!(PairingUri::parse(bad), Err(Error::InvalidUri(_))),
                "{bad}"
            );
        }
    }

    fn exchange(
        sender_pin: &str,
        expected_key: [u8; 32],
    ) -> Result<(SessionKeys, PairedDevice, SessionKeys)> {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let (sender, start) = SenderPairing::new(sender_identity);
        let (receiver, hello) =
            ReceiverPairing::respond(&start, receiver_identity, PinCode::parse("123456")?)?;
        let (finish, sender_keys) = sender.finish(
            &hello,
            &expected_key,
            &PinCode::parse(sender_pin)?,
            "sender-1",
            "Sender",
        )?;
        let (receiver_keys, paired) = receiver.finish(finish)?;
        Ok((receiver_keys, paired, sender_keys))
    }

    #[test]
    fn full_pairing_succeeds_and_derives_opposite_directional_keys() {
        let receiver_key = DeviceIdentity::from_bytes([1; 32]).public_key_bytes();
        let (receiver, paired, sender) = exchange("123456", receiver_key).unwrap();
        assert_eq!(receiver.tx_key, sender.rx_key);
        assert_eq!(receiver.rx_key, sender.tx_key);
        assert_eq!(paired.id, "sender-1");
        assert_eq!(
            paired.pubkey,
            DeviceIdentity::from_bytes([2; 32]).public_key_bytes()
        );
    }

    #[test]
    fn quantum_safe_pairing_derives_matching_directional_keys() {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let (sender, start) =
            SenderPairing::new_with_mode(sender_identity, SecurityMode::QuantumSafe);
        assert_eq!(start.security_mode, SecurityMode::QuantumSafe);
        let (receiver, hello) =
            ReceiverPairing::respond(&start, receiver_identity, PinCode::parse("123456").unwrap())
                .unwrap();
        assert!(hello.pq_encap_key.is_some());
        let (finish, sender_keys) = sender
            .finish(
                &hello,
                &receiver_pubkey,
                &PinCode::parse("123456").unwrap(),
                "sender-1",
                "Sender",
            )
            .unwrap();
        assert!(finish.pq_ciphertext.is_some());
        let (receiver_keys, _) = receiver.finish(finish).unwrap();
        assert_eq!(receiver_keys.tx_key, sender_keys.rx_key);
        assert_eq!(receiver_keys.rx_key, sender_keys.tx_key);
    }

    #[test]
    fn tampered_quantum_safe_ciphertext_fails() {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let (sender, start) =
            SenderPairing::new_with_mode(sender_identity, SecurityMode::QuantumSafe);
        let (receiver, hello) =
            ReceiverPairing::respond(&start, receiver_identity, PinCode::parse("123456").unwrap())
                .unwrap();
        let (mut finish, _) = sender
            .finish(
                &hello,
                &receiver_pubkey,
                &PinCode::parse("123456").unwrap(),
                "sender-1",
                "Sender",
            )
            .unwrap();
        finish.pq_ciphertext.as_mut().unwrap()[0] ^= 1;
        assert!(matches!(
            receiver.finish(finish),
            Err(Error::PairingFailed(_))
        ));
    }

    #[test]
    fn unencrypted_pairing_derives_matching_directional_keys() {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let (sender, start) =
            SenderPairing::new_with_mode(sender_identity, SecurityMode::Unencrypted);
        let (receiver, hello) =
            ReceiverPairing::respond(&start, receiver_identity, PinCode::parse("123456").unwrap())
                .unwrap();
        assert!(hello.pq_encap_key.is_none());
        let (finish, sender_keys) = sender
            .finish(
                &hello,
                &receiver_pubkey,
                &PinCode::parse("123456").unwrap(),
                "sender-1",
                "Sender",
            )
            .unwrap();
        assert!(finish.pq_ciphertext.is_none());
        let (receiver_keys, _) = receiver.finish(finish).unwrap();
        assert_eq!(receiver_keys.tx_key, sender_keys.rx_key);
        assert_eq!(receiver_keys.rx_key, sender_keys.tx_key);
    }

    #[test]
    fn wrong_pin_and_wrong_receiver_key_fail() {
        let receiver_key = DeviceIdentity::from_bytes([1; 32]).public_key_bytes();
        assert!(matches!(
            exchange("654321", receiver_key),
            Err(Error::PairingFailed(_))
        ));
        assert!(matches!(
            exchange("123456", [9; 32]),
            Err(Error::PairingFailed(_))
        ));
    }

    #[test]
    fn security_mode_downgrade_is_rejected() {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let (sender, mut start) =
            SenderPairing::new_with_mode(sender_identity, SecurityMode::Encrypted);
        // Simulate MITM tampering with PairRequest.security_mode from Encrypted -> Unencrypted.
        start.security_mode = SecurityMode::Unencrypted;
        let (_receiver, hello) =
            ReceiverPairing::respond(&start, receiver_identity, PinCode::parse("123456").unwrap())
                .unwrap();
        assert!(matches!(
            sender.finish(
                &hello,
                &receiver_pubkey,
                &PinCode::parse("123456").unwrap(),
                "sender-1",
                "Sender",
            ),
            Err(Error::PairingFailed(_))
        ));
    }

    #[test]
    fn low_order_x25519_key_and_oversized_uri_are_rejected() {
        let receiver_identity = DeviceIdentity::from_bytes([1; 32]);
        let sender_identity = DeviceIdentity::from_bytes([2; 32]);
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let (sender, start) = SenderPairing::new(sender_identity);
        let salt = [0x11u8; 16];
        let zero_eph = [0u8; 32];
        let mut transcript = Vec::with_capacity(81);
        transcript.push(security_mode_tag(start.security_mode));
        transcript.extend_from_slice(&start.sender_eph_pub);
        transcript.extend_from_slice(&zero_eph);
        transcript.extend_from_slice(&salt);
        let hello = ReceiverHello {
            sender_eph_pub: start.sender_eph_pub,
            receiver_eph_pub: zero_eph,
            salt,
            pq_encap_key: None,
            signature: receiver_identity.sign(&transcript),
        };
        assert!(matches!(
            sender.finish(
                &hello,
                &receiver_pubkey,
                &PinCode::parse("123456").unwrap(),
                "sender-1",
                "Sender",
            ),
            Err(Error::PairingFailed(_))
        ));

        let long_uri = format!(
            "vb://pair?v=1&h={}&p=4242&id=tv&pin=123456&pk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "a".repeat(5000)
        );
        assert!(matches!(
            PairingUri::parse(&long_uri),
            Err(Error::InvalidUri(_))
        ));
    }
}
