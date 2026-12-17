use vectorbeam::{
    AudioOutputTarget, ControlFrame, ControlMessage, MediaPacketHeader, PacketCipher, PairingUri,
    PinCode,
};

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn json_string_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in vectors/v1.json"))
        + needle.len();
    let end = json[start..].find('"').unwrap() + start;
    json[start..end].to_owned()
}

#[test]
fn protocol_v1_conformance_vectors_match() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let json = std::fs::read_to_string(format!("{manifest_dir}/../../vectors/v1.json")).unwrap();

    // 1. ControlFrame: Ping { seq: 42, timestamp_us: 1000 }
    let ping_msg = ControlMessage::Ping {
        seq: 42,
        timestamp_us: 1000,
    };
    let ping_bytes = ControlFrame::encode(&ping_msg).unwrap();
    assert_eq!(
        hex_encode(&ping_bytes),
        json_string_field(&json, "control_ping_hex")
    );
    assert_eq!(ControlFrame::decode(&ping_bytes).unwrap(), ping_msg);

    // 2. ControlFrame: AudioControl { target: ReceiverOnly }
    let audio_ctrl = ControlFrame::encode(&ControlMessage::AudioControl {
        target: AudioOutputTarget::ReceiverOnly,
    })
    .unwrap();
    assert_eq!(
        hex_encode(&audio_ctrl),
        json_string_field(&json, "control_audio_target_hex")
    );

    // 3. MediaPacketHeader: 24-byte big-endian wire header
    let header = MediaPacketHeader {
        magic: *b"VM",
        flags: 0x09, // KEYFRAME | ENCRYPTED
        stream_id: 0,
        frame_id: 7,
        timestamp_us: 1_000_000,
        shard_index: 0,
        data_shards: 2,
        parity_shards: 1,
        payload_len: 1200,
    };
    let header_bytes = header.to_bytes();
    assert_eq!(
        hex_encode(&header_bytes),
        json_string_field(&json, "media_header_hex")
    );
    assert_eq!(
        MediaPacketHeader::from_bytes(&header_bytes).unwrap(),
        header
    );

    // 4. PacketCipher: deterministic ChaCha20-Poly1305 encryption with header AAD
    let key = [0x42u8; 32];
    let cipher = PacketCipher::new(&key);
    let plaintext = b"vectorbeam-v1-test-payload";
    let ciphertext = cipher
        .encrypt(
            0x01,
            header.stream_id,
            header.frame_id,
            header.shard_index,
            &header_bytes,
            plaintext,
        )
        .unwrap();
    assert_eq!(
        hex_encode(&ciphertext),
        json_string_field(&json, "encrypted_payload_hex")
    );
    let decrypted = cipher
        .decrypt(
            0x01,
            header.stream_id,
            header.frame_id,
            header.shard_index,
            &header_bytes,
            &ciphertext,
        )
        .unwrap();
    assert_eq!(decrypted, plaintext);

    // 5. Canonical PairingUri
    let uri = PairingUri {
        version: 1,
        host: "192.168.1.42".into(),
        port: 4242,
        receiver_id: "living-room-tv".into(),
        pin: PinCode::parse("123456").unwrap(),
        pubkey: [0x11u8; 32],
    };
    let uri_str = uri.encode();
    assert_eq!(uri_str, json_string_field(&json, "pairing_uri"));
    assert_eq!(PairingUri::parse(&uri_str).unwrap(), uri);
}
