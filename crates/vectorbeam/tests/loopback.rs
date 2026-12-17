use rand::seq::SliceRandom;
use vectorbeam::*;

#[test]
fn full_vectorbeam_loopback_session() {
    // Receiver advertises its endpoint, PIN, and stable Ed25519 public key in
    // the QR pairing URI. The sender consumes exactly the encoded form.
    let receiver_identity = DeviceIdentity::generate();
    let receiver_pubkey = receiver_identity.public_key_bytes();
    let receiver_pin = PinCode::generate();
    let pairing_uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: "127.0.0.1".into(),
        port: 4242,
        receiver_id: "receiver-loopback".into(),
        pin: receiver_pin.clone(),
        pubkey: receiver_pubkey,
    };
    let qr_string = pairing_uri.encode();
    assert!(qr_string.starts_with("vb://pair?"));
    let sender_view = PairingUri::parse(&qr_string).unwrap();
    assert_eq!(sender_view, pairing_uri);

    // Complete the authenticated X25519 exchange and PIN confirmation.
    let sender_identity = DeviceIdentity::generate();
    let sender_pubkey = sender_identity.public_key_bytes();
    let sender_fingerprint = sender_identity.fingerprint();
    let (sender_pairing, sender_start) = SenderPairing::new(sender_identity);
    let (receiver_pairing, receiver_hello) =
        ReceiverPairing::respond(&sender_start, receiver_identity, receiver_pin).unwrap();
    let (sender_finish, sender_keys) = sender_pairing
        .finish(
            &receiver_hello,
            &sender_view.pubkey,
            &sender_view.pin,
            "sender-loopback",
            "Loopback Sender",
        )
        .unwrap();
    let (receiver_keys, paired_device) = receiver_pairing.finish(sender_finish).unwrap();

    assert_eq!(sender_keys.tx_key, receiver_keys.rx_key);
    assert_eq!(sender_keys.rx_key, receiver_keys.tx_key);
    assert_eq!(paired_device.id, "sender-loopback");
    assert_eq!(paired_device.name, "Loopback Sender");
    assert_eq!(paired_device.pubkey, sender_pubkey);
    assert_eq!(paired_device.fingerprint, sender_fingerprint);

    // Exchange both directions of display configuration over encoded control
    // frames, as they would be transported on the control channel.
    let request = ControlMessage::DisplayConfigRequest {
        width: 2560,
        height: 1440,
        fps: 60,
        dpi_scale: 1.0,
        codec: VideoCodec::Hevc,
        chroma: ChromaSubsampling::Yuv444,
        hdr: false,
        virtual_display: true,
        audio_enabled: true,
        audio_codec: AudioCodec::Opus,
        security_mode: SecurityMode::Encrypted,
    };
    let request_wire = ControlFrame::encode(&request).unwrap();
    let receiver_request = ControlFrame::decode(&request_wire).unwrap();
    assert_eq!(receiver_request, request);
    assert!(matches!(
        receiver_request,
        ControlMessage::DisplayConfigRequest {
            virtual_display: true,
            chroma: ChromaSubsampling::Yuv444,
            codec: VideoCodec::Hevc,
            audio_enabled: true,
            ..
        }
    ));

    let ack = ControlMessage::DisplayConfigAck {
        accepted: true,
        negotiated_width: 2560,
        negotiated_height: 1440,
        negotiated_fps: 60,
        reason: None,
    };
    let ack_wire = ControlFrame::encode(&ack).unwrap();
    let sender_ack = ControlFrame::decode(&ack_wire).unwrap();
    assert_eq!(sender_ack, ack);
    assert!(matches!(
        sender_ack,
        ControlMessage::DisplayConfigAck { accepted: true, .. }
    ));

    // Packetize an encrypted keyframe with XOR FEC, then simulate an unreliable
    // datagram path by losing one data shard and permuting the remaining wire
    // packets before delivery.
    let payload: Vec<u8> = (0..300)
        .map(|index| ((index * 37 + 11) % 256) as u8)
        .collect();
    let sender_cipher = PacketCipher::new(&sender_keys.tx_key);
    let receiver_cipher = PacketCipher::new(&receiver_keys.rx_key);
    let packetizer = FramePacketizer::new(64, true);
    let packets = packetizer
        .packetize(
            stream_id::VIDEO,
            7,
            1_234_567,
            true,
            &payload,
            Some(&sender_cipher),
        )
        .unwrap();
    let data_shard_count = packets
        .iter()
        .filter(|packet| packet.header.flags & flags::FEC_PARITY == 0)
        .count();
    assert!(data_shard_count > 1);
    assert!(packets
        .iter()
        .any(|packet| packet.header.flags & flags::FEC_PARITY != 0));

    let dropped_shard_index = 2;
    let mut wire_packets: Vec<Vec<u8>> = packets
        .iter()
        .filter(|packet| {
            !(packet.header.flags & flags::FEC_PARITY == 0
                && packet.header.shard_index == dropped_shard_index)
        })
        .map(MediaPacket::to_bytes)
        .collect();
    assert_eq!(wire_packets.len(), packets.len() - 1);
    wire_packets.shuffle(&mut rand::thread_rng());

    let mut reassembler = FrameReassembler::new();
    let mut completed = None;
    for wire_packet in wire_packets {
        let packet = MediaPacket::from_bytes(&wire_packet).unwrap();
        completed = reassembler
            .push_packet(packet, Some(&receiver_cipher))
            .unwrap()
            .or(completed);
    }

    let frame = completed.expect("FEC should recover the one missing data shard");
    assert_eq!(frame.stream_id, stream_id::VIDEO);
    assert_eq!(frame.frame_id, 7);
    assert_eq!(frame.timestamp_us, 1_234_567);
    assert!(frame.keyframe);
    assert_eq!(frame.data, payload);
}

#[test]
fn loopback_unencrypted_mode() {
    let receiver_identity = DeviceIdentity::generate();
    let receiver_pin = PinCode::generate();
    let pairing_uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: "127.0.0.1".into(),
        port: 4242,
        receiver_id: "receiver-unencrypted".into(),
        pin: receiver_pin.clone(),
        pubkey: receiver_identity.public_key_bytes(),
    };
    let sender_view = PairingUri::parse(&pairing_uri.encode()).unwrap();

    let sender_identity = DeviceIdentity::generate();
    let (sender_pairing, sender_start) =
        SenderPairing::new_with_mode(sender_identity, SecurityMode::Unencrypted);
    let (receiver_pairing, receiver_hello) =
        ReceiverPairing::respond(&sender_start, receiver_identity, receiver_pin.clone()).unwrap();
    assert!(receiver_hello.pq_encap_key.is_none());

    let (sender_finish, sender_keys) = sender_pairing
        .finish(
            &receiver_hello,
            &sender_view.pubkey,
            &sender_view.pin,
            "sender-unencrypted",
            "Unencrypted Sender",
        )
        .unwrap();
    assert!(sender_finish.pq_ciphertext.is_none());
    let (receiver_keys, _) = receiver_pairing.finish(sender_finish).unwrap();

    let request = ControlMessage::DisplayConfigRequest {
        width: 1920,
        height: 1080,
        fps: 60,
        dpi_scale: 1.0,
        codec: VideoCodec::H264,
        chroma: ChromaSubsampling::Yuv420,
        hdr: false,
        virtual_display: true,
        audio_enabled: false,
        audio_codec: AudioCodec::Opus,
        security_mode: SecurityMode::Unencrypted,
    };
    let request_wire = ControlFrame::encode(&request).unwrap();
    assert_eq!(ControlFrame::decode(&request_wire).unwrap(), request);

    let payload: Vec<u8> = (0..300)
        .map(|index| ((index * 29 + 7) % 256) as u8)
        .collect();
    let sender_cipher = sender_keys.tx_cipher(SecurityMode::Unencrypted);
    assert!(sender_cipher.is_none());
    let receiver_cipher = receiver_keys.rx_cipher(SecurityMode::Unencrypted);
    assert!(receiver_cipher.is_none());

    let packetizer = FramePacketizer::new(64, true);
    let packets = packetizer
        .packetize(
            stream_id::VIDEO,
            11,
            2_345_678,
            true,
            &payload,
            sender_cipher.as_ref(),
        )
        .unwrap();
    assert!(packets
        .iter()
        .all(|packet| packet.header.flags & flags::ENCRYPTED == 0));

    let dropped_shard_index = 2;
    let mut wire_packets: Vec<Vec<u8>> = packets
        .iter()
        .filter(|packet| {
            !(packet.header.flags & flags::FEC_PARITY == 0
                && packet.header.shard_index == dropped_shard_index)
        })
        .map(MediaPacket::to_bytes)
        .collect();
    wire_packets.shuffle(&mut rand::thread_rng());

    let mut reassembler = FrameReassembler::new();
    let mut completed = None;
    for wire_packet in wire_packets {
        let packet = MediaPacket::from_bytes(&wire_packet).unwrap();
        completed = reassembler
            .push_packet(packet, receiver_cipher.as_ref())
            .unwrap()
            .or(completed);
    }

    let frame = completed.expect("FEC should recover the one missing unencrypted shard");
    assert_eq!(frame.data, payload);
}

#[test]
fn loopback_quantum_safe_mode() {
    let receiver_identity = DeviceIdentity::generate();
    let receiver_pin = PinCode::generate();
    let pairing_uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: "127.0.0.1".into(),
        port: 4242,
        receiver_id: "receiver-quantum-safe".into(),
        pin: receiver_pin.clone(),
        pubkey: receiver_identity.public_key_bytes(),
    };
    let sender_view = PairingUri::parse(&pairing_uri.encode()).unwrap();

    let sender_identity = DeviceIdentity::generate();
    let (sender_pairing, sender_start) =
        SenderPairing::new_with_mode(sender_identity, SecurityMode::QuantumSafe);
    let (receiver_pairing, receiver_hello) =
        ReceiverPairing::respond(&sender_start, receiver_identity, receiver_pin.clone()).unwrap();
    assert!(receiver_hello.pq_encap_key.is_some());

    let (sender_finish, sender_keys) = sender_pairing
        .finish(
            &receiver_hello,
            &sender_view.pubkey,
            &sender_view.pin,
            "sender-quantum-safe",
            "Quantum-Safe Sender",
        )
        .unwrap();
    assert!(sender_finish.pq_ciphertext.is_some());
    let (receiver_keys, _) = receiver_pairing.finish(sender_finish).unwrap();

    let request = ControlMessage::DisplayConfigRequest {
        width: 2560,
        height: 1440,
        fps: 60,
        dpi_scale: 1.0,
        codec: VideoCodec::Av1,
        chroma: ChromaSubsampling::Yuv444,
        hdr: true,
        virtual_display: true,
        audio_enabled: true,
        audio_codec: AudioCodec::Opus,
        security_mode: SecurityMode::QuantumSafe,
    };
    let request_wire = ControlFrame::encode(&request).unwrap();
    assert_eq!(ControlFrame::decode(&request_wire).unwrap(), request);

    let payload: Vec<u8> = (0..300)
        .map(|index| ((index * 43 + 19) % 256) as u8)
        .collect();
    let sender_cipher = sender_keys.tx_cipher(SecurityMode::QuantumSafe);
    let receiver_cipher = receiver_keys.rx_cipher(SecurityMode::QuantumSafe);
    assert!(sender_cipher.is_some());
    assert!(receiver_cipher.is_some());

    let packetizer = FramePacketizer::new(64, true);
    let packets = packetizer
        .packetize(
            stream_id::VIDEO,
            17,
            3_456_789,
            true,
            &payload,
            sender_cipher.as_ref(),
        )
        .unwrap();
    assert!(packets
        .iter()
        .all(|packet| packet.header.flags & flags::ENCRYPTED != 0));

    let dropped_shard_index = 2;
    let mut wire_packets: Vec<Vec<u8>> = packets
        .iter()
        .filter(|packet| {
            !(packet.header.flags & flags::FEC_PARITY == 0
                && packet.header.shard_index == dropped_shard_index)
        })
        .map(MediaPacket::to_bytes)
        .collect();
    wire_packets.shuffle(&mut rand::thread_rng());

    let mut reassembler = FrameReassembler::new();
    let mut completed = None;
    for wire_packet in wire_packets {
        let packet = MediaPacket::from_bytes(&wire_packet).unwrap();
        completed = reassembler
            .push_packet(packet, receiver_cipher.as_ref())
            .unwrap()
            .or(completed);
    }

    let frame = completed.expect("FEC should recover the one missing quantum-safe shard");
    assert_eq!(frame.data, payload);
}
