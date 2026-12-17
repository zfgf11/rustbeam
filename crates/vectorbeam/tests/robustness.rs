use std::panic::{catch_unwind, AssertUnwindSafe};

use vectorbeam::{
    flags, stream_id, ControlFrame, ControlMessage, DeviceInfo, FramePacketizer, FrameReassembler,
    MediaPacket, MediaPacketHeader, PacketCipher, PairingUri, MEDIA_MAGIC,
};

fn assert_err_without_panicking<T>(label: &str, operation: impl FnOnce() -> vectorbeam::Result<T>) {
    let outcome = catch_unwind(AssertUnwindSafe(operation));
    assert!(outcome.is_ok(), "{label} panicked on malformed input");
    assert!(
        outcome.unwrap().is_err(),
        "{label} unexpectedly accepted malformed input"
    );
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index.wrapping_mul(73).wrapping_add(0xa7) & 0xff) as u8)
        .collect()
}

fn media_packet(
    frame_id: u32,
    shard_index: u16,
    data_shards: u16,
    parity_shards: u16,
    flags: u8,
    payload: Vec<u8>,
) -> MediaPacket {
    MediaPacket {
        header: MediaPacketHeader {
            magic: MEDIA_MAGIC,
            flags,
            stream_id: stream_id::VIDEO,
            frame_id,
            timestamp_us: frame_id as u64 * 1_000,
            shard_index,
            data_shards,
            parity_shards,
            payload_len: payload.len() as u16,
        },
        payload,
    }
}

#[test]
fn malformed_control_frames_are_rejected_without_panicking() {
    let valid = ControlFrame::encode(&ControlMessage::Ping {
        seq: 42,
        timestamp_us: 123_456,
    })
    .unwrap();
    let mut truncated = valid.clone();
    truncated.pop();
    let mut invalid_length = valid.clone();
    let declared_len = u32::MAX.to_be_bytes();
    invalid_length[4..8].copy_from_slice(&declared_len);

    let malformed = [
        Vec::new(),
        vec![0],
        valid[..valid.len().min(7)].to_vec(),
        truncated,
        invalid_length,
        deterministic_bytes(32),
        deterministic_bytes(257),
    ];
    for (index, input) in malformed.iter().enumerate() {
        assert_err_without_panicking(&format!("ControlFrame::decode case {index}"), || {
            ControlFrame::decode(input)
        });
    }
}

#[test]
fn malformed_media_packets_are_rejected_without_panicking() {
    let valid = FramePacketizer::with_parity_shards(16, 0)
        .packetize(stream_id::VIDEO, 1, 2, false, b"packet payload", None)
        .unwrap()
        .remove(0)
        .to_bytes();
    let mut truncated = valid.clone();
    truncated.truncate(23);
    let mut invalid_length = valid.clone();
    invalid_length[22..24].copy_from_slice(&u16::MAX.to_be_bytes());

    let malformed = [
        Vec::new(),
        vec![0],
        truncated,
        invalid_length,
        deterministic_bytes(24),
        deterministic_bytes(97),
    ];
    for (index, input) in malformed.iter().enumerate() {
        assert_err_without_panicking(&format!("MediaPacket::from_bytes case {index}"), || {
            MediaPacket::from_bytes(input)
        });
    }
}

#[test]
fn malformed_pairing_uris_are_rejected_without_panicking() {
    let valid = PairingUri {
        version: 1,
        host: "127.0.0.1".into(),
        port: 4242,
        receiver_id: "robustness".into(),
        pin: vectorbeam::PinCode::parse("123456").unwrap(),
        pubkey: [0x5a; 32],
    }
    .encode();
    let truncated = valid[..valid.len() / 2].to_owned();
    let invalid_key_length = format!("{}&pk=AQ", valid.split_once("&pk=").unwrap().0);
    let random_ascii: String = deterministic_bytes(96)
        .into_iter()
        .map(|byte| char::from(b'!' + byte % 90))
        .collect();
    let malformed = [
        String::new(),
        "v".to_owned(),
        truncated,
        random_ascii,
        "vb://pair?v=999999999999999999999&h=x&p=1&id=x&pin=123456&pk=AQ".to_owned(),
        invalid_key_length,
    ];
    for (index, input) in malformed.iter().enumerate() {
        let input = input.clone();
        assert_err_without_panicking(&format!("PairingUri::parse case {index}"), || {
            PairingUri::parse(&input)
        });
    }
}

#[test]
fn malformed_device_txt_records_are_rejected_without_panicking() {
    let mut truncated_records = vec![
        ("id".into(), "receiver".into()),
        ("name".into(), "display".into()),
        ("role".into(), "receiver".into()),
        ("protocol_version".into(), "1".into()),
        ("port".into(), "4242".into()),
        ("pubkey_fingerprint".into(), "fingerprint".into()),
        ("max_width".into(), "1920".into()),
        ("max_height".into(), "1080".into()),
        ("max_fps".into(), "60".into()),
        ("hdr".into(), "false".into()),
        ("chroma_444".into(), "false".into()),
        ("codecs".into(), "h264".into()),
    ];
    truncated_records.pop();
    let malformed_cases = [
        Vec::new(),
        vec![("x".to_owned(), "y".to_owned())],
        truncated_records,
        deterministic_bytes(64)
            .chunks(2)
            .map(|chunk| {
                let key = chunk[0].to_string();
                let value = chunk[1].to_string();
                (key, value)
            })
            .collect(),
        vec![("id".into(), "x".into()), ("id".into(), "duplicate".into())],
        vec![
            ("id".into(), "x".into()),
            ("name".into(), "display".into()),
            ("role".into(), "receiver".into()),
            ("protocol_version".into(), "1".into()),
            ("port".into(), "65536".into()),
        ],
    ];
    for (index, records) in malformed_cases.iter().enumerate() {
        assert_err_without_panicking(
            &format!("DeviceInfo::from_txt_records case {index}"),
            || DeviceInfo::from_txt_records(records),
        );
    }
}

#[test]
fn reassembler_ignores_or_rejects_adversarial_shard_headers() {
    let mut zero_shards = FrameReassembler::new();
    assert_err_without_panicking("zero data shards", || {
        zero_shards.push_packet(media_packet(1, 0, 0, 0, 0, vec![1]), None)
    });

    // A very large but internally consistent shard count must not overflow or
    // panic. It can remain incomplete until more shards arrive.
    let mut maximum_shards = FrameReassembler::new();
    let maximum_result = catch_unwind(AssertUnwindSafe(|| {
        maximum_shards.push_packet(media_packet(2, 0, u16::MAX, 0, 0, vec![2]), None)
    }));
    assert!(maximum_result.is_ok(), "u16::MAX data_shards panicked");
    assert!(matches!(maximum_result.unwrap(), Ok(None) | Err(_)));

    let mut out_of_range = FrameReassembler::new();
    assert_err_without_panicking("shard index past total shards", || {
        out_of_range.push_packet(media_packet(3, 5, 2, 3, flags::FEC_PARITY, vec![3]), None)
    });

    let mut inconsistent = FrameReassembler::new();
    assert!(inconsistent
        .push_packet(media_packet(4, 0, 2, 0, 0, vec![4]), None)
        .unwrap()
        .is_none());
    assert_err_without_panicking("mismatched data_shards for frame", || {
        inconsistent.push_packet(media_packet(4, 0, 3, 0, 0, vec![5]), None)
    });
}

#[test]
fn reassembler_rejects_tampered_ciphertext_and_aad() {
    let cipher = PacketCipher::new(&[0x91; 32]);
    let packetizer = FramePacketizer::with_parity_shards(1200, 0);

    let mut ciphertext_packet = packetizer
        .packetize(
            stream_id::VIDEO,
            10,
            10_000,
            false,
            b"authenticated payload",
            Some(&cipher),
        )
        .unwrap()
        .remove(0);
    ciphertext_packet.payload[0] ^= 0x80;
    let mut reassembler = FrameReassembler::new();
    assert_err_without_panicking("tampered ciphertext", || {
        reassembler.push_packet(ciphertext_packet, Some(&cipher))
    });

    let mut aad_packet = packetizer
        .packetize(
            stream_id::VIDEO,
            11,
            11_000,
            false,
            b"authenticated payload",
            Some(&cipher),
        )
        .unwrap()
        .remove(0);
    aad_packet.header.timestamp_us ^= 1;
    let mut reassembler = FrameReassembler::new();
    assert_err_without_panicking("tampered authenticated header", || {
        reassembler.push_packet(aad_packet, Some(&cipher))
    });
}
