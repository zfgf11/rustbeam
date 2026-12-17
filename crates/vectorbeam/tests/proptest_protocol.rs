use proptest::prelude::*;
use vectorbeam::{
    BitrateConfig, BitrateController, ControlFrame, DeviceInfo, FramePacketizer, FrameReassembler,
    MediaPacket, PacketCipher, PairingUri,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn control_decode_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let _ = ControlFrame::decode(&bytes);
    }

    #[test]
    fn media_packet_parse_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok(packet) = MediaPacket::from_bytes(&bytes) {
            let mut reassembler = FrameReassembler::new();
            let _ = reassembler.push_packet(packet, None);
        }
    }

    #[test]
    fn pairing_uri_parse_never_panics_on_arbitrary_strings(input in "\\PC{0,512}") {
        let _ = PairingUri::parse(&input);
    }

    #[test]
    fn txt_records_parse_never_panics(entries in prop::collection::vec((any::<String>(), any::<String>()), 0..16)) {
        let _ = DeviceInfo::from_txt_records(&entries);
    }

    #[test]
    fn packet_cipher_round_trips_and_rejects_one_bit_tampering(
        key in any::<[u8; 32]>(),
        domain in any::<u8>(),
        stream_id in any::<u8>(),
        frame_id in any::<u32>(),
        shard_index in any::<u16>(),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        plaintext in prop::collection::vec(any::<u8>(), 1..1500),
        flip_idx in 0usize..1500,
        flip_mask in 1u8..=255u8,
    ) {
        let cipher = PacketCipher::new(&key);
        let ct = cipher.encrypt(domain, stream_id, frame_id, shard_index, &aad, &plaintext).unwrap();
        let pt = cipher.decrypt(domain, stream_id, frame_id, shard_index, &aad, &ct).unwrap();
        prop_assert_eq!(&pt, &plaintext);

        let mut tampered_ct = ct.clone();
        let idx = flip_idx % tampered_ct.len();
        tampered_ct[idx] ^= flip_mask;
        prop_assert!(cipher.decrypt(domain, stream_id, frame_id, shard_index, &aad, &tampered_ct).is_err());

        if !aad.is_empty() {
            let mut tampered_aad = aad.clone();
            let aidx = flip_idx % tampered_aad.len();
            tampered_aad[aidx] ^= flip_mask;
            prop_assert!(cipher.decrypt(domain, stream_id, frame_id, shard_index, &tampered_aad, &ct).is_err());
        }
    }

    #[test]
    fn fec_recovers_arbitrary_payloads_with_drops_duplicates_and_reordering(
        payload in prop::collection::vec(any::<u8>(), 1..4096),
        key in any::<[u8; 32]>(),
        parity_shards in 1u16..=3u16,
        drop_seed in any::<u64>(),
        encrypted in any::<bool>(),
    ) {
        let cipher = encrypted.then(|| PacketCipher::new(&key));
        let packetizer = FramePacketizer::with_parity_shards(256, parity_shards);
        let mut packets = packetizer
            .packetize(0, 1, 999, true, &payload, cipher.as_ref())
            .unwrap();

        // Drop up to `parity_shards` packets deterministically from `drop_seed`.
        let drop_count = usize::from(parity_shards).min(packets.len().saturating_sub(1));
        for step in 0..drop_count {
            let idx = ((drop_seed as usize).wrapping_add(step * 7)) % packets.len();
            packets.remove(idx);
        }
        // Duplicate first packet and reverse order to stress out-of-order + duplicate handling.
        if let Some(first) = packets.first().cloned() {
            packets.push(first);
        }
        packets.reverse();

        let mut reassembler = FrameReassembler::new();
        let mut recovered = None;
        for pkt in packets {
            if let Some(frame) = reassembler.push_packet(pkt, cipher.as_ref()).unwrap() {
                recovered = Some(frame);
            }
        }
        let frame = recovered.expect("FEC should recover frame within parity budget");
        prop_assert_eq!(frame.data, payload);
    }

    #[test]
    fn bitrate_controller_stays_within_configured_bounds(
        feedbacks in prop::collection::vec((0u32..200_000, 0u32..1_000_000, 0u32..100_000, 0.0f32..=1.0f32), 1..64)
    ) {
        let cfg = BitrateConfig::default();
        let mut controller = BitrateController::new(cfg);
        for (rtt, loss, jitter, active) in feedbacks {
            let t1 = controller.on_network_feedback(rtt, loss, jitter);
            prop_assert!(t1.bitrate_kbps >= cfg.min_kbps && t1.bitrate_kbps <= cfg.max_kbps);
            prop_assert!(t1.fps >= cfg.idle_fps && t1.fps <= cfg.target_fps);

            let t2 = controller.on_frame_activity(active);
            prop_assert!(t2.bitrate_kbps >= cfg.min_kbps && t2.bitrate_kbps <= cfg.max_kbps);
            prop_assert!(t2.fps >= cfg.idle_fps && t2.fps <= cfg.target_fps);
        }
    }
}
