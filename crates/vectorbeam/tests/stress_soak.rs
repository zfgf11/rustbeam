use vectorbeam::{stream_id, FramePacketizer, FrameReassembler, PacketCipher};

#[test]
fn stress_soak_5000_encrypted_frames_with_loss_reordering_and_duplicates() {
    let cipher = PacketCipher::new(&[0xAB; 32]);
    let packetizer = FramePacketizer::with_parity_shards(512, 2);
    let mut reassembler = FrameReassembler::new();

    let mut recovered_count = 0usize;
    for frame_id in 1..=5_000u32 {
        let payload = vec![(frame_id & 0xFF) as u8; 1_800];
        let mut packets = packetizer
            .packetize(
                stream_id::VIDEO,
                frame_id,
                u64::from(frame_id) * 16_667,
                frame_id % 60 == 1,
                &payload,
                Some(&cipher),
            )
            .unwrap();

        // Drop 1 packet every 3rd frame and 2 packets every 7th frame (still recoverable with parity=2),
        // reverse order, and inject a duplicate packet.
        if frame_id % 7 == 0 && packets.len() > 3 {
            packets.remove(1);
            packets.remove(1);
        } else if frame_id % 3 == 0 && packets.len() > 2 {
            packets.remove(0);
        }
        if let Some(first) = packets.first().cloned() {
            packets.push(first);
        }
        packets.reverse();

        let mut frame_seen = false;
        for pkt in packets {
            if let Some(frame) = reassembler.push_packet(pkt, Some(&cipher)).unwrap() {
                assert_eq!(frame.frame_id, frame_id);
                assert_eq!(frame.data, payload);
                assert!(
                    !frame_seen,
                    "duplicate frame emitted for frame_id={frame_id}"
                );
                frame_seen = true;
                recovered_count += 1;
            }
        }
        assert!(frame_seen, "frame_id={frame_id} should have recovered");
    }

    assert_eq!(recovered_count, 5_000);
}
