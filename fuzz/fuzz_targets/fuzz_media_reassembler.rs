#![no_main]

use libfuzzer_sys::fuzz_target;
use vectorbeam::{FrameReassembler, MediaPacket};

fuzz_target!(|data: &[u8]| {
    if let Ok(packet) = MediaPacket::from_bytes(data) {
        let mut reassembler = FrameReassembler::new();
        let _ = reassembler.push_packet(packet, None);
    }
});
