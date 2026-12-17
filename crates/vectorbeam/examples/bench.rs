use std::hint::black_box;
use std::time::Instant;
use vectorbeam::{
    stream_id, DeviceIdentity, FramePacketizer, FrameReassembler, PairingUri, PinCode,
    ReceiverPairing, SecurityMode, SenderPairing, DEFAULT_MAX_SHARD_PAYLOAD, PROTOCOL_VERSION,
};

fn median_us(samples_us: &mut [f64]) -> f64 {
    samples_us.sort_by(|a, b| a.total_cmp(b));
    let mid = samples_us.len() / 2;
    if samples_us.len().is_multiple_of(2) {
        (samples_us[mid - 1] + samples_us[mid]) / 2.0
    } else {
        samples_us[mid]
    }
}

fn bench_handshake(mode: SecurityMode, iterations: usize) {
    let mut samples_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let receiver_identity = DeviceIdentity::generate();
        let receiver_pin = PinCode::generate();
        let receiver_pubkey = receiver_identity.public_key_bytes();
        let uri = PairingUri {
            version: PROTOCOL_VERSION,
            host: "127.0.0.1".into(),
            port: 4242,
            receiver_id: "bench-receiver".into(),
            pin: receiver_pin.clone(),
            pubkey: receiver_pubkey,
        }
        .encode();
        let sender_identity = DeviceIdentity::generate();

        let start = Instant::now();
        let parsed = PairingUri::parse(&uri).unwrap();
        let (sender_pairing, sender_start) = SenderPairing::new_with_mode(sender_identity, mode);
        let (receiver_pairing, receiver_hello) =
            ReceiverPairing::respond(&sender_start, receiver_identity, receiver_pin).unwrap();
        let (sender_finish, sender_keys) = sender_pairing
            .finish(
                &receiver_hello,
                &parsed.pubkey,
                &parsed.pin,
                "bench-sender",
                "Bench Sender",
            )
            .unwrap();
        let (receiver_keys, _) = receiver_pairing.finish(sender_finish).unwrap();
        black_box((sender_keys, receiver_keys));
        samples_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }

    let avg_us = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
    let med_us = median_us(&mut samples_us);
    println!(
        "{:<16} | avg {:>8.1} us ({:.2} ms) | median {:>8.1} us",
        format!("{mode:?}"),
        avg_us,
        avg_us / 1000.0,
        med_us
    );
}

fn bench_media(label: &str, mode: SecurityMode, fec: bool, drop_one: bool, frames: usize) {
    let receiver_identity = DeviceIdentity::generate();
    let receiver_pin = PinCode::generate();
    let receiver_pubkey = receiver_identity.public_key_bytes();
    let sender_identity = DeviceIdentity::generate();

    let (sender_pairing, sender_start) = SenderPairing::new_with_mode(sender_identity, mode);
    let (receiver_pairing, receiver_hello) =
        ReceiverPairing::respond(&sender_start, receiver_identity, receiver_pin.clone()).unwrap();
    let (sender_finish, sender_keys) = sender_pairing
        .finish(
            &receiver_hello,
            &receiver_pubkey,
            &receiver_pin,
            "bench-sender",
            "Bench Sender",
        )
        .unwrap();
    let (receiver_keys, _) = receiver_pairing.finish(sender_finish).unwrap();

    let tx_cipher = sender_keys.tx_cipher(mode);
    let rx_cipher = receiver_keys.rx_cipher(mode);
    let packetizer = FramePacketizer::new(DEFAULT_MAX_SHARD_PAYLOAD, fec);
    let mut reassembler = FrameReassembler::new();

    // 200 KB frame (~4K60 compressed keyframe / high-motion P-frame)
    let frame_bytes: Vec<u8> = (0..200 * 1024)
        .map(|i| ((i * 31 + 17) % 256) as u8)
        .collect();
    let mut samples_us = Vec::with_capacity(frames);

    for i in 0..frames {
        let frame_id = (i + 1) as u32;
        let start = Instant::now();
        let packets = packetizer
            .packetize(
                stream_id::VIDEO,
                frame_id,
                frame_id as u64 * 16_667,
                true,
                &frame_bytes,
                tx_cipher.as_ref(),
            )
            .unwrap();

        let mut out = None;
        for (idx, packet) in packets.into_iter().enumerate() {
            if drop_one && idx == 3 {
                continue;
            }
            if let Some(done) = reassembler.push_packet(packet, rx_cipher.as_ref()).unwrap() {
                out = Some(done);
            }
        }
        let done = out.expect("frame should reassemble");
        black_box(&done.data);
        samples_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }

    let avg_us = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
    let med_us = median_us(&mut samples_us);
    let mb_per_sec = (frame_bytes.len() as f64 / (1024.0 * 1024.0)) / (avg_us / 1_000_000.0);
    let gbps = (frame_bytes.len() as f64 * 8.0 / 1_000_000_000.0) / (avg_us / 1_000_000.0);
    let max_fps = 1_000_000.0 / avg_us;
    println!(
        "{:<34} | avg {:>7.1} us | med {:>7.1} us | {:>6.1} MB/s ({:.2} Gbps) | ~{:.0} FPS",
        label, avg_us, med_us, mb_per_sec, gbps, max_fps
    );
}

fn main() {
    println!("=== VectorBeam v1 Handshake Benchmark (100 iterations) ===");
    bench_handshake(SecurityMode::Unencrypted, 100);
    bench_handshake(SecurityMode::Encrypted, 100);
    bench_handshake(SecurityMode::QuantumSafe, 100);

    println!(
        "\n=== VectorBeam v1 Media Pipeline Benchmark (200 KB frame, 1200B MTU, 200 frames) ==="
    );
    bench_media(
        "Unencrypted (no FEC)",
        SecurityMode::Unencrypted,
        false,
        false,
        200,
    );
    bench_media(
        "Unencrypted (XOR FEC)",
        SecurityMode::Unencrypted,
        true,
        false,
        200,
    );
    bench_media(
        "Encrypted/PQ (no FEC)",
        SecurityMode::Encrypted,
        false,
        false,
        200,
    );
    bench_media(
        "Encrypted/PQ (XOR FEC)",
        SecurityMode::Encrypted,
        true,
        false,
        200,
    );
    bench_media(
        "Encrypted/PQ (XOR FEC + 1 drop)",
        SecurityMode::Encrypted,
        true,
        true,
        200,
    );
}
