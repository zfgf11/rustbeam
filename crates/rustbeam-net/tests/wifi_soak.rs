use std::{collections::BTreeMap, time::Duration};

use rustbeam::{DeviceIdentity, PairingUri, PinCode, SecurityMode, PROTOCOL_VERSION};
use rustbeam_media::{FramePacketizer, FrameReassembler};
use rustbeam_net::{receiver_pair_over_tcp, sender_pair_over_tcp, MediaPacket};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const FRAME_COUNT: u32 = 60;
const FRAME_SIZE: usize = 4_096;
const MODE: SecurityMode = SecurityMode::QuantumSafe;

fn frame_bytes(frame_id: u32) -> Vec<u8> {
    (0..FRAME_SIZE)
        .map(|index| {
            (index
                .wrapping_mul(31)
                .wrapping_add((frame_id as usize).wrapping_mul(17))
                .wrapping_add(0x5d)
                & 0xff) as u8
        })
        .collect()
}

#[tokio::test]
async fn quantum_safe_wifi_loss_and_reordering_soak_over_tcp_and_udp() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let receiver_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver_udp_addr = receiver_udp.local_addr().unwrap();
    let sender_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let receiver_identity = DeviceIdentity::generate();
    let pin = PinCode::generate();
    let pairing_uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: "127.0.0.1".into(),
        port: tcp_addr.port(),
        receiver_id: "wifi-soak-receiver".into(),
        pin: pin.clone(),
        pubkey: receiver_identity.public_key_bytes(),
    };

    let receiver_task = tokio::spawn(async move {
        let (mut stream, _) = tcp_listener.accept().await.unwrap();
        receiver_pair_over_tcp(&mut stream, receiver_identity, "wifi-soak-receiver", pin)
            .await
            .unwrap()
    });
    let mut sender_stream = TcpStream::connect(tcp_addr).await.unwrap();
    let (sender_keys, _) = sender_pair_over_tcp(
        &mut sender_stream,
        DeviceIdentity::generate(),
        &pairing_uri,
        "wifi-soak-sender",
        "Wi-Fi Soak Sender",
        MODE,
    )
    .await
    .unwrap();
    let (receiver_keys, _, negotiated_mode) = receiver_task.await.unwrap();
    assert_eq!(negotiated_mode, MODE);
    let sender_cipher = sender_keys.tx_cipher(MODE).expect("QuantumSafe cipher");
    let receiver_cipher = receiver_keys.rx_cipher(MODE).expect("QuantumSafe cipher");

    let receiver_task = tokio::spawn(async move {
        let mut reassembler = FrameReassembler::new();
        let mut received_frames = BTreeMap::new();
        let mut datagram = vec![0u8; 64 * 1024];
        while received_frames.len() < FRAME_COUNT as usize {
            let received = tokio::time::timeout(
                Duration::from_secs(20),
                receiver_udp.recv_from(&mut datagram),
            )
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for UDP frames ({}/{} received)",
                    received_frames.len(),
                    FRAME_COUNT
                )
            })
            .unwrap()
            .0;
            let packet = MediaPacket::from_bytes(&datagram[..received]).unwrap();
            if let Some(frame) = reassembler
                .push_packet(packet, Some(&receiver_cipher))
                .unwrap()
            {
                received_frames.insert(frame.frame_id, frame.data);
            }
        }
        received_frames
    });

    let packetizer = FramePacketizer::with_parity_shards(1200, 3);
    for frame_id in 0..FRAME_COUNT {
        let expected = frame_bytes(frame_id);
        let packets = packetizer
            .packetize(
                0,
                frame_id,
                frame_id as u64 * 16_666,
                frame_id == 0,
                &expected,
                Some(&sender_cipher),
            )
            .unwrap();
        let data_count = packets
            .iter()
            .filter(|packet| packet.header.flags & rustbeam::flags::FEC_PARITY == 0)
            .count();
        let parity_count = packets.len() - data_count;
        assert_eq!(data_count, 4, "frame {frame_id} should have 4 data shards");
        assert_eq!(
            parity_count, 3,
            "frame {frame_id} should have 3 parity shards"
        );

        let mut surviving_packets: Vec<Vec<u8>> = packets
            .into_iter()
            .filter(|packet| {
                packet.header.flags & rustbeam::flags::FEC_PARITY != 0
                    || packet.header.shard_index >= 2
            })
            .map(|packet| packet.to_bytes())
            .collect();
        assert_eq!(surviving_packets.len(), 5, "two data shards are dropped");
        surviving_packets.reverse();

        for packet in surviving_packets {
            sender_udp
                .send_to(&packet, receiver_udp_addr)
                .await
                .unwrap();
        }
        // Pace frames slightly so tight loopback bursts do not overflow the kernel
        // UDP receive buffer on slower CI runners.
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let received_frames = receiver_task.await.unwrap();
    assert_eq!(received_frames.len(), FRAME_COUNT as usize);
    for frame_id in 0..FRAME_COUNT {
        let actual = received_frames
            .get(&frame_id)
            .unwrap_or_else(|| panic!("frame {frame_id} was not reassembled"));
        assert_eq!(actual, &frame_bytes(frame_id), "frame {frame_id} differed");
    }
}
