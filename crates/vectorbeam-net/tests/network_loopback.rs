use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use vectorbeam::{DeviceIdentity, PairingUri, PinCode, SecurityMode, PROTOCOL_VERSION};
use vectorbeam_media::{FramePacketizer, FrameReassembler, SyntheticCapturer};
use vectorbeam_net::{
    receive_frames, receiver_pair_over_tcp, send_encoded_frame, sender_pair_over_tcp,
};

async fn run_loopback(mode: SecurityMode) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let media_addr = udp.local_addr().unwrap();

    let receiver_identity = DeviceIdentity::generate();
    let pin = PinCode::generate();
    let receiver_pubkey = receiver_identity.public_key_bytes();
    let uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: "127.0.0.1".into(),
        port: tcp_addr.port(),
        receiver_id: "loopback-receiver".into(),
        pin: pin.clone(),
        pubkey: receiver_pubkey,
    };

    let udp_task = tokio::spawn(async move {
        let mut reassembler = FrameReassembler::new();
        let (frames, stats) =
            receive_frames(&udp, &mut reassembler, None, 12, Duration::from_secs(5))
                .await
                .unwrap();
        (frames, stats)
    });

    let receiver_task = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let (keys, paired, negotiated) =
            receiver_pair_over_tcp(&mut stream, receiver_identity, "loopback-receiver", pin)
                .await
                .unwrap();
        (keys, paired, negotiated)
    });

    let sender_task = tokio::spawn(async move {
        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        let (keys, paired) = sender_pair_over_tcp(
            &mut stream,
            DeviceIdentity::generate(),
            &uri,
            "loopback-sender",
            "Loopback Sender",
            mode,
        )
        .await
        .unwrap();
        (keys, paired)
    });

    let (_sender_keys, _sender_paired) = sender_task.await.unwrap();
    let (_receiver_keys, _receiver_paired, negotiated) = receiver_task.await.unwrap();
    assert_eq!(negotiated, mode);

    // Pairing verification above is independent of the UDP send. Feed a real
    // sequence of synthetic UDP frames to the receiver socket with forced loss.
    let sender_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packetizer = FramePacketizer::default();
    let mut capturer = SyntheticCapturer::new(64, 36, 60);
    let mut packet_counter = 0usize;
    for frame_id in 0..12u32 {
        let frame = capturer.capture(frame_id).unwrap();
        send_encoded_frame(
            &sender_udp,
            media_addr,
            &packetizer,
            0,
            frame_id,
            &frame,
            None,
            Some(10),
            &mut packet_counter,
        )
        .await
        .unwrap();
    }

    let (frames, _stats) = udp_task.await.unwrap();
    assert_eq!(frames.len(), 12);
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(frame.frame_id, index as u32);
        assert!(!frame.data.is_empty());
    }
}

#[tokio::test]
async fn network_loopback_unencrypted() {
    run_loopback(SecurityMode::Unencrypted).await;
}

#[tokio::test]
async fn network_loopback_encrypted() {
    run_loopback(SecurityMode::Encrypted).await;
}

#[tokio::test]
async fn network_loopback_quantum_safe() {
    run_loopback(SecurityMode::QuantumSafe).await;
}
