use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use clap::Parser;
use tokio::net::{TcpListener, UdpSocket};
use vectorbeam::control::ControlMessage;
use vectorbeam_media::FrameReassembler;
use vectorbeam_net::{receive_frames, recv_control, receiver_pair_over_tcp, send_control};
use vectorbeam::{DeviceIdentity, PairingUri, PinCode, PROTOCOL_VERSION};

#[derive(Parser, Debug)]
#[command(name = "vb-receiver")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 4242)]
    port: u16,
    #[arg(long, default_value_t = 4243)]
    media_port: u16,
    #[arg(long, default_value_t = 60)]
    max_frames: u64,
    #[arg(long, default_value_t = 10)]
    timeout_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let identity = DeviceIdentity::generate();
    let pin = PinCode::generate();
    let receiver_id = "vb-receiver";
    let tcp_addr = format!("{}:{}", args.host, args.port).parse::<SocketAddr>()?;
    let listener = TcpListener::bind(tcp_addr).await?;
    let udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), args.media_port)).await?;

    let uri = PairingUri {
        version: PROTOCOL_VERSION,
        host: args.host.clone(),
        port: args.port,
        receiver_id: receiver_id.into(),
        pin: pin.clone(),
        pubkey: identity.public_key_bytes(),
    };
    println!("PAIR_URI={}", uri.encode());
    println!("PIN={}", pin.as_str());

    let (mut stream, _) = listener.accept().await?;
    let (keys, paired, mode) = receiver_pair_over_tcp(&mut stream, identity, receiver_id, pin).await?;
    println!("Paired with {} ({})", paired.name, paired.id);

    match recv_control(&mut stream).await? {
        ControlMessage::DisplayConfigRequest { width, height, fps, security_mode, .. } => {
            send_control(&mut stream, &ControlMessage::DisplayConfigAck {
                accepted: security_mode == mode,
                negotiated_width: width,
                negotiated_height: height,
                negotiated_fps: fps,
                reason: None,
            }).await?;
            send_control(&mut stream, &ControlMessage::StreamStart { session_id: 1 }).await?;
        }
        other => return Err(format!("unexpected control message: {other:?}").into()),
    }

    let cipher = keys.rx_cipher(mode);
    let mut reassembler = FrameReassembler::new();
    let (_frames, stats) = receive_frames(
        &udp,
        &mut reassembler,
        cipher.as_ref(),
        args.max_frames,
        std::time::Duration::from_secs(args.timeout_secs),
    ).await?;
    println!("frames_received={}", stats.frames_received);
    println!("bytes_received={}", stats.bytes_received);
    println!("elapsed_secs={:.3}", stats.elapsed_secs);
    println!("fps={:.2}", stats.fps);
    println!("mbps={:.3}", stats.mbps);
    println!("needs_keyframe_count={}", stats.needs_keyframe_count);
    Ok(())
}
