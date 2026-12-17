use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use tokio::net::{TcpStream, UdpSocket};
use vectorbeam::{
    AudioCodec, ChromaSubsampling, ControlMessage, DeviceIdentity, DeviceRole, PairingUri,
    SecurityMode, VideoCodec,
};
use vectorbeam_media::{FramePacketizer, PassthroughCodec, SyntheticCapturer};
use vectorbeam_net::{send_control, send_encoded_frame, sender_pair_over_tcp};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Unencrypted,
    Encrypted,
    #[value(name = "quantum-safe")]
    QuantumSafe,
}

impl From<ModeArg> for SecurityMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Unencrypted => SecurityMode::Unencrypted,
            ModeArg::Encrypted => SecurityMode::Encrypted,
            ModeArg::QuantumSafe => SecurityMode::QuantumSafe,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "vb-sender")]
struct Args {
    #[arg(long, required_unless_present = "discover")]
    uri: Option<String>,
    #[arg(long)]
    discover: bool,
    #[arg(long, default_value_t = 4243)]
    media_port: u16,
    #[arg(long, default_value = "encrypted", value_enum)]
    mode: ModeArg,
    #[arg(long, default_value_t = 60)]
    frames: u32,
    #[arg(long, default_value_t = 60)]
    fps: u16,
    #[arg(long, default_value_t = 640)]
    width: u16,
    #[arg(long, default_value_t = 360)]
    height: u16,
    #[arg(long)]
    drop_every: Option<usize>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.discover {
        let devices = vectorbeam_net::mdns::discover_devices(Duration::from_secs(2))?;
        let mut found_receiver = false;
        for (device, ip) in devices {
            if device.role == DeviceRole::Receiver {
                found_receiver = true;
                println!(
                    "{} ({}) at {}",
                    device.name,
                    device.id,
                    std::net::SocketAddr::new(ip, device.port),
                );
            }
        }
        if !found_receiver {
            println!("No VectorBeam receivers discovered.");
        }
        return Ok(());
    }

    let uri = PairingUri::parse(args.uri.as_deref().ok_or("--uri is required")?)?;
    let tcp_addr = format!("{}:{}", uri.host, uri.port).parse::<std::net::SocketAddr>()?;
    let mut stream = TcpStream::connect(tcp_addr).await?;
    let mode: SecurityMode = args.mode.into();
    let identity = DeviceIdentity::generate();
    let (keys, paired) = sender_pair_over_tcp(
        &mut stream,
        identity,
        &uri,
        "vb-sender",
        "VectorBeam Sender",
        mode,
    )
    .await?;
    println!("Paired with {} ({})", paired.name, paired.id);

    send_control(
        &mut stream,
        &ControlMessage::DisplayConfigRequest {
            width: args.width,
            height: args.height,
            fps: args.fps,
            dpi_scale: 1.0,
            codec: VideoCodec::H264,
            chroma: ChromaSubsampling::Yuv420,
            hdr: false,
            virtual_display: false,
            audio_enabled: false,
            audio_codec: AudioCodec::Opus,
            security_mode: mode,
        },
    )
    .await?;

    match vectorbeam_net::recv_control(&mut stream).await? {
        ControlMessage::DisplayConfigAck { accepted: true, .. } => {}
        ControlMessage::DisplayConfigAck { reason, .. } => {
            return Err(format!("display config rejected: {}", reason.unwrap_or_default()).into());
        }
        other => return Err(format!("unexpected control message: {other:?}").into()),
    }

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let target = format!("{}:{}", uri.host, args.media_port).parse::<std::net::SocketAddr>()?;
    let packetizer = FramePacketizer::default();
    let mut capturer = SyntheticCapturer::new(args.width, args.height, args.fps);
    let mut codec = PassthroughCodec;
    let cipher = keys.tx_cipher(mode);
    let mut packet_counter = 0usize;
    let mut sent_bytes = 0usize;
    let started = Instant::now();

    for frame_id in 0..args.frames {
        let captured = capturer.capture(frame_id)?;
        let frame = codec.encode(&captured);
        sent_bytes += send_encoded_frame(
            &udp,
            target,
            &packetizer,
            0,
            frame_id,
            &frame,
            cipher.as_ref(),
            args.drop_every,
            &mut packet_counter,
        )
        .await?;
        if args.fps > 0 {
            tokio::time::sleep(Duration::from_secs_f64(1.0 / args.fps as f64)).await;
        }
    }

    let elapsed = started.elapsed().as_secs_f64().max(f64::EPSILON);
    println!("sent_frames={}", args.frames);
    println!("sent_bytes={sent_bytes}");
    println!("elapsed_secs={elapsed:.3}");
    println!("fps={:.2}", args.frames as f64 / elapsed);
    Ok(())
}
