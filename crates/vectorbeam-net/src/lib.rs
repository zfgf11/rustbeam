use std::time::{Duration, Instant};

use qrcode::{Color, QrCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time;

pub mod mdns;
pub mod web_share;

use vectorbeam::{
    ControlFrame, ControlMessage, DeviceIdentity, PacketCipher, PairedDevice, PairingUri, PinCode,
    ReceiverPairing, SecurityMode, SenderPairing, SenderStart, SessionKeys,
};
pub use vectorbeam::{MediaPacket, MediaPacketHeader};
pub use vectorbeam_media::{EncodedFrame, FramePacketizer, FrameReassembler, ReassembledFrame};

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] vectorbeam::Error),
    #[error("media error: {0}")]
    Media(#[from] vectorbeam_media::MediaError),
    #[error("mDNS error: {0}")]
    Mdns(String),
    #[error("QR code error: {0}")]
    Qr(String),
    #[error("unexpected control message: {0}")]
    UnexpectedMessage(String),
}

pub type Result<T> = std::result::Result<T, NetError>;

/// Renders a QR code as Unicode half-blocks with a four-module quiet zone.
pub fn render_qr_terminal(data: &str) -> Result<String> {
    let code = QrCode::new(data.as_bytes()).map_err(|error| NetError::Qr(error.to_string()))?;
    let width = code.width();
    let padded_width = width + 8;
    let padded_height = width + 8;
    let mut output = String::new();

    for y in (0..padded_height).step_by(2) {
        for x in 0..padded_width {
            let module = |x: usize, y: usize| {
                x >= 4
                    && x < width + 4
                    && y >= 4
                    && y < width + 4
                    && code[(x - 4, y - 4)] == Color::Dark
            };
            let top = module(x, y);
            let bottom = module(x, y + 1);
            output.push(match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        if y + 2 < padded_height {
            output.push('\n');
        }
    }

    Ok(output)
}

pub async fn send_control(stream: &mut TcpStream, msg: &ControlMessage) -> Result<()> {
    let frame = ControlFrame::encode(msg)?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

const MAX_CONTROL_PAYLOAD_LEN: usize = 64 * 1024;

pub async fn recv_control(stream: &mut TcpStream) -> Result<ControlMessage> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > MAX_CONTROL_PAYLOAD_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control frame exceeds maximum payload size",
        )
        .into());
    }
    let mut frame = Vec::with_capacity(8 + len);
    frame.extend_from_slice(&header);
    frame.resize(8 + len, 0);
    stream.read_exact(&mut frame[8..]).await?;
    Ok(ControlFrame::decode(&frame)?)
}

pub async fn sender_pair_over_tcp(
    stream: &mut TcpStream,
    identity: DeviceIdentity,
    uri: &PairingUri,
    sender_id: &str,
    sender_name: &str,
    mode: SecurityMode,
) -> Result<(SessionKeys, PairedDevice)> {
    let sender_identity_pub = identity.public_key_bytes();
    let (pairing, start) = SenderPairing::new_with_mode(identity, mode);
    send_control(
        stream,
        &ControlMessage::PairRequest {
            sender_id: sender_id.into(),
            sender_name: sender_name.into(),
            sender_eph_pub: start.sender_eph_pub,
            sender_identity_pub,
            security_mode: mode,
        },
    )
    .await?;

    let challenge = recv_control(stream).await?;
    match challenge {
        ControlMessage::PairChallenge {
            receiver_id: _,
            receiver_eph_pub,
            receiver_identity_pub,
            salt,
            pq_encap_key,
            signature,
        } => {
            let hello = vectorbeam::ReceiverHello {
                sender_eph_pub: start.sender_eph_pub,
                receiver_eph_pub,
                salt,
                pq_encap_key,
                signature,
            };
            let (finish, keys) = pairing.finish(
                &hello,
                &receiver_identity_pub,
                &uri.pin,
                sender_id,
                sender_name,
            )?;
            send_control(
                stream,
                &ControlMessage::PairVerify {
                    hmac_tag: finish.confirmation_tag,
                    pq_ciphertext: finish.pq_ciphertext,
                    signature: finish.signature,
                },
            )
            .await?;
            let ack = recv_control(stream).await?;
            match ack {
                ControlMessage::PairAck {
                    accepted: true,
                    reason: None | Some(_),
                } => Ok((
                    keys,
                    PairedDevice {
                        id: uri.receiver_id.clone(),
                        name: "VectorBeam Receiver".into(),
                        pubkey: receiver_identity_pub,
                        fingerprint: "".into(),
                    },
                )),
                ControlMessage::PairAck { reason, .. } => {
                    Err(NetError::UnexpectedMessage(format!(
                        "pairing rejected: {}",
                        reason.unwrap_or_else(|| "unknown reason".into())
                    )))
                }
                other => Err(NetError::UnexpectedMessage(format!("{other:?}"))),
            }
        }
        other => Err(NetError::UnexpectedMessage(format!("{other:?}"))),
    }
}

pub async fn receiver_pair_over_tcp(
    stream: &mut TcpStream,
    identity: DeviceIdentity,
    receiver_id: &str,
    pin: PinCode,
) -> Result<(SessionKeys, PairedDevice, SecurityMode)> {
    let request = recv_control(stream).await?;
    let (sender_id, sender_name, start, sender_pubkey) = match request {
        ControlMessage::PairRequest {
            sender_id,
            sender_name,
            sender_eph_pub,
            sender_identity_pub,
            security_mode,
        } => (
            sender_id,
            sender_name,
            SenderStart {
                sender_eph_pub,
                security_mode,
            },
            sender_identity_pub,
        ),
        other => return Err(NetError::UnexpectedMessage(format!("{other:?}"))),
    };

    let receiver_pubkey = identity.public_key_bytes();
    let (pairing, hello) = ReceiverPairing::respond(&start, identity, pin)?;
    send_control(
        stream,
        &ControlMessage::PairChallenge {
            receiver_id: receiver_id.into(),
            receiver_eph_pub: hello.receiver_eph_pub,
            receiver_identity_pub: receiver_pubkey,
            salt: hello.salt,
            pq_encap_key: hello.pq_encap_key,
            signature: hello.signature,
        },
    )
    .await?;

    let verify = recv_control(stream).await?;
    match verify {
        ControlMessage::PairVerify {
            hmac_tag,
            pq_ciphertext,
            signature,
        } => {
            let finish = vectorbeam::SenderFinish {
                signature,
                confirmation_tag: hmac_tag,
                pq_ciphertext,
                sender_pubkey,
                sender_id,
                sender_name,
            };
            let result = pairing.finish(finish);
            match result {
                Ok((keys, paired)) => {
                    send_control(
                        stream,
                        &ControlMessage::PairAck {
                            accepted: true,
                            reason: None,
                        },
                    )
                    .await?;
                    Ok((keys, paired, start.security_mode))
                }
                Err(error) => {
                    send_control(
                        stream,
                        &ControlMessage::PairAck {
                            accepted: false,
                            reason: Some(error.to_string()),
                        },
                    )
                    .await?;
                    Err(error.into())
                }
            }
        }
        other => Err(NetError::UnexpectedMessage(format!("{other:?}"))),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn send_encoded_frame(
    socket: &UdpSocket,
    target: std::net::SocketAddr,
    packetizer: &FramePacketizer,
    stream_id: u8,
    frame_id: u32,
    frame: &EncodedFrame,
    cipher: Option<&PacketCipher>,
    drop_every_n: Option<usize>,
    packet_counter: &mut usize,
) -> Result<usize> {
    let packets = packetizer.packetize(
        stream_id,
        frame_id,
        frame_id as u64 * 16_666,
        frame.keyframe,
        &frame.data,
        cipher,
    )?;
    let mut sent_bytes = 0;
    for packet in packets {
        *packet_counter += 1;
        if let Some(n) = drop_every_n {
            if n > 0 && (*packet_counter).is_multiple_of(n) {
                continue;
            }
        }
        let bytes = packet.to_bytes();
        sent_bytes += socket.send_to(&bytes, target).await?;
    }
    Ok(sent_bytes)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionStats {
    pub frames_received: u64,
    pub bytes_received: u64,
    pub elapsed_secs: f64,
    pub fps: f64,
    pub mbps: f64,
    pub needs_keyframe_count: u64,
}

pub async fn receive_frames(
    socket: &UdpSocket,
    reassembler: &mut FrameReassembler,
    cipher: Option<&PacketCipher>,
    max_frames: u64,
    timeout: Duration,
) -> Result<(Vec<ReassembledFrame>, SessionStats)> {
    let started = Instant::now();
    let deadline = time::Instant::now() + timeout;
    let mut frames = Vec::new();
    let mut bytes_received = 0u64;
    let mut needs_keyframe_count = 0u64;
    let mut packet = vec![0u8; 64 * 1024];
    let mut seen_frame_ids = std::collections::BTreeSet::new();

    while (frames.len() as u64) < max_frames {
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let received = match time::timeout(remaining, socket.recv(&mut packet)).await {
            Ok(result) => result?,
            Err(_) => break,
        };
        bytes_received += received as u64;
        let media = MediaPacket::from_bytes(&packet[..received])?;
        if let Some(frame) = reassembler.push_packet(media, cipher)? {
            if seen_frame_ids.insert((frame.stream_id, frame.frame_id)) {
                frames.push(frame);
            }
        }
        if reassembler.take_needs_keyframe() {
            needs_keyframe_count += 1;
        }
    }

    let elapsed = started.elapsed().as_secs_f64().max(f64::EPSILON);
    let count = frames.len() as u64;
    Ok((
        frames,
        SessionStats {
            frames_received: count,
            bytes_received,
            elapsed_secs: elapsed,
            fps: count as f64 / elapsed,
            mbps: (bytes_received as f64 * 8.0) / elapsed / 1_000_000.0,
            needs_keyframe_count,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::render_qr_terminal;

    #[test]
    fn renders_pairing_uri_as_multiline_blocks() {
        let output =
            render_qr_terminal("vb://pair?v=1&h=127.0.0.1&p=4242&id=tv&pin=123456&pk=AAAA")
                .unwrap();

        assert!(output.lines().count() > 1);
        assert!(output
            .chars()
            .any(|character| matches!(character, '▀' | '▄' | '█')));
    }
}
