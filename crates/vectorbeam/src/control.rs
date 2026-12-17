use serde::{Deserialize, Serialize};

use crate::crypto::SecurityMode;
use crate::discovery::{AudioCodec, ChromaSubsampling, DisplayCapabilities, VideoCodec};

/// The two-byte prefix used by every control frame.
pub const CONTROL_MAGIC: [u8; 2] = *b"VB";
const CONTROL_VERSION: u8 = 1;
const HEADER_LEN: usize = 8;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ControlMessage {
    Hello {
        protocol_version: u16,
        device_id: String,
        device_name: String,
        capabilities: DisplayCapabilities,
    },
    PairRequest {
        sender_id: String,
        sender_name: String,
        sender_eph_pub: [u8; 32],
        sender_identity_pub: [u8; 32],
        security_mode: crate::crypto::SecurityMode,
    },
    PairChallenge {
        receiver_id: String,
        receiver_eph_pub: [u8; 32],
        receiver_identity_pub: [u8; 32],
        salt: [u8; 16],
        pq_encap_key: Option<Vec<u8>>,
        signature: Vec<u8>,
    },
    PairVerify {
        hmac_tag: [u8; 32],
        pq_ciphertext: Option<Vec<u8>>,
        signature: Vec<u8>,
    },
    PairAck {
        accepted: bool,
        reason: Option<String>,
    },
    DisplayConfigRequest {
        width: u16,
        height: u16,
        fps: u16,
        dpi_scale: f32,
        codec: VideoCodec,
        chroma: ChromaSubsampling,
        hdr: bool,
        virtual_display: bool,
        audio_enabled: bool,
        audio_codec: AudioCodec,
        security_mode: SecurityMode,
    },
    DisplayConfigAck {
        accepted: bool,
        negotiated_width: u16,
        negotiated_height: u16,
        negotiated_fps: u16,
        reason: Option<String>,
    },
    StreamStart {
        session_id: u64,
    },
    StreamStop {
        reason: Option<String>,
    },
    KeyframeRequest {
        stream_id: u8,
    },
    Ping {
        seq: u32,
        timestamp_us: u64,
    },
    Pong {
        seq: u32,
        echo_timestamp_us: u64,
        responder_timestamp_us: u64,
    },
    NetworkFeedback {
        rtt_us: u32,
        loss_ppm: u32,
        jitter_us: u32,
    },
    InputEvent(InputEventKind),
    Error {
        code: u16,
        message: String,
    },
    AudioControl {
        target: AudioOutputTarget,
    },
}

/// Where audio should be played during a screen-casting session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioOutputTarget {
    /// Play audio only on the receiver (TV/projector), mute sender.
    #[default]
    ReceiverOnly,
    /// Play audio only on the sender (laptop/phone), do not stream audio.
    SenderOnly,
    /// Play audio on both sender and receiver.
    Both,
    /// Mute audio on both sender and receiver.
    Muted,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum InputEventKind {
    PointerMove { x: f32, y: f32 },
    PointerButton { button: u8, pressed: bool },
    Scroll { dx: f32, dy: f32 },
    Key { keycode: u32, pressed: bool },
}

/// Encodes and decodes versioned control frames.
pub struct ControlFrame;

impl ControlFrame {
    pub fn encode(message: &ControlMessage) -> crate::error::Result<Vec<u8>> {
        let payload = postcard::to_allocvec(message)?;
        let payload_len = u32::try_from(payload.len()).map_err(|_| invalid_frame())?;
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&CONTROL_MAGIC);
        frame.push(CONTROL_VERSION);
        frame.push(kind(message));
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    pub fn decode(frame: &[u8]) -> crate::error::Result<ControlMessage> {
        if frame.len() < HEADER_LEN || frame[..2] != CONTROL_MAGIC {
            return Err(invalid_frame());
        }
        if frame[2] != CONTROL_VERSION {
            return Err(invalid_frame());
        }

        let payload_len = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        if frame.len() - HEADER_LEN != payload_len {
            return Err(invalid_frame());
        }

        let message: ControlMessage = postcard::from_bytes(&frame[HEADER_LEN..])?;
        if frame[3] != kind(&message) {
            return Err(invalid_frame());
        }
        Ok(message)
    }
}

fn kind(message: &ControlMessage) -> u8 {
    match message {
        ControlMessage::Hello { .. } => 0,
        ControlMessage::PairRequest { .. } => 1,
        ControlMessage::PairChallenge { .. } => 2,
        ControlMessage::PairVerify { .. } => 3,
        ControlMessage::PairAck { .. } => 4,
        ControlMessage::DisplayConfigRequest { .. } => 5,
        ControlMessage::DisplayConfigAck { .. } => 6,
        ControlMessage::StreamStart { .. } => 7,
        ControlMessage::StreamStop { .. } => 8,
        ControlMessage::KeyframeRequest { .. } => 9,
        ControlMessage::Ping { .. } => 10,
        ControlMessage::Pong { .. } => 11,
        ControlMessage::NetworkFeedback { .. } => 12,
        ControlMessage::InputEvent(_) => 13,
        ControlMessage::Error { .. } => 14,
        ControlMessage::AudioControl { .. } => 15,
    }
}

fn invalid_frame() -> crate::error::Error {
    postcard::Error::DeserializeBadEncoding.into()
}

#[cfg(test)]
mod tests {
    use super::{AudioOutputTarget, ControlFrame, ControlMessage, SecurityMode, CONTROL_MAGIC};

    fn sample_message() -> ControlMessage {
        ControlMessage::Ping {
            seq: 23,
            timestamp_us: 987_654,
        }
    }

    #[test]
    fn control_frame_round_trip() {
        let message = sample_message();
        let frame = ControlFrame::encode(&message).unwrap();
        assert_eq!(&frame[..2], &CONTROL_MAGIC);
        assert_eq!(frame[2], 1);
        assert_eq!(ControlFrame::decode(&frame).unwrap(), message);
    }

    #[test]
    fn display_config_security_mode_round_trip() {
        let message = ControlMessage::DisplayConfigRequest {
            width: 1920,
            height: 1080,
            fps: 60,
            dpi_scale: 1.0,
            codec: crate::discovery::VideoCodec::H264,
            chroma: crate::discovery::ChromaSubsampling::Yuv420,
            hdr: false,
            virtual_display: true,
            audio_enabled: false,
            audio_codec: crate::discovery::AudioCodec::Opus,
            security_mode: SecurityMode::QuantumSafe,
        };
        let frame = ControlFrame::encode(&message).unwrap();
        assert_eq!(ControlFrame::decode(&frame).unwrap(), message);
    }

    #[test]
    fn audio_control_round_trip() {
        for target in [
            AudioOutputTarget::ReceiverOnly,
            AudioOutputTarget::SenderOnly,
            AudioOutputTarget::Both,
            AudioOutputTarget::Muted,
        ] {
            let msg = ControlMessage::AudioControl { target };
            let frame = ControlFrame::encode(&msg).unwrap();
            assert_eq!(ControlFrame::decode(&frame).unwrap(), msg);
        }
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut frame = ControlFrame::encode(&sample_message()).unwrap();
        frame[0] = b'X';
        assert!(ControlFrame::decode(&frame).is_err());
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut frame = ControlFrame::encode(&sample_message()).unwrap();
        frame[2] = 2;
        assert!(ControlFrame::decode(&frame).is_err());
    }

    #[test]
    fn rejects_truncated_frame() {
        let mut frame = ControlFrame::encode(&sample_message()).unwrap();
        frame.pop();
        assert!(ControlFrame::decode(&frame).is_err());
    }
}
