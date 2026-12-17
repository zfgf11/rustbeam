//! Minimal media capture and codec adapters used by VectorBeam network tools.

pub mod audio;

use thiserror::Error;

#[cfg(feature = "opus")]
pub use audio::OpusAudioCodec;
pub use audio::{AudioDecoder, AudioEncoder, AudioError, CompressedAudioCodec, PcmAudioCodec};
pub use vectorbeam::{FramePacketizer, FrameReassembler, ReassembledFrame};

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MediaError {
    #[error("invalid encoded frame dimensions")]
    InvalidDimensions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub keyframe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticCapturer {
    pub width: u16,
    pub height: u16,
    pub fps: u16,
}

impl SyntheticCapturer {
    pub fn new(width: u16, height: u16, fps: u16) -> Self {
        Self { width, height, fps }
    }

    pub fn capture(&mut self, frame_id: u32) -> Result<EncodedFrame, MediaError> {
        if self.width == 0 || self.height == 0 {
            return Err(MediaError::InvalidDimensions);
        }
        let pixels = (self.width as usize).saturating_mul(self.height as usize);
        let mut data = Vec::with_capacity(pixels.div_ceil(16));
        for index in 0..pixels.div_ceil(16) {
            let value = ((index as u32).wrapping_mul(37).wrapping_add(frame_id * 11) & 0xff) as u8;
            data.push(value);
        }
        Ok(EncodedFrame {
            data,
            keyframe: frame_id == 0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFrame {
    pub data: Vec<u8>,
    pub width: u16,
    pub height: u16,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PassthroughCodec;

impl PassthroughCodec {
    pub fn encode(&mut self, frame: &EncodedFrame) -> EncodedFrame {
        frame.clone()
    }

    pub fn decode(
        &mut self,
        frame: &EncodedFrame,
        width: u16,
        height: u16,
    ) -> Result<DecodedFrame, MediaError> {
        if width == 0 || height == 0 {
            return Err(MediaError::InvalidDimensions);
        }
        Ok(DecodedFrame {
            data: frame.data.clone(),
            width,
            height,
        })
    }
}
