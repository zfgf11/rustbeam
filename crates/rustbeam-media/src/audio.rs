//! Audio codec traits and pure-Rust IMA ADPCM compression for 48 kHz stereo `f32` PCM.

use thiserror::Error;

/// Standard audio sample rate in Hz (48 kHz).
pub const SAMPLE_RATE: u32 = 48_000;

/// Standard stereo channel count.
pub const CHANNELS: usize = 2;

const HEADER_BYTES: usize = 10;

const INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

/// Errors produced by audio encoders and decoders.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AudioError {
    #[error("invalid stereo PCM sample count: {0} (must be a multiple of 2)")]
    InvalidSampleCount(usize),
    #[error("invalid encoded audio payload: {0}")]
    InvalidPayload(&'static str),
    #[error("audio codec failure: {0}")]
    CodecFailure(&'static str),
}

/// Encodes interleaved 48 kHz stereo `f32` PCM samples (`[L, R, L, R, ...]`).
pub trait AudioEncoder {
    fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, AudioError>;
}

/// Decodes an encoded audio payload into interleaved 48 kHz stereo `f32` PCM samples.
pub trait AudioDecoder {
    fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, AudioError>;
}

/// Raw little-endian `f32` stereo PCM passthrough codec.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcmAudioCodec;

impl AudioEncoder for PcmAudioCodec {
    fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, AudioError> {
        validate_stereo_len(pcm.len())?;
        let mut out = Vec::with_capacity(std::mem::size_of_val(pcm));
        for &sample in pcm {
            out.extend_from_slice(&sample.to_le_bytes());
        }
        Ok(out)
    }
}

impl AudioDecoder for PcmAudioCodec {
    fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, AudioError> {
        let frame_bytes = CHANNELS * std::mem::size_of::<f32>();
        if !packet.len().is_multiple_of(frame_bytes) {
            return Err(AudioError::InvalidPayload(
                "raw PCM packet length must be a multiple of 8 bytes",
            ));
        }
        let mut out = Vec::with_capacity(packet.len() / std::mem::size_of::<f32>());
        let (chunks, _) = packet.as_chunks::<4>();
        for &chunk in chunks {
            out.push(f32::from_le_bytes(chunk));
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AdpcmChannelState {
    predictor: i32,
    step_index: usize,
}

impl AdpcmChannelState {
    fn encode_sample(&mut self, sample: i16) -> u8 {
        let step = STEP_TABLE[self.step_index];
        let mut diff = i32::from(sample) - self.predictor;
        let mut nibble: u8 = 0;
        if diff < 0 {
            nibble = 8;
            diff = -diff;
        }

        let mut delta = step >> 3;
        if diff >= step {
            nibble |= 4;
            diff -= step;
            delta += step;
        }
        if diff >= (step >> 1) {
            nibble |= 2;
            diff -= step >> 1;
            delta += step >> 1;
        }
        if diff >= (step >> 2) {
            nibble |= 1;
            delta += step >> 2;
        }

        if (nibble & 8) != 0 {
            self.predictor -= delta;
        } else {
            self.predictor += delta;
        }
        self.predictor = self
            .predictor
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX));

        let next_index = self.step_index as isize + isize::from(INDEX_TABLE[nibble as usize]);
        self.step_index = next_index.clamp(0, (STEP_TABLE.len() - 1) as isize) as usize;

        nibble & 0x0f
    }

    fn decode_nibble(&mut self, nibble: u8) -> i16 {
        let nibble = nibble & 0x0f;
        let step = STEP_TABLE[self.step_index];

        let mut delta = step >> 3;
        if (nibble & 4) != 0 {
            delta += step;
        }
        if (nibble & 2) != 0 {
            delta += step >> 1;
        }
        if (nibble & 1) != 0 {
            delta += step >> 2;
        }

        if (nibble & 8) != 0 {
            self.predictor -= delta;
        } else {
            self.predictor += delta;
        }
        self.predictor = self
            .predictor
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX));

        let next_index = self.step_index as isize + isize::from(INDEX_TABLE[nibble as usize]);
        self.step_index = next_index.clamp(0, (STEP_TABLE.len() - 1) as isize) as usize;

        self.predictor as i16
    }
}

/// Pure-Rust IMA ADPCM 4:1 stereo audio codec (8:1 vs raw 32-bit float PCM).
///
/// Each packet begins with a 10-byte self-contained header storing the stereo frame
/// count and initial left/right ADPCM predictor states, followed by 1 byte per
/// stereo frame (low nibble = left channel, high nibble = right channel).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompressedAudioCodec {
    left: AdpcmChannelState,
    right: AdpcmChannelState,
}

impl CompressedAudioCodec {
    /// Create a new IMA ADPCM codec instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset internal predictor state.
    pub fn reset(&mut self) {
        self.left = AdpcmChannelState::default();
        self.right = AdpcmChannelState::default();
    }
}

impl AudioEncoder for CompressedAudioCodec {
    fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, AudioError> {
        validate_stereo_len(pcm.len())?;
        if pcm.is_empty() {
            return Ok(Vec::new());
        }

        let frames = pcm.len() / CHANNELS;
        let frame_count = u32::try_from(frames)
            .map_err(|_| AudioError::InvalidPayload("frame count exceeds u32::MAX"))?;

        let mut out = Vec::with_capacity(HEADER_BYTES + frames);
        out.extend_from_slice(&frame_count.to_le_bytes());
        out.extend_from_slice(&(self.left.predictor as i16).to_le_bytes());
        out.push(self.left.step_index as u8);
        out.extend_from_slice(&(self.right.predictor as i16).to_le_bytes());
        out.push(self.right.step_index as u8);

        let (pairs, _) = pcm.as_chunks::<CHANNELS>();
        for &pair in pairs {
            let left_nibble = self.left.encode_sample(f32_to_i16(pair[0]));
            let right_nibble = self.right.encode_sample(f32_to_i16(pair[1]));
            out.push((right_nibble << 4) | left_nibble);
        }

        Ok(out)
    }
}

impl AudioDecoder for CompressedAudioCodec {
    fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, AudioError> {
        if packet.is_empty() {
            return Ok(Vec::new());
        }
        if packet.len() < HEADER_BYTES {
            return Err(AudioError::InvalidPayload("compressed packet too short"));
        }

        let frames = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
        if packet.len() != HEADER_BYTES + frames {
            return Err(AudioError::InvalidPayload(
                "compressed packet length does not match frame header",
            ));
        }

        let left_step = usize::from(packet[6]);
        let right_step = usize::from(packet[9]);
        if left_step >= STEP_TABLE.len() || right_step >= STEP_TABLE.len() {
            return Err(AudioError::InvalidPayload("ADPCM step index out of range"));
        }

        self.left = AdpcmChannelState {
            predictor: i32::from(i16::from_le_bytes([packet[4], packet[5]])),
            step_index: left_step,
        };
        self.right = AdpcmChannelState {
            predictor: i32::from(i16::from_le_bytes([packet[7], packet[8]])),
            step_index: right_step,
        };

        let mut out = Vec::with_capacity(frames * CHANNELS);
        for &byte in &packet[HEADER_BYTES..] {
            let left = self.left.decode_nibble(byte & 0x0f);
            let right = self.right.decode_nibble(byte >> 4);
            out.push(i16_to_f32(left));
            out.push(i16_to_f32(right));
        }

        Ok(out)
    }
}

/// Default Opus target bitrate in bits per second.
#[cfg(feature = "opus")]
pub const OPUS_DEFAULT_BITRATE: u32 = 96_000;

#[cfg(feature = "opus")]
const OPUS_APPLICATION_AUDIO: std::ffi::c_int = 2049;
#[cfg(feature = "opus")]
const OPUS_SET_BITRATE_REQUEST: std::ffi::c_int = 4002;
#[cfg(feature = "opus")]
const OPUS_RESET_STATE: std::ffi::c_int = 4028;
#[cfg(feature = "opus")]
const OPUS_FRAME_SIZES: [usize; 2] = [480, 960];

#[cfg(feature = "opus")]
unsafe extern "C" {
    fn opus_encoder_create(
        sample_rate: std::ffi::c_int,
        channels: std::ffi::c_int,
        application: std::ffi::c_int,
        error: *mut std::ffi::c_int,
    ) -> *mut std::ffi::c_void;
    fn opus_encode_float(
        encoder: *mut std::ffi::c_void,
        pcm: *const f32,
        frame_size: std::ffi::c_int,
        data: *mut u8,
        max_data_bytes: std::ffi::c_int,
    ) -> std::ffi::c_int;
    fn opus_encoder_destroy(encoder: *mut std::ffi::c_void);
    fn opus_encoder_ctl(
        encoder: *mut std::ffi::c_void,
        request: std::ffi::c_int,
        ...
    ) -> std::ffi::c_int;

    fn opus_decoder_create(
        sample_rate: std::ffi::c_int,
        channels: std::ffi::c_int,
        error: *mut std::ffi::c_int,
    ) -> *mut std::ffi::c_void;
    fn opus_decode_float(
        decoder: *mut std::ffi::c_void,
        data: *const u8,
        len: std::ffi::c_int,
        pcm: *mut f32,
        frame_size: std::ffi::c_int,
        decode_fec: std::ffi::c_int,
    ) -> std::ffi::c_int;
    fn opus_decoder_destroy(decoder: *mut std::ffi::c_void);
}

#[cfg(feature = "opus")]
struct OpusEncoder(std::ptr::NonNull<std::ffi::c_void>);

#[cfg(feature = "opus")]
impl OpusEncoder {
    fn create(bitrate: u32) -> Result<Self, AudioError> {
        let mut error = 0;
        // SAFETY: libopus accepts the fixed, valid 48 kHz stereo configuration.
        let raw = unsafe {
            opus_encoder_create(
                SAMPLE_RATE as std::ffi::c_int,
                CHANNELS as std::ffi::c_int,
                OPUS_APPLICATION_AUDIO,
                &mut error,
            )
        };
        let ptr = std::ptr::NonNull::new(raw)
            .ok_or(AudioError::CodecFailure("could not create Opus encoder"))?;
        let encoder = Self(ptr);
        // SAFETY: the encoder pointer is valid and the bitrate request takes an int argument.
        let status = unsafe {
            opus_encoder_ctl(
                encoder.0.as_ptr(),
                OPUS_SET_BITRATE_REQUEST,
                bitrate as std::ffi::c_int,
            )
        };
        if status != 0 {
            return Err(AudioError::CodecFailure("could not set Opus bitrate"));
        }
        Ok(encoder)
    }

    fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, AudioError> {
        let frames = pcm.len() / CHANNELS;
        let frame_size = std::ffi::c_int::try_from(frames)
            .map_err(|_| AudioError::InvalidPayload("Opus frame size is too large"))?;
        let mut clean_pcm = Vec::with_capacity(pcm.len());
        clean_pcm.extend(pcm.iter().map(|sample| {
            if sample.is_finite() {
                sample.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        }));
        let mut packet = vec![0_u8; 4_000];
        // SAFETY: pointers reference initialized input/output buffers, frame_size
        // is validated by the caller, and the encoder is owned by this wrapper.
        let written = unsafe {
            opus_encode_float(
                self.0.as_ptr(),
                clean_pcm.as_ptr(),
                frame_size,
                packet.as_mut_ptr(),
                packet.len() as std::ffi::c_int,
            )
        };
        if written < 0 {
            return Err(AudioError::CodecFailure("Opus encoding failed"));
        }
        packet.truncate(written as usize);
        Ok(packet)
    }

    fn reset(&mut self) {
        // SAFETY: the pointer is a live encoder and reset takes no extra argument.
        let _ = unsafe { opus_encoder_ctl(self.0.as_ptr(), OPUS_RESET_STATE) };
    }
}

#[cfg(feature = "opus")]
impl Drop for OpusEncoder {
    fn drop(&mut self) {
        // SAFETY: this wrapper uniquely owns the encoder and drops it exactly once.
        unsafe { opus_encoder_destroy(self.0.as_ptr()) };
    }
}

#[cfg(feature = "opus")]
struct OpusDecoder(std::ptr::NonNull<std::ffi::c_void>);

#[cfg(feature = "opus")]
impl OpusDecoder {
    fn create() -> Result<Self, AudioError> {
        let mut error = 0;
        // SAFETY: libopus accepts the fixed, valid 48 kHz stereo configuration.
        let raw = unsafe {
            opus_decoder_create(
                SAMPLE_RATE as std::ffi::c_int,
                CHANNELS as std::ffi::c_int,
                &mut error,
            )
        };
        std::ptr::NonNull::new(raw)
            .map(Self)
            .ok_or(AudioError::CodecFailure("could not create Opus decoder"))
    }

    fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, AudioError> {
        let packet_len = std::ffi::c_int::try_from(packet.len())
            .map_err(|_| AudioError::InvalidPayload("Opus packet is too large"))?;
        let mut pcm = vec![0.0_f32; OPUS_FRAME_SIZES[1] * CHANNELS];
        // SAFETY: pointers reference valid buffers, frame_size is the maximum
        // supported frame size, and the decoder is owned by this wrapper.
        let frames = unsafe {
            opus_decode_float(
                self.0.as_ptr(),
                packet.as_ptr(),
                packet_len,
                pcm.as_mut_ptr(),
                OPUS_FRAME_SIZES[1] as std::ffi::c_int,
                0,
            )
        };
        if frames < 0 || frames as usize > OPUS_FRAME_SIZES[1] {
            return Err(AudioError::InvalidPayload("Opus decoding failed"));
        }
        pcm.truncate(frames as usize * CHANNELS);
        Ok(pcm)
    }

    fn reset(&mut self) {
        // Decoding an empty packet with FEC disabled is not a reset; create/reset
        // state through the decoder control request instead.
        // SAFETY: Opus decoder reset request takes no extra argument.
        let _ = unsafe { opus_decoder_ctl(self.0.as_ptr(), OPUS_RESET_STATE) };
    }
}

#[cfg(feature = "opus")]
unsafe extern "C" {
    fn opus_decoder_ctl(
        decoder: *mut std::ffi::c_void,
        request: std::ffi::c_int,
        ...
    ) -> std::ffi::c_int;
}

#[cfg(feature = "opus")]
impl Drop for OpusDecoder {
    fn drop(&mut self) {
        // SAFETY: this wrapper uniquely owns the decoder and drops it exactly once.
        unsafe { opus_decoder_destroy(self.0.as_ptr()) };
    }
}

/// Opus codec for 48 kHz stereo float PCM (10 ms or 20 ms frames).
///
/// This codec uses libopus with the audio application and a default bitrate of
/// 96 kbps. Use [`OpusAudioCodec::with_bitrate`] or [`set_bitrate`](Self::set_bitrate)
/// to configure the target bitrate. A single codec owns independent encoder and
/// decoder state, so it can implement both public codec traits.
#[cfg(feature = "opus")]
pub struct OpusAudioCodec {
    encoder: Option<OpusEncoder>,
    decoder: Option<OpusDecoder>,
}

#[cfg(feature = "opus")]
impl OpusAudioCodec {
    /// Create a new codec at [`OPUS_DEFAULT_BITRATE`].
    ///
    /// If libopus cannot create its state, subsequent encode/decode calls return
    /// an error rather than panicking.
    pub fn new() -> Self {
        Self::create(OPUS_DEFAULT_BITRATE)
    }

    /// Create a codec using a custom bitrate, in bits per second.
    pub fn with_bitrate(bitrate: u32) -> Result<Self, AudioError> {
        if !(500..=512_000).contains(&bitrate) {
            return Err(AudioError::InvalidPayload(
                "Opus bitrate must be 500..=512000",
            ));
        }
        let codec = Self::create(bitrate);
        if codec.encoder.is_some() && codec.decoder.is_some() {
            Ok(codec)
        } else {
            Err(AudioError::CodecFailure("could not initialize Opus codec"))
        }
    }

    fn create(bitrate: u32) -> Self {
        Self {
            encoder: OpusEncoder::create(bitrate).ok(),
            decoder: OpusDecoder::create().ok(),
        }
    }

    /// Change the target encoder bitrate, in bits per second.
    pub fn set_bitrate(&mut self, bitrate: u32) -> Result<(), AudioError> {
        if !(500..=512_000).contains(&bitrate) {
            return Err(AudioError::InvalidPayload(
                "Opus bitrate must be 500..=512000",
            ));
        }
        let encoder = self
            .encoder
            .as_mut()
            .ok_or(AudioError::CodecFailure("Opus encoder is unavailable"))?;
        // SAFETY: the encoder is valid and the bitrate request takes an int argument.
        let status = unsafe {
            opus_encoder_ctl(
                encoder.0.as_ptr(),
                OPUS_SET_BITRATE_REQUEST,
                bitrate as std::ffi::c_int,
            )
        };
        if status != 0 {
            return Err(AudioError::CodecFailure("could not set Opus bitrate"));
        }
        Ok(())
    }

    /// Reset encoder and decoder history without changing the configured bitrate.
    pub fn reset(&mut self) {
        if let Some(encoder) = &mut self.encoder {
            encoder.reset();
        }
        if let Some(decoder) = &mut self.decoder {
            decoder.reset();
        }
    }
}

#[cfg(feature = "opus")]
impl Default for OpusAudioCodec {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "opus")]
impl AudioEncoder for OpusAudioCodec {
    fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, AudioError> {
        validate_stereo_len(pcm.len())?;
        if pcm.is_empty() {
            return Ok(Vec::new());
        }
        let frames = pcm.len() / CHANNELS;
        if !OPUS_FRAME_SIZES.contains(&frames) {
            return Err(AudioError::InvalidPayload(
                "Opus requires exactly 480 or 960 stereo frames",
            ));
        }
        self.encoder
            .as_mut()
            .ok_or(AudioError::CodecFailure("Opus encoder is unavailable"))?
            .encode(pcm)
    }
}

#[cfg(feature = "opus")]
impl AudioDecoder for OpusAudioCodec {
    fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, AudioError> {
        if packet.is_empty() {
            return Ok(Vec::new());
        }
        self.decoder
            .as_mut()
            .ok_or(AudioError::CodecFailure("Opus decoder is unavailable"))?
            .decode(packet)
    }
}

fn validate_stereo_len(len: usize) -> Result<(), AudioError> {
    if !len.is_multiple_of(CHANNELS) {
        return Err(AudioError::InvalidSampleCount(len));
    }
    Ok(())
}

fn f32_to_i16(sample: f32) -> i16 {
    if sample >= 1.0 {
        i16::MAX
    } else if sample <= -1.0 {
        i16::MIN
    } else {
        (sample * f32::from(i16::MAX)).round() as i16
    }
}

fn i16_to_f32(sample: i16) -> f32 {
    (f32::from(sample) / f32::from(i16::MAX)).clamp(-1.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f32::consts::TAU;

    fn generate_stereo_sine(frames: usize, left_hz: f32, right_hz: f32) -> Vec<f32> {
        let mut pcm = Vec::with_capacity(frames * CHANNELS);
        for i in 0..frames {
            let t = i as f32 / SAMPLE_RATE as f32;
            pcm.push(0.6 * (TAU * left_hz * t).sin());
            pcm.push(0.5 * (TAU * right_hz * t).sin());
        }
        pcm
    }

    fn pearson_correlation(a: &[f32], b: &[f32]) -> f32 {
        assert_eq!(a.len(), b.len());
        let n = a.len() as f64;
        let mean_a = a.iter().map(|&x| f64::from(x)).sum::<f64>() / n;
        let mean_b = b.iter().map(|&x| f64::from(x)).sum::<f64>() / n;

        let mut num = 0.0_f64;
        let mut den_a = 0.0_f64;
        let mut den_b = 0.0_f64;
        for (&x, &y) in a.iter().zip(b.iter()) {
            let da = f64::from(x) - mean_a;
            let db = f64::from(y) - mean_b;
            num += da * db;
            den_a += da * da;
            den_b += db * db;
        }
        (num / (den_a.sqrt() * den_b.sqrt())) as f32
    }

    #[test]
    fn pcm_codec_round_trip() {
        let input = generate_stereo_sine(480, 440.0, 880.0);
        let mut codec = PcmAudioCodec;
        let encoded = codec.encode(&input).expect("pcm encode");
        assert_eq!(encoded.len(), input.len() * 4);
        let decoded = codec.decode(&encoded).expect("pcm decode");
        assert_eq!(decoded, input);
    }

    #[test]
    fn compressed_codec_round_trip_correlation_and_bandwidth() {
        // 20 ms at 48 kHz = 960 stereo frames (1920 f32 samples = 7680 raw bytes).
        let input = generate_stereo_sine(960, 440.0, 660.0);
        let mut pcm_codec = PcmAudioCodec;
        let raw_bytes = pcm_codec.encode(&input).expect("raw encode");

        let mut encoder = CompressedAudioCodec::new();
        let mut decoder = CompressedAudioCodec::new();
        let compressed = encoder.encode(&input).expect("adpcm encode");
        let decoded = decoder.decode(&compressed).expect("adpcm decode");

        // Exact round-trip frame/sample count.
        assert_eq!(decoded.len(), input.len());

        // Bandwidth reduction: ~8x vs 32-bit float PCM (well above 4x).
        let ratio = raw_bytes.len() as f32 / compressed.len() as f32;
        assert!(
            ratio >= 4.0,
            "expected >= 4x bandwidth reduction vs f32 PCM, got {ratio:.2}x ({} vs {})",
            raw_bytes.len(),
            compressed.len()
        );

        // High signal correlation per channel.
        let left_in: Vec<f32> = input.iter().step_by(2).copied().collect();
        let left_out: Vec<f32> = decoded.iter().step_by(2).copied().collect();
        let right_in: Vec<f32> = input.iter().skip(1).step_by(2).copied().collect();
        let right_out: Vec<f32> = decoded.iter().skip(1).step_by(2).copied().collect();

        let corr_left = pearson_correlation(&left_in, &left_out);
        let corr_right = pearson_correlation(&right_in, &right_out);
        assert!(corr_left > 0.99, "left correlation too low: {corr_left}");
        assert!(corr_right > 0.99, "right correlation too low: {corr_right}");
    }

    #[test]
    fn compressed_codec_rejects_invalid_inputs() {
        let mut codec = CompressedAudioCodec::new();
        assert_eq!(
            codec.encode(&[0.1, 0.2, 0.3]),
            Err(AudioError::InvalidSampleCount(3))
        );
        assert!(matches!(
            codec.decode(&[1, 2, 3]),
            Err(AudioError::InvalidPayload(_))
        ));
    }
}

#[cfg(all(test, feature = "opus"))]
mod opus_tests {
    use super::*;

    fn correlation(a: &[f32], b: &[f32]) -> f64 {
        let count = a.len() as f64;
        let mean_a = a.iter().map(|&sample| f64::from(sample)).sum::<f64>() / count;
        let mean_b = b.iter().map(|&sample| f64::from(sample)).sum::<f64>() / count;
        let (mut covariance, mut variance_a, mut variance_b) = (0.0, 0.0, 0.0);
        for (&sample_a, &sample_b) in a.iter().zip(b) {
            let centered_a = f64::from(sample_a) - mean_a;
            let centered_b = f64::from(sample_b) - mean_b;
            covariance += centered_a * centered_b;
            variance_a += centered_a * centered_a;
            variance_b += centered_b * centered_b;
        }
        covariance / (variance_a.sqrt() * variance_b.sqrt())
    }

    #[test]
    fn opus_440_hz_stereo_round_trip_compresses_with_low_error() {
        let frames = 960;
        let mut input = Vec::with_capacity(frames * CHANNELS);
        for frame in 0..frames {
            let time = frame as f32 / SAMPLE_RATE as f32;
            let sample = 0.55 * (std::f32::consts::TAU * 440.0 * time).sin();
            input.extend_from_slice(&[sample, sample]);
        }

        let mut codec = OpusAudioCodec::new();
        let packet = codec.encode(&input).expect("Opus encoding");
        let decoded = codec.decode(&packet).expect("Opus decoding");
        assert_eq!(decoded.len(), input.len());
        assert!(decoded.iter().all(|sample| sample.is_finite()));

        let raw_pcm_bytes = input.len() * std::mem::size_of::<f32>();
        let compression_ratio = raw_pcm_bytes as f64 / packet.len() as f64;
        assert!(
            packet.len() < raw_pcm_bytes,
            "Opus packet ({} bytes) should be smaller than raw PCM ({} bytes)",
            packet.len(),
            raw_pcm_bytes
        );

        // Opus has algorithmic lookahead, so compare the round-trip after
        // compensating for its codec delay (up to 10 ms for this frame size).
        let mut best_alignment: Option<(f64, &[f32], &[f32])> = None;
        for frame_offset in -480_i32..=480 {
            let (aligned_input, aligned_decoded) = if frame_offset >= 0 {
                let offset = frame_offset as usize * CHANNELS;
                (&input[..input.len() - offset], &decoded[offset..])
            } else {
                let offset = (-frame_offset) as usize * CHANNELS;
                (&input[offset..], &decoded[..decoded.len() - offset])
            };
            let candidate = correlation(aligned_input, aligned_decoded);
            if best_alignment
                .as_ref()
                .is_none_or(|(best, _, _)| candidate > *best)
            {
                best_alignment = Some((candidate, aligned_input, aligned_decoded));
            }
        }
        let (correlation, aligned_input, aligned_decoded) =
            best_alignment.expect("at least one overlapping alignment");
        let rms_error = aligned_input
            .iter()
            .zip(aligned_decoded)
            .map(|(&original, &reconstructed)| {
                let error = f64::from(original - reconstructed);
                error * error
            })
            .sum::<f64>()
            / aligned_input.len() as f64;
        let rms_error = rms_error.sqrt();
        assert!(correlation > 0.98, "correlation too low: {correlation}");
        assert!(rms_error < 0.1, "RMS error too high: {rms_error}");
        assert!(
            compression_ratio > 4.0,
            "compression ratio too low: {compression_ratio}"
        );
        println!("Opus compression ratio: {compression_ratio:.2}x");

        codec.reset();
        let short_frame: Vec<f32> = (0..480)
            .flat_map(|frame| {
                let time = frame as f32 / SAMPLE_RATE as f32;
                let sample = 0.55 * (std::f32::consts::TAU * 440.0 * time).sin();
                [sample, sample]
            })
            .collect();
        let short_packet = codec.encode(&short_frame).expect("10 ms Opus encoding");
        let short_decoded = codec.decode(&short_packet).expect("10 ms Opus decoding");
        assert_eq!(short_decoded.len(), short_frame.len());
    }
}
