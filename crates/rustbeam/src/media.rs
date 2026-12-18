use std::collections::{BTreeMap, VecDeque};

use crate::crypto::PacketCipher;
use crate::error::{Error, Result};
use crate::fec::{FecScheme, ReedSolomonFec, XorFec};

pub const MEDIA_MAGIC: [u8; 2] = *b"VM";
pub const DEFAULT_MAX_SHARD_PAYLOAD: usize = 1200;
/// Maximum number of data shards permitted in a single media frame.
pub const MAX_DATA_SHARDS: u16 = 4096;
/// Maximum number of parity shards permitted in a single media frame.
pub const MAX_PARITY_SHARDS: u16 = 256;

pub mod flags {
    pub const KEYFRAME: u8 = 0x01;
    pub const END_OF_FRAME: u8 = 0x02;
    pub const FEC_PARITY: u8 = 0x04;
    pub const ENCRYPTED: u8 = 0x08;
}

pub mod stream_id {
    pub const VIDEO: u8 = 0;
    pub const AUDIO: u8 = 1;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaPacketHeader {
    pub magic: [u8; 2],
    pub flags: u8,
    pub stream_id: u8,
    pub frame_id: u32,
    pub timestamp_us: u64,
    pub shard_index: u16,
    pub data_shards: u16,
    pub parity_shards: u16,
    pub payload_len: u16,
}

impl MediaPacketHeader {
    pub const HEADER_LEN: usize = 24;

    pub fn to_bytes(&self) -> [u8; Self::HEADER_LEN] {
        let mut bytes = [0u8; Self::HEADER_LEN];
        bytes[0..2].copy_from_slice(&self.magic);
        bytes[2] = self.flags;
        bytes[3] = self.stream_id;
        bytes[4..8].copy_from_slice(&self.frame_id.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.timestamp_us.to_be_bytes());
        bytes[16..18].copy_from_slice(&self.shard_index.to_be_bytes());
        bytes[18..20].copy_from_slice(&self.data_shards.to_be_bytes());
        bytes[20..22].copy_from_slice(&self.parity_shards.to_be_bytes());
        bytes[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(Error::BufferTooSmall {
                needed: Self::HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0..2] != MEDIA_MAGIC {
            return Err(Error::InvalidMagic);
        }
        let header = Self {
            magic: [bytes[0], bytes[1]],
            flags: bytes[2],
            stream_id: bytes[3],
            frame_id: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            timestamp_us: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            shard_index: u16::from_be_bytes(bytes[16..18].try_into().unwrap()),
            data_shards: u16::from_be_bytes(bytes[18..20].try_into().unwrap()),
            parity_shards: u16::from_be_bytes(bytes[20..22].try_into().unwrap()),
            payload_len: u16::from_be_bytes(bytes[22..24].try_into().unwrap()),
        };
        if header.data_shards == 0 {
            return Err(Error::InvalidPacket(
                "media packet declares zero data shards".into(),
            ));
        }
        Ok(header)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaPacket {
    pub header: MediaPacketHeader,
    pub payload: Vec<u8>,
}

impl MediaPacket {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MediaPacketHeader::HEADER_LEN + self.payload.len());
        bytes.extend_from_slice(&self.header.to_bytes());
        bytes.extend_from_slice(&self.payload);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let header = MediaPacketHeader::from_bytes(bytes)?;
        validate_header(&header)?;
        let payload = &bytes[MediaPacketHeader::HEADER_LEN..];
        if payload.len() != header.payload_len as usize {
            return Err(Error::InvalidPacket(
                "media payload length does not match header".into(),
            ));
        }
        Ok(Self {
            header,
            payload: payload.to_vec(),
        })
    }
}

pub struct FramePacketizer {
    max_shard_payload: usize,
    parity_shards: u16,
}

impl FramePacketizer {
    pub fn new(max_shard_payload: usize, fec_enabled: bool) -> Self {
        Self::with_parity_shards(max_shard_payload, u16::from(fec_enabled))
    }

    pub fn with_parity_shards(max_shard_payload: usize, parity_shards: u16) -> Self {
        Self {
            max_shard_payload: max_shard_payload.max(1),
            parity_shards,
        }
    }

    pub fn packetize(
        &self,
        stream_id: u8,
        frame_id: u32,
        timestamp_us: u64,
        keyframe: bool,
        data: &[u8],
        cipher: Option<&PacketCipher>,
    ) -> Result<Vec<MediaPacket>> {
        // The configured limit is for plaintext chunks. Keep wire lengths representable.
        let encryption_overhead = if cipher.is_some() { 16 } else { 0 };
        let shard_size = self
            .max_shard_payload
            .saturating_sub(encryption_overhead)
            .min(u16::MAX as usize - encryption_overhead)
            .max(1);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(shard_size).collect()
        };
        if chunks.len() > MAX_DATA_SHARDS as usize {
            return Err(Error::InvalidPacket("frame has too many shards".into()));
        }
        let data_count = chunks.len() as u16;
        let parity_count = self.parity_shards;
        if parity_count > MAX_PARITY_SHARDS
            || data_count as usize + parity_count as usize > u16::MAX as usize + 1
        {
            return Err(Error::InvalidPacket(
                "frame has too many total shards".into(),
            ));
        }
        let mut packets = Vec::with_capacity(chunks.len() + parity_count as usize);
        let mut wire_data = Vec::with_capacity(chunks.len());
        for (index, plaintext) in chunks.iter().enumerate() {
            let mut packet_flags = if keyframe { flags::KEYFRAME } else { 0 };
            if index + 1 == chunks.len() {
                packet_flags |= flags::END_OF_FRAME;
            }
            let encrypted = cipher.is_some();
            if encrypted {
                packet_flags |= flags::ENCRYPTED;
            }
            let payload_len = plaintext.len() + if encrypted { 16 } else { 0 };
            if payload_len > u16::MAX as usize {
                return Err(Error::InvalidPacket("shard payload is too large".into()));
            }
            let header = MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: packet_flags,
                stream_id,
                frame_id,
                timestamp_us,
                shard_index: index as u16,
                data_shards: data_count,
                parity_shards: parity_count,
                payload_len: payload_len as u16,
            };
            let payload = match cipher {
                Some(cipher) => cipher.encrypt(
                    0x01,
                    stream_id,
                    frame_id,
                    index as u16,
                    &header.to_bytes(),
                    plaintext,
                )?,
                None => plaintext.to_vec(),
            };
            wire_data.push(payload.clone());
            packets.push(MediaPacket { header, payload });
        }
        if parity_count > 0 {
            let shard_refs: Vec<&[u8]> = wire_data.iter().map(Vec::as_slice).collect();
            let parity_bytes = if parity_count == 1 {
                vec![XorFec.encode_parity(&shard_refs)?]
            } else {
                ReedSolomonFec::encode_parity_shards(&shard_refs, parity_count as usize)?
            };
            let mut metadata = Vec::with_capacity(2 + chunks.len() * 2);
            metadata.extend_from_slice(&data_count.to_be_bytes());
            for shard in &wire_data {
                let len = u16::try_from(shard.len()).map_err(|_| {
                    Error::InvalidPacket("FEC shard length exceeds protocol limit".into())
                })?;
                metadata.extend_from_slice(&len.to_be_bytes());
            }
            for (index, parity_shard) in parity_bytes.into_iter().enumerate() {
                let mut parity_payload = metadata.clone();
                parity_payload.extend_from_slice(&parity_shard);
                let payload_len = u16::try_from(parity_payload.len()).map_err(|_| {
                    Error::InvalidPacket("FEC parity payload exceeds protocol limit".into())
                })?;
                let shard_index = data_count
                    .checked_add(index as u16)
                    .ok_or_else(|| Error::InvalidPacket("parity shard index overflow".into()))?;
                let parity_header = MediaPacketHeader {
                    magic: MEDIA_MAGIC,
                    flags: (if keyframe { flags::KEYFRAME } else { 0 })
                        | (if cipher.is_some() {
                            flags::ENCRYPTED
                        } else {
                            0
                        })
                        | flags::FEC_PARITY
                        | flags::END_OF_FRAME,
                    stream_id,
                    frame_id,
                    timestamp_us,
                    shard_index,
                    data_shards: data_count,
                    parity_shards: parity_count,
                    payload_len,
                };
                packets.push(MediaPacket {
                    header: parity_header,
                    payload: parity_payload,
                });
            }
        }
        Ok(packets)
    }
}

impl Default for FramePacketizer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SHARD_PAYLOAD, true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassembledFrame {
    pub stream_id: u8,
    pub frame_id: u32,
    pub timestamp_us: u64,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

struct IncompleteFrame {
    flags: u8,
    timestamp_us: u64,
    data_shards: u16,
    parity_shards: u16,
    shards: Vec<Option<MediaPacket>>,
    parity: Vec<Option<MediaPacket>>,
}

const MAX_COMPLETED_FRAMES: usize = 64;

pub struct FrameReassembler {
    frames: BTreeMap<(u8, u32), IncompleteFrame>,
    completed: VecDeque<(u8, u32)>,
    needs_keyframe: bool,
    max_incomplete_frames: usize,
}

impl FrameReassembler {
    pub fn new() -> Self {
        Self {
            frames: BTreeMap::new(),
            completed: VecDeque::with_capacity(MAX_COMPLETED_FRAMES),
            needs_keyframe: false,
            max_incomplete_frames: 8,
        }
    }

    pub fn push_packet(
        &mut self,
        packet: MediaPacket,
        cipher: Option<&PacketCipher>,
    ) -> Result<Option<ReassembledFrame>> {
        validate_packet(&packet)?;
        let header = packet.header;
        if cipher.is_some() && header.flags & flags::ENCRYPTED == 0 {
            return Err(Error::Crypto(
                "unencrypted media packet rejected in encrypted session".into(),
            ));
        }
        let key = (header.stream_id, header.frame_id);
        if self.completed.contains(&key) {
            return Ok(None);
        }
        if !self.frames.contains_key(&key) {
            if self.frames.len() >= self.max_incomplete_frames {
                if let Some(oldest) = self.frames.keys().next().copied() {
                    self.frames.remove(&oldest);
                    self.needs_keyframe = true;
                }
            }
            self.frames.insert(
                key,
                IncompleteFrame {
                    flags: header.flags & flags::KEYFRAME,
                    timestamp_us: header.timestamp_us,
                    data_shards: header.data_shards,
                    parity_shards: header.parity_shards,
                    shards: vec![None; header.data_shards as usize],
                    parity: vec![None; header.parity_shards as usize],
                },
            );
        }
        let state = self.frames.get_mut(&key).expect("frame was inserted");
        if state.timestamp_us != header.timestamp_us
            || state.data_shards != header.data_shards
            || state.parity_shards != header.parity_shards
        {
            return Err(Error::InvalidPacket(
                "inconsistent metadata for media frame".into(),
            ));
        }
        if header.flags & flags::FEC_PARITY != 0 {
            let parity_index = (header.shard_index - header.data_shards) as usize;
            if state.parity[parity_index].is_none() {
                state.parity[parity_index] = Some(packet);
            }
        } else {
            let slot = &mut state.shards[header.shard_index as usize];
            if slot.is_none() {
                *slot = Some(packet);
            }
        }

        let state = self.frames.get(&key).expect("frame remains present");
        let missing: Vec<usize> = state
            .shards
            .iter()
            .enumerate()
            .filter_map(|(i, shard)| shard.is_none().then_some(i))
            .collect();
        let received_data_count = state.shards.iter().filter(|shard| shard.is_some()).count();
        let received_parity_count = state.parity.iter().filter(|shard| shard.is_some()).count();
        let can_recover = if state.parity_shards == 1 {
            missing.len() == 1 && received_parity_count > 0
        } else if state.parity_shards >= 2 {
            !missing.is_empty()
                && received_data_count + received_parity_count >= state.data_shards as usize
        } else {
            false
        };
        if !missing.is_empty() && !can_recover {
            return Ok(None);
        }

        if can_recover {
            if state.parity_shards == 1 {
                self.recover_one(key, missing[0])?;
            } else {
                self.recover_many(key)?;
            }
        }
        let state = self.frames.get(&key).expect("frame remains present");
        if state.shards.iter().any(Option::is_none) {
            return Ok(None);
        }
        let mut data = Vec::new();
        for shard in state.shards.iter().flatten() {
            let plaintext = decode_data_shard(shard, cipher)?;
            data.extend_from_slice(&plaintext);
        }
        let frame = ReassembledFrame {
            stream_id: key.0,
            frame_id: key.1,
            timestamp_us: state.timestamp_us,
            keyframe: state.flags & flags::KEYFRAME != 0,
            data,
        };
        self.frames.remove(&key);
        if self.completed.len() >= MAX_COMPLETED_FRAMES {
            self.completed.pop_front();
        }
        self.completed.push_back(key);
        Ok(Some(frame))
    }

    pub fn take_needs_keyframe(&mut self) -> bool {
        std::mem::take(&mut self.needs_keyframe)
    }

    fn recover_one(&mut self, key: (u8, u32), missing_index: usize) -> Result<()> {
        let state = self.frames.get_mut(&key).expect("frame exists");
        let parity_packet = state
            .parity
            .iter()
            .flatten()
            .next()
            .expect("recovery requires parity");
        if parity_packet.payload.len() < 2 {
            return Err(Error::FecRecoveryFailed("truncated parity metadata".into()));
        }
        let count =
            u16::from_be_bytes([parity_packet.payload[0], parity_packet.payload[1]]) as usize;
        if count != state.data_shards as usize || parity_packet.payload.len() < 2 + count * 2 {
            return Err(Error::FecRecoveryFailed(
                "invalid parity length table".into(),
            ));
        }
        let mut lengths = Vec::with_capacity(count);
        for index in 0..count {
            let at = 2 + index * 2;
            lengths.push(u16::from_be_bytes([
                parity_packet.payload[at],
                parity_packet.payload[at + 1],
            ]) as usize);
        }
        let parity_bytes = &parity_packet.payload[2 + count * 2..];
        let expected_len = *lengths
            .get(missing_index)
            .ok_or_else(|| Error::FecRecoveryFailed("missing shard length is absent".into()))?;
        if expected_len > parity_bytes.len() {
            return Err(Error::FecRecoveryFailed(
                "recovered shard is longer than parity data".into(),
            ));
        }
        // Use the advertised length table instead of XorFec's trailing-zero
        // heuristic, which cannot safely trim ciphertext shards.
        let mut recovered = parity_bytes.to_vec();
        for shard in state.shards.iter().flatten() {
            if shard.payload.len() > recovered.len() {
                return Err(Error::FecRecoveryFailed(
                    "data shard is longer than parity data".into(),
                ));
            }
            for (index, byte) in shard.payload.iter().enumerate() {
                recovered[index] ^= byte;
            }
        }
        recovered.truncate(expected_len);
        let parity_header = parity_packet.header;
        let mut recovered_flags = parity_header.flags & flags::KEYFRAME;
        if missing_index + 1 == count {
            recovered_flags |= flags::END_OF_FRAME;
        }
        // The parity header carries this bit only as metadata for a recovered shard.
        recovered_flags |= parity_header.flags & flags::ENCRYPTED;
        let header = MediaPacketHeader {
            magic: MEDIA_MAGIC,
            flags: recovered_flags,
            stream_id: key.0,
            frame_id: key.1,
            timestamp_us: state.timestamp_us,
            shard_index: missing_index as u16,
            data_shards: state.data_shards,
            parity_shards: state.parity_shards,
            payload_len: expected_len as u16,
        };
        state.shards[missing_index] = Some(MediaPacket {
            header,
            payload: recovered,
        });
        Ok(())
    }

    fn recover_many(&mut self, key: (u8, u32)) -> Result<()> {
        let state = self.frames.get_mut(&key).expect("frame exists");
        let parity_packet = state.parity.iter().flatten().next().ok_or_else(|| {
            Error::FecRecoveryFailed("no Reed-Solomon parity is available".into())
        })?;
        let count = state.data_shards as usize;
        let metadata_len = 2 + count * 2;
        if parity_packet.payload.len() < metadata_len {
            return Err(Error::FecRecoveryFailed("truncated parity metadata".into()));
        }
        let declared_count =
            u16::from_be_bytes([parity_packet.payload[0], parity_packet.payload[1]]) as usize;
        if declared_count != count {
            return Err(Error::FecRecoveryFailed(
                "invalid parity length table".into(),
            ));
        }
        let metadata = &parity_packet.payload[..metadata_len];
        let mut lengths = Vec::with_capacity(count);
        for index in 0..count {
            let at = 2 + index * 2;
            lengths.push(u16::from_be_bytes([
                parity_packet.payload[at],
                parity_packet.payload[at + 1],
            ]) as usize);
        }

        let mut shards: Vec<Option<Vec<u8>>> = state
            .shards
            .iter()
            .map(|shard| shard.as_ref().map(|packet| packet.payload.clone()))
            .collect();
        for parity in &state.parity {
            if let Some(packet) = parity {
                if packet.payload.len() < metadata_len
                    || packet.payload[..metadata_len] != *metadata
                {
                    return Err(Error::FecRecoveryFailed(
                        "inconsistent Reed-Solomon parity metadata".into(),
                    ));
                }
                shards.push(Some(packet.payload[metadata_len..].to_vec()));
            } else {
                shards.push(None);
            }
        }
        ReedSolomonFec::recover_shards(
            &mut shards,
            state.data_shards as usize,
            state.parity_shards as usize,
        )?;

        for index in 0..count {
            if state.shards[index].is_some() {
                continue;
            }
            let mut payload = shards[index].take().ok_or_else(|| {
                Error::FecRecoveryFailed("data shard was not reconstructed".into())
            })?;
            let expected_len = lengths[index];
            if expected_len > payload.len() {
                return Err(Error::FecRecoveryFailed(
                    "recovered shard is shorter than its advertised length".into(),
                ));
            }
            payload.truncate(expected_len);
            let parity_header = parity_packet.header;
            let mut recovered_flags = parity_header.flags & (flags::KEYFRAME | flags::ENCRYPTED);
            if index + 1 == count {
                recovered_flags |= flags::END_OF_FRAME;
            }
            let payload_len = u16::try_from(payload.len()).map_err(|_| {
                Error::FecRecoveryFailed("recovered shard exceeds protocol limit".into())
            })?;
            let header = MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: recovered_flags,
                stream_id: key.0,
                frame_id: key.1,
                timestamp_us: state.timestamp_us,
                shard_index: index as u16,
                data_shards: state.data_shards,
                parity_shards: state.parity_shards,
                payload_len,
            };
            state.shards[index] = Some(MediaPacket { header, payload });
        }
        Ok(())
    }
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_header(header: &MediaPacketHeader) -> Result<()> {
    if header.magic != MEDIA_MAGIC {
        return Err(Error::InvalidMagic);
    }
    if header.data_shards == 0 || header.data_shards > MAX_DATA_SHARDS {
        return Err(Error::InvalidPacket(
            "media packet data shard count is out of bounds".into(),
        ));
    }
    if header.parity_shards > MAX_PARITY_SHARDS {
        return Err(Error::InvalidPacket(
            "media packet parity shard count is out of bounds".into(),
        ));
    }
    if header.shard_index as usize >= header.data_shards as usize + header.parity_shards as usize {
        return Err(Error::InvalidPacket(
            "media shard index is out of range".into(),
        ));
    }
    if header.flags & flags::FEC_PARITY != 0 {
        if header.shard_index < header.data_shards || header.parity_shards == 0 {
            return Err(Error::InvalidPacket(
                "invalid FEC parity shard index".into(),
            ));
        }
    } else if header.shard_index >= header.data_shards {
        return Err(Error::InvalidPacket(
            "data shard index is out of range".into(),
        ));
    }
    Ok(())
}

fn validate_packet(packet: &MediaPacket) -> Result<()> {
    validate_header(&packet.header)?;
    if packet.payload.len() != packet.header.payload_len as usize {
        return Err(Error::InvalidPacket(
            "media payload length does not match header".into(),
        ));
    }
    Ok(())
}

fn decode_data_shard(packet: &MediaPacket, cipher: Option<&PacketCipher>) -> Result<Vec<u8>> {
    if packet.header.flags & flags::ENCRYPTED != 0 {
        let cipher = cipher
            .ok_or_else(|| Error::Crypto("encrypted media packet requires a cipher".into()))?;
        cipher.decrypt(
            0x01,
            packet.header.stream_id,
            packet.header.frame_id,
            packet.header.shard_index,
            &packet.header.to_bytes(),
            &packet.payload,
        )
    } else if cipher.is_some() {
        Err(Error::Crypto(
            "unencrypted media packet rejected in encrypted session".into(),
        ))
    } else {
        Ok(packet.payload.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let header = MediaPacketHeader {
            magic: MEDIA_MAGIC,
            flags: flags::KEYFRAME | flags::END_OF_FRAME,
            stream_id: stream_id::VIDEO,
            frame_id: 0x1234_5678,
            timestamp_us: 0x0102_0304_0506_0708,
            shard_index: 2,
            data_shards: 3,
            parity_shards: 1,
            payload_len: 99,
        };
        assert_eq!(
            MediaPacketHeader::from_bytes(&header.to_bytes()).unwrap(),
            header
        );
    }

    #[test]
    fn multi_shard_packetize_and_reassemble() {
        let packetizer = FramePacketizer::new(4, false);
        let packets = packetizer
            .packetize(stream_id::VIDEO, 1, 123, true, b"abcdefghij", None)
            .unwrap();
        let mut reassembler = FrameReassembler::new();
        let mut frame = None;
        for packet in packets {
            frame = reassembler.push_packet(packet, None).unwrap().or(frame);
        }
        assert_eq!(frame.unwrap().data, b"abcdefghij");
    }

    #[test]
    fn out_of_order_and_duplicate_packets_are_supported() {
        let packets = FramePacketizer::new(3, false)
            .packetize(stream_id::AUDIO, 2, 456, false, b"01234567", None)
            .unwrap();
        let mut reassembler = FrameReassembler::new();
        assert!(reassembler
            .push_packet(packets[2].clone(), None)
            .unwrap()
            .is_none());
        assert!(reassembler
            .push_packet(packets[0].clone(), None)
            .unwrap()
            .is_none());
        assert!(reassembler
            .push_packet(packets[0].clone(), None)
            .unwrap()
            .is_none());
        let frame = reassembler
            .push_packet(packets[1].clone(), None)
            .unwrap()
            .unwrap();
        assert_eq!(frame.data, b"01234567");
    }

    #[test]
    fn encrypted_fec_recovers_one_dropped_shard() {
        let cipher = PacketCipher::new(&[0x5a; 32]);
        let packets = FramePacketizer::new(5, true)
            .packetize(
                stream_id::VIDEO,
                3,
                789,
                true,
                b"encrypted frame data",
                Some(&cipher),
            )
            .unwrap();
        let mut reassembler = FrameReassembler::new();
        let mut result = None;
        for (index, packet) in packets.into_iter().enumerate() {
            if index != 1 {
                result = reassembler
                    .push_packet(packet, Some(&cipher))
                    .unwrap()
                    .or(result);
            }
        }
        assert_eq!(result.unwrap().data, b"encrypted frame data");
    }

    #[test]
    fn encrypted_rs_fec_recovers_two_dropped_shards() {
        let cipher = PacketCipher::new(&[0x5a; 32]);
        let data = vec![b'R'; 140];
        let packets = FramePacketizer::with_parity_shards(64, 2)
            .packetize(stream_id::VIDEO, 4, 987, true, &data, Some(&cipher))
            .unwrap();
        let data_count = packets[0].header.data_shards as usize;
        assert!(data_count >= 3);

        let mut reassembler = FrameReassembler::new();
        let mut result = None;
        for (index, packet) in packets.into_iter().enumerate() {
            if index != 1 && index != 2 {
                result = reassembler
                    .push_packet(packet, Some(&cipher))
                    .unwrap()
                    .or(result);
            }
        }
        assert_eq!(result.unwrap().data, data);
    }

    #[test]
    fn evicting_stale_frames_requests_a_keyframe() {
        let packetizer = FramePacketizer::new(10, false);
        let mut reassembler = FrameReassembler::new();
        for frame_id in 1..=9 {
            let packet = packetizer
                .packetize(
                    stream_id::VIDEO,
                    frame_id,
                    frame_id as u64,
                    false,
                    b"more than two shards",
                    None,
                )
                .unwrap()
                .remove(0);
            assert!(reassembler.push_packet(packet, None).unwrap().is_none());
        }
        assert!(reassembler.take_needs_keyframe());
        assert!(!reassembler.take_needs_keyframe());
    }

    #[test]
    fn deduplicates_trailing_parity_packets_for_completed_frame() {
        let packets = FramePacketizer::with_parity_shards(1200, 2)
            .packetize(
                stream_id::VIDEO,
                42,
                1234,
                true,
                b"single shard frame",
                None,
            )
            .unwrap();
        assert_eq!(packets.len(), 3);

        let mut reassembler = FrameReassembler::new();
        let first = reassembler.push_packet(packets[0].clone(), None).unwrap();
        assert!(first.is_some());
        assert_eq!(first.unwrap().data, b"single shard frame");

        assert!(reassembler
            .push_packet(packets[1].clone(), None)
            .unwrap()
            .is_none());
        assert!(reassembler
            .push_packet(packets[2].clone(), None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn rejects_unencrypted_packet_in_encrypted_session() {
        let cipher = PacketCipher::new(&[0x33; 32]);
        let packet = MediaPacket {
            header: MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: flags::KEYFRAME | flags::END_OF_FRAME,
                stream_id: stream_id::VIDEO,
                frame_id: 99,
                timestamp_us: 1000,
                shard_index: 0,
                data_shards: 1,
                parity_shards: 0,
                payload_len: 5,
            },
            payload: b"hello".to_vec(),
        };
        let mut reassembler = FrameReassembler::new();
        assert!(matches!(
            reassembler.push_packet(packet, Some(&cipher)),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn rejects_out_of_bounds_shard_counts_and_parity_index() {
        let too_many_data = MediaPacket {
            header: MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: 0,
                stream_id: stream_id::VIDEO,
                frame_id: 1,
                timestamp_us: 1,
                shard_index: 0,
                data_shards: MAX_DATA_SHARDS + 1,
                parity_shards: 0,
                payload_len: 1,
            },
            payload: vec![1],
        };
        assert!(MediaPacket::from_bytes(&too_many_data.to_bytes()).is_err());
        let mut reassembler = FrameReassembler::new();
        assert!(reassembler.push_packet(too_many_data, None).is_err());

        let too_many_parity = MediaPacket {
            header: MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: 0,
                stream_id: stream_id::VIDEO,
                frame_id: 2,
                timestamp_us: 2,
                shard_index: 0,
                data_shards: 1,
                parity_shards: MAX_PARITY_SHARDS + 1,
                payload_len: 1,
            },
            payload: vec![1],
        };
        assert!(MediaPacket::from_bytes(&too_many_parity.to_bytes()).is_err());
        assert!(reassembler.push_packet(too_many_parity, None).is_err());

        let bad_parity_index = MediaPacket {
            header: MediaPacketHeader {
                magic: MEDIA_MAGIC,
                flags: flags::FEC_PARITY,
                stream_id: stream_id::VIDEO,
                frame_id: 3,
                timestamp_us: 3,
                shard_index: 5,
                data_shards: 2,
                parity_shards: 1,
                payload_len: 1,
            },
            payload: vec![1],
        };
        assert!(MediaPacket::from_bytes(&bad_parity_index.to_bytes()).is_err());
    }
}
