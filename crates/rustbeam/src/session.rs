//! Multi-client split-screen session management and control messaging.
//!
//! Enables multiple senders to connect to a single receiver simultaneously
//! (iProjection-style), assigning each client a unique non-zero [`StreamId`]
//! and managing split-screen layouts, focus, slot swapping, and stream state.
//!
//! Wire framing uses a distinct magic prefix ([`MULTI_CLIENT_MAGIC`]) so it
//! never collides with existing v1 control (`VB`) or media (`VM`) frames.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Two-byte magic prefix for multi-client split-screen control frames.
pub const MULTI_CLIENT_MAGIC: [u8; 2] = *b"VS";
/// Current wire format version for multi-client control frames.
pub const MULTI_CLIENT_VERSION: u8 = 1;
/// Default maximum number of simultaneous senders in a split-screen session.
pub const DEFAULT_MAX_CLIENTS: usize = 4;
/// Maximum permitted serialized payload length for a multi-client frame.
pub const MAX_MULTI_CLIENT_PAYLOAD_LEN: usize = 64 * 1024;
/// Maximum permitted UTF-8 byte length for a client label.
pub const MAX_LABEL_LEN: usize = 128;
/// Maximum permitted UTF-8 byte length for a leave reason.
pub const MAX_REASON_LEN: usize = 256;

const HEADER_LEN: usize = 8;

const KIND_STREAM_JOIN: u8 = 1;
const KIND_STREAM_LEAVE: u8 = 2;
const KIND_LAYOUT_CHANGE: u8 = 3;
const KIND_FOCUS_CHANGE: u8 = 4;
const KIND_LAYOUT_SNAPSHOT: u8 = 5;

const LAYOUT_SINGLE: u8 = 0;
const LAYOUT_SIDE_BY_SIDE: u8 = 1;
const LAYOUT_GRID_2X2: u8 = 2;
const LAYOUT_FOCUS_PLUS_STRIP: u8 = 3;
const LAYOUT_CUSTOM: u8 = 4;

const STREAM_FLAG_ACTIVE: u8 = 0x01;
const STREAM_FLAG_MUTED: u8 = 0x02;
const STREAM_FLAG_PAUSED: u8 = 0x04;
const STREAM_FLAG_MASK: u8 = STREAM_FLAG_ACTIVE | STREAM_FLAG_MUTED | STREAM_FLAG_PAUSED;

/// Errors produced by split-screen session operations and frame encoding/decoding.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The session cannot accept another client because it is at capacity.
    #[error("session is full (max {max_clients} clients)")]
    SessionFull { max_clients: usize },
    /// The requested stream ID is not present in the session.
    #[error("stream not found: {0}")]
    StreamNotFound(StreamId),
    /// A stream ID of zero is reserved and invalid.
    #[error("invalid stream id: {0} (must be non-zero)")]
    InvalidStreamId(u16),
    /// A slot index is outside the session's configured capacity.
    #[error("invalid slot index {index} for max_clients {max_clients}")]
    InvalidSlotIndex { index: u16, max_clients: usize },
    /// A configured max client count is invalid.
    #[error("invalid max_clients value: {0} (must be >= 1)")]
    InvalidMaxClients(usize),
    /// A custom layout has zero rows or zero columns.
    #[error("invalid split layout: rows={rows}, cols={cols} (both must be >= 1)")]
    InvalidLayout { rows: u8, cols: u8 },
    /// A client label is empty or exceeds [`MAX_LABEL_LEN`].
    #[error("invalid client label: {0}")]
    InvalidLabel(String),
    /// A multi-client wire frame has an invalid magic prefix.
    #[error("invalid multi-client magic bytes")]
    InvalidMagic,
    /// A multi-client wire frame uses an unsupported version byte.
    #[error("unsupported multi-client frame version: {0}")]
    UnsupportedVersion(u8),
    /// A buffer or frame is smaller than required.
    #[error("buffer too small: needed {needed} bytes, got {actual}")]
    BufferTooSmall { needed: usize, actual: usize },
    /// A frame has unexpected trailing bytes after its declared payload.
    #[error("unexpected trailing bytes: {0}")]
    TrailingBytes(usize),
    /// A frame payload failed validation or exceeded limits.
    #[error("invalid multi-client message: {0}")]
    InvalidMessage(String),
    /// No unused stream ID is available in the 16-bit ID space.
    #[error("no available stream id")]
    NoAvailableStreamId,
}

impl From<SessionError> for crate::error::Error {
    fn from(err: SessionError) -> Self {
        match err {
            SessionError::InvalidMagic => Self::InvalidMagic,
            SessionError::UnsupportedVersion(v) => Self::UnsupportedVersion(u16::from(v)),
            SessionError::BufferTooSmall { needed, actual } => {
                Self::BufferTooSmall { needed, actual }
            }
            other => Self::InvalidPacket(other.to_string()),
        }
    }
}

/// Validated non-zero identifier uniquely assigned to a client stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamId(u16);

impl StreamId {
    /// Creates a new non-zero [`StreamId`].
    pub fn new(raw: u16) -> Result<Self, SessionError> {
        if raw == 0 {
            return Err(SessionError::InvalidStreamId(raw));
        }
        Ok(Self(raw))
    }

    /// Returns the underlying `u16` value.
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic allocator for non-zero [`StreamId`] values (`1..=u16::MAX`).
#[derive(Clone, Debug)]
pub struct StreamIdAllocator {
    next: u16,
}

impl Default for StreamIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamIdAllocator {
    /// Creates a new allocator starting at ID `1`.
    pub const fn new() -> Self {
        Self { next: 1 }
    }

    /// Returns the next non-zero [`StreamId`], wrapping from `u16::MAX` back to `1`.
    #[allow(clippy::should_implement_trait)]
    pub fn next_id(&mut self) -> StreamId {
        let id = StreamId(self.next);
        self.next = if self.next == u16::MAX {
            1
        } else {
            self.next + 1
        };
        id
    }

    /// Allocates the next [`StreamId`] for which `is_used` returns `false`.
    pub fn allocate_unused(
        &mut self,
        is_used: impl Fn(StreamId) -> bool,
    ) -> Result<StreamId, SessionError> {
        for _ in 0..u16::MAX {
            let candidate = self.next_id();
            if !is_used(candidate) {
                return Ok(candidate);
            }
        }
        Err(SessionError::NoAvailableStreamId)
    }
}

/// Split-screen layout modes supported by a receiver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitLayout {
    /// Single full-screen stream (1 slot).
    #[default]
    Single,
    /// Two equal columns side-by-side (2 slots).
    SideBySide,
    /// 2x2 grid (4 slots).
    Grid2x2,
    /// One large focused stream with a thumbnail strip of up to 3 streams (4 slots).
    FocusPlusStrip,
    /// Custom grid with explicit rows and columns (both must be >= 1).
    Custom { rows: u8, cols: u8 },
}

impl SplitLayout {
    /// Returns the number of display slots defined by this layout.
    pub const fn slot_count(self) -> usize {
        match self {
            Self::Single => 1,
            Self::SideBySide => 2,
            Self::Grid2x2 | Self::FocusPlusStrip => 4,
            Self::Custom { rows, cols } => (rows as usize) * (cols as usize),
        }
    }

    /// Validates that the layout has non-zero dimensions.
    pub fn validate(self) -> Result<(), SessionError> {
        if let Self::Custom { rows, cols } = self {
            if rows == 0 || cols == 0 {
                return Err(SessionError::InvalidLayout { rows, cols });
            }
        }
        Ok(())
    }
}

/// Per-client stream metadata and playback state within a split-screen session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientStream {
    /// Unique non-zero stream ID assigned to this client.
    pub stream_id: StreamId,
    /// Human-readable device or client label.
    pub label: String,
    /// Display slot index within the split-screen grid.
    pub slot_index: u16,
    /// Whether the client stream is currently active/visible.
    pub active: bool,
    /// Whether audio from this client stream is muted.
    pub muted: bool,
    /// Whether video from this client stream is paused.
    pub paused: bool,
    /// Last seen timestamp in microseconds.
    pub last_seen_us: u64,
    /// Last seen sequence number.
    pub last_seq: u32,
}

/// Alias matching slot-oriented receiver terminology.
pub type SessionSlot = ClientStream;

impl ClientStream {
    fn flags_byte(&self) -> u8 {
        let mut flags = 0u8;
        if self.active {
            flags |= STREAM_FLAG_ACTIVE;
        }
        if self.muted {
            flags |= STREAM_FLAG_MUTED;
        }
        if self.paused {
            flags |= STREAM_FLAG_PAUSED;
        }
        flags
    }
}

/// Manages multiple concurrent senders in an iProjection-style split-screen session.
#[derive(Clone, Debug)]
pub struct SplitSessionManager {
    max_clients: usize,
    layout: SplitLayout,
    focused_stream: Option<StreamId>,
    allocator: StreamIdAllocator,
    streams: BTreeMap<StreamId, ClientStream>,
}

impl Default for SplitSessionManager {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CLIENTS).expect("DEFAULT_MAX_CLIENTS is non-zero")
    }
}

impl SplitSessionManager {
    /// Creates a new session manager allowing up to `max_clients` simultaneous senders.
    pub fn new(max_clients: usize) -> Result<Self, SessionError> {
        if max_clients == 0 || max_clients > usize::from(u16::MAX) {
            return Err(SessionError::InvalidMaxClients(max_clients));
        }
        Ok(Self {
            max_clients,
            layout: SplitLayout::Single,
            focused_stream: None,
            allocator: StreamIdAllocator::new(),
            streams: BTreeMap::new(),
        })
    }

    /// Maximum number of concurrent clients allowed in this session.
    pub const fn max_clients(&self) -> usize {
        self.max_clients
    }

    /// Current split-screen layout.
    pub const fn layout(&self) -> SplitLayout {
        self.layout
    }

    /// Currently focused stream, if any.
    pub const fn focused_stream(&self) -> Option<StreamId> {
        self.focused_stream
    }

    /// Number of currently connected clients.
    pub fn client_count(&self) -> usize {
        self.streams.len()
    }

    /// Returns a reference to the stream with the given ID, if connected.
    pub fn get_stream(&self, id: StreamId) -> Option<&ClientStream> {
        self.streams.get(&id)
    }

    /// Iterates over connected streams in deterministic `StreamId` order.
    pub fn streams(&self) -> impl Iterator<Item = &ClientStream> {
        self.streams.values()
    }

    /// Adds a client to the session, assigning a unique [`StreamId`] and lowest free slot.
    pub fn join(
        &mut self,
        label: impl Into<String>,
        timestamp_us: u64,
    ) -> Result<StreamId, SessionError> {
        if self.streams.len() >= self.max_clients {
            return Err(SessionError::SessionFull {
                max_clients: self.max_clients,
            });
        }
        let label = label.into();
        validate_label(&label)?;

        let slot_index = self.first_free_slot()?;
        let stream_id = self
            .allocator
            .allocate_unused(|candidate| self.streams.contains_key(&candidate))?;

        let stream = ClientStream {
            stream_id,
            label,
            slot_index,
            active: true,
            muted: false,
            paused: false,
            last_seen_us: timestamp_us,
            last_seq: 0,
        };
        self.streams.insert(stream_id, stream);

        if self.focused_stream.is_none() {
            self.focused_stream = Some(stream_id);
        }

        Ok(stream_id)
    }

    /// Removes a client from the session, updating focus if the focused client left.
    pub fn leave(&mut self, id: StreamId) -> Result<ClientStream, SessionError> {
        let removed = self
            .streams
            .remove(&id)
            .ok_or(SessionError::StreamNotFound(id))?;

        if self.focused_stream == Some(id) {
            self.focused_stream = self
                .streams
                .values()
                .filter(|s| s.active)
                .min_by_key(|s| s.slot_index)
                .or_else(|| self.streams.values().min_by_key(|s| s.slot_index))
                .map(|s| s.stream_id);
        }

        Ok(removed)
    }

    /// Changes the active split-screen layout after validating it.
    pub fn set_layout(&mut self, layout: SplitLayout) -> Result<(), SessionError> {
        layout.validate()?;
        self.layout = layout;
        Ok(())
    }

    /// Sets or clears the focused stream.
    pub fn set_focus(&mut self, id: Option<StreamId>) -> Result<(), SessionError> {
        if let Some(stream_id) = id {
            if !self.streams.contains_key(&stream_id) {
                return Err(SessionError::StreamNotFound(stream_id));
            }
        }
        self.focused_stream = id;
        Ok(())
    }

    /// Swaps the streams assigned to `slot_a` and `slot_b`.
    ///
    /// If only one slot is occupied, its stream moves into the empty slot.
    /// If both slots are empty or equal, this is a no-op.
    pub fn swap_slots(&mut self, slot_a: u16, slot_b: u16) -> Result<(), SessionError> {
        if usize::from(slot_a) >= self.max_clients {
            return Err(SessionError::InvalidSlotIndex {
                index: slot_a,
                max_clients: self.max_clients,
            });
        }
        if usize::from(slot_b) >= self.max_clients {
            return Err(SessionError::InvalidSlotIndex {
                index: slot_b,
                max_clients: self.max_clients,
            });
        }
        if slot_a == slot_b {
            return Ok(());
        }

        let id_a = self
            .streams
            .values()
            .find(|s| s.slot_index == slot_a)
            .map(|s| s.stream_id);
        let id_b = self
            .streams
            .values()
            .find(|s| s.slot_index == slot_b)
            .map(|s| s.stream_id);

        if let Some(id) = id_a {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.slot_index = slot_b;
            }
        }
        if let Some(id) = id_b {
            if let Some(stream) = self.streams.get_mut(&id) {
                stream.slot_index = slot_a;
            }
        }

        Ok(())
    }

    /// Sets whether the specified client stream is active.
    pub fn set_stream_active(&mut self, id: StreamId, active: bool) -> Result<(), SessionError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(SessionError::StreamNotFound(id))?;
        stream.active = active;
        Ok(())
    }

    /// Sets whether the specified client stream is muted.
    pub fn set_stream_muted(&mut self, id: StreamId, muted: bool) -> Result<(), SessionError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(SessionError::StreamNotFound(id))?;
        stream.muted = muted;
        Ok(())
    }

    /// Sets whether the specified client stream is paused.
    pub fn set_stream_paused(&mut self, id: StreamId, paused: bool) -> Result<(), SessionError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(SessionError::StreamNotFound(id))?;
        stream.paused = paused;
        Ok(())
    }

    /// Updates the last-seen timestamp and sequence number for a client stream.
    pub fn record_heartbeat(
        &mut self,
        id: StreamId,
        timestamp_us: u64,
        seq: u32,
    ) -> Result<(), SessionError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(SessionError::StreamNotFound(id))?;
        stream.last_seen_us = timestamp_us;
        stream.last_seq = seq;
        Ok(())
    }

    /// Produces a deterministic [`MultiClientMessage::LayoutSnapshot`] ordered by `slot_index`.
    pub fn layout_snapshot(&self) -> MultiClientMessage {
        let mut streams: Vec<ClientStream> = self.streams.values().cloned().collect();
        streams.sort_by_key(|s| (s.slot_index, s.stream_id));
        MultiClientMessage::LayoutSnapshot {
            layout: self.layout,
            focused_stream: self.focused_stream,
            max_clients: self.max_clients as u16,
            streams,
        }
    }

    fn first_free_slot(&self) -> Result<u16, SessionError> {
        let occupied: BTreeSet<u16> = self.streams.values().map(|s| s.slot_index).collect();
        for slot in 0..self.max_clients {
            let slot_u16 = slot as u16;
            if !occupied.contains(&slot_u16) {
                return Ok(slot_u16);
            }
        }
        Err(SessionError::SessionFull {
            max_clients: self.max_clients,
        })
    }
}

/// Control messages for multi-client split-screen sessions.
///
/// Framed deterministically as:
/// `[MAGIC: 2 bytes ("VS")][VERSION: 1 byte][KIND: 1 byte][PAYLOAD_LEN: 4 bytes BE][PAYLOAD]`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MultiClientMessage {
    /// Announces a sender joining a split-screen session.
    StreamJoin {
        stream_id: StreamId,
        label: String,
        slot_index: u16,
        timestamp_us: u64,
    },
    /// Announces a sender leaving a split-screen session.
    StreamLeave {
        stream_id: StreamId,
        reason: Option<String>,
    },
    /// Requests or broadcasts a split-screen layout change.
    LayoutChange { layout: SplitLayout },
    /// Requests or broadcasts a focus change (`None` clears focus).
    FocusChange { stream_id: Option<StreamId> },
    /// Authoritative snapshot of the current split-screen session state.
    LayoutSnapshot {
        layout: SplitLayout,
        focused_stream: Option<StreamId>,
        max_clients: u16,
        streams: Vec<ClientStream>,
    },
}

impl MultiClientMessage {
    /// Encodes this message into a compact, deterministic binary frame.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut payload = Vec::new();
        let kind = match self {
            Self::StreamJoin {
                stream_id,
                label,
                slot_index,
                timestamp_us,
            } => {
                validate_label(label)?;
                payload.extend_from_slice(&stream_id.get().to_be_bytes());
                payload.extend_from_slice(&slot_index.to_be_bytes());
                payload.extend_from_slice(&timestamp_us.to_be_bytes());
                write_str(&mut payload, label, MAX_LABEL_LEN)?;
                KIND_STREAM_JOIN
            }
            Self::StreamLeave { stream_id, reason } => {
                payload.extend_from_slice(&stream_id.get().to_be_bytes());
                match reason {
                    None => payload.push(0),
                    Some(text) => {
                        payload.push(1);
                        write_str(&mut payload, text, MAX_REASON_LEN)?;
                    }
                }
                KIND_STREAM_LEAVE
            }
            Self::LayoutChange { layout } => {
                write_layout(&mut payload, *layout)?;
                KIND_LAYOUT_CHANGE
            }
            Self::FocusChange { stream_id } => {
                write_opt_stream_id(&mut payload, *stream_id);
                KIND_FOCUS_CHANGE
            }
            Self::LayoutSnapshot {
                layout,
                focused_stream,
                max_clients,
                streams,
            } => {
                if *max_clients == 0 {
                    return Err(SessionError::InvalidMaxClients(0));
                }
                if streams.len() > usize::from(*max_clients) {
                    return Err(SessionError::InvalidMessage(
                        "snapshot stream count exceeds max_clients".into(),
                    ));
                }
                write_layout(&mut payload, *layout)?;
                write_opt_stream_id(&mut payload, *focused_stream);
                payload.extend_from_slice(&max_clients.to_be_bytes());
                let count = u16::try_from(streams.len()).map_err(|_| {
                    SessionError::InvalidMessage("snapshot stream count overflow".into())
                })?;
                payload.extend_from_slice(&count.to_be_bytes());

                let mut seen_ids = BTreeSet::new();
                let mut seen_slots = BTreeSet::new();
                for stream in streams {
                    validate_label(&stream.label)?;
                    if !seen_ids.insert(stream.stream_id) {
                        return Err(SessionError::InvalidMessage(format!(
                            "duplicate stream id {} in snapshot",
                            stream.stream_id
                        )));
                    }
                    if !seen_slots.insert(stream.slot_index) {
                        return Err(SessionError::InvalidMessage(format!(
                            "duplicate slot index {} in snapshot",
                            stream.slot_index
                        )));
                    }
                    payload.extend_from_slice(&stream.stream_id.get().to_be_bytes());
                    payload.extend_from_slice(&stream.slot_index.to_be_bytes());
                    payload.push(stream.flags_byte());
                    payload.extend_from_slice(&stream.last_seen_us.to_be_bytes());
                    payload.extend_from_slice(&stream.last_seq.to_be_bytes());
                    write_str(&mut payload, &stream.label, MAX_LABEL_LEN)?;
                }
                KIND_LAYOUT_SNAPSHOT
            }
        };

        if payload.len() > MAX_MULTI_CLIENT_PAYLOAD_LEN {
            return Err(SessionError::InvalidMessage(format!(
                "payload length {} exceeds maximum {}",
                payload.len(),
                MAX_MULTI_CLIENT_PAYLOAD_LEN
            )));
        }

        let payload_len = u32::try_from(payload.len())
            .map_err(|_| SessionError::InvalidMessage("payload length overflow".into()))?;
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&MULTI_CLIENT_MAGIC);
        frame.push(MULTI_CLIENT_VERSION);
        frame.push(kind);
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decodes a binary frame with strict bounds and invariant checking.
    pub fn decode(frame: &[u8]) -> Result<Self, SessionError> {
        if frame.len() < HEADER_LEN {
            return Err(SessionError::BufferTooSmall {
                needed: HEADER_LEN,
                actual: frame.len(),
            });
        }
        if frame[0..2] != MULTI_CLIENT_MAGIC {
            return Err(SessionError::InvalidMagic);
        }
        if frame[2] != MULTI_CLIENT_VERSION {
            return Err(SessionError::UnsupportedVersion(frame[2]));
        }
        let kind = frame[3];
        let payload_len = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        if payload_len > MAX_MULTI_CLIENT_PAYLOAD_LEN {
            return Err(SessionError::InvalidMessage(format!(
                "declared payload length {payload_len} exceeds maximum {MAX_MULTI_CLIENT_PAYLOAD_LEN}"
            )));
        }
        let actual_payload_len = frame.len() - HEADER_LEN;
        if actual_payload_len < payload_len {
            return Err(SessionError::BufferTooSmall {
                needed: HEADER_LEN + payload_len,
                actual: frame.len(),
            });
        }
        if actual_payload_len > payload_len {
            return Err(SessionError::TrailingBytes(
                actual_payload_len - payload_len,
            ));
        }

        let mut reader = Reader::new(&frame[HEADER_LEN..]);
        let message = match kind {
            KIND_STREAM_JOIN => {
                let stream_id = StreamId::new(reader.read_u16()?)?;
                let slot_index = reader.read_u16()?;
                let timestamp_us = reader.read_u64()?;
                let label = reader.read_str(MAX_LABEL_LEN)?;
                validate_label(&label)?;
                Self::StreamJoin {
                    stream_id,
                    label,
                    slot_index,
                    timestamp_us,
                }
            }
            KIND_STREAM_LEAVE => {
                let stream_id = StreamId::new(reader.read_u16()?)?;
                let reason = match reader.read_u8()? {
                    0 => None,
                    1 => Some(reader.read_str(MAX_REASON_LEN)?),
                    other => {
                        return Err(SessionError::InvalidMessage(format!(
                            "invalid reason presence tag: {other}"
                        )));
                    }
                };
                Self::StreamLeave { stream_id, reason }
            }
            KIND_LAYOUT_CHANGE => {
                let layout = read_layout(&mut reader)?;
                Self::LayoutChange { layout }
            }
            KIND_FOCUS_CHANGE => {
                let stream_id = read_opt_stream_id(&mut reader)?;
                Self::FocusChange { stream_id }
            }
            KIND_LAYOUT_SNAPSHOT => {
                let layout = read_layout(&mut reader)?;
                let focused_stream = read_opt_stream_id(&mut reader)?;
                let max_clients = reader.read_u16()?;
                if max_clients == 0 {
                    return Err(SessionError::InvalidMaxClients(0));
                }
                let count = reader.read_u16()?;
                if count > max_clients {
                    return Err(SessionError::InvalidMessage(
                        "snapshot stream count exceeds max_clients".into(),
                    ));
                }
                let mut streams = Vec::with_capacity(usize::from(count));
                let mut seen_ids = BTreeSet::new();
                let mut seen_slots = BTreeSet::new();
                for _ in 0..count {
                    let stream_id = StreamId::new(reader.read_u16()?)?;
                    let slot_index = reader.read_u16()?;
                    let flags = reader.read_u8()?;
                    if flags & !STREAM_FLAG_MASK != 0 {
                        return Err(SessionError::InvalidMessage(format!(
                            "invalid stream flags byte: 0x{flags:02x}"
                        )));
                    }
                    let last_seen_us = reader.read_u64()?;
                    let last_seq = reader.read_u32()?;
                    let label = reader.read_str(MAX_LABEL_LEN)?;
                    validate_label(&label)?;
                    if !seen_ids.insert(stream_id) {
                        return Err(SessionError::InvalidMessage(format!(
                            "duplicate stream id {stream_id} in snapshot"
                        )));
                    }
                    if !seen_slots.insert(slot_index) {
                        return Err(SessionError::InvalidMessage(format!(
                            "duplicate slot index {slot_index} in snapshot"
                        )));
                    }
                    streams.push(ClientStream {
                        stream_id,
                        label,
                        slot_index,
                        active: flags & STREAM_FLAG_ACTIVE != 0,
                        muted: flags & STREAM_FLAG_MUTED != 0,
                        paused: flags & STREAM_FLAG_PAUSED != 0,
                        last_seen_us,
                        last_seq,
                    });
                }
                Self::LayoutSnapshot {
                    layout,
                    focused_stream,
                    max_clients,
                    streams,
                }
            }
            other => {
                return Err(SessionError::InvalidMessage(format!(
                    "unknown multi-client message kind: {other}"
                )));
            }
        };

        if !reader.is_empty() {
            return Err(SessionError::TrailingBytes(reader.remaining()));
        }

        Ok(message)
    }
}

fn validate_label(label: &str) -> Result<(), SessionError> {
    if label.is_empty() {
        return Err(SessionError::InvalidLabel("label must not be empty".into()));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(SessionError::InvalidLabel(format!(
            "label length {} exceeds maximum {}",
            label.len(),
            MAX_LABEL_LEN
        )));
    }
    Ok(())
}

fn write_str(out: &mut Vec<u8>, value: &str, max_len: usize) -> Result<(), SessionError> {
    if value.len() > max_len {
        return Err(SessionError::InvalidMessage(format!(
            "string length {} exceeds maximum {max_len}",
            value.len()
        )));
    }
    let len = u16::try_from(value.len())
        .map_err(|_| SessionError::InvalidMessage("string length overflow".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn write_layout(out: &mut Vec<u8>, layout: SplitLayout) -> Result<(), SessionError> {
    layout.validate()?;
    match layout {
        SplitLayout::Single => out.push(LAYOUT_SINGLE),
        SplitLayout::SideBySide => out.push(LAYOUT_SIDE_BY_SIDE),
        SplitLayout::Grid2x2 => out.push(LAYOUT_GRID_2X2),
        SplitLayout::FocusPlusStrip => out.push(LAYOUT_FOCUS_PLUS_STRIP),
        SplitLayout::Custom { rows, cols } => {
            out.push(LAYOUT_CUSTOM);
            out.push(rows);
            out.push(cols);
        }
    }
    Ok(())
}

fn read_layout(reader: &mut Reader<'_>) -> Result<SplitLayout, SessionError> {
    match reader.read_u8()? {
        LAYOUT_SINGLE => Ok(SplitLayout::Single),
        LAYOUT_SIDE_BY_SIDE => Ok(SplitLayout::SideBySide),
        LAYOUT_GRID_2X2 => Ok(SplitLayout::Grid2x2),
        LAYOUT_FOCUS_PLUS_STRIP => Ok(SplitLayout::FocusPlusStrip),
        LAYOUT_CUSTOM => {
            let rows = reader.read_u8()?;
            let cols = reader.read_u8()?;
            let layout = SplitLayout::Custom { rows, cols };
            layout.validate()?;
            Ok(layout)
        }
        other => Err(SessionError::InvalidMessage(format!(
            "unknown split layout tag: {other}"
        ))),
    }
}

fn write_opt_stream_id(out: &mut Vec<u8>, id: Option<StreamId>) {
    match id {
        None => out.extend_from_slice(&0u16.to_be_bytes()),
        Some(stream_id) => out.extend_from_slice(&stream_id.get().to_be_bytes()),
    }
}

fn read_opt_stream_id(reader: &mut Reader<'_>) -> Result<Option<StreamId>, SessionError> {
    let raw = reader.read_u16()?;
    if raw == 0 {
        Ok(None)
    } else {
        Ok(Some(StreamId(raw)))
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], SessionError> {
        if self.remaining() < len {
            return Err(SessionError::BufferTooSmall {
                needed: len,
                actual: self.remaining(),
            });
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, SessionError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, SessionError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, SessionError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, SessionError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_str(&mut self, max_len: usize) -> Result<String, SessionError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(SessionError::InvalidMessage(format!(
                "string length {len} exceeds maximum {max_len}"
            )));
        }
        let raw = self.read_bytes(len)?;
        let text = std::str::from_utf8(raw)
            .map_err(|_| SessionError::InvalidMessage("invalid UTF-8 string".into()))?;
        Ok(text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_id_rejects_zero_and_allocator_wraps_skipping_zero() {
        assert_eq!(StreamId::new(0), Err(SessionError::InvalidStreamId(0)));
        assert_eq!(StreamId::new(42).unwrap().get(), 42);

        let mut allocator = StreamIdAllocator { next: u16::MAX };
        assert_eq!(allocator.next_id().get(), u16::MAX);
        assert_eq!(allocator.next_id().get(), 1);
        assert_eq!(allocator.next_id().get(), 2);
    }

    #[test]
    fn split_layout_slot_counts_and_validation() {
        assert_eq!(SplitLayout::Single.slot_count(), 1);
        assert_eq!(SplitLayout::SideBySide.slot_count(), 2);
        assert_eq!(SplitLayout::Grid2x2.slot_count(), 4);
        assert_eq!(SplitLayout::FocusPlusStrip.slot_count(), 4);
        assert_eq!(SplitLayout::Custom { rows: 2, cols: 3 }.slot_count(), 6);

        assert!(SplitLayout::Custom { rows: 2, cols: 3 }.validate().is_ok());
        assert_eq!(
            SplitLayout::Custom { rows: 0, cols: 2 }.validate(),
            Err(SessionError::InvalidLayout { rows: 0, cols: 2 })
        );
        assert_eq!(
            SplitLayout::Custom { rows: 2, cols: 0 }.validate(),
            Err(SessionError::InvalidLayout { rows: 2, cols: 0 })
        );
    }

    #[test]
    fn join_leave_rejoin_and_max_client_limit() {
        let mut mgr = SplitSessionManager::default();
        assert_eq!(mgr.max_clients(), DEFAULT_MAX_CLIENTS);
        assert_eq!(mgr.layout(), SplitLayout::Single);
        assert_eq!(mgr.focused_stream(), None);

        let id1 = mgr.join("Laptop A", 100).unwrap();
        let id2 = mgr.join("Tablet B", 200).unwrap();
        let id3 = mgr.join("Phone C", 300).unwrap();
        let id4 = mgr.join("Laptop D", 400).unwrap();

        assert_eq!(mgr.client_count(), 4);
        assert_eq!(mgr.focused_stream(), Some(id1));
        assert_eq!(mgr.get_stream(id1).unwrap().slot_index, 0);
        assert_eq!(mgr.get_stream(id2).unwrap().slot_index, 1);
        assert_eq!(mgr.get_stream(id3).unwrap().slot_index, 2);
        assert_eq!(mgr.get_stream(id4).unwrap().slot_index, 3);

        assert_eq!(
            mgr.join("Overflow E", 500),
            Err(SessionError::SessionFull { max_clients: 4 })
        );

        // Leave slot 1 and focused slot 0; focus moves to lowest active slot (slot 2).
        let left2 = mgr.leave(id2).unwrap();
        assert_eq!(left2.label, "Tablet B");
        assert_eq!(mgr.leave(id2), Err(SessionError::StreamNotFound(id2)));

        mgr.leave(id1).unwrap();
        assert_eq!(mgr.focused_stream(), Some(id3));

        // Rejoin reuses lowest free slot (0) and allocates a new stream ID.
        let id5 = mgr.join("Laptop A (Rejoined)", 600).unwrap();
        assert_ne!(id5, id1);
        assert_eq!(mgr.get_stream(id5).unwrap().slot_index, 0);
        assert_eq!(mgr.client_count(), 3);
    }

    #[test]
    fn layout_focus_swap_and_stream_state() {
        let mut mgr = SplitSessionManager::default();
        let a = mgr.join("Alpha", 10).unwrap();
        let b = mgr.join("Beta", 20).unwrap();

        mgr.set_layout(SplitLayout::Grid2x2).unwrap();
        assert_eq!(mgr.layout(), SplitLayout::Grid2x2);
        assert!(mgr
            .set_layout(SplitLayout::Custom { rows: 0, cols: 4 })
            .is_err());

        mgr.set_focus(Some(b)).unwrap();
        assert_eq!(mgr.focused_stream(), Some(b));
        assert_eq!(
            mgr.set_focus(Some(StreamId::new(99).unwrap())),
            Err(SessionError::StreamNotFound(StreamId::new(99).unwrap()))
        );

        // Swap two occupied slots.
        mgr.swap_slots(0, 1).unwrap();
        assert_eq!(mgr.get_stream(a).unwrap().slot_index, 1);
        assert_eq!(mgr.get_stream(b).unwrap().slot_index, 0);

        // Swap an occupied slot with an empty slot moves the stream.
        mgr.swap_slots(0, 3).unwrap();
        assert_eq!(mgr.get_stream(b).unwrap().slot_index, 3);

        // Out-of-bounds slot index rejected.
        assert_eq!(
            mgr.swap_slots(0, 4),
            Err(SessionError::InvalidSlotIndex {
                index: 4,
                max_clients: 4
            })
        );

        // Active / muted / paused / heartbeat updates.
        mgr.set_stream_active(a, false).unwrap();
        mgr.set_stream_muted(a, true).unwrap();
        mgr.set_stream_paused(b, true).unwrap();
        mgr.record_heartbeat(b, 9999, 77).unwrap();

        let stream_a = mgr.get_stream(a).unwrap();
        assert!(!stream_a.active);
        assert!(stream_a.muted);
        assert!(!stream_a.paused);

        let stream_b = mgr.get_stream(b).unwrap();
        assert!(stream_b.paused);
        assert_eq!(stream_b.last_seen_us, 9999);
        assert_eq!(stream_b.last_seq, 77);

        let snapshot = mgr.layout_snapshot();
        match &snapshot {
            MultiClientMessage::LayoutSnapshot {
                layout,
                focused_stream,
                max_clients,
                streams,
            } => {
                assert_eq!(*layout, SplitLayout::Grid2x2);
                assert_eq!(*focused_stream, Some(b));
                assert_eq!(*max_clients, 4);
                assert_eq!(streams.len(), 2);
                assert_eq!(streams[0].stream_id, a);
                assert_eq!(streams[1].stream_id, b);
            }
            other => panic!("unexpected snapshot variant: {other:?}"),
        }
        assert_eq!(
            MultiClientMessage::decode(&snapshot.encode().unwrap()).unwrap(),
            snapshot
        );
    }

    #[test]
    fn message_binary_round_trips() {
        let s1 = StreamId::new(1).unwrap();
        let s2 = StreamId::new(2).unwrap();

        let messages = vec![
            MultiClientMessage::StreamJoin {
                stream_id: s1,
                label: "MacBook Pro".into(),
                slot_index: 0,
                timestamp_us: 123_456_789,
            },
            MultiClientMessage::StreamLeave {
                stream_id: s1,
                reason: None,
            },
            MultiClientMessage::StreamLeave {
                stream_id: s2,
                reason: Some("user disconnected".into()),
            },
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::Single,
            },
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::SideBySide,
            },
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::Grid2x2,
            },
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::FocusPlusStrip,
            },
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::Custom { rows: 3, cols: 2 },
            },
            MultiClientMessage::FocusChange { stream_id: None },
            MultiClientMessage::FocusChange {
                stream_id: Some(s2),
            },
            MultiClientMessage::LayoutSnapshot {
                layout: SplitLayout::FocusPlusStrip,
                focused_stream: Some(s2),
                max_clients: 4,
                streams: vec![
                    ClientStream {
                        stream_id: s1,
                        label: "Presenter".into(),
                        slot_index: 0,
                        active: true,
                        muted: false,
                        paused: false,
                        last_seen_us: 1000,
                        last_seq: 10,
                    },
                    ClientStream {
                        stream_id: s2,
                        label: "Guest".into(),
                        slot_index: 1,
                        active: false,
                        muted: true,
                        paused: true,
                        last_seen_us: 2000,
                        last_seq: 20,
                    },
                ],
            },
        ];

        for msg in messages {
            let encoded = msg.encode().unwrap();
            assert_eq!(&encoded[0..2], &MULTI_CLIENT_MAGIC);
            assert_eq!(encoded[2], MULTI_CLIENT_VERSION);
            let decoded = MultiClientMessage::decode(&encoded).unwrap();
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn rejects_malformed_and_truncated_frames() {
        let valid = MultiClientMessage::StreamJoin {
            stream_id: StreamId::new(1).unwrap(),
            label: "Host".into(),
            slot_index: 0,
            timestamp_us: 42,
        }
        .encode()
        .unwrap();

        // Empty / short header.
        assert!(matches!(
            MultiClientMessage::decode(&valid[..4]),
            Err(SessionError::BufferTooSmall { .. })
        ));

        // Wrong magic.
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            MultiClientMessage::decode(&bad_magic),
            Err(SessionError::InvalidMagic)
        );

        // Wrong version.
        let mut bad_version = valid.clone();
        bad_version[2] = 99;
        assert_eq!(
            MultiClientMessage::decode(&bad_version),
            Err(SessionError::UnsupportedVersion(99))
        );

        // Unknown message kind.
        let mut bad_kind = valid.clone();
        bad_kind[3] = 250;
        assert!(matches!(
            MultiClientMessage::decode(&bad_kind),
            Err(SessionError::InvalidMessage(_))
        ));

        // Truncated payload at every offset.
        for cut in 0..valid.len() {
            assert!(
                MultiClientMessage::decode(&valid[..cut]).is_err(),
                "expected truncation error at length {cut}"
            );
        }

        // Trailing bytes after declared payload.
        let mut trailing = valid.clone();
        trailing.push(0xAA);
        assert_eq!(
            MultiClientMessage::decode(&trailing),
            Err(SessionError::TrailingBytes(1))
        );

        // Zero stream ID inside StreamJoin payload.
        let mut zero_id = valid.clone();
        zero_id[HEADER_LEN] = 0;
        zero_id[HEADER_LEN + 1] = 0;
        assert_eq!(
            MultiClientMessage::decode(&zero_id),
            Err(SessionError::InvalidStreamId(0))
        );

        // Trailing bytes inside declared payload length.
        let mut inner_trailing = valid.clone();
        inner_trailing.push(0x00);
        let new_len = (inner_trailing.len() - HEADER_LEN) as u32;
        inner_trailing[4..8].copy_from_slice(&new_len.to_be_bytes());
        assert_eq!(
            MultiClientMessage::decode(&inner_trailing),
            Err(SessionError::TrailingBytes(1))
        );

        // Invalid custom layout encoded on wire.
        let mut bad_layout = vec![0u8; HEADER_LEN + 3];
        bad_layout[0..2].copy_from_slice(&MULTI_CLIENT_MAGIC);
        bad_layout[2] = MULTI_CLIENT_VERSION;
        bad_layout[3] = KIND_LAYOUT_CHANGE;
        bad_layout[4..8].copy_from_slice(&3u32.to_be_bytes());
        bad_layout[8] = LAYOUT_CUSTOM;
        bad_layout[9] = 0;
        bad_layout[10] = 2;
        assert_eq!(
            MultiClientMessage::decode(&bad_layout),
            Err(SessionError::InvalidLayout { rows: 0, cols: 2 })
        );

        // Invalid flags byte in LayoutSnapshot.
        let mut snap = MultiClientMessage::LayoutSnapshot {
            layout: SplitLayout::SideBySide,
            focused_stream: Some(StreamId::new(1).unwrap()),
            max_clients: 2,
            streams: vec![ClientStream {
                stream_id: StreamId::new(1).unwrap(),
                label: "Node".into(),
                slot_index: 0,
                active: true,
                muted: false,
                paused: false,
                last_seen_us: 1,
                last_seq: 1,
            }],
        }
        .encode()
        .unwrap();
        // header(8) + layout(1) + focused(2) + max_clients(2) + count(2) + id(2) + slot(2) = flags at 19
        snap[19] = 0x80;
        assert!(matches!(
            MultiClientMessage::decode(&snap),
            Err(SessionError::InvalidMessage(_))
        ));
    }

    #[test]
    fn encode_rejects_invalid_messages() {
        assert!(matches!(
            MultiClientMessage::LayoutChange {
                layout: SplitLayout::Custom { rows: 0, cols: 1 },
            }
            .encode(),
            Err(SessionError::InvalidLayout { rows: 0, cols: 1 })
        ));

        assert!(matches!(
            MultiClientMessage::StreamJoin {
                stream_id: StreamId::new(1).unwrap(),
                label: String::new(),
                slot_index: 0,
                timestamp_us: 0,
            }
            .encode(),
            Err(SessionError::InvalidLabel(_))
        ));
    }
}
