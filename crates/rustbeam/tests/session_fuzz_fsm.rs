//! Sunshine/TeamViewer-inspired protocol fuzzing, FSM chaos, and codec throughput tests
//! for multi-client split-screen session frames and [`SplitSessionManager`].

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;

use rustbeam::{
    ClientStream, MultiClientMessage, SplitLayout, SplitSessionManager, StreamId,
    MULTI_CLIENT_MAGIC, MULTI_CLIENT_VERSION,
};

/// Simple deterministic xorshift64 PRNG so tests are reproducible with zero dependencies.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn seed_corpus() -> Vec<Vec<u8>> {
    let s1 = StreamId::new(1).expect("non-zero");
    let s2 = StreamId::new(2).expect("non-zero");
    let messages = vec![
        MultiClientMessage::StreamJoin {
            stream_id: s1,
            label: "Laptop-A".into(),
            slot_index: 0,
            timestamp_us: 1_000,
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
            layout: SplitLayout::Grid2x2,
        },
        MultiClientMessage::LayoutChange {
            layout: SplitLayout::Custom { rows: 2, cols: 3 },
        },
        MultiClientMessage::FocusChange { stream_id: None },
        MultiClientMessage::FocusChange {
            stream_id: Some(s2),
        },
        MultiClientMessage::LayoutSnapshot {
            layout: SplitLayout::FocusPlusStrip,
            focused_stream: Some(s1),
            max_clients: 4,
            streams: vec![
                ClientStream {
                    stream_id: s1,
                    label: "Host-1".into(),
                    slot_index: 0,
                    active: true,
                    muted: false,
                    paused: false,
                    last_seen_us: 12_345,
                    last_seq: 99,
                },
                ClientStream {
                    stream_id: s2,
                    label: "Guest-2".into(),
                    slot_index: 1,
                    active: true,
                    muted: true,
                    paused: false,
                    last_seen_us: 12_999,
                    last_seq: 104,
                },
            ],
        },
    ];

    messages
        .into_iter()
        .map(|msg| msg.encode().expect("seed message should encode"))
        .collect()
}

fn mutate_buffer(rng: &mut Rng, corpus: &[Vec<u8>], iteration: usize) -> Vec<u8> {
    match iteration % 8 {
        // Pure random bytes (including empty and oversized-header-like lengths).
        0 => {
            let len = rng.next_usize(300);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            buf
        }
        // Valid magic + corrupted header (version, kind, declared payload length).
        1 => {
            let payload_len = rng.next_usize(256);
            let mut buf = vec![0u8; 8 + payload_len];
            rng.fill_bytes(&mut buf);
            buf[0..2].copy_from_slice(&MULTI_CLIENT_MAGIC);
            buf[2] = if rng.next_bool() {
                MULTI_CLIENT_VERSION
            } else {
                rng.next_u8()
            };
            buf[3] = rng.next_u8();
            if rng.next_bool() {
                let declared = match rng.next_usize(4) {
                    0 => 0u32,
                    1 => payload_len as u32,
                    2 => payload_len.saturating_add(rng.next_usize(32) + 1) as u32,
                    _ => 0xFFFF_FFFFu32,
                };
                buf[4..8].copy_from_slice(&declared.to_be_bytes());
            }
            buf
        }
        // Truncate a valid encoded message.
        2 => {
            let base = &corpus[rng.next_usize(corpus.len())];
            let cut = rng.next_usize(base.len());
            base[..cut].to_vec()
        }
        // Bit-flip 1..=8 random bits in a valid encoded message.
        3 => {
            let mut buf = corpus[rng.next_usize(corpus.len())].clone();
            let flips = 1 + rng.next_usize(8);
            for _ in 0..flips {
                let idx = rng.next_usize(buf.len());
                buf[idx] ^= 1u8 << rng.next_usize(8);
            }
            buf
        }
        // Append trailing garbage bytes.
        4 => {
            let mut buf = corpus[rng.next_usize(corpus.len())].clone();
            let extra = 1 + rng.next_usize(32);
            let start = buf.len();
            buf.resize(start + extra, 0);
            rng.fill_bytes(&mut buf[start..]);
            buf
        }
        // Length-field corruption on a valid message.
        5 => {
            let mut buf = corpus[rng.next_usize(corpus.len())].clone();
            let bad_len = match rng.next_usize(5) {
                0 => 0u32,
                1 => (buf.len().saturating_sub(8) as u32).wrapping_add(1),
                2 => (buf.len().saturating_sub(8) as u32).wrapping_sub(1),
                3 => 64 * 1024 + 1,
                _ => rng.next_u32(),
            };
            buf[4..8].copy_from_slice(&bad_len.to_be_bytes());
            buf
        }
        // Crafted invalid UTF-8 in StreamJoin label or StreamLeave reason.
        6 => {
            let is_join = rng.next_bool();
            let bad_utf8: &[u8] = match rng.next_usize(4) {
                0 => &[0xFF, 0xFE, 0xFD],
                1 => &[0xC0, 0xAF],
                2 => &[0xED, 0xA0, 0x80],
                _ => &[0x80, 0x81, 0x82, 0x83],
            };
            let mut payload = Vec::new();
            let kind = if is_join {
                payload.extend_from_slice(&1u16.to_be_bytes());
                payload.extend_from_slice(&0u16.to_be_bytes());
                payload.extend_from_slice(&1000u64.to_be_bytes());
                payload.extend_from_slice(&(bad_utf8.len() as u16).to_be_bytes());
                payload.extend_from_slice(bad_utf8);
                1u8
            } else {
                payload.extend_from_slice(&1u16.to_be_bytes());
                payload.push(1u8);
                payload.extend_from_slice(&(bad_utf8.len() as u16).to_be_bytes());
                payload.extend_from_slice(bad_utf8);
                2u8
            };
            let mut frame = Vec::with_capacity(8 + payload.len());
            frame.extend_from_slice(&MULTI_CLIENT_MAGIC);
            frame.push(MULTI_CLIENT_VERSION);
            frame.push(kind);
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(&payload);
            frame
        }
        // LayoutSnapshot with corrupted flags/counts/max_clients.
        _ => {
            let mut payload = Vec::new();
            let layout_tag = (rng.next_usize(7)) as u8;
            payload.push(layout_tag);
            if layout_tag == 4 {
                payload.push(rng.next_u8());
                payload.push(rng.next_u8());
            }
            payload.extend_from_slice(&rng.next_u16().to_be_bytes()); // focused_stream
            payload.extend_from_slice(&rng.next_u16().to_be_bytes()); // max_clients
            payload.extend_from_slice(&rng.next_u16().to_be_bytes()); // count
            let extra = rng.next_usize(64);
            let start = payload.len();
            payload.resize(start + extra, 0);
            rng.fill_bytes(&mut payload[start..]);
            if !payload[start..].is_empty() && rng.next_bool() {
                // Inject high invalid flag bits inside potential stream entry bytes.
                let idx = start + rng.next_usize(extra);
                payload[idx] |= 0xF8;
            }

            let mut frame = Vec::with_capacity(8 + payload.len());
            frame.extend_from_slice(&MULTI_CLIENT_MAGIC);
            frame.push(MULTI_CLIENT_VERSION);
            frame.push(5u8); // KIND_LAYOUT_SNAPSHOT
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(&payload);
            frame
        }
    }
}

#[test]
fn fuzz_multi_client_message_decode_never_panics() {
    let mut rng = Rng::new(0x5A17_C0DE_FEED_BEEF);
    let corpus = seed_corpus();
    let mut decoded_ok = 0usize;

    for i in 0..20_000 {
        let input = mutate_buffer(&mut rng, &corpus, i);
        if let Ok(msg) = MultiClientMessage::decode(&input) {
            decoded_ok += 1;
            let reencoded = msg
                .encode()
                .expect("every decoded MultiClientMessage must re-encode cleanly");
            let redecoded = MultiClientMessage::decode(&reencoded)
                .expect("re-encoded MultiClientMessage must decode cleanly");
            assert_eq!(msg, redecoded);
        }
    }

    assert!(
        decoded_ok > 0,
        "expected fuzz corpus mutations to yield at least one valid decoded message"
    );
}

fn verify_session_invariants(manager: &SplitSessionManager) {
    let max_clients = manager.max_clients();
    let snapshot = manager.layout_snapshot();
    let MultiClientMessage::LayoutSnapshot {
        layout,
        focused_stream,
        max_clients: snap_max_clients,
        streams,
    } = &snapshot
    else {
        panic!("layout_snapshot() must return MultiClientMessage::LayoutSnapshot");
    };

    assert_eq!(*layout, manager.layout());
    assert_eq!(*focused_stream, manager.focused_stream());
    assert_eq!(usize::from(*snap_max_clients), max_clients);
    assert_eq!(streams.len(), manager.client_count());
    assert!(
        streams.len() <= max_clients,
        "stream count {} exceeded max_clients {}",
        streams.len(),
        max_clients
    );

    let mut seen_ids = BTreeSet::new();
    let mut seen_slots = BTreeSet::new();
    for stream in streams {
        assert!(
            seen_ids.insert(stream.stream_id),
            "duplicate StreamId {} in snapshot",
            stream.stream_id
        );
        assert!(
            seen_slots.insert(stream.slot_index),
            "duplicate slot_index {} in snapshot",
            stream.slot_index
        );
        assert!(
            usize::from(stream.slot_index) < max_clients,
            "slot_index {} out of bounds for max_clients {}",
            stream.slot_index,
            max_clients
        );
    }

    if let Some(focused) = focused_stream {
        assert!(
            seen_ids.contains(focused),
            "focused_stream {focused} is missing from active snapshot"
        );
    }

    let encoded = snapshot
        .encode()
        .expect("layout_snapshot() must encode cleanly");
    let decoded = MultiClientMessage::decode(&encoded)
        .expect("encoded layout_snapshot() must decode cleanly");
    assert_eq!(snapshot, decoded);
}

#[test]
fn fsm_split_session_random_chaos_preserves_invariants() {
    let mut rng = Rng::new(0xDEAD_BEEF_1337_4242);
    let max_clients = 6usize;
    let mut manager = SplitSessionManager::new(max_clients).expect("valid max_clients");
    let mut known_ids: Vec<StreamId> = Vec::new();
    let mut timestamp_us = 1_000u64;

    verify_session_invariants(&manager);

    for step in 0..5_000usize {
        timestamp_us = timestamp_us.saturating_add(1 + (rng.next_u64() % 500));

        match rng.next_usize(10) {
            // join
            0 => {
                let label = format!("dev-{step}-{}", rng.next_u16());
                if let Ok(id) = manager.join(label, timestamp_us) {
                    known_ids.push(id);
                }
            }
            // leave
            1 => {
                if let Some(id) = pick_target_id(&mut rng, &known_ids) {
                    let _ = manager.leave(id);
                }
            }
            // set_layout
            2 => {
                let layout = match rng.next_usize(6) {
                    0 => SplitLayout::Single,
                    1 => SplitLayout::SideBySide,
                    2 => SplitLayout::Grid2x2,
                    3 => SplitLayout::FocusPlusStrip,
                    4 => SplitLayout::Custom {
                        rows: 1 + (rng.next_u8() % 4),
                        cols: 1 + (rng.next_u8() % 4),
                    },
                    _ => SplitLayout::Custom { rows: 0, cols: 2 }, // exercise error path
                };
                let _ = manager.set_layout(layout);
            }
            // set_focus
            3 => {
                let focus = if rng.next_usize(4) == 0 {
                    None
                } else {
                    pick_target_id(&mut rng, &known_ids)
                };
                let _ = manager.set_focus(focus);
            }
            // swap_slots
            4 => {
                let upper = (max_clients + 2) as u16; // occasionally out-of-bounds
                let slot_a = rng.next_u16() % upper;
                let slot_b = rng.next_u16() % upper;
                let _ = manager.swap_slots(slot_a, slot_b);
            }
            // set_stream_active
            5 => {
                if let Some(id) = pick_target_id(&mut rng, &known_ids) {
                    let _ = manager.set_stream_active(id, rng.next_bool());
                }
            }
            // set_stream_muted
            6 => {
                if let Some(id) = pick_target_id(&mut rng, &known_ids) {
                    let _ = manager.set_stream_muted(id, rng.next_bool());
                }
            }
            // set_stream_paused
            7 => {
                if let Some(id) = pick_target_id(&mut rng, &known_ids) {
                    let _ = manager.set_stream_paused(id, rng.next_bool());
                }
            }
            // record_heartbeat
            8 => {
                if let Some(id) = pick_target_id(&mut rng, &known_ids) {
                    let _ = manager.record_heartbeat(id, timestamp_us, rng.next_u32());
                }
            }
            // layout_snapshot
            _ => {
                let _ = manager.layout_snapshot();
            }
        }

        // Keep known_ids bounded so we regularly hit both active and stale StreamIds.
        if known_ids.len() > 32 {
            let remove_idx = rng.next_usize(known_ids.len());
            known_ids.swap_remove(remove_idx);
        }

        verify_session_invariants(&manager);
    }
}

fn pick_target_id(rng: &mut Rng, known_ids: &[StreamId]) -> Option<StreamId> {
    if known_ids.is_empty() || rng.next_usize(8) == 0 {
        // Occasionally probe an arbitrary non-zero ID that may not be connected.
        let raw = 1 + (rng.next_u16() % 64);
        return StreamId::new(raw).ok();
    }
    Some(known_ids[rng.next_usize(known_ids.len())])
}

#[test]
fn bench_multi_client_codec_throughput() {
    const ITERATIONS: usize = 10_000;

    let mut manager = SplitSessionManager::new(4).expect("valid max_clients");
    for idx in 0..4 {
        manager
            .join(format!("Sender-{idx}"), 1_000_000 + idx as u64 * 1_000)
            .expect("join should succeed");
    }
    manager
        .set_layout(SplitLayout::Grid2x2)
        .expect("layout should be valid");
    let snapshot = manager.layout_snapshot();

    let encoded_sample = snapshot.encode().expect("sample encode should succeed");
    let decoded_sample =
        MultiClientMessage::decode(&encoded_sample).expect("sample decode should succeed");
    assert_eq!(snapshot, decoded_sample);

    let start_encode = Instant::now();
    for _ in 0..ITERATIONS {
        let bytes = black_box(&snapshot)
            .encode()
            .expect("encode should succeed");
        black_box(bytes);
    }
    let encode_elapsed = start_encode.elapsed();

    let start_decode = Instant::now();
    for _ in 0..ITERATIONS {
        let msg =
            MultiClientMessage::decode(black_box(&encoded_sample)).expect("decode should succeed");
        black_box(msg);
    }
    let decode_elapsed = start_decode.elapsed();

    let start_roundtrip = Instant::now();
    for _ in 0..ITERATIONS {
        let bytes = black_box(&snapshot)
            .encode()
            .expect("encode should succeed");
        let msg = MultiClientMessage::decode(black_box(&bytes)).expect("decode should succeed");
        black_box(msg);
    }
    let roundtrip_elapsed = start_roundtrip.elapsed();

    let report = |label: &str, elapsed: std::time::Duration| {
        let secs = elapsed.as_secs_f64();
        let ops_per_sec = ITERATIONS as f64 / secs;
        let ns_per_msg = elapsed.as_nanos() as f64 / ITERATIONS as f64;
        println!(
            "{label}: {ITERATIONS} msgs ({} bytes/msg) in {elapsed:?} | {ops_per_sec:.0} ops/sec | {ns_per_msg:.1} ns/msg",
            encoded_sample.len()
        );
    };

    report("encode_layout_snapshot_4_clients", encode_elapsed);
    report("decode_layout_snapshot_4_clients", decode_elapsed);
    report("roundtrip_layout_snapshot_4_clients", roundtrip_elapsed);
}
