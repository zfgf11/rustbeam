use proptest::prelude::*;
use vectorbeam::crypto::PacketCipher;
use vectorbeam_ctrl::{
    ControlGate, ControlPermissions, CtrlError, CtrlPacket, InputEvent, InputInjector,
    KeyModifiers, MouseButtonKind, RecordingInjector, ReplayWindow, TouchPhase,
    MAX_CLIPBOARD_BYTES, MAX_MIME_BYTES,
};

fn all_sample_events() -> Vec<InputEvent> {
    vec![
        InputEvent::MouseMoveRel { dx: -120, dy: 45 },
        InputEvent::MouseMoveAbs {
            x: 32768,
            y: 65535,
            display_id: 2,
        },
        InputEvent::MouseButton {
            button: MouseButtonKind::X2,
            pressed: true,
        },
        InputEvent::MouseScroll {
            dx: -15,
            dy: 120,
            high_res: true,
        },
        InputEvent::KeyEvent {
            hid_scancode: 0x04, // USB HID 'A'
            pressed: true,
            repeat: false,
            modifiers: KeyModifiers::from_bits_truncate(KeyModifiers::CTRL | KeyModifiers::SHIFT),
        },
        InputEvent::TouchEvent {
            pointer_id: 7,
            phase: TouchPhase::Move,
            x: 12345,
            y: 54321,
            pressure: 4096,
        },
        InputEvent::GamepadState {
            controller_id: 1,
            buttons: 0x0000_F00D,
            left_trigger: 200,
            right_trigger: 15,
            lx: -32768,
            ly: 32767,
            rx: 512,
            ry: -512,
        },
        InputEvent::ClipboardSync {
            mime_type: "text/plain;charset=utf-8".into(),
            data: b"hello vectorbeam-ctrl".to_vec(),
        },
        InputEvent::Heartbeat {
            client_time_us: 987_654_321,
        },
    ]
}

#[test]
fn input_event_roundtrip_all_variants() {
    for event in all_sample_events() {
        let mut buf = Vec::new();
        event.encode(&mut buf).expect("encode should succeed");
        let decoded = InputEvent::decode(&buf).expect("decode should succeed");
        assert_eq!(decoded, event);
    }
}

#[test]
fn clipboard_bounds_enforced() {
    let oversized_data = InputEvent::ClipboardSync {
        mime_type: "text/plain".into(),
        data: vec![0u8; MAX_CLIPBOARD_BYTES + 1],
    };
    let mut out = Vec::new();
    assert!(matches!(
        oversized_data.encode(&mut out),
        Err(CtrlError::Oversized { .. })
    ));

    let oversized_mime = InputEvent::ClipboardSync {
        mime_type: "a".repeat(MAX_MIME_BYTES + 1),
        data: vec![1, 2, 3],
    };
    assert!(matches!(
        oversized_mime.encode(&mut out),
        Err(CtrlError::Oversized { .. })
    ));
}

#[test]
fn encrypted_and_cleartext_packet_roundtrip_and_tamper_rejection() {
    let cipher = PacketCipher::new(&[0x5Au8; 32]);
    let packet = CtrlPacket::new(
        42,
        1_000_000,
        InputEvent::KeyEvent {
            hid_scancode: 0x28,
            pressed: true,
            repeat: false,
            modifiers: KeyModifiers::NONE,
        },
    );

    // Cleartext roundtrip
    let clear_wire = packet.encode(None).expect("clear encode");
    assert_eq!(
        CtrlPacket::decode(&clear_wire, None).expect("clear decode"),
        packet
    );
    // Reject cleartext when cipher is required
    assert!(matches!(
        CtrlPacket::decode(&clear_wire, Some(&cipher)),
        Err(CtrlError::Crypto(_))
    ));

    // Encrypted roundtrip
    let mut enc_wire = packet.encode(Some(&cipher)).expect("enc encode");
    assert_eq!(
        CtrlPacket::decode(&enc_wire, Some(&cipher)).expect("enc decode"),
        packet
    );
    // Reject encrypted when no cipher is provided
    assert!(matches!(
        CtrlPacket::decode(&enc_wire, None),
        Err(CtrlError::Crypto(_))
    ));

    // Tamper header timestamp (bound via AAD)
    let mut tampered_header = enc_wire.clone();
    tampered_header[15] ^= 0x01;
    assert!(matches!(
        CtrlPacket::decode(&tampered_header, Some(&cipher)),
        Err(CtrlError::Crypto(_))
    ));

    // Tamper ciphertext byte
    let last = enc_wire.len() - 1;
    enc_wire[last] ^= 0x80;
    assert!(matches!(
        CtrlPacket::decode(&enc_wire, Some(&cipher)),
        Err(CtrlError::Crypto(_))
    ));
}

#[test]
fn replay_window_handles_order_duplicates_and_stale_packets() {
    let mut window = ReplayWindow::new();

    assert!(window.check_and_accept(10).is_ok());
    assert!(matches!(
        window.check_and_accept(10),
        Err(CtrlError::ReplayDetected(10))
    ));

    // Out-of-order within 64-packet window
    assert!(window.check_and_accept(8).is_ok());
    assert!(matches!(
        window.check_and_accept(8),
        Err(CtrlError::ReplayDetected(8))
    ));

    // Advance window far enough that seq 10 falls outside
    assert!(window.check_and_accept(80).is_ok());
    assert!(window.check_and_accept(17).is_ok());
    assert!(matches!(
        window.check_and_accept(16),
        Err(CtrlError::ReplayDetected(16))
    ));
}

#[test]
fn control_gate_default_deny_and_selective_permissions() {
    let cipher = PacketCipher::new(&[0x11u8; 32]);
    let mut gate = ControlGate::new(ControlPermissions::default());

    let mouse_wire = CtrlPacket::new(1, 10, InputEvent::MouseMoveRel { dx: 5, dy: -3 })
        .encode(Some(&cipher))
        .unwrap();
    assert_eq!(
        gate.accept_packet(&mouse_wire, Some(&cipher)),
        Err(CtrlError::PermissionDenied("mouse"))
    );

    // Heartbeat is always allowed even when all input categories are denied
    let hb_wire = CtrlPacket::new(2, 20, InputEvent::Heartbeat { client_time_us: 99 })
        .encode(Some(&cipher))
        .unwrap();
    assert!(gate.accept_packet(&hb_wire, Some(&cipher)).is_ok());

    // Grant desktop permissions (mouse + keyboard + clipboard, but not touch/gamepad)
    gate.set_permissions(ControlPermissions::desktop());

    let mouse_wire_2 = CtrlPacket::new(3, 30, InputEvent::MouseMoveRel { dx: 5, dy: -3 })
        .encode(Some(&cipher))
        .unwrap();
    let accepted = gate
        .accept_packet(&mouse_wire_2, Some(&cipher))
        .expect("mouse should now be allowed");

    let mut injector = RecordingInjector::new();
    injector.inject(&accepted.event).expect("inject");
    assert_eq!(injector.events(), &[accepted.event]);

    let gamepad_wire = CtrlPacket::new(
        4,
        40,
        InputEvent::GamepadState {
            controller_id: 0,
            buttons: 1,
            left_trigger: 0,
            right_trigger: 0,
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
        },
    )
    .encode(Some(&cipher))
    .unwrap();
    assert_eq!(
        gate.accept_packet(&gamepad_wire, Some(&cipher)),
        Err(CtrlError::PermissionDenied("gamepad"))
    );
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_decoders(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = InputEvent::decode(&data);
        let _ = CtrlPacket::decode(&data, None);
        let cipher = PacketCipher::new(&[0x33u8; 32]);
        let _ = CtrlPacket::decode(&data, Some(&cipher));
    }
}
