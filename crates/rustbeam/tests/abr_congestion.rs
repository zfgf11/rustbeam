use rustbeam::{BitrateConfig, BitrateController};

#[test]
fn clean_lan_ramps_to_120_fps_target_bitrate() {
    let config = BitrateConfig::high_refresh_120fps();
    let mut controller = BitrateController::new(config);

    assert_eq!(controller.targets().fps, 120);
    for _ in 0..100 {
        controller.on_network_feedback(8_000, 0, 300);
    }

    let targets = controller.targets();
    assert_eq!(targets.fps, 120);
    assert_eq!(targets.bitrate_kbps, config.max_kbps);
    assert_eq!(targets.parity_shards, 1);
}

#[test]
fn transient_wifi_jitter_spike_does_not_drop_bitrate() {
    let mut controller = BitrateController::new(BitrateConfig::default());
    for _ in 0..8 {
        controller.on_network_feedback(30_000, 0, 1_000);
    }
    let before_spike = controller.targets().bitrate_kbps;

    controller.on_network_feedback(120_000, 0, 80_000);
    assert_eq!(controller.targets().bitrate_kbps, before_spike);

    for _ in 0..12 {
        controller.on_network_feedback(30_000, 0, 1_000);
    }
    assert!(controller.targets().bitrate_kbps >= before_spike);
}

#[test]
fn rising_queue_causes_smoothed_backoff_without_repeated_drops() {
    let mut controller = BitrateController::new(BitrateConfig::default());
    for _ in 0..8 {
        controller.on_network_feedback(20_000, 0, 500);
    }
    let initial = controller.targets().bitrate_kbps;

    for rtt_us in [24_000, 28_000, 32_000, 36_000, 40_000, 44_000] {
        controller.on_network_feedback(rtt_us, 0, 1_000);
    }
    let backed_off = controller.targets().bitrate_kbps;
    assert!(backed_off < initial);

    for _ in 0..7 {
        controller.on_network_feedback(44_000, 0, 1_000);
    }
    let after_short_interval = controller.targets().bitrate_kbps;
    assert_eq!(after_short_interval, backed_off);

    for _ in 0..12 {
        controller.on_network_feedback(10_000, 0, 500);
    }
    assert!(controller.targets().bitrate_kbps > backed_off);
}

#[test]
fn burst_loss_reduces_bitrate_and_requests_a_rate_limited_keyframe() {
    let mut controller = BitrateController::new(BitrateConfig::default());
    let before_loss = controller.targets().bitrate_kbps;

    let targets = controller.on_network_feedback(20_000, 70_000, 2_000);
    assert_eq!(targets.bitrate_kbps, before_loss * 3 / 4);
    assert_eq!(targets.parity_shards, 3);
    assert!(controller.should_request_keyframe());
    assert!(!controller.should_request_keyframe());

    // Severe loss during the keyframe rate limit does not schedule another request.
    controller.on_network_feedback(20_000, 70_000, 2_000);
    assert!(!controller.should_request_keyframe());
}

#[test]
fn bitrate_recovers_after_congestion_clears() {
    let mut controller = BitrateController::new(BitrateConfig::default());
    let initial = controller.targets().bitrate_kbps;
    controller.on_network_feedback(30_000, 20_000, 5_000);
    let congested = controller.targets().bitrate_kbps;
    assert!(congested < initial);

    for _ in 0..20 {
        controller.on_network_feedback(10_000, 0, 500);
    }

    assert!(controller.targets().bitrate_kbps > congested);
    assert_eq!(controller.targets().parity_shards, 1);
}
