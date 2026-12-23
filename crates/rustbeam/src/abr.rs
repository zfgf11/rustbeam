/// Configuration for adaptive stream bitrate and frame-rate control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitrateConfig {
    pub min_kbps: u32,
    pub max_kbps: u32,
    pub initial_kbps: u32,
    pub target_fps: u16,
    pub idle_fps: u16,
}

impl Default for BitrateConfig {
    fn default() -> Self {
        Self {
            min_kbps: 2_000,
            max_kbps: 120_000,
            initial_kbps: 50_000,
            target_fps: 60,
            idle_fps: 5,
        }
    }
}

impl BitrateConfig {
    /// A 120 fps preset with the same bitrate bounds as the default preset.
    pub fn high_refresh_120fps() -> Self {
        Self {
            initial_kbps: 60_000,
            target_fps: 120,
            idle_fps: 10,
            ..Self::default()
        }
    }
}

/// The current bitrate, frame-rate, and FEC targets for a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTargets {
    pub bitrate_kbps: u32,
    pub fps: u16,
    pub parity_shards: u16,
}

/// Adjusts stream targets in response to network feedback and frame activity.
pub struct BitrateController {
    config: BitrateConfig,
    bitrate_kbps: u32,
    current_fps: u16,
    parity_shards: u16,
    static_frames: u16,
    smoothed_rtt_us: Option<u32>,
    smoothed_jitter_us: Option<u32>,
    rtt_baseline_us: Option<u32>,
    congestion_samples: u8,
    jitter_congestion_samples: u8,
    drop_cooldown: u8,
    keyframe_pending: bool,
    keyframe_cooldown: u16,
}

impl BitrateController {
    /// Creates a controller, clamping the initial bitrate to the configured range.
    pub fn new(config: BitrateConfig) -> Self {
        // Normalize the bounds so malformed configuration cannot panic in clamp().
        let min_kbps = config.min_kbps.min(config.max_kbps);
        let max_kbps = config.min_kbps.max(config.max_kbps);
        let bitrate_kbps = config.initial_kbps.clamp(min_kbps, max_kbps);
        Self {
            config: BitrateConfig {
                min_kbps,
                max_kbps,
                ..config
            },
            bitrate_kbps,
            current_fps: config.target_fps,
            parity_shards: 1,
            static_frames: 0,
            smoothed_rtt_us: None,
            smoothed_jitter_us: None,
            rtt_baseline_us: None,
            congestion_samples: 0,
            jitter_congestion_samples: 0,
            drop_cooldown: 0,
            keyframe_pending: false,
            keyframe_cooldown: 0,
        }
    }

    /// Updates bitrate and redundancy targets using recent network measurements.
    pub fn on_network_feedback(
        &mut self,
        rtt_us: u32,
        loss_ppm: u32,
        jitter_us: u32,
    ) -> StreamTargets {
        self.drop_cooldown = self.drop_cooldown.saturating_sub(1);
        self.keyframe_cooldown = self.keyframe_cooldown.saturating_sub(1);

        let previous_rtt = self.smoothed_rtt_us;
        let smoothed_rtt = ewma(previous_rtt, rtt_us);
        let smoothed_jitter = ewma(self.smoothed_jitter_us, jitter_us);
        self.smoothed_rtt_us = Some(smoothed_rtt);
        self.smoothed_jitter_us = Some(smoothed_jitter);

        let baseline = self.rtt_baseline_us.get_or_insert(smoothed_rtt);
        let rtt_growth = smoothed_rtt.saturating_sub(*baseline);
        let rtt_gradient = previous_rtt
            .map(|previous| smoothed_rtt.saturating_sub(previous))
            .unwrap_or(0);
        let rtt_congestion = rtt_growth >= 8_000 && rtt_gradient >= 500
            || (rtt_growth >= 4_000 && rtt_gradient >= 1_000);
        if smoothed_jitter >= 12_000 && jitter_us >= 8_000 {
            self.jitter_congestion_samples = self.jitter_congestion_samples.saturating_add(1);
        } else {
            self.jitter_congestion_samples = 0;
        }
        let delay_congestion = rtt_congestion || self.jitter_congestion_samples >= 3;

        if delay_congestion {
            self.congestion_samples = self.congestion_samples.saturating_add(1);
        } else {
            self.congestion_samples = 0;
        }

        let severe_loss = loss_ppm >= 50_000;
        let loss_congestion = loss_ppm > 10_000;
        let sustained_delay_congestion =
            self.congestion_samples >= 3 || self.jitter_congestion_samples >= 3;
        let should_back_off = loss_congestion || sustained_delay_congestion;

        if should_back_off && self.drop_cooldown == 0 {
            self.bitrate_kbps =
                ((u64::from(self.bitrate_kbps) * 75 / 100) as u32).max(self.config.min_kbps);
            self.parity_shards = if loss_ppm > 50_000 { 3 } else { 2 };
            self.drop_cooldown = 8;
            self.congestion_samples = 0;
        } else if loss_ppm == 0 && rtt_us <= 15_000 {
            // Preserve the established additive ramp behavior on a clean sample.
            self.bitrate_kbps = self
                .bitrate_kbps
                .saturating_add(1_000)
                .min(self.config.max_kbps);
            self.parity_shards = self.parity_shards.saturating_sub(1).max(1);
        }

        if severe_loss && self.keyframe_cooldown == 0 {
            self.keyframe_pending = true;
        }

        // Let the baseline follow clean network conditions slowly, avoiding a
        // transient RTT sample being mistaken for a permanent route change.
        if !delay_congestion && loss_ppm <= 10_000 {
            *baseline = ewma(Some(*baseline), smoothed_rtt);
        }

        self.targets()
    }

    /// Returns true once after severe packet loss, with a 30-feedback rate limit.
    /// Call after processing network feedback; the cooldown is measured in feedback samples.
    pub fn should_request_keyframe(&mut self) -> bool {
        if self.keyframe_pending && self.keyframe_cooldown == 0 {
            self.keyframe_pending = false;
            self.keyframe_cooldown = 30;
            true
        } else {
            false
        }
    }

    /// Scales FPS down after sustained inactivity and restores it immediately on activity.
    pub fn on_frame_activity(&mut self, changed_ratio: f32) -> StreamTargets {
        if changed_ratio >= 0.01 {
            self.static_frames = 0;
            self.current_fps = self.config.target_fps;
        } else if changed_ratio < 0.01 {
            self.static_frames = self.static_frames.saturating_add(1);
            if self.static_frames >= 15 {
                self.current_fps = self.config.idle_fps;
            }
        }

        self.targets()
    }

    /// Returns the controller's current stream targets.
    pub fn targets(&self) -> StreamTargets {
        StreamTargets {
            bitrate_kbps: self.bitrate_kbps,
            fps: self.current_fps,
            parity_shards: self.parity_shards,
        }
    }
}

fn ewma(previous: Option<u32>, sample: u32) -> u32 {
    match previous {
        Some(previous) => ((u64::from(previous) * 3 + u64::from(sample)) / 4) as u32,
        None => sample,
    }
}

#[cfg(test)]
mod tests {
    use super::{BitrateConfig, BitrateController};

    #[test]
    fn loss_causes_bitrate_backoff_and_more_parity() {
        let mut controller = BitrateController::new(BitrateConfig::default());

        let targets = controller.on_network_feedback(20_000, 60_000, 1_000);

        assert_eq!(targets.bitrate_kbps, 37_500);
        assert_eq!(targets.parity_shards, 3);
    }

    #[test]
    fn clean_link_ramps_bitrate_up_and_decays_parity() {
        let mut controller = BitrateController::new(BitrateConfig::default());
        controller.on_network_feedback(20_000, 20_000, 1_000);

        let targets = controller.on_network_feedback(10_000, 0, 500);

        assert_eq!(targets.bitrate_kbps, 38_500);
        assert_eq!(targets.parity_shards, 1);
    }

    #[test]
    fn static_screen_scales_fps_and_activity_restores_it_immediately() {
        let mut controller = BitrateController::new(BitrateConfig::default());
        let initial_bitrate = controller.targets().bitrate_kbps;

        for _ in 0..14 {
            assert_eq!(controller.on_frame_activity(0.0).fps, 60);
        }
        let idle = controller.on_frame_activity(0.0);
        assert_eq!(idle.fps, 5);
        assert_eq!(idle.bitrate_kbps, initial_bitrate);

        let active = controller.on_frame_activity(0.01);
        assert_eq!(active.fps, 60);
        assert_eq!(active.bitrate_kbps, initial_bitrate);
    }
}
