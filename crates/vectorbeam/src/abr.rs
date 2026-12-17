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
            max_kbps: 100_000,
            initial_kbps: 25_000,
            target_fps: 60,
            idle_fps: 5,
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
}

impl BitrateController {
    /// Creates a controller, clamping the initial bitrate to the configured range.
    pub fn new(config: BitrateConfig) -> Self {
        let bitrate_kbps = config.initial_kbps.clamp(config.min_kbps, config.max_kbps);
        Self {
            config,
            bitrate_kbps,
            current_fps: config.target_fps,
            parity_shards: 1,
            static_frames: 0,
        }
    }

    /// Updates bitrate and redundancy targets using recent network measurements.
    pub fn on_network_feedback(
        &mut self,
        rtt_us: u32,
        loss_ppm: u32,
        _jitter_us: u32,
    ) -> StreamTargets {
        if loss_ppm > 10_000 || rtt_us > 50_000 {
            self.bitrate_kbps =
                ((u64::from(self.bitrate_kbps) * 75 / 100) as u32).max(self.config.min_kbps);
            self.parity_shards = if loss_ppm > 50_000 { 3 } else { 2 };
        } else if loss_ppm == 0 && rtt_us <= 15_000 {
            self.bitrate_kbps = self
                .bitrate_kbps
                .saturating_add(1_000)
                .min(self.config.max_kbps);
            self.parity_shards = self.parity_shards.saturating_sub(1).max(1);
        }

        self.targets()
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

#[cfg(test)]
mod tests {
    use super::{BitrateConfig, BitrateController};

    #[test]
    fn loss_causes_bitrate_backoff_and_more_parity() {
        let mut controller = BitrateController::new(BitrateConfig::default());

        let targets = controller.on_network_feedback(20_000, 60_000, 1_000);

        assert_eq!(targets.bitrate_kbps, 18_750);
        assert_eq!(targets.parity_shards, 3);
    }

    #[test]
    fn clean_link_ramps_bitrate_up_and_decays_parity() {
        let mut controller = BitrateController::new(BitrateConfig::default());
        controller.on_network_feedback(20_000, 20_000, 1_000);

        let targets = controller.on_network_feedback(10_000, 0, 500);

        assert_eq!(targets.bitrate_kbps, 19_750);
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
