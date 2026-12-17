/// Estimates the clock offset and round-trip time between sender and receiver.
#[derive(Clone, Debug, Default)]
pub struct ClockSync {
    rtt_us: Option<u64>,
    offset_us: Option<i64>,
}

impl ClockSync {
    /// Creates a clock synchronizer with no measurements yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Incorporates one NTP-style four-timestamp exchange.
    ///
    /// `t1` and `t4` are sender timestamps; `t2` and `t3` are receiver timestamps.
    /// The estimated offset is receiver time minus sender time.
    pub fn update(&mut self, t1_us: u64, t2_us: u64, t3_us: u64, t4_us: u64) -> Option<(u64, i64)> {
        let sample_rtt = t4_us
            .saturating_sub(t1_us)
            .saturating_sub(t3_us.saturating_sub(t2_us));
        let sample_offset =
            ((i128::from(t2_us) - i128::from(t1_us)) + (i128::from(t3_us) - i128::from(t4_us))) / 2;
        let sample_offset = sample_offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX));

        let smoothed_rtt = match self.rtt_us {
            Some(previous) => ((u128::from(previous) * 3 + u128::from(sample_rtt)) / 4) as u64,
            None => sample_rtt,
        };
        let smoothed_offset = match self.offset_us {
            Some(previous) => ((i128::from(previous) * 3 + sample_offset) / 4)
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                as i64,
            None => sample_offset as i64,
        };

        self.rtt_us = Some(smoothed_rtt);
        self.offset_us = Some(smoothed_offset);
        Some((smoothed_rtt, smoothed_offset))
    }

    /// Returns the smoothed round-trip time, if a measurement is available.
    pub fn rtt_us(&self) -> Option<u64> {
        self.rtt_us
    }

    /// Returns the smoothed receiver-minus-sender clock offset, if available.
    pub fn offset_us(&self) -> Option<i64> {
        self.offset_us
    }

    /// Converts a sender timestamp to the corresponding local receiver timestamp.
    pub fn sender_to_local_us(&self, sender_ts_us: u64) -> i64 {
        (i128::from(sender_ts_us) + i128::from(self.offset_us.unwrap_or_default()))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::ClockSync;

    #[test]
    fn estimates_round_trip_time() {
        let mut sync = ClockSync::new();

        assert_eq!(sync.update(1_000, 1_100, 1_150, 1_300), Some((250, -25)));
        assert_eq!(sync.rtt_us(), Some(250));
    }

    #[test]
    fn positive_clock_offset_converges() {
        let mut sync = ClockSync::new();

        for _ in 0..12 {
            sync.update(1_000, 1_150, 1_160, 1_060);
        }

        assert!(sync.offset_us().unwrap() > 100);
        assert_eq!(
            sync.sender_to_local_us(2_000),
            2_000 + sync.offset_us().unwrap()
        );
    }

    #[test]
    fn negative_clock_offset_converges() {
        let mut sync = ClockSync::new();

        for _ in 0..12 {
            sync.update(1_000, 900, 910, 1_210);
        }

        assert!(sync.offset_us().unwrap() < -100);
    }
}
