//! Output resolution policy (`docs/milestones.md` 1.6, owner-confirmed
//! 2026-12-02): picks the highest encoded height allowed by the quality mode
//! and the bandwidth estimate. Screens smaller than the limit keep their
//! native size (`EncoderConfig::fit` never upscales).
//!
//! Changing the height rebuilds the encoder and costs a keyframe, so going
//! up needs the condition to hold for `UPGRADE_HOLD`; going down is
//! immediate.

use rapport_protocol::v1::QualityMode;
use std::time::{Duration, Instant};

/// Bandwidth (kbit/s) from which "auto" allows 1440p.
pub const AUTO_1440_KBPS: u32 = 6_000;
/// Bandwidth (kbit/s) from which "clarity" allows the native resolution.
pub const CLARITY_NATIVE_KBPS: u32 = 15_000;
pub const UPGRADE_HOLD: Duration = Duration::from_secs(10);

/// "No limit": encode at the screen's native height.
pub const NATIVE: u32 = u32::MAX;

/// Maximum encoded height for a mode at a given bandwidth estimate.
pub fn max_height_for(mode: QualityMode, bwe_kbps: u32) -> u32 {
    let auto = if bwe_kbps >= AUTO_1440_KBPS {
        1440
    } else {
        1080
    };
    match mode {
        QualityMode::QualitySmooth => 1080,
        QualityMode::QualityClarity if bwe_kbps >= CLARITY_NATIVE_KBPS => NATIVE,
        QualityMode::QualityClarity | QualityMode::QualityAuto | QualityMode::Unspecified => auto,
    }
}

pub struct ResolutionPolicy {
    mode: QualityMode,
    /// Operator limit (`--max-height`), applied on top of the policy.
    cap: u32,
    current: Option<u32>,
    /// Since when a higher limit than `current` has been allowed.
    upgrade_since: Option<Instant>,
}

impl ResolutionPolicy {
    pub fn new(cap: u32) -> Self {
        Self {
            mode: QualityMode::QualityAuto,
            cap,
            current: None,
            upgrade_since: None,
        }
    }

    #[cfg_attr(not(feature = "dev-lan"), allow(dead_code))]
    pub fn mode(&self) -> QualityMode {
        self.mode
    }

    /// The user picked a mode: it applies at the next `update`, without the
    /// upgrade delay (the user asked for it explicitly).
    pub fn set_mode(&mut self, mode: QualityMode) {
        if mode != self.mode {
            self.mode = mode;
            self.current = None;
            self.upgrade_since = None;
        }
    }

    /// Returns the maximum encoded height to use now.
    pub fn update(&mut self, now: Instant, bwe_kbps: u32) -> u32 {
        let want = max_height_for(self.mode, bwe_kbps).min(self.cap);
        let current = match self.current {
            None => want,
            Some(c) if want < c => want,
            Some(c) if want > c => {
                let since = *self.upgrade_since.get_or_insert(now);
                if now.duration_since(since) >= UPGRADE_HOLD {
                    want
                } else {
                    c
                }
            }
            Some(c) => c,
        };
        if want <= current {
            self.upgrade_since = None;
        }
        self.current = Some(current);
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_thresholds() {
        use QualityMode::*;
        assert_eq!(max_height_for(QualityAuto, 5_999), 1080);
        assert_eq!(max_height_for(QualityAuto, 6_000), 1440);
        assert_eq!(max_height_for(QualityAuto, 50_000), 1440);
        assert_eq!(max_height_for(Unspecified, 8_000), 1440);
        assert_eq!(max_height_for(QualityClarity, 14_999), 1440);
        assert_eq!(max_height_for(QualityClarity, 3_000), 1080);
        assert_eq!(max_height_for(QualityClarity, 15_000), NATIVE);
        assert_eq!(max_height_for(QualitySmooth, 50_000), 1080);
    }

    #[test]
    fn first_decision_is_immediate_and_capped() {
        let now = Instant::now();
        assert_eq!(ResolutionPolicy::new(NATIVE).update(now, 10_000), 1440);
        assert_eq!(ResolutionPolicy::new(1080).update(now, 10_000), 1080);
        let mut p = ResolutionPolicy::new(2160);
        p.set_mode(QualityMode::QualityClarity);
        assert_eq!(p.update(now, 20_000), 2160);
    }

    #[test]
    fn upgrades_wait_downgrades_do_not() {
        let t0 = Instant::now();
        let mut p = ResolutionPolicy::new(NATIVE);
        assert_eq!(p.update(t0, 2_000), 1080);
        // Enough bandwidth, but not for long enough yet.
        assert_eq!(p.update(t0 + Duration::from_secs(1), 8_000), 1080);
        assert_eq!(p.update(t0 + Duration::from_secs(10), 8_000), 1080);
        assert_eq!(p.update(t0 + Duration::from_secs(11), 8_000), 1440);
        // A dip goes down at once.
        assert_eq!(p.update(t0 + Duration::from_secs(12), 3_000), 1080);
        // A dip during the hold restarts it.
        let t1 = t0 + Duration::from_secs(20);
        assert_eq!(p.update(t1, 8_000), 1080);
        assert_eq!(p.update(t1 + Duration::from_secs(5), 3_000), 1080);
        assert_eq!(p.update(t1 + Duration::from_secs(6), 8_000), 1080);
        assert_eq!(p.update(t1 + Duration::from_secs(15), 8_000), 1080);
        assert_eq!(p.update(t1 + Duration::from_secs(16), 8_000), 1440);
    }

    #[test]
    fn explicit_mode_change_applies_at_once() {
        let t0 = Instant::now();
        let mut p = ResolutionPolicy::new(NATIVE);
        assert_eq!(p.update(t0, 20_000), 1440);
        p.set_mode(QualityMode::QualityClarity);
        assert_eq!(p.mode(), QualityMode::QualityClarity);
        assert_eq!(p.update(t0, 20_000), NATIVE);
        p.set_mode(QualityMode::QualitySmooth);
        assert_eq!(p.update(t0, 20_000), 1080);
    }
}
