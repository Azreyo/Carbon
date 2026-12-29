//! The leak watcher of one mod instance.
//!
//! From outside, a leak cannot be told from a cache that is still filling.
//! What can be measured is its signature: a healthy mod's memory goes up
//! during a request and comes back to the same floor afterwards; a leaking
//! mod's floor keeps rising while it does the same work.
//!
//! So the watcher samples the long-lived memory at the quiet point after each
//! request, keeps the lowest sample of every window as that window's floor,
//! and reports when the floor has risen window after window by more than a
//! threshold. The report names the block size that grew the most.

use std::time::{Duration, Instant};

use super::mem::SLOTS;

#[derive(Clone, Copy, Debug)]
pub struct WatchConfig {
    /// A window closes after this many requests...
    pub window_requests: u32,
    /// ...or after this much time, whichever comes first.
    pub window_time: Duration,
    /// Windows in a row whose floor must rise before a report.
    pub streak: u32,
    /// The floor must also have risen by this many bytes in total.
    pub min_rise: u64,
}

impl WatchConfig {
    /// The defaults for a mod with the given memory quota.
    pub fn for_quota(quota: u64) -> Self {
        WatchConfig {
            window_requests: 256,
            window_time: Duration::from_secs(10),
            streak: 8,
            min_rise: (quota / 20).max(64 * 1024),
        }
    }
}

/// Memory of an instance right after a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Long-lived bytes: live `Mod` blocks plus pages the mod grew itself.
    pub bytes: u64,
    /// Live `Mod` blocks per size class (see `mem::HeapStats::live`).
    pub live: [u32; SLOTS],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeakReport {
    /// How far the floor rose.
    pub rise: u64,
    /// Over how many windows and requests.
    pub windows: u32,
    pub requests: u64,
    /// The slot whose live block count grew the most, and by how many blocks.
    /// None when the growth was in pages the mod grew itself.
    pub top: Option<(usize, u64)>,
}

pub struct Watcher {
    config: WatchConfig,
    window_start: Instant,
    window_samples: u32,
    floor: Sample,
    previous: Option<Sample>,
    streak: u32,
    streak_requests: u64,
    /// The floor before the first rising window of the current streak.
    base: Sample,
}

const EMPTY: Sample = Sample {
    bytes: 0,
    live: [0; SLOTS],
};

impl Watcher {
    pub fn new(config: WatchConfig, now: Instant) -> Self {
        Watcher {
            config,
            window_start: now,
            window_samples: 0,
            floor: EMPTY,
            previous: None,
            streak: 0,
            streak_requests: 0,
            base: EMPTY,
        }
    }

    /// Takes the sample of a finished request. Returns a report when the
    /// floor has been rising for long enough.
    pub fn sample(&mut self, sample: Sample, now: Instant) -> Option<LeakReport> {
        if self.window_samples == 0 || sample.bytes < self.floor.bytes {
            self.floor = sample;
        }
        self.window_samples += 1;
        let full = self.window_samples >= self.config.window_requests;
        let timed_out = now.saturating_duration_since(self.window_start) >= self.config.window_time;
        if !full && !timed_out {
            return None;
        }

        let floor = self.floor;
        let samples = self.window_samples as u64;
        self.window_samples = 0;
        self.window_start = now;

        let previous = self.previous.replace(floor)?;
        if floor.bytes <= previous.bytes {
            self.streak = 0;
            self.streak_requests = 0;
            return None;
        }
        if self.streak == 0 {
            self.base = previous;
        }
        self.streak += 1;
        self.streak_requests += samples;

        let rise = floor.bytes - self.base.bytes;
        if self.streak < self.config.streak || rise < self.config.min_rise {
            return None;
        }
        let top = (0..SLOTS)
            .map(|slot| {
                (
                    slot,
                    floor.live[slot].saturating_sub(self.base.live[slot]) as u64,
                )
            })
            .max_by_key(|&(_, grown)| grown)
            .filter(|&(_, grown)| grown > 0);
        let report = LeakReport {
            rise,
            windows: self.streak,
            requests: self.streak_requests,
            top,
        };
        // A new report needs a new streak
        self.streak = 0;
        self.streak_requests = 0;
        Some(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WatchConfig {
        WatchConfig {
            window_requests: 10,
            window_time: Duration::from_secs(10),
            streak: 4,
            min_rise: 1000,
        }
    }

    fn sample(bytes: u64, blocks_of_48: u32) -> Sample {
        let mut live = [0; SLOTS];
        live[2] = blocks_of_48;
        Sample { bytes, live }
    }

    #[test]
    fn a_sawtooth_with_a_flat_floor_is_healthy() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        for request in 0..10_000u64 {
            // Memory swings between requests but always comes back to 5000
            let bytes = 5000 + (request % 7) * 300;
            assert_eq!(
                watcher.sample(sample(bytes, 100), start),
                None,
                "request {request}"
            );
        }
    }

    #[test]
    fn a_rising_floor_is_reported_with_the_block_size() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        let mut report = None;
        let mut requests = 0;
        while report.is_none() && requests < 1000 {
            requests += 1;
            // One block of 48 bytes is left behind per request, under a sawtooth
            let noise = (requests % 5) * 200;
            report = watcher.sample(
                sample(4800 + requests * 48 + noise, 100 + requests as u32),
                start,
            );
        }
        let report = report.expect("leak not found");
        // Window 1 sets the first floor, windows 2..5 are the four rising ones
        assert_eq!(requests, 50);
        assert_eq!(report.windows, 4);
        assert_eq!(report.requests, 40);
        assert_eq!(report.rise, 40 * 48);
        assert_eq!(report.top, Some((2, 40)));
    }

    #[test]
    fn a_small_rise_waits_for_the_threshold() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        // 16 bytes per request: 160 per window, so 1000 bytes need 7 windows
        let found =
            (1..=1000u64).find(|&r| watcher.sample(sample(r * 16, r as u32), start).is_some());
        assert_eq!(found, Some(80));
    }

    #[test]
    fn growth_that_stops_resets_the_streak() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        // Warm-up: three rising windows, then flat for good
        for request in 0..10_000u64 {
            let bytes = 1000 + request.min(25) * 500;
            assert_eq!(
                watcher.sample(sample(bytes, 0), start),
                None,
                "request {request}"
            );
        }
    }

    #[test]
    fn a_report_needs_a_new_streak_to_repeat() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        let reports: Vec<u64> = (1..=200u64)
            .filter(|&r| watcher.sample(sample(r * 100, r as u32), start).is_some())
            .collect();
        assert_eq!(reports, vec![50, 90, 130, 170]);
    }

    #[test]
    fn slow_traffic_closes_windows_by_time() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        let mut found = None;
        // One request every 4 s: a window closes every third request
        for request in 1..=100u64 {
            let now = start + Duration::from_secs(request * 4);
            if watcher
                .sample(sample(request * 400, request as u32), now)
                .is_some()
            {
                found = Some(request);
                break;
            }
        }
        assert_eq!(found, Some(15));
    }

    #[test]
    fn untracked_growth_has_no_block_size() {
        let start = Instant::now();
        let mut watcher = Watcher::new(config(), start);
        let report = (1..=100u64).find_map(|r| watcher.sample(sample(r * 65536, 5), start));
        assert_eq!(report.expect("not found").top, None);
    }
}
