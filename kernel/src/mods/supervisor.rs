//! Circuit breaker of one mod: a mod that keeps failing is switched off for a
//! while instead of failing every request and burning CPU on restarts.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Failures within `PERIOD` that switch a mod off.
const MAX_FAILURES: usize = 5;
const PERIOD: Duration = Duration::from_secs(60);
/// How long a mod stays off the first time; doubles on every further trip.
const FIRST_PAUSE: Duration = Duration::from_secs(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// After a pause the mod is tried with one request at a time, this far apart,
/// until one of them succeeds or fails.
const PROBE_EVERY: Duration = Duration::from_secs(1);

pub struct Breaker {
    failures: VecDeque<Instant>,
    last_failure: Option<Instant>,
    off_until: Option<Instant>,
    /// Set after a pause until a request has shown how the mod is doing.
    next_probe: Option<Instant>,
    pause: Duration,
}

impl Default for Breaker {
    fn default() -> Self {
        Breaker {
            failures: VecDeque::new(),
            last_failure: None,
            off_until: None,
            next_probe: None,
            pause: FIRST_PAUSE,
        }
    }
}

impl Breaker {
    /// Whether the mod is switched off right now. Changes nothing.
    pub fn is_off(&self, now: Instant) -> bool {
        self.off_until.is_some_and(|until| now < until)
    }

    /// Whether the mod may be called now. After a pause only single requests
    /// are let through, as probes: a mod that is still broken does not get
    /// a full load of requests to fail.
    pub fn allows(&mut self, now: Instant) -> bool {
        if self.is_off(now) {
            return false;
        }
        if self.off_until.take().is_some() {
            self.next_probe = Some(now + PROBE_EVERY);
            return true;
        }
        match self.next_probe {
            Some(at) if now < at => false,
            Some(_) => {
                self.next_probe = Some(now + PROBE_EVERY);
                true
            }
            None => true,
        }
    }

    /// Records a trap, timeout or failed start. Returns how long the mod is
    /// switched off if this failure tripped the breaker.
    pub fn failure(&mut self, now: Instant) -> Option<Duration> {
        // Requests that were already running when the mod was switched off
        // say nothing new, so one burst of failures trips the breaker once
        if self.is_off(now) {
            return None;
        }
        self.forget_old(now);
        self.failures.push_back(now);
        self.last_failure = Some(now);
        let probe_failed = self.next_probe.take().is_some();
        if self.failures.len() < MAX_FAILURES && !probe_failed {
            return None;
        }
        self.failures.clear();
        let pause = self.pause;
        self.off_until = Some(now + pause);
        self.pause = (pause * 2).min(LONGEST_PAUSE);
        Some(pause)
    }

    /// Records a request the mod answered. A mod that has run cleanly for a
    /// whole period starts over with the short pause.
    pub fn success(&mut self, now: Instant) {
        self.next_probe = None;
        let clean = self
            .last_failure
            .is_none_or(|at| now.saturating_duration_since(at) > PERIOD);
        if clean {
            self.pause = FIRST_PAUSE;
        }
    }

    fn forget_old(&mut self, now: Instant) {
        while self
            .failures
            .front()
            .is_some_and(|&at| now.saturating_duration_since(at) > PERIOD)
        {
            self.failures.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trip(breaker: &mut Breaker, now: Instant) -> Option<Duration> {
        (0..MAX_FAILURES)
            .filter_map(|_| breaker.failure(now))
            .next_back()
    }

    #[test]
    fn trips_after_repeated_failures_and_recovers() {
        let start = Instant::now();
        let mut breaker = Breaker::default();
        for i in 0..4 {
            assert!(breaker.allows(start));
            assert_eq!(breaker.failure(start + Duration::from_secs(i)), None);
        }
        let tripped = start + Duration::from_secs(4);
        assert_eq!(breaker.failure(tripped), Some(FIRST_PAUSE));
        assert!(breaker.is_off(tripped + Duration::from_secs(4)));
        assert!(!breaker.allows(tripped + Duration::from_secs(4)));
        assert!(breaker.allows(tripped + FIRST_PAUSE));
    }

    #[test]
    fn spread_out_failures_do_not_trip() {
        let start = Instant::now();
        let mut breaker = Breaker::default();
        for i in 0..50 {
            assert_eq!(breaker.failure(start + Duration::from_secs(i * 20)), None);
        }
    }

    #[test]
    fn one_burst_of_failures_trips_once() {
        let now = Instant::now();
        let mut breaker = Breaker::default();
        let trips = (0..60).filter_map(|_| breaker.failure(now)).count();
        assert_eq!(trips, 1);
        assert_eq!(breaker.pause, FIRST_PAUSE * 2);
    }

    #[test]
    fn after_the_pause_one_request_at_a_time_tries_the_mod() {
        let mut now = Instant::now();
        let mut breaker = Breaker::default();
        assert_eq!(trip(&mut breaker, now), Some(FIRST_PAUSE));
        now += FIRST_PAUSE;
        assert!(breaker.allows(now));
        assert!(!breaker.allows(now));
        assert!(!breaker.allows(now + Duration::from_millis(900)));
        // The probe never reported back: another one is let through
        assert!(breaker.allows(now + PROBE_EVERY));
        // A failed probe switches the mod off at once, for longer
        assert_eq!(breaker.failure(now + PROBE_EVERY), Some(FIRST_PAUSE * 2));
        now += PROBE_EVERY + FIRST_PAUSE * 2;
        assert!(breaker.allows(now));
        breaker.success(now);
        assert!(breaker.allows(now));
        assert!(breaker.allows(now));
        // Back to normal: a single failure does not trip
        assert_eq!(breaker.failure(now), None);
    }

    #[test]
    fn the_pause_doubles_until_the_mod_behaves() {
        let mut now = Instant::now();
        let mut breaker = Breaker::default();
        assert_eq!(trip(&mut breaker, now), Some(Duration::from_secs(5)));
        now += Duration::from_secs(10);
        // Answering a few requests between two trips does not reset the pause
        assert!(breaker.allows(now));
        breaker.success(now);
        assert_eq!(trip(&mut breaker, now), Some(Duration::from_secs(10)));
        now += Duration::from_secs(20);
        assert!(breaker.allows(now));
        breaker.success(now);
        assert_eq!(trip(&mut breaker, now), Some(Duration::from_secs(20)));
        for _ in 0..10 {
            now += Duration::from_secs(400);
            assert!(breaker.allows(now));
            breaker.failure(now);
        }
        now += Duration::from_secs(400);
        assert!(breaker.allows(now));
        assert_eq!(breaker.failure(now), Some(LONGEST_PAUSE));

        // A clean period brings the short pause back
        now += PERIOD + Duration::from_secs(301);
        assert!(breaker.allows(now));
        breaker.success(now);
        assert_eq!(trip(&mut breaker, now), Some(FIRST_PAUSE));
    }
}
