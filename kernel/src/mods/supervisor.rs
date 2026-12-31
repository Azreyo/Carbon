//! Circuit breaker of one mod: a mod that keeps failing is switched off for a
//! while instead of failing every request and burning CPU on restarts.
//!
//! A failure belongs to the client whose request caused it. A client that
//! knows a request the mod crashes on would otherwise switch the mod off for
//! everybody with five requests a minute. So there is a breaker for each
//! client that has made the mod fail (`Supervisor::clients`), with the same
//! rules, and that client alone is refused. The mod as a whole is switched
//! off when it fails for several clients and fails more often than it works.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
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

/// Most clients a mod keeps a breaker for. The failures of further clients
/// count for the mod as a whole only.
const MAX_CLIENTS: usize = 1024;

pub struct Breaker {
    failures: VecDeque<Instant>,
    /// Requests answered since the oldest failure in `failures`. Counted
    /// only where they matter (`weighed`).
    successes: usize,
    /// Failures switch off only while there are more of them than successes.
    weighed: bool,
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
            successes: 0,
            weighed: false,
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
        let outweighed = self.weighed && self.successes >= self.failures.len();
        if (self.failures.len() < MAX_FAILURES || outweighed) && !probe_failed {
            return None;
        }
        self.failures.clear();
        self.successes = 0;
        let pause = self.pause;
        self.off_until = Some(now + pause);
        self.pause = (pause * 2).min(LONGEST_PAUSE);
        Some(pause)
    }

    /// Records a request the mod answered. A mod that has run cleanly for a
    /// whole period starts over with the short pause.
    pub fn success(&mut self, now: Instant) {
        self.next_probe = None;
        if self.weighed && !self.failures.is_empty() {
            self.forget_old(now);
            if !self.failures.is_empty() {
                self.successes = self.successes.saturating_add(1);
            }
        }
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
        if self.failures.is_empty() {
            self.successes = 0;
        }
    }

    /// Nothing worth remembering: not off, not being tried, and no failure
    /// within the last period.
    fn is_idle(&self, now: Instant) -> bool {
        !self.is_off(now)
            && self.next_probe.is_none()
            && self
                .last_failure
                .is_none_or(|at| now.saturating_duration_since(at) > PERIOD)
    }
}

/// What a failure led to.
#[derive(Debug, PartialEq, Eq)]
pub enum Tripped {
    No,
    /// The mod is switched off for everybody, for this long.
    Mod(Duration),
    /// This client is refused by the mod, for this long.
    Client(IpAddr, Duration),
}

struct Client {
    breaker: Breaker,
    /// When a failure of this client last counted for the mod as a whole.
    counted: Option<Instant>,
}

/// The breaker of a mod and the breakers of the clients it failed for.
pub struct Supervisor {
    all: Breaker,
    clients: HashMap<IpAddr, Client>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Supervisor {
            all: Breaker {
                weighed: true,
                ..Breaker::default()
            },
            clients: HashMap::new(),
        }
    }
}

/// Whose failures are counted together: one IPv4 address, or one IPv6
/// network of 64 bits, which is what a single host is given.
fn client_key(client: IpAddr) -> IpAddr {
    match client.to_canonical() {
        IpAddr::V6(address) => {
            let network = u128::from(address) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(network))
        }
        v4 => v4,
    }
}

impl Supervisor {
    /// Whether requests of this client are refused right now, because the
    /// mod is switched off or because the client is. Changes nothing.
    pub fn is_off(&self, client: IpAddr, now: Instant) -> bool {
        self.all.is_off(now)
            || self
                .clients
                .get(&client_key(client))
                .is_some_and(|known| known.breaker.is_off(now))
    }

    /// Whether the mod may be called for this client now.
    pub fn allows(&mut self, client: IpAddr, now: Instant) -> bool {
        // The client first: a refused client must not use up the one
        // request that tries a mod after its pause
        if let Some(known) = self.clients.get_mut(&client_key(client))
            && !known.breaker.allows(now)
        {
            return false;
        }
        self.all.allows(now)
    }

    /// Whether the mod may be called for something no client chose: the
    /// news that a connection has ended. A mod that was not told would keep
    /// a connection in its books that no longer exists.
    pub fn allows_anyone(&mut self, now: Instant) -> bool {
        self.all.allows(now)
    }

    /// Records a trap, a timeout or a failed start. `client` is the one
    /// whose request it happened on; `None` when no request is to blame
    /// (an instance that does not start).
    pub fn failure(&mut self, client: Option<IpAddr>, now: Instant) -> Tripped {
        let Some(client) = client.map(client_key) else {
            return self.all.failure(now).map_or(Tripped::No, Tripped::Mod);
        };
        if self.clients.len() >= MAX_CLIENTS && !self.clients.contains_key(&client) {
            self.clients.retain(|_, known| !known.breaker.is_idle(now));
        }
        if self.clients.len() >= MAX_CLIENTS && !self.clients.contains_key(&client) {
            // More failing clients than are kept track of: the mod is
            // failing for everybody, or this is an attack from many
            // addresses. Either way it counts for the mod.
            return self.all.failure(now).map_or(Tripped::No, Tripped::Mod);
        }
        let known = self.clients.entry(client).or_insert_with(|| Client {
            breaker: Breaker::default(),
            counted: None,
        });
        let refused = known.breaker.failure(now);
        // For the mod as a whole a client counts once in a period, however
        // often it makes the mod fail
        let counts = known
            .counted
            .is_none_or(|at| now.saturating_duration_since(at) > PERIOD);
        if counts {
            known.counted = Some(now);
            if let Some(pause) = self.all.failure(now) {
                return Tripped::Mod(pause);
            }
        }
        refused.map_or(Tripped::No, |pause| Tripped::Client(client, pause))
    }

    /// Records a request the mod answered.
    pub fn success(&mut self, client: IpAddr, now: Instant) {
        self.all.success(now);
        if self.clients.is_empty() {
            return;
        }
        let client = client_key(client);
        if let Some(known) = self.clients.get_mut(&client) {
            known.breaker.success(now);
            if known.breaker.is_idle(now) {
                self.clients.remove(&client);
            }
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

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn one_client_cannot_switch_the_mod_off() {
        let mut now = Instant::now();
        let mut mods = Supervisor::default();
        for _ in 0..4 {
            assert!(mods.allows(ip(1), now));
            assert_eq!(mods.failure(Some(ip(1)), now), Tripped::No);
        }
        assert_eq!(
            mods.failure(Some(ip(1)), now),
            Tripped::Client(ip(1), FIRST_PAUSE)
        );
        assert!(mods.is_off(ip(1), now));
        assert!(!mods.allows(ip(1), now));
        // Everybody else is served
        assert!(!mods.is_off(ip(2), now));
        assert!(mods.allows(ip(2), now));
        // And it stays so however long the client goes on
        for _ in 0..200 {
            now += Duration::from_secs(7);
            if mods.allows(ip(1), now) {
                assert!(!matches!(mods.failure(Some(ip(1)), now), Tripped::Mod(_)));
            }
            assert!(mods.allows(ip(2), now));
            mods.success(ip(2), now);
        }
    }

    #[test]
    fn a_mod_that_fails_for_many_clients_is_switched_off() {
        let now = Instant::now();
        let mut mods = Supervisor::default();
        for n in 1..5 {
            assert_eq!(mods.failure(Some(ip(n)), now), Tripped::No);
        }
        assert_eq!(mods.failure(Some(ip(5)), now), Tripped::Mod(FIRST_PAUSE));
        assert!(mods.is_off(ip(9), now));
        assert!(!mods.allows(ip(9), now));
        // After the pause one request tries the mod; a failure of a client
        // that has not counted yet switches it off again, for longer
        let later = now + FIRST_PAUSE;
        assert!(mods.allows(ip(9), later));
        assert!(!mods.allows(ip(8), later));
        assert_eq!(
            mods.failure(Some(ip(9)), later),
            Tripped::Mod(FIRST_PAUSE * 2)
        );
    }

    #[test]
    fn a_mod_that_mostly_works_is_not_switched_off() {
        let mut now = Instant::now();
        let mut mods = Supervisor::default();
        // Many addresses with a request the mod crashes on, between the
        // requests of everybody else
        for n in 0..200u8 {
            now += Duration::from_millis(100);
            assert_eq!(mods.failure(Some(ip(n)), now), Tripped::No, "{n}");
            mods.success(IpAddr::from([10, 0, 1, n]), now);
            mods.success(IpAddr::from([10, 0, 2, n]), now);
        }
        // Without the others the same addresses do switch it off
        let mut quiet = Supervisor::default();
        let tripped = (0..200u8)
            .filter(|n| quiet.failure(Some(ip(*n)), now) != Tripped::No)
            .count();
        assert_eq!(tripped, 1);
    }

    #[test]
    fn a_failure_without_a_client_counts_for_the_mod() {
        let now = Instant::now();
        let mut mods = Supervisor::default();
        for _ in 0..4 {
            assert_eq!(mods.failure(None, now), Tripped::No);
        }
        assert_eq!(mods.failure(None, now), Tripped::Mod(FIRST_PAUSE));
    }

    #[test]
    fn an_ipv6_network_is_one_client() {
        let now = Instant::now();
        let mut mods = Supervisor::default();
        let host = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, n]);
        for n in 0..4 {
            assert_eq!(mods.failure(Some(host(n)), now), Tripped::No);
        }
        assert!(matches!(
            mods.failure(Some(host(4)), now),
            Tripped::Client(_, FIRST_PAUSE)
        ));
        assert!(mods.is_off(host(999), now));
        assert!(!mods.is_off(IpAddr::from([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1]), now));
        // An IPv4 address written as IPv6 is that IPv4 address
        let mapped = IpAddr::from([0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001]);
        assert_eq!(client_key(mapped), ip(1));
    }

    #[test]
    fn the_clients_kept_track_of_are_limited() {
        let mut now = Instant::now();
        let mut mods = Supervisor::default();
        let address = |n: usize| IpAddr::from([10, 1, (n / 256) as u8, (n % 256) as u8]);
        for n in 0..MAX_CLIENTS * 3 {
            // Enough successes that the mod as a whole stays on
            mods.success(ip(1), now);
            mods.success(ip(1), now);
            mods.failure(Some(address(n)), now);
            assert!(mods.clients.len() <= MAX_CLIENTS);
        }
        assert_eq!(mods.clients.len(), MAX_CLIENTS);
        // Old entries make room
        now += PERIOD + Duration::from_secs(1);
        mods.failure(Some(ip(7)), now);
        assert_eq!(mods.clients.len(), 1);
        // A client that behaves again is forgotten
        now += PERIOD + Duration::from_secs(1);
        mods.success(ip(7), now);
        assert!(mods.clients.is_empty());
    }
}
