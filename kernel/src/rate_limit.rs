//! Per-client request rate limit (port of src/rate_limit.c).

use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Length of the fixed window, started by a client's first request.
pub const WINDOW: Duration = Duration::from_secs(60);

// Fixed-size table, so memory use and the work per request stay bounded no
// matter how many client addresses show up.
const SHARDS: usize = 64;
const SLOTS_PER_SHARD: usize = 128; // Power of two
const PROBES: usize = 16;

/// Total number of client addresses that can be tracked.
pub const SLOTS: usize = SHARDS * SLOTS_PER_SHARD;

const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// Who counts as one client wherever something is counted per client: one
/// IPv4 address, or one IPv6 network of 64 bits. A single IPv6 host is given
/// such a network and can use any address in it, so a limit per full address
/// would be no limit for it.
pub fn client_key(ip: IpAddr) -> IpAddr {
    // An IPv4 client on a dual-stack socket is the same client.
    match ip.to_canonical() {
        IpAddr::V6(address) => {
            let network = u128::from(address) & !u128::from(u64::MAX);
            IpAddr::V6(Ipv6Addr::from(network))
        }
        v4 => v4,
    }
}

#[derive(Clone, Copy)]
struct Entry {
    ip: IpAddr,
    start: Instant,
    count: u32,
    /// A request of this window was refused already.
    refused: bool,
}

/// What the limit says about one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// Over the limit. `first`: the first refusal in this client's window,
    /// the one worth a line in the log; a client that goes on would
    /// otherwise write as many lines as it sends requests.
    Refused {
        first: bool,
    },
}

/// Bounded table of request counters, one per client address.
pub struct RateLimiter {
    shards: Box<[Mutex<[Option<Entry>; SLOTS_PER_SHARD]>]>,
    // Keyed, so clients cannot pick addresses that collide with another's.
    hasher: RandomState,
    limit: u32,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::with_max_connections(DEFAULT_MAX_CONNECTIONS)
    }

    /// Derives the per-client limit from CPU count, RAM and `max_connections`.
    pub fn with_max_connections(max_connections: usize) -> Self {
        Self::with_limit(dynamic_limit(online_cpus(), ram_mb(), max_connections))
    }

    pub fn with_limit(limit: u32) -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| Mutex::new([None; SLOTS_PER_SHARD]))
                .collect(),
            hasher: RandomState::new(),
            limit,
        }
    }

    /// Requests allowed per client and window.
    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Counts one request from `ip`. Returns false when the client is over
    /// its limit and the request must be refused with 429.
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }

    /// Like `check`, and says whether a refusal is the client's first.
    pub fn admit(&self, ip: IpAddr) -> Verdict {
        self.admit_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        self.admit_at(ip, now) == Verdict::Allowed
    }

    fn admit_at(&self, ip: IpAddr, now: Instant) -> Verdict {
        let ip = client_key(ip);
        let hash = self.hasher.hash_one(ip) as usize;
        let mut slots = self.shards[hash % SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let start = hash / SHARDS;

        // Where a new entry goes: a free or expired slot if there is one,
        // otherwise the slot of the client that has asked for the least,
        // and of those the one whose window is closest to running out. A
        // client near or over its limit is the last to lose its count, so
        // it cannot get a fresh one by sending requests from many addresses.
        let mut free = None;
        let mut least: Option<(usize, u32, Instant)> = None;

        for i in 0..PROBES {
            let index = start.wrapping_add(i) % SLOTS_PER_SHARD;
            match &mut slots[index] {
                // Never used, so the address cannot be further along.
                None => {
                    free = Some(index);
                    break;
                }
                Some(e) if now.saturating_duration_since(e.start) >= WINDOW => {
                    free = Some(index);
                }
                Some(e) if e.ip == ip => {
                    if e.count < self.limit {
                        e.count += 1;
                        return Verdict::Allowed;
                    }
                    let first = !e.refused;
                    e.refused = true;
                    return Verdict::Refused { first };
                }
                Some(e) => {
                    if least.is_none_or(|(_, count, start)| (e.count, e.start) < (count, start)) {
                        least = Some((index, e.count, e.start));
                    }
                }
            }
        }

        // PROBES > 0, so one of the two is always set.
        if let Some(index) = free.or(least.map(|(index, ..)| index)) {
            slots[index] = Some(Entry {
                ip,
                start: now,
                count: 1,
                refused: false,
            });
        }
        Verdict::Allowed
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

fn dynamic_limit(cpus: usize, ram_mb: u64, max_connections: usize) -> u32 {
    let cpu_factor = (1.0 + cpus as f64 / 4.0).min(4.0);
    let ram_factor = (1.0 + ram_mb as f64 / 4096.0 * 2.0).min(3.0);
    let conn_factor = (1.0 + max_connections as f64 / 2048.0).min(2.0);
    ((100.0 * cpu_factor * ram_factor * conn_factor) as u32).clamp(200, 10_000)
}

/// Online CPUs of the machine, ignoring affinity, like the C server.
fn online_cpus() -> usize {
    fs::read_to_string("/sys/devices/system/cpu/online")
        .ok()
        .and_then(|list| parse_cpu_list(&list))
        .unwrap_or(4)
}

/// Counts the CPUs in a list such as "0-3,6".
fn parse_cpu_list(list: &str) -> Option<usize> {
    let mut count = 0;
    for range in list.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let first: usize = first.parse().ok()?;
        let last: usize = last.parse().ok()?;
        count += last.checked_sub(first)? + 1;
    }
    Some(count)
}

fn ram_mb() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|info| {
            let line = info.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
            line.split_whitespace().next()?.parse::<u64>().ok()
        })
        .map_or(1024, |kb| kb / 1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn v4(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(n))
    }

    fn used(limiter: &RateLimiter) -> usize {
        limiter
            .shards
            .iter()
            .map(|s| s.lock().unwrap().iter().flatten().count())
            .sum()
    }

    #[test]
    fn under_at_and_over_the_limit() {
        let limiter = RateLimiter::with_limit(3);
        let now = Instant::now();
        assert!(limiter.check_at(v4(1), now));
        assert!(limiter.check_at(v4(1), now));
        assert!(limiter.check_at(v4(1), now));
        assert!(!limiter.check_at(v4(1), now));
        assert!(!limiter.check_at(v4(1), now));
    }

    #[test]
    fn window_is_fixed_and_expires() {
        let limiter = RateLimiter::with_limit(2);
        let now = Instant::now();
        assert!(limiter.check_at(v4(1), now));
        assert!(limiter.check_at(v4(1), now + Duration::from_secs(30)));
        // Refused requests do not extend the window.
        assert!(!limiter.check_at(v4(1), now + WINDOW - Duration::from_millis(1)));
        assert!(limiter.check_at(v4(1), now + WINDOW));
        assert!(limiter.check_at(v4(1), now + WINDOW));
        assert!(!limiter.check_at(v4(1), now + WINDOW));
    }

    #[test]
    fn clients_are_independent() {
        let limiter = RateLimiter::with_limit(1);
        let now = Instant::now();
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(limiter.check_at(v4(1), now));
        assert!(!limiter.check_at(v4(1), now));
        assert!(limiter.check_at(v4(2), now));
        assert!(limiter.check_at(v6, now));
        assert!(!limiter.check_at(v6, now));
    }

    #[test]
    fn ipv4_mapped_address_shares_the_ipv4_budget() {
        let limiter = RateLimiter::with_limit(1);
        let now = Instant::now();
        let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert!(limiter.check_at(mapped, now));
        assert!(!limiter.check_at(v4(0x0a00_0001), now));
    }

    #[test]
    fn the_first_refusal_of_a_window_is_marked() {
        let limiter = RateLimiter::with_limit(1);
        let now = Instant::now();
        assert_eq!(limiter.admit_at(v4(1), now), Verdict::Allowed);
        assert_eq!(
            limiter.admit_at(v4(1), now),
            Verdict::Refused { first: true }
        );
        assert_eq!(
            limiter.admit_at(v4(1), now),
            Verdict::Refused { first: false }
        );
        assert_eq!(
            limiter.admit_at(v4(1), now),
            Verdict::Refused { first: false }
        );
        // A new window, a new first refusal
        assert_eq!(limiter.admit_at(v4(1), now + WINDOW), Verdict::Allowed);
        assert_eq!(
            limiter.admit_at(v4(1), now + WINDOW),
            Verdict::Refused { first: true }
        );
    }

    #[test]
    fn an_ipv6_network_of_64_bits_is_one_client() {
        let limiter = RateLimiter::with_limit(2);
        let now = Instant::now();
        let host = |network: u16, n: u16| IpAddr::from([0x2001, 0xdb8, 0, network, 0, 0, 0, n]);
        assert!(limiter.check_at(host(1, 1), now));
        assert!(limiter.check_at(host(1, 2), now));
        assert!(!limiter.check_at(host(1, 3), now));
        assert!(limiter.check_at(host(2, 1), now));
    }

    #[test]
    fn a_client_over_its_limit_is_not_forgotten_for_new_addresses() {
        let limiter = RateLimiter::with_limit(3);
        let now = Instant::now();
        let busy = v4(0xc000_0201);
        for _ in 0..3 {
            assert!(limiter.check_at(busy, now));
        }
        assert!(!limiter.check_at(busy, now));
        // Far more addresses than the table holds, each with one request
        for n in 0..SLOTS as u32 * 8 {
            limiter.check_at(v4(0x0a00_0000 + n), now + Duration::from_nanos(n.into()));
        }
        assert!(!limiter.check_at(busy, now + Duration::from_secs(1)));
    }

    #[test]
    fn full_table_stays_bounded_and_allows_new_clients() {
        let limiter = RateLimiter::with_limit(1);
        let now = Instant::now();
        for n in 0..SLOTS as u32 * 4 {
            assert!(limiter.check_at(v4(n), now + Duration::from_nanos(n.into())));
        }
        assert!(used(&limiter) <= SLOTS);
        // The newest entry was not the one evicted to make room.
        let later = now + Duration::from_millis(1);
        assert!(!limiter.check_at(v4(SLOTS as u32 * 4 - 1), later));
    }

    #[test]
    fn expired_slots_are_reused() {
        let limiter = RateLimiter::with_limit(1);
        let now = Instant::now();
        for n in 0..SLOTS as u32 * 2 {
            limiter.check_at(v4(n), now);
        }
        assert!(limiter.check_at(v4(u32::MAX), now + WINDOW));
        assert!(!limiter.check_at(v4(u32::MAX), now + WINDOW));
        assert!(used(&limiter) <= SLOTS);
    }

    #[test]
    fn concurrent_callers_never_exceed_the_limit() {
        let limiter = RateLimiter::with_limit(500);
        let allowed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        if limiter.check(v4(7)) {
                            allowed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(allowed.load(Ordering::Relaxed), 500);
    }

    #[test]
    fn dynamic_limit_matches_the_c_formula() {
        assert_eq!(dynamic_limit(4, 4096, 1024), 900);
        assert_eq!(dynamic_limit(64, 65536, 1 << 20), 2400);
        assert_eq!(dynamic_limit(0, 0, 0), 200);
        assert_eq!(parse_cpu_list("0-3,6\n"), Some(5));
        assert_eq!(parse_cpu_list("0\n"), Some(1));
        assert_eq!(parse_cpu_list(""), None);
    }
}
