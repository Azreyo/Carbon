//! Key-value data of a mod (`kv` capability): small values that every
//! instance of the mod sees. An instance is replaced without notice and two
//! requests rarely meet the same one, so what a mod wants to keep goes here.
//!
//! The data is the kernel's memory, written by a program that is not trusted:
//! keys and values are capped, the whole store of a mod is capped by
//! `mod_kv_limit`, and a full store refuses writes rather than dropping
//! something else. Every mod has a store of its own; no mod sees another's.
//! The data lives in this process and is gone when it stops.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Longest key, in bytes.
pub const MAX_KEY: usize = 256;
/// Longest value, in bytes.
pub const MAX_VALUE: usize = 64 * 1024;
/// What an entry costs beyond its key and its value: its place in the two
/// indexes and the bookkeeping of its two allocations. Rounded up, so that
/// the limit of a store is about the memory it really takes.
const ENTRY_COST: usize = 200;
/// Expired entries dropped in one go. The rest wait for the next call, or
/// for a writer that needs their room: an hour's worth of entries that all
/// expire in the same moment must not be dropped in one piece while every
/// instance of the mod waits for the lock.
const EXPIRE_STEP: usize = 256;

/// Why the store did not do what was asked.
#[derive(Debug, PartialEq, Eq)]
pub enum KvError {
    /// The key is empty.
    Invalid,
    /// The key or the value is too long, or the store is full.
    Limit,
    /// The value is not a number, or the sum does not fit.
    NotANumber,
}

struct Entry {
    value: Box<[u8]>,
    expires: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<Arc<[u8]>, Entry>,
    /// The entries that expire, soonest first.
    expiring: BTreeSet<(Instant, Arc<[u8]>)>,
    /// What the entries cost together.
    used: usize,
}

pub struct Kv {
    limit: usize,
    inner: Mutex<Inner>,
}

fn cost(key: &[u8], value: &[u8]) -> usize {
    key.len() + value.len() + ENTRY_COST
}

fn check_key(key: &[u8]) -> Result<(), KvError> {
    match key.len() {
        0 => Err(KvError::Invalid),
        len if len > MAX_KEY => Err(KvError::Limit),
        _ => Ok(()),
    }
}

impl Inner {
    fn remove(&mut self, key: &[u8]) -> bool {
        let Some((key, entry)) = self.entries.remove_entry(key) else {
            return false;
        };
        self.used -= cost(&key, &entry.value);
        if let Some(expires) = entry.expires {
            self.expiring.remove(&(expires, key));
        }
        true
    }

    /// Drops some of what has expired, at most `EXPIRE_STEP` entries, and
    /// says whether it dropped any. What stays is not found by readers
    /// (`live`) and goes in a later call.
    fn expire(&mut self, now: Instant) -> bool {
        let mut dropped = 0;
        while dropped < EXPIRE_STEP
            && let Some((expires, _)) = self.expiring.first()
            && *expires <= now
        {
            if let Some((_, key)) = self.expiring.pop_first()
                && let Some(entry) = self.entries.remove(&key)
            {
                self.used -= cost(&key, &entry.value);
            }
            dropped += 1;
        }
        dropped > 0
    }

    /// The entry, unless it has expired.
    fn live(&self, key: &[u8], now: Instant) -> Option<&Entry> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires.is_none_or(|expires| expires > now))
    }

    fn put(
        &mut self,
        limit: usize,
        now: Instant,
        key: &[u8],
        value: &[u8],
        expires: Option<Instant>,
    ) -> Result<(), KvError> {
        // Room that expired entries still hold is taken from them first, as
        // much as this entry needs
        loop {
            let old = self.entries.get(key).map_or(0, |old| cost(key, &old.value));
            if self.used - old + cost(key, value) <= limit {
                break;
            }
            if !self.expire(now) {
                return Err(KvError::Limit);
            }
        }
        self.remove(key);
        let key: Arc<[u8]> = key.into();
        if let Some(expires) = expires {
            self.expiring.insert((expires, Arc::clone(&key)));
        }
        self.used += cost(&key, value);
        let value = value.into();
        self.entries.insert(key, Entry { value, expires });
        Ok(())
    }
}

impl Kv {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Kv {
            limit,
            inner: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands the value of `key` to `read`, if there is one.
    pub fn get<R>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.get_at(Instant::now(), key, read)
    }

    fn get_at<R>(&self, now: Instant, key: &[u8], read: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let inner = self.lock();
        inner.live(key, now).map(|entry| read(&entry.value))
    }

    /// Stores a value, in place of what the key had. With `ttl` it is gone
    /// after that time.
    pub fn set(&self, key: &[u8], value: &[u8], ttl: Option<Duration>) -> Result<(), KvError> {
        self.set_at(Instant::now(), key, value, ttl)
    }

    fn set_at(
        &self,
        now: Instant,
        key: &[u8],
        value: &[u8],
        ttl: Option<Duration>,
    ) -> Result<(), KvError> {
        check_key(key)?;
        if value.len() > MAX_VALUE {
            return Err(KvError::Limit);
        }
        let mut inner = self.lock();
        inner.expire(now);
        let expires = ttl.and_then(|ttl| now.checked_add(ttl));
        inner.put(self.limit, now, key, value, expires)
    }

    /// Removes a key. Says whether it was there.
    pub fn delete(&self, key: &[u8]) -> bool {
        self.delete_at(Instant::now(), key)
    }

    fn delete_at(&self, now: Instant, key: &[u8]) -> bool {
        // No such key can be there, and looking for it would mean reading
        // through all of it while the store is locked
        if check_key(key).is_err() {
            return false;
        }
        let mut inner = self.lock();
        inner.expire(now);
        // Expired but not dropped yet: gone as far as anyone can tell
        let live = inner.live(key, now).is_some();
        inner.remove(key) && live
    }

    /// Adds to the number a key holds and returns the sum. A key that is not
    /// there counts as 0 and, with `ttl`, is gone that long after this first
    /// addition; a key that is there keeps the time it has. Two instances
    /// that add at the same moment both count.
    pub fn add(&self, key: &[u8], delta: i64, ttl: Option<Duration>) -> Result<i64, KvError> {
        self.add_at(Instant::now(), key, delta, ttl)
    }

    fn add_at(
        &self,
        now: Instant,
        key: &[u8],
        delta: i64,
        ttl: Option<Duration>,
    ) -> Result<i64, KvError> {
        check_key(key)?;
        let mut inner = self.lock();
        inner.expire(now);
        let (current, expires) = match inner.live(key, now) {
            Some(entry) => {
                let number = std::str::from_utf8(&entry.value)
                    .ok()
                    .and_then(|text| text.parse::<i64>().ok())
                    .ok_or(KvError::NotANumber)?;
                (number, entry.expires)
            }
            None => (0, ttl.and_then(|ttl| now.checked_add(ttl))),
        };
        let sum = current.checked_add(delta).ok_or(KvError::NotANumber)?;
        // As text, so that the mod reads the same value it would have set
        inner.put(self.limit, now, key, sum.to_string().as_bytes(), expires)?;
        Ok(sum)
    }

    /// What the entries cost together, in bytes.
    pub fn used(&self) -> usize {
        self.lock().used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(kv: &Kv, now: Instant, key: &str) -> Option<String> {
        kv.get_at(now, key.as_bytes(), |v| {
            String::from_utf8_lossy(v).into_owned()
        })
    }

    #[test]
    fn values_are_kept_replaced_and_removed() {
        let kv = Kv::new(4096);
        let now = Instant::now();
        assert_eq!(value(&kv, now, "a"), None);
        kv.set_at(now, b"a", b"one", None).unwrap();
        kv.set_at(now, b"b", b"", None).unwrap();
        assert_eq!(value(&kv, now, "a").as_deref(), Some("one"));
        assert_eq!(value(&kv, now, "b").as_deref(), Some(""));
        assert_eq!(kv.used(), 2 * ENTRY_COST + 5);

        kv.set_at(now, b"a", b"two!", None).unwrap();
        assert_eq!(value(&kv, now, "a").as_deref(), Some("two!"));
        assert_eq!(kv.used(), 2 * ENTRY_COST + 6);

        assert!(kv.delete_at(now, b"a"));
        assert!(!kv.delete_at(now, b"a"));
        assert_eq!(value(&kv, now, "a"), None);
        assert!(kv.delete_at(now, b"b"));
        assert_eq!(kv.used(), 0);
    }

    #[test]
    fn keys_and_values_have_a_size() {
        let kv = Kv::new(1 << 20);
        let now = Instant::now();
        assert_eq!(kv.set_at(now, b"", b"x", None), Err(KvError::Invalid));
        assert_eq!(kv.add_at(now, b"", 1, None), Err(KvError::Invalid));
        assert!(kv.set_at(now, &[b'k'; MAX_KEY], b"x", None).is_ok());
        assert_eq!(
            kv.set_at(now, &[b'k'; MAX_KEY + 1], b"x", None),
            Err(KvError::Limit)
        );
        assert!(kv.set_at(now, b"big", &[0; MAX_VALUE], None).is_ok());
        assert_eq!(
            kv.set_at(now, b"big", &[0; MAX_VALUE + 1], None),
            Err(KvError::Limit)
        );
        // Any bytes are a key, any bytes a value
        kv.set_at(now, &[0, 255, b'\n'], &[0, 1, 2], None).unwrap();
        assert_eq!(
            kv.get_at(now, &[0, 255, b'\n'], <[u8]>::to_vec),
            Some(vec![0, 1, 2])
        );
    }

    #[test]
    fn a_full_store_refuses_and_loses_nothing() {
        let room = 4 * (ENTRY_COST + 2 + 10);
        let kv = Kv::new(room);
        let now = Instant::now();
        for index in 0..4 {
            let key = format!("k{index}");
            kv.set_at(now, key.as_bytes(), &[b'v'; 10], None).unwrap();
        }
        assert_eq!(kv.used(), room);
        assert_eq!(kv.set_at(now, b"k4", b"", None), Err(KvError::Limit));
        assert_eq!(kv.add_at(now, b"n", 1, None), Err(KvError::Limit));
        // What is there may be replaced by something no larger, not by more
        kv.set_at(now, b"k0", &[b'w'; 10], None).unwrap();
        assert_eq!(
            kv.set_at(now, b"k0", &[b'w'; 11], None),
            Err(KvError::Limit)
        );
        assert_eq!(value(&kv, now, "k0").as_deref(), Some("wwwwwwwwww"));
        for index in 1..4 {
            assert!(value(&kv, now, &format!("k{index}")).is_some());
        }
        // Room comes back with a delete
        assert!(kv.delete_at(now, b"k3"));
        kv.set_at(now, b"k4", &[b'v'; 10], None).unwrap();
        assert_eq!(kv.used(), room);
    }

    #[test]
    fn values_with_a_lifetime_expire() {
        let kv = Kv::new(4096);
        let start = Instant::now();
        let second = Duration::from_secs(1);
        kv.set_at(start, b"short", b"x", Some(second)).unwrap();
        kv.set_at(start, b"long", b"y", Some(10 * second)).unwrap();
        kv.set_at(start, b"forever", b"z", None).unwrap();
        assert_eq!(
            value(&kv, start + second / 2, "short").as_deref(),
            Some("x")
        );
        // Gone for a reader at once, and its room with the next write
        assert_eq!(value(&kv, start + second, "short"), None);
        assert_eq!(kv.used(), 3 * ENTRY_COST + 19);
        kv.set_at(start + second, b"other", b"", None).unwrap();
        assert_eq!(kv.used(), 3 * ENTRY_COST + 18);
        assert_eq!(value(&kv, start + second, "long").as_deref(), Some("y"));

        // A new value brings a new lifetime, or none
        kv.set_at(start + second, b"long", b"y2", None).unwrap();
        kv.set_at(start + second, b"forever", b"z2", Some(second))
            .unwrap();
        let later = start + 60 * second;
        assert!(!kv.delete_at(later, b"forever"));
        assert_eq!(value(&kv, later, "long").as_deref(), Some("y2"));
        assert_eq!(value(&kv, later, "other").as_deref(), Some(""));
        assert_eq!(kv.lock().expiring.len(), 0);
        assert_eq!(kv.used(), 2 * ENTRY_COST + 11);
    }

    #[test]
    fn a_store_full_of_expired_values_has_room() {
        let kv = Kv::new(3 * (ENTRY_COST + 2));
        let start = Instant::now();
        let ttl = Some(Duration::from_secs(1));
        for key in [b"k0", b"k1", b"k2"] {
            kv.set_at(start, key, b"", ttl).unwrap();
        }
        assert_eq!(kv.set_at(start, b"k3", b"", ttl), Err(KvError::Limit));
        let later = start + Duration::from_secs(1);
        kv.set_at(later, b"k3", b"", ttl).unwrap();
        assert_eq!(kv.used(), ENTRY_COST + 2);
    }

    #[test]
    fn many_entries_that_expire_at_once_go_in_steps() {
        let kv = Kv::new(1 << 20);
        let now = Instant::now();
        let ttl = Some(Duration::from_secs(1));
        let count = EXPIRE_STEP * 4;
        for n in 0..count {
            kv.set_at(now, format!("k{n}").as_bytes(), b"v", ttl)
                .unwrap();
        }
        kv.set_at(now, b"stays", b"v", None).unwrap();
        let later = now + Duration::from_secs(2);
        // One call drops one step of them; none of them is found any more
        assert!(!kv.delete_at(later, b"k0"));
        assert_eq!(kv.lock().entries.len(), count + 1 - EXPIRE_STEP);
        for n in 0..count {
            assert_eq!(value(&kv, later, &format!("k{n}")), None);
        }
        assert_eq!(value(&kv, later, "stays").as_deref(), Some("v"));
        // A key that expired and is still there is not "deleted"
        assert!(!kv.delete_at(later, format!("k{}", count - 1).as_bytes()));
    }

    #[test]
    fn a_writer_takes_the_room_of_expired_entries_it_needs() {
        let value = vec![b'v'; 1000];
        let each = cost(b"k000", &value);
        let kv = Kv::new(each * EXPIRE_STEP * 3);
        let now = Instant::now();
        for n in 0..EXPIRE_STEP * 3 {
            let key = format!("k{n:03}");
            kv.set_at(now, key.as_bytes(), &value, Some(Duration::from_secs(1)))
                .unwrap();
        }
        assert_eq!(kv.set_at(now, b"more", &value, None), Err(KvError::Limit));
        let later = now + Duration::from_secs(2);
        // More than one step is needed for this one
        let big = vec![b'b'; MAX_VALUE];
        assert!(kv.set_at(later, b"big", &big, None).is_ok());
        assert!(kv.used() <= each * EXPIRE_STEP * 3);
    }

    #[test]
    fn a_key_too_long_to_exist_is_not_looked_for() {
        let kv = Kv::new(1 << 20);
        let now = Instant::now();
        assert!(!kv.delete_at(now, &vec![b'k'; MAX_KEY + 1]));
        assert!(!kv.delete_at(now, &vec![b'k'; 64 << 20]));
        assert!(!kv.delete_at(now, b""));
    }

    #[test]
    fn numbers_add_up() {
        let kv = Kv::new(4096);
        let now = Instant::now();
        assert_eq!(kv.add_at(now, b"n", 5, None), Ok(5));
        assert_eq!(kv.add_at(now, b"n", -7, None), Ok(-2));
        assert_eq!(value(&kv, now, "n").as_deref(), Some("-2"));
        assert_eq!(kv.add_at(now, b"n", 0, None), Ok(-2));
        // A value the mod set counts if it is a number
        kv.set_at(now, b"n", b"40", None).unwrap();
        assert_eq!(kv.add_at(now, b"n", 2, None), Ok(42));
        kv.set_at(now, b"n", b"forty", None).unwrap();
        assert_eq!(kv.add_at(now, b"n", 2, None), Err(KvError::NotANumber));
        kv.set_at(now, b"n", i64::MAX.to_string().as_bytes(), None)
            .unwrap();
        assert_eq!(kv.add_at(now, b"n", 1, None), Err(KvError::NotANumber));
        assert_eq!(kv.add_at(now, b"n", -1, None), Ok(i64::MAX - 1));
    }

    #[test]
    fn a_counter_keeps_the_lifetime_of_its_first_addition() {
        let kv = Kv::new(4096);
        let start = Instant::now();
        let second = Duration::from_secs(1);
        // A window of 10 s, as a rate limit would count
        assert_eq!(kv.add_at(start, b"hits", 1, Some(10 * second)), Ok(1));
        assert_eq!(
            kv.add_at(start + 9 * second, b"hits", 1, Some(10 * second)),
            Ok(2)
        );
        assert_eq!(
            kv.add_at(start + 10 * second, b"hits", 1, Some(10 * second)),
            Ok(1)
        );
        assert_eq!(kv.add_at(start + 19 * second, b"hits", 1, None), Ok(2));
        assert_eq!(kv.add_at(start + 20 * second, b"hits", 1, None), Ok(1));
        // That one has no end
        assert_eq!(
            kv.add_at(start + 9999 * second, b"hits", 1, Some(second)),
            Ok(2)
        );
    }

    #[test]
    fn instances_that_add_at_once_all_count() {
        let kv = Kv::new(4096);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..1000 {
                        kv.add(b"n", 1, None).unwrap();
                    }
                });
            }
        });
        assert_eq!(kv.get(b"n", <[u8]>::to_vec), Some(b"8000".to_vec()));
    }
}
