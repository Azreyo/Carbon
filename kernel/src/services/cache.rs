//! In-memory cache of small static files (port of the file cache in
//! src/performance.c). An entry is only returned while the file's size and
//! modification time (in seconds) still match.
//!
//! All file data in memory is counted against one budget (`Budget`): what
//! the cache holds, the gzip copies, and files that left the cache while a
//! response still sends them. A file that does not fit is not loaded but
//! sent from disk piece by piece.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bytes::Bytes;

/// Files larger than this are streamed from disk instead of cached.
pub const MAX_CACHED_FILE: u64 = 10 * 1024 * 1024;

/// Most files held at once; the least recently used one goes first.
pub const MAX_CACHED_ENTRIES: usize = 100;

/// Most file data held in memory at once, in the cache and on its way to
/// clients. Without it, slow readers of many different files would each
/// keep a whole file in memory.
pub const MAX_LOADED_BYTES: usize = 128 * 1024 * 1024;

/// Counts the file data in memory against a limit.
pub struct Budget {
    used: AtomicUsize,
    limit: usize,
}

impl Budget {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit,
        })
    }

    /// Takes `bytes` of the budget, if there is room.
    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Option<Reserved> {
        let take = |used: usize| used.checked_add(bytes).filter(|total| *total <= self.limit);
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, take)
            .ok()?;
        Some(Reserved {
            budget: Arc::clone(self),
            bytes,
        })
    }

    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// A part of the budget, given back when dropped.
pub struct Reserved {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Reserved {
    /// Gives back what is more than `bytes`.
    pub fn shrink(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.budget
                .used
                .fetch_sub(self.bytes - bytes, Ordering::Relaxed);
            self.bytes = bytes;
        }
    }

    /// The data this room was taken for. The room is given back when the
    /// last copy of the returned `Bytes` is dropped.
    pub fn hold(mut self, data: Vec<u8>) -> Bytes {
        self.shrink(data.len());
        Bytes::from_owner(Loaded {
            data,
            _reserved: self,
        })
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

struct Loaded {
    data: Vec<u8>,
    _reserved: Reserved,
}

impl AsRef<[u8]> for Loaded {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

pub struct CachedFile {
    pub data: Bytes,
    pub mime: String,
    pub size: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// gzip body, compressed on first use; None inside = not worth it / failed.
    pub gzip: OnceLock<Option<Bytes>>,
}

impl CachedFile {
    fn matches(&self, size: u64, mtime: i64) -> bool {
        self.size == size && self.mtime == mtime
    }
}

struct Slot {
    file: Arc<CachedFile>,
    // Atomic so that hits only need the read lock.
    last_used: AtomicU64,
}

pub struct FileCache {
    entries: RwLock<HashMap<String, Slot>>,
    clock: AtomicU64,
    budget: Arc<Budget>,
}

impl FileCache {
    pub fn new() -> Self {
        Self::with_budget(MAX_LOADED_BYTES)
    }

    pub fn with_budget(limit: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::with_capacity(MAX_CACHED_ENTRIES)),
            clock: AtomicU64::new(0),
            budget: Budget::new(limit),
        }
    }

    pub fn budget(&self) -> &Arc<Budget> {
        &self.budget
    }

    /// Room in the budget to load a file of `bytes`. The least recently
    /// used entries leave the cache to make it. `None`: there is none, even
    /// with an empty cache, because responses in flight hold the data.
    pub fn room_for(&self, bytes: usize) -> Option<Reserved> {
        if bytes > self.budget.limit {
            return None;
        }
        loop {
            if let Some(reserved) = self.budget.reserve(bytes) {
                return Some(reserved);
            }
            let mut entries = self.write();
            let oldest = Self::oldest(&entries)?;
            entries.remove(&oldest);
        }
    }

    fn oldest(entries: &HashMap<String, Slot>) -> Option<String> {
        entries
            .iter()
            .min_by_key(|(_, slot)| slot.last_used.load(Ordering::Relaxed))
            .map(|(path, _)| path.clone())
    }

    /// Returns the entry for `path` if it is cached and still matches
    /// `size` and `mtime`; a stale entry is dropped.
    pub fn get(&self, path: &str, size: u64, mtime: i64) -> Option<Arc<CachedFile>> {
        {
            let entries = self.read();
            let slot = entries.get(path)?;
            if slot.file.matches(size, mtime) {
                slot.last_used.store(self.tick(), Ordering::Relaxed);
                return Some(Arc::clone(&slot.file));
            }
        }

        // Another thread may have refreshed the entry between the two locks.
        let mut entries = self.write();
        let slot = entries.get(path)?;
        if slot.file.matches(size, mtime) {
            slot.last_used.store(self.tick(), Ordering::Relaxed);
            return Some(Arc::clone(&slot.file));
        }
        entries.remove(path);
        None
    }

    /// Caches a file and returns the shared entry. Evicts old entries to
    /// stay within the cache limits.
    pub fn insert(&self, path: &str, data: Bytes, mime: String, mtime: i64) -> Arc<CachedFile> {
        let size = data.len() as u64;
        let file = Arc::new(CachedFile {
            data,
            mime,
            size,
            mtime,
            gzip: OnceLock::new(),
        });
        if size == 0 || size > MAX_CACHED_FILE {
            return file;
        }

        let mut entries = self.write();
        let last_used = AtomicU64::new(self.tick());
        if let Some(slot) = entries.get_mut(path) {
            slot.last_used = last_used;
            // Keep the existing entry, and with it any gzip body.
            if !slot.file.matches(size, mtime) {
                slot.file = Arc::clone(&file);
            }
            return Arc::clone(&slot.file);
        }

        if entries.len() >= MAX_CACHED_ENTRIES
            && let Some(oldest) = Self::oldest(&entries)
        {
            entries.remove(&oldest);
        }
        entries.insert(
            path.to_owned(),
            Slot {
                file: Arc::clone(&file),
                last_used,
            },
        );
        file
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    fn read(&self) -> RwLockReadGuard<'_, HashMap<String, Slot>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<String, Slot>> {
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for FileCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(cache: &FileCache, path: &str, body: &'static str, mtime: i64) -> Arc<CachedFile> {
        cache.insert(
            path,
            Bytes::from_static(body.as_bytes()),
            "text/plain".to_owned(),
            mtime,
        )
    }

    #[test]
    fn hit_and_miss() {
        let cache = FileCache::new();
        assert!(cache.get("/a", 5, 1).is_none());
        let inserted = put(&cache, "/a", "hello", 1);
        let hit = cache.get("/a", 5, 1).unwrap();
        assert!(Arc::ptr_eq(&inserted, &hit));
        assert_eq!(&hit.data[..], b"hello");
        assert_eq!(hit.mime, "text/plain");
        assert!(hit.gzip.get().is_none());
        assert!(cache.get("/b", 5, 1).is_none());
    }

    #[test]
    fn stale_by_size_is_removed() {
        let cache = FileCache::new();
        put(&cache, "/a", "hello", 1);
        assert!(cache.get("/a", 6, 1).is_none());
        assert!(cache.get("/a", 5, 1).is_none());
    }

    #[test]
    fn stale_by_mtime_is_removed() {
        let cache = FileCache::new();
        put(&cache, "/a", "hello", 1);
        assert!(cache.get("/a", 5, 2).is_none());
        assert!(cache.get("/a", 5, 1).is_none());
    }

    #[test]
    fn insert_replaces_a_changed_file() {
        let cache = FileCache::new();
        put(&cache, "/a", "old", 1);
        put(&cache, "/a", "newer", 2);
        assert_eq!(&cache.get("/a", 5, 2).unwrap().data[..], b"newer");
        assert_eq!(cache.read().len(), 1);
    }

    #[test]
    fn oversize_and_empty_files_are_not_stored() {
        let cache = FileCache::new();
        let max = MAX_CACHED_FILE as usize;
        let big = cache.insert("/big", vec![0; max + 1].into(), String::new(), 1);
        assert_eq!(big.size, MAX_CACHED_FILE + 1);
        assert!(cache.get("/big", big.size, 1).is_none());
        put(&cache, "/empty", "", 1);
        assert!(cache.get("/empty", 0, 1).is_none());
        cache.insert("/max", vec![0; max].into(), String::new(), 1);
        assert!(cache.get("/max", MAX_CACHED_FILE, 1).is_some());
    }

    #[test]
    fn evicts_the_least_recently_used_entry() {
        let cache = FileCache::new();
        for i in 0..MAX_CACHED_ENTRIES {
            put(&cache, &format!("/{i}"), "x", 1);
        }
        assert!(cache.get("/0", 1, 1).is_some());
        put(&cache, "/new", "x", 1);
        assert_eq!(cache.read().len(), MAX_CACHED_ENTRIES);
        assert!(cache.get("/1", 1, 1).is_none());
        assert!(cache.get("/0", 1, 1).is_some());
        assert!(cache.get("/2", 1, 1).is_some());
        assert!(cache.get("/new", 1, 1).is_some());
    }

    #[test]
    fn evicted_entry_stays_readable() {
        let cache = FileCache::new();
        let held = put(&cache, "/held", "payload", 1);
        for i in 0..MAX_CACHED_ENTRIES {
            put(&cache, &format!("/{i}"), "x", 1);
        }
        assert!(cache.get("/held", 7, 1).is_none());
        assert_eq!(&held.data[..], b"payload");
    }

    #[test]
    fn the_budget_counts_what_is_in_memory() {
        let cache = FileCache::with_budget(1000);
        let budget = Arc::clone(cache.budget());
        let load = |cache: &FileCache, path: &str, size: usize| {
            let data = cache.room_for(size)?.hold(vec![0; size]);
            Some(cache.insert(path, data, String::new(), 1))
        };

        let a = load(&cache, "/a", 400).unwrap();
        load(&cache, "/b", 400).unwrap();
        assert_eq!(budget.used(), 800);
        // No room for /c: /a, the oldest, leaves the cache. A response still
        // sends it, so its room is not free, and /b goes too.
        assert!(load(&cache, "/c", 500).is_some());
        assert!(cache.get("/a", 400, 1).is_none());
        assert!(cache.get("/b", 400, 1).is_none());
        assert_eq!(budget.used(), 900);
        // /c leaves for /d, but /a is still held: /d does not fit and is not loaded
        assert!(load(&cache, "/d", 700).is_none());
        assert!(cache.get("/c", 500, 1).is_none());
        assert_eq!(budget.used(), 400);
        // The response is done
        drop(a);
        assert_eq!(budget.used(), 0);
        assert!(load(&cache, "/d", 1000).is_some());
        assert!(cache.room_for(1001).is_none());
        assert!(cache.get("/d", 1000, 1).is_some());
    }

    #[test]
    fn reserved_room_shrinks_to_what_is_held() {
        let budget = Budget::new(100);
        let mut reserved = budget.reserve(80).unwrap();
        assert!(budget.reserve(21).is_none());
        reserved.shrink(50);
        reserved.shrink(70);
        assert_eq!(budget.used(), 50);
        let data = reserved.hold(vec![1; 10]);
        assert_eq!(budget.used(), 10);
        let copy = data.clone();
        drop(data);
        assert_eq!(budget.used(), 10);
        assert_eq!(&copy[..], &[1; 10]);
        drop(copy);
        assert_eq!(budget.used(), 0);
        assert!(budget.reserve(usize::MAX).is_none());
    }

    #[test]
    fn concurrent_insert_of_one_path() {
        let cache = FileCache::new();
        let files: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| put(&cache, "/a", "hello", 1)))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let cached = cache.get("/a", 5, 1).unwrap();
        assert!(files.iter().all(|f| Arc::ptr_eq(f, &cached)));
        assert_eq!(cache.read().len(), 1);
    }
}
