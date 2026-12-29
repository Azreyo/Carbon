//! In-memory cache of small static files (port of the file cache in
//! src/performance.c). An entry is only returned while the file's size and
//! modification time still match, so stale content is never served.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use bytes::Bytes;

/// Files larger than this are streamed from disk instead of cached.
pub const MAX_CACHED_FILE: u64 = 10 * 1024 * 1024;

/// Most files held at once; the least recently used one goes first.
pub const MAX_CACHED_ENTRIES: usize = 100;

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
}

impl FileCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::with_capacity(MAX_CACHED_ENTRIES)),
            clock: AtomicU64::new(0),
        }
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

        if entries.len() >= MAX_CACHED_ENTRIES {
            let oldest = entries
                .iter()
                .min_by_key(|(_, slot)| slot.last_used.load(Ordering::Relaxed))
                .map(|(path, _)| path.clone());
            if let Some(oldest) = oldest {
                entries.remove(&oldest);
            }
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
