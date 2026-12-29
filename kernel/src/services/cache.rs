//! In-memory cache of small static files (port of the file cache in
//! src/performance.c). An entry is only returned while the file's size and
//! modification time still match, so stale content is never served.

use std::sync::{Arc, OnceLock};

use bytes::Bytes;

/// Files larger than this are streamed from disk instead of cached.
pub const MAX_CACHED_FILE: u64 = 10 * 1024 * 1024;

pub struct CachedFile {
    pub data: Bytes,
    pub mime: String,
    pub size: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// gzip body, compressed on first use; None inside = not worth it / failed.
    pub gzip: OnceLock<Option<Bytes>>,
}

pub struct FileCache {}

impl FileCache {
    pub fn new() -> Self {
        unimplemented!()
    }

    /// Returns the entry for `path` if it is cached and still matches
    /// `size` and `mtime`; a stale entry is dropped.
    pub fn get(&self, _path: &str, _size: u64, _mtime: i64) -> Option<Arc<CachedFile>> {
        unimplemented!()
    }

    /// Caches a file and returns the shared entry. Evicts old entries to
    /// stay within the cache limits.
    pub fn insert(&self, _path: &str, _data: Bytes, _mime: String, _mtime: i64) -> Arc<CachedFile> {
        unimplemented!()
    }
}

impl Default for FileCache {
    fn default() -> Self {
        Self::new()
    }
}
