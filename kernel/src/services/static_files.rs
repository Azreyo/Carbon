//! Static file service: maps a request path to a regular file below the web
//! root and answers with it (port of sanitize_url / open_static_file in
//! src/http_common.c and serve_static in src/http1.c).

use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::io::Errno;
use tokio::io::{AsyncRead, ReadBuf};

use crate::http::{
    Body, RequestInfo, add_connection_headers, add_security_headers, empty, full, status_response,
};
use crate::services::cache::{Budget, CachedFile, FileCache, MAX_CACHED_FILE};
use crate::services::{compress, mime};

pub const MAX_URL_LENGTH: usize = 2048;

/// Longest path handed to the OS (PATH_MAX).
const MAX_PATH: usize = 4096;
/// Bytes of a file looked at to guess its type.
const SNIFF_LEN: usize = 512;
/// Piece size when a large file is streamed from disk.
const STREAM_CHUNK: usize = 128 * 1024;

/// Returns the normalised path ("/a/b.html") of a request path, or None if it
/// is unsafe. The caller passes the path without query string.
pub fn sanitize_url(path: &str) -> Option<String> {
    let url = path.as_bytes();
    if url.is_empty() || url.len() > MAX_URL_LENGTH {
        return None;
    }

    let mut out = Vec::with_capacity(url.len() + 1);
    let mut slash_count = 0;
    let mut consecutive_dots = 0;
    let mut last_was_slash = false;

    if url[0] != b'/' {
        out.push(b'/');
    }

    let mut i = 0;
    while i < url.len() {
        let c = url[i];
        if c == b'/' {
            i += 1;
            if last_was_slash {
                continue;
            }
            last_was_slash = true;
            consecutive_dots = 0;
            slash_count += 1;
            if slash_count > 20 {
                return None;
            }
            out.push(c);
            continue;
        }
        last_was_slash = false;

        if c == b'.' {
            consecutive_dots += 1;
            // ".." directly after a slash (or at the start) is a traversal attempt
            if consecutive_dots > 2 || (consecutive_dots == 2 && (i < 2 || url[i - 2] == b'/')) {
                return None;
            }
        } else {
            consecutive_dots = 0;
        }

        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            out.push(c);
        } else if c == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            let (hi, lo) = (hex(*url.get(i + 1)?)?, hex(*url.get(i + 2)?)?);
            let decoded = (hi * 16 + lo) as u8;
            // Never decode into path separators, dots or control characters
            if matches!(decoded, b'.' | b'/' | b'\\') || !(0x20..=0x7E).contains(&decoded) {
                return None;
            }
            out.push(decoded);
            i += 2;
        } else if c == b'\\' || !(0x20..=0x7E).contains(&c) {
            return None;
        } else {
            // Other printable characters (+, @, comma, ...) are part of the name
            out.push(c);
        }
        i += 1;
    }

    // Only printable ASCII was pushed
    let sanitized = String::from_utf8(out).ok()?;
    if sanitized.is_empty()
        || sanitized.contains("/../")
        || sanitized.contains("/./")
        || sanitized.ends_with("/..")
        || sanitized.ends_with("/.")
    {
        return None;
    }
    Some(sanitized)
}

/// Whether a path below the web root leads through a name that starts with
/// a dot. Such files get into a web root by accident and are not meant for
/// visitors: `.git`, `.env`, `.htpasswd`, what editors leave behind. They
/// are answered like files that do not exist. `/.well-known/` is the one
/// place clients are meant to ask for (RFC 8615; certificate renewal).
fn is_hidden(relative: &str) -> bool {
    let mut names = relative.split('/');
    let first = names.next().unwrap_or("");
    (first.starts_with('.') && first != ".well-known") || names.any(|name| name.starts_with('.'))
}

fn errno_status(err: Errno) -> StatusCode {
    match err {
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::XDEV => StatusCode::FORBIDDEN,
        Errno::NAMETOOLONG => StatusCode::URI_TOO_LONG,
        Errno::NOENT | Errno::NOTDIR => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// The last second an HTTP date can name: 9999-12-31 23:59:59.
const LAST_HTTP_DATE: u64 = 253_402_300_799;

/// The `Last-Modified` value for a modification time in seconds since the
/// epoch. A time before the epoch counts as the epoch. A time after the year
/// 9999 has no HTTP date (and `httpdate` panics on it): `None`.
fn last_modified(mtime: i64) -> Option<String> {
    let seconds = u64::try_from(mtime).unwrap_or(0);
    (seconds <= LAST_HTTP_DATE)
        .then(|| httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(seconds)))
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if_none_match == "*" || if_none_match.contains(etag)
}

/// A file on its way to the client: from the cache or from disk.
enum Source {
    Cached(Arc<CachedFile>),
    Disk { file: File, size: u64, mime: String },
}

pub struct StaticFiles {
    root: PathBuf,
    root_dir: File,
    cache: FileCache,
    /// Set once the kernel turns out not to have openat2().
    no_openat2: AtomicBool,
}

impl StaticFiles {
    /// Resolves the web root and opens it.
    pub fn new(www_path: &str) -> io::Result<Self> {
        let root = std::fs::canonicalize(www_path)?;
        let root_dir = File::open(&root)?;
        if !root_dir.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "not a directory",
            ));
        }
        Ok(StaticFiles {
            root,
            root_dir,
            cache: FileCache::new(),
            no_openat2: AtomicBool::new(false),
        })
    }

    /// Canonical path of the web root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Opens the regular file a sanitized URL maps to. Symlinks are followed
    /// but may not leave the web root. Returns the file, its metadata and its
    /// path relative to the root.
    fn open(&self, sanitized: &str) -> Result<(File, Metadata, String), StatusCode> {
        // A path that names a directory ("/" or "/docs/") serves its index.html
        let mut relative = sanitized.trim_start_matches('/').to_owned();
        if sanitized.ends_with('/') {
            relative.push_str("index.html");
        }
        if self.root.as_os_str().len() + 1 + relative.len() >= MAX_PATH {
            return Err(StatusCode::URI_TOO_LONG);
        }
        if is_hidden(&relative) {
            return Err(StatusCode::NOT_FOUND);
        }

        // NONBLOCK so that a FIFO in the web root cannot hang the open
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
        let mut file = None;
        if !self.no_openat2.load(Ordering::Relaxed) {
            let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS;
            match openat2(
                &self.root_dir,
                relative.as_str(),
                flags,
                Mode::empty(),
                resolve,
            ) {
                Ok(fd) => file = Some(fd),
                Err(Errno::NOSYS) => self.no_openat2.store(true, Ordering::Relaxed),
                // Not an answer about the file: opening for reading is only
                // refused like this when something forbids the call itself
                // (the system call filter of a container that does not know it)
                Err(Errno::PERM) => {}
                Err(err) => return Err(errno_status(err)),
            }
        }
        let file = match file {
            Some(file) => file,
            None => self
                .open_without_links(&relative, flags)
                .map_err(errno_status)?,
        };
        let file = File::from(file);

        let meta = file
            .metadata()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if !meta.is_file() {
            return Err(if meta.is_dir() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::NOT_FOUND
            });
        }
        Ok((file, meta, relative))
    }

    /// Opens a path below the root without `openat2`: one name at a time,
    /// never through a symbolic link. Stricter than `openat2`, which follows
    /// links that stay below the root, but it needs nothing but `openat` and
    /// cannot be led out of the root by a link that is changed meanwhile.
    fn open_without_links(&self, relative: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
        let directory = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut names = relative
            .split('/')
            .filter(|name| !name.is_empty())
            .peekable();
        let mut dir: Option<OwnedFd> = None;
        while let Some(name) = names.next() {
            // The sanitizer lets neither through; this function does not rely on it
            if name == "." || name == ".." {
                return Err(Errno::ACCESS);
            }
            let base = dir
                .as_ref()
                .map_or(self.root_dir.as_fd(), |dir| dir.as_fd());
            if names.peek().is_none() {
                let file = openat(base, name, flags | OFlags::NOFOLLOW, Mode::empty())?;
                // Both calls worked without openat2: stop asking for it
                self.no_openat2.store(true, Ordering::Relaxed);
                return Ok(file);
            }
            dir = Some(openat(base, name, directory, Mode::empty())?);
        }
        Err(Errno::NOENT)
    }

    /// A file that is sent from disk piece by piece.
    fn from_disk(file: File, size: u64, relative: &str) -> io::Result<Source> {
        let mime = match mime::from_extension(relative) {
            Some(mime) => mime,
            None => {
                let mut head = [0u8; SNIFF_LEN];
                let n = file.read_at(&mut head, 0)?;
                mime::sniff(&head[..n])
            }
        };
        Ok(Source::Disk {
            file,
            size,
            mime: mime.to_owned(),
        })
    }

    /// Finds the file in the cache or reads it. Large files stay on disk,
    /// and so does a file the memory budget has no room for.
    async fn load(&self, file: File, meta: &Metadata, relative: &str) -> io::Result<Source> {
        let (size, mtime) = (meta.len(), meta.mtime());
        if let Some(cached) = self.cache.get(relative, size, mtime) {
            return Ok(Source::Cached(cached));
        }
        if size > MAX_CACHED_FILE {
            return Self::from_disk(file, size, relative);
        }
        let Some(reserved) = self.cache.room_for(size as usize) else {
            return Self::from_disk(file, size, relative);
        };

        // Reading can wait for the disk, so it runs off the async workers
        let data = tokio::task::spawn_blocking(move || {
            let mut data = Vec::with_capacity(size as usize);
            // No more than the room that was taken, should the file have grown
            io::Read::read_to_end(&mut io::Read::take(&file, size), &mut data)?;
            Ok::<_, io::Error>(data)
        })
        .await
        .map_err(io::Error::other)??;

        let mime = mime::from_extension(relative)
            .unwrap_or_else(|| mime::sniff(&data[..data.len().min(SNIFF_LEN)]));
        let cached = self
            .cache
            .insert(relative, reserved.hold(data), mime.to_owned(), mtime);
        Ok(Source::Cached(cached))
    }

    /// Answers a GET or HEAD for a file below the web root.
    pub async fn serve(&self, req: &RequestInfo<'_>) -> Response<Body> {
        let keep_alive = req.keep_alive;
        let Some(sanitized) = sanitize_url(req.uri.path()) else {
            return status_response(StatusCode::FORBIDDEN, req, keep_alive, None);
        };
        let (file, meta, relative) = match self.open(&sanitized) {
            Ok(found) => found,
            Err(status) => return status_response(status, req, keep_alive, None),
        };

        let etag = format!("\"{:x}-{:x}\"", meta.len(), meta.mtime() as u64);

        let mut response = Response::new(empty());
        let headers = response.headers_mut();
        if let Ok(etag) = HeaderValue::from_str(&etag) {
            headers.insert(header::ETAG, etag);
        }
        if let Some(last_modified) = last_modified(meta.mtime())
            && let Ok(last_modified) = HeaderValue::from_str(&last_modified)
        {
            headers.insert(header::LAST_MODIFIED, last_modified);
        }
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=86400"),
        );
        add_connection_headers(headers, req.version, keep_alive);

        let if_none_match = req
            .headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok());
        if if_none_match.is_some_and(|value| etag_matches(value, &etag)) {
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            return response;
        }

        let source = match self.load(file, &meta, &relative).await {
            Ok(source) => source,
            Err(_) => return status_response(StatusCode::INTERNAL_SERVER_ERROR, req, false, None),
        };
        let mime = match &source {
            Source::Cached(cached) => cached.mime.as_str(),
            Source::Disk { mime, .. } => mime.as_str(),
        };
        let compressible = compress::should_compress(mime);
        let wants_gzip = req
            .headers
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .is_some_and(compress::accepts_gzip);

        let headers = response.headers_mut();
        if let Ok(mime) = HeaderValue::from_str(mime) {
            headers.insert(header::CONTENT_TYPE, mime);
        }
        if compressible {
            headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        add_security_headers(headers);

        let (length, body) = match source {
            Source::Cached(cached) => {
                let gzip = if wants_gzip
                    && compressible
                    && cached.data.len() >= compress::MIN_COMPRESS_SIZE
                {
                    gzip_body(&cached, self.cache.budget()).await
                } else {
                    None
                };
                let data = match gzip {
                    Some(gzip) => {
                        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        gzip
                    }
                    None => cached.data.clone(),
                };
                (data.len() as u64, full(data))
            }
            Source::Disk { file, size, .. } => (size, FileBody::new(file, size).boxed_unsync()),
        };
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        if !req.head_only {
            *response.body_mut() = body;
        }
        response
    }
}

/// The gzip body of a cached file, compressed on first use. None if
/// compression failed or saves less than a tenth, or if the memory budget
/// has no room for the copy right now.
async fn gzip_body(cached: &Arc<CachedFile>, budget: &Arc<Budget>) -> Option<Bytes> {
    if let Some(known) = cached.gzip.get() {
        return known.clone();
    }
    // Room for the worst case before the work starts, cut down afterwards
    let reserved = budget.reserve(cached.data.len())?;
    let cached = Arc::clone(cached);
    tokio::task::spawn_blocking(move || {
        cached
            .gzip
            .get_or_init(|| {
                let size = cached.data.len();
                let gzip = compress::gzip(&cached.data)?;
                (gzip.len() < size - size / 10).then(|| reserved.hold(gzip))
            })
            .clone()
    })
    .await
    .ok()
    .flatten()
}

/// Streams a file from disk in pieces, never more than `remaining` bytes.
struct FileBody {
    file: tokio::fs::File,
    remaining: u64,
    chunk: Vec<u8>,
}

impl FileBody {
    fn new(file: File, size: u64) -> Self {
        FileBody {
            file: tokio::fs::File::from_std(file),
            remaining: size,
            chunk: vec![0; STREAM_CHUNK],
        }
    }
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = this.remaining.min(STREAM_CHUNK as u64) as usize;
        let mut buf = ReadBuf::new(&mut this.chunk[..want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.is_empty() {
                    // The file shrank after its length was announced
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                }
                this.remaining -= filled.len() as u64;
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_plain_paths() {
        assert_eq!(sanitize_url("/").as_deref(), Some("/"));
        assert_eq!(sanitize_url("/index.html").as_deref(), Some("/index.html"));
        assert_eq!(sanitize_url("/a/b/c.txt").as_deref(), Some("/a/b/c.txt"));
        assert_eq!(sanitize_url("/a+b.txt").as_deref(), Some("/a+b.txt"));
        assert_eq!(sanitize_url("/a%2Bb.txt").as_deref(), Some("/a+b.txt"));
        assert_eq!(sanitize_url("/docs/").as_deref(), Some("/docs/"));
        assert_eq!(
            sanitize_url("/file.tar.gz").as_deref(),
            Some("/file.tar.gz")
        );
        assert_eq!(sanitize_url("/a..b").as_deref(), Some("/a..b"));
    }

    #[test]
    fn sanitize_collapses_slashes_and_adds_the_leading_one() {
        assert_eq!(sanitize_url("//a///b").as_deref(), Some("/a/b"));
        assert_eq!(sanitize_url("a/b").as_deref(), Some("/a/b"));
    }

    #[test]
    fn sanitize_refuses_traversal() {
        for bad in [
            "/../server.conf",
            "/..%2fserver.conf",
            "/%2e%2e/server.conf",
            "/www/../../server.conf",
            "/.",
            "/..",
            "/a/./b",
            "/a/..",
            "/a/.../b",
            "..",
            "/a/%2e/b",
            "/a%5cb",
            "/a\\b",
            "/a%00b",
            "/a%0ab",
            "/a%7fb",
            "/a%ffb",
            "/a%",
            "/a%4",
            "/a%zz",
            "/caf\u{e9}",
            "/a\tb",
            "",
        ] {
            assert_eq!(sanitize_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn sanitize_limits_depth_and_length() {
        let deep = "/a".repeat(20);
        assert!(sanitize_url(&deep).is_some());
        assert_eq!(sanitize_url(&"/a".repeat(21)), None);
        assert!(sanitize_url(&format!("/{}", "a".repeat(MAX_URL_LENGTH - 1))).is_some());
        assert_eq!(
            sanitize_url(&format!("/{}", "a".repeat(MAX_URL_LENGTH))),
            None
        );
    }

    #[test]
    fn etag_matching() {
        assert!(etag_matches("*", "\"1-2\""));
        assert!(etag_matches("\"1-2\"", "\"1-2\""));
        assert!(etag_matches("W/\"0-0\", \"1-2\"", "\"1-2\""));
        assert!(!etag_matches("\"1-3\"", "\"1-2\""));
    }

    fn scratch_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("carbon-static-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("www/sub")).unwrap();
        std::fs::write(dir.join("secret.conf"), "port = 1").unwrap();
        std::fs::write(dir.join("www/index.html"), "<html>").unwrap();
        std::fs::write(dir.join("www/sub/index.html"), "sub").unwrap();
        std::os::unix::fs::symlink(dir.join("secret.conf"), dir.join("www/escape.conf")).unwrap();
        std::os::unix::fs::symlink("index.html", dir.join("www/inside.html")).unwrap();
        dir
    }

    #[test]
    fn a_date_past_the_year_9999_has_no_last_modified() {
        assert_eq!(
            last_modified(0).as_deref(),
            Some("Thu, 01 Jan 1970 00:00:00 GMT")
        );
        assert_eq!(last_modified(-5), last_modified(0));
        assert_eq!(
            last_modified(LAST_HTTP_DATE as i64).as_deref(),
            Some("Fri, 31 Dec 9999 23:59:59 GMT")
        );
        // httpdate panics on these, and a panic ends the server
        assert_eq!(last_modified(LAST_HTTP_DATE as i64 + 1), None);
        assert_eq!(last_modified(i64::MAX), None);
        assert!(last_modified(i64::MIN).is_some());
    }

    #[test]
    fn without_openat2_no_link_is_followed() {
        let dir = scratch_root("nolinks");
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::write(dir.join("outside/file.txt"), "outside").unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("www/out")).unwrap();
        std::os::unix::fs::symlink("sub", dir.join("www/alias")).unwrap();
        let files = StaticFiles::new(dir.join("www").to_str().unwrap()).unwrap();
        files.no_openat2.store(true, Ordering::Relaxed);

        assert_eq!(files.open("/").unwrap().2, "index.html");
        assert_eq!(files.open("/sub/").unwrap().2, "sub/index.html");
        assert!(files.open("/sub/index.html").is_ok());
        // A link out of the root, as a file and as a directory on the way
        assert_eq!(
            files.open("/escape.conf").unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert!(files.open("/out/file.txt").is_err());
        // Links that stay inside are not followed either
        assert_eq!(
            files.open("/inside.html").unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert!(files.open("/alias/index.html").is_err());
        assert_eq!(files.open("/sub").unwrap_err(), StatusCode::FORBIDDEN);
        assert_eq!(files.open("/missing").unwrap_err(), StatusCode::NOT_FOUND);
        assert_eq!(
            files.open("/index.html/x").unwrap_err(),
            StatusCode::NOT_FOUND
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_file_the_budget_has_no_room_for_is_sent_from_disk() {
        let dir = scratch_root("budget");
        std::fs::write(dir.join("www/a.bin"), vec![1u8; 600]).unwrap();
        std::fs::write(dir.join("www/b.bin"), vec![2u8; 600]).unwrap();
        let mut files = StaticFiles::new(dir.join("www").to_str().unwrap()).unwrap();
        files.cache = FileCache::with_budget(1000);
        let load = async |path: &str| {
            let (file, meta, relative) = files.open(path).unwrap();
            files.load(file, &meta, &relative).await.unwrap()
        };

        // A response in flight holds a.bin
        let Source::Cached(a) = load("/a.bin").await else {
            panic!("a.bin should be loaded");
        };
        assert_eq!(files.cache.budget().used(), 600);
        // b.bin does not fit beside it, whatever leaves the cache
        assert!(matches!(
            load("/b.bin").await,
            Source::Disk { size: 600, .. }
        ));
        assert_eq!(files.cache.budget().used(), 600);
        drop(a);
        assert_eq!(files.cache.budget().used(), 0);
        assert!(matches!(load("/b.bin").await, Source::Cached(_)));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hidden_files_are_not_found() {
        let dir = scratch_root("hidden");
        let www = dir.join("www");
        std::fs::create_dir_all(www.join(".git")).unwrap();
        std::fs::create_dir_all(www.join(".well-known/acme-challenge")).unwrap();
        std::fs::create_dir_all(www.join("sub/.well-known")).unwrap();
        std::fs::write(www.join(".git/config"), "secret").unwrap();
        std::fs::write(www.join(".env"), "secret").unwrap();
        std::fs::write(www.join("sub/.htpasswd"), "secret").unwrap();
        std::fs::write(www.join("sub/.well-known/x"), "secret").unwrap();
        std::fs::write(www.join(".well-known/acme-challenge/token"), "token").unwrap();
        std::fs::write(www.join(".well-known/.hidden"), "secret").unwrap();
        std::fs::write(www.join("a.b"), "plain").unwrap();
        let files = StaticFiles::new(www.to_str().unwrap()).unwrap();

        for hidden in [
            "/.git/config",
            "/.env",
            "/sub/.htpasswd",
            "/sub/.well-known/x",
            "/.well-known/.hidden",
        ] {
            assert_eq!(
                files.open(hidden).unwrap_err(),
                StatusCode::NOT_FOUND,
                "{hidden}"
            );
        }
        // The same answer as for a file that is not there
        assert_eq!(files.open("/.missing").unwrap_err(), StatusCode::NOT_FOUND);
        assert!(files.open("/.well-known/acme-challenge/token").is_ok());
        assert!(files.open("/a.b").is_ok());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_stays_below_the_root() {
        let dir = scratch_root("open");
        let files = StaticFiles::new(dir.join("www").to_str().unwrap()).unwrap();

        assert_eq!(files.open("/").unwrap().2, "index.html");
        assert_eq!(files.open("/sub/").unwrap().2, "sub/index.html");
        assert!(files.open("/inside.html").is_ok());
        assert_eq!(
            files.open("/escape.conf").unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(files.open("/sub").unwrap_err(), StatusCode::FORBIDDEN);
        assert_eq!(files.open("/missing").unwrap_err(), StatusCode::NOT_FOUND);
        assert_eq!(
            files.open("/index.html/x").unwrap_err(),
            StatusCode::NOT_FOUND
        );

        std::fs::remove_dir_all(dir).unwrap();
    }
}
