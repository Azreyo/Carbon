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
use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::io::Errno;
use tokio::io::{AsyncRead, ReadBuf};

use crate::http::{
    Body, RequestInfo, add_connection_headers, add_security_headers, empty, full, status_response,
};
use crate::services::cache::{CachedFile, FileCache, MAX_CACHED_FILE};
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

fn errno_status(err: Errno) -> StatusCode {
    match err {
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::XDEV => StatusCode::FORBIDDEN,
        Errno::NAMETOOLONG => StatusCode::URI_TOO_LONG,
        Errno::NOENT | Errno::NOTDIR => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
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
                Ok(fd) => file = Some(File::from(fd)),
                Err(Errno::NOSYS) => self.no_openat2.store(true, Ordering::Relaxed),
                Err(err) => return Err(errno_status(err)),
            }
        }
        let file = match file {
            Some(file) => file,
            None => {
                // Old kernel: open, then check where the path really leads
                let fd = openat(&self.root_dir, relative.as_str(), flags, Mode::empty())
                    .map_err(errno_status)?;
                match std::fs::canonicalize(self.root.join(&relative)) {
                    Ok(resolved) if resolved.starts_with(&self.root) => File::from(fd),
                    _ => return Err(StatusCode::FORBIDDEN),
                }
            }
        };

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

    /// Finds the file in the cache or reads it; large files stay on disk.
    async fn load(&self, file: File, meta: &Metadata, relative: &str) -> io::Result<Source> {
        let (size, mtime) = (meta.len(), meta.mtime());
        if let Some(cached) = self.cache.get(relative, size, mtime) {
            return Ok(Source::Cached(cached));
        }

        if size > MAX_CACHED_FILE {
            let mime = match mime::from_extension(relative) {
                Some(mime) => mime,
                None => {
                    let mut head = [0u8; SNIFF_LEN];
                    let n = file.read_at(&mut head, 0)?;
                    mime::sniff(&head[..n])
                }
            };
            return Ok(Source::Disk {
                file,
                size,
                mime: mime.to_owned(),
            });
        }

        // Reading can wait for the disk, so it runs off the async workers
        let data = tokio::task::spawn_blocking(move || {
            let mut data = Vec::with_capacity(size as usize);
            io::Read::read_to_end(&mut io::Read::take(&file, MAX_CACHED_FILE), &mut data)?;
            Ok::<_, io::Error>(data)
        })
        .await
        .map_err(io::Error::other)??;

        let mime = mime::from_extension(relative)
            .unwrap_or_else(|| mime::sniff(&data[..data.len().min(SNIFF_LEN)]));
        let cached = self
            .cache
            .insert(relative, Bytes::from(data), mime.to_owned(), mtime);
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
        let modified = UNIX_EPOCH + Duration::from_secs(meta.mtime().max(0) as u64);
        let last_modified = httpdate::fmt_http_date(modified);

        let mut response = Response::new(empty());
        let headers = response.headers_mut();
        if let Ok(etag) = HeaderValue::from_str(&etag) {
            headers.insert(header::ETAG, etag);
        }
        if let Ok(last_modified) = HeaderValue::from_str(&last_modified) {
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
                    gzip_body(&cached).await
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
/// compression failed or saves less than a tenth.
async fn gzip_body(cached: &Arc<CachedFile>) -> Option<Bytes> {
    if let Some(known) = cached.gzip.get() {
        return known.clone();
    }
    let cached = Arc::clone(cached);
    tokio::task::spawn_blocking(move || {
        cached
            .gzip
            .get_or_init(|| {
                let size = cached.data.len();
                let gzip = compress::gzip(&cached.data)?;
                (gzip.len() < size - size / 10).then(|| Bytes::from(gzip))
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
