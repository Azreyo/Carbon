//! gzip decisions and compression (port of accepts_gzip, should_compress and
//! gzip_compress in src/http_common.c).

/// Bodies smaller than this are sent as they are.
pub const MIN_COMPRESS_SIZE: usize = 1024;

/// Whether an Accept-Encoding header value allows a gzip response.
pub fn accepts_gzip(_accept_encoding: &str) -> bool {
    unimplemented!()
}

/// Whether a body of this MIME type is worth compressing.
pub fn should_compress(_mime_type: &str) -> bool {
    unimplemented!()
}

/// Returns `data` as a gzip stream, or None on failure.
pub fn gzip(_data: &[u8]) -> Option<Vec<u8>> {
    unimplemented!()
}
