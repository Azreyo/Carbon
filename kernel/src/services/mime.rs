//! MIME types: extension table first, content sniffing for unknown
//! extensions (port of get_mime_type in src/http_common.c, without libmagic).

/// MIME type for the file extension of `path`, if the extension is known.
pub fn from_extension(_path: &str) -> Option<&'static str> {
    unimplemented!()
}

/// MIME type guessed from the first bytes of a file.
pub fn sniff(_head: &[u8]) -> &'static str {
    unimplemented!()
}
