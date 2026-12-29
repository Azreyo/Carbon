//! gzip decisions and compression (port of accepts_gzip, should_compress and
//! gzip_compress in src/http_common.c).

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;

/// Bodies smaller than this are sent as they are.
pub const MIN_COMPRESS_SIZE: usize = 1024;

/// Whether an Accept-Encoding header value allows a gzip response.
///
/// The first gzip item decides; otherwise the last `*` does.
pub fn accepts_gzip(accept_encoding: &str) -> bool {
    let mut wildcard = false;
    for item in accept_encoding.as_bytes().split(|&b| b == b',') {
        let item = trim_blank(item);
        let name = item
            .split(|&b| matches!(b, b';' | b' ' | b'\t'))
            .next()
            .unwrap_or_default();
        let is_gzip = name.eq_ignore_ascii_case(b"gzip") || name.eq_ignore_ascii_case(b"x-gzip");
        if !is_gzip && name != b"*" {
            continue;
        }
        let allowed = !refused(item);
        if is_gzip {
            return allowed;
        }
        wildcard = allowed;
    }
    wildcard
}

fn trim_blank(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    s
}

/// Whether the first "q=" parameter of the item is zero or less.
fn refused(item: &[u8]) -> bool {
    item.split(|&b| b == b';')
        .skip(1)
        .find_map(|param| match trim_blank(param) {
            [b'q' | b'Q', b'=', value @ ..] => Some(not_positive(value)),
            _ => None,
        })
        .unwrap_or(false)
}

/// `strtod(value) <= 0.0`: text that is not a number reads as 0, and NaN
/// compares false.
fn not_positive(mut value: &[u8]) -> bool {
    while let [b' ' | b'\t'..=b'\r', rest @ ..] = value {
        value = rest;
    }
    let negative = value.first() == Some(&b'-');
    if let [b'+' | b'-', rest @ ..] = value {
        value = rest;
    }
    let word = |w: &[u8]| {
        value
            .get(..w.len())
            .is_some_and(|v| v.eq_ignore_ascii_case(w))
    };
    if word(b"nan") {
        return false;
    }
    if negative {
        return true;
    }
    if word(b"inf") {
        return false;
    }
    if let [b'0', b'x' | b'X', hex @ ..] = value {
        // Zero exactly when the mantissa has no non-zero digit.
        return !hex
            .iter()
            .take_while(|&&b| b.is_ascii_hexdigit() || b == b'.')
            .any(|&b| b != b'0' && b != b'.');
    }
    decimal_prefix(value).is_none_or(|number| number <= 0.0)
}

/// The unsigned decimal number at the start of `s`, as strtod reads it.
fn decimal_prefix(s: &[u8]) -> Option<f64> {
    let digits = |from: usize| {
        s.get(from..)
            .map_or(0, |t| t.iter().take_while(|b| b.is_ascii_digit()).count())
    };
    let mut end = digits(0);
    if s.get(end) == Some(&b'.') {
        end += 1 + digits(end + 1);
    }
    if matches!(s.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(s.get(end + 1), Some(b'+' | b'-')));
        let exponent = digits(end + 1 + sign);
        if exponent > 0 {
            end += 1 + sign + exponent;
        }
    }
    std::str::from_utf8(&s[..end]).ok()?.parse().ok()
}

/// Whether a body of this MIME type is worth compressing.
pub fn should_compress(mime_type: &str) -> bool {
    mime_type.starts_with("text/")
        || [
            "application/javascript",
            "application/json",
            "application/xml",
            "image/svg+xml",
            "application/wasm",
        ]
        .iter()
        .any(|kind| mime_type.contains(kind))
}

/// Returns `data` as a gzip stream, or None on failure.
pub fn gzip(data: &[u8]) -> Option<Vec<u8>> {
    // The default level is 6, the same as zlib's Z_DEFAULT_COMPRESSION.
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).ok()?;
    encoder.finish().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn accept_encoding() {
        let cases = [
            ("", false),
            ("gzip", true),
            ("GZip", true),
            ("x-gzip", true),
            ("X-GZIP", true),
            ("deflate, br", false),
            ("deflate, gzip, br", true),
            (" \t,, gzip", true),
            ("gzipped", false),
            ("x-gzipx", false),
            ("identity", false),
            ("*", true),
            ("**", false),
            ("br, *;q=0.5", true),
            ("gzip;q=0", false),
            ("gzip;q=0.0", false),
            ("gzip;q=0.000", false),
            ("gzip;q=0.001", true),
            ("gzip;q=1", true),
            ("gzip ; Q=0", false),
            ("gzip;\t q=0", false),
            ("gzip;level=1;q=0", false),
            ("gzip;q=1;q=0", true),
            ("gzip;q=0, identity", false),
            ("gzip;q=0, *", false),
            ("*, gzip;q=0", false),
            ("*;q=0, gzip", true),
            ("gzip, *;q=0", true),
            ("*;q=0", false),
            ("*;q=0, *", true),
            ("*, *;q=0", false),
            ("gzip;q=0, gzip", false),
            ("br;q=0, gzip", true),
            ("gzip;q=abc", false),
            ("gzip;q=", false),
            ("gzip;q=,br", false),
            ("gzip;q=-1", false),
            ("gzip;q=.", false),
            ("gzip;q=.5", true),
            ("gzip;q= 1", true),
            ("gzip;q=+1", true),
            ("gzip;q=1abc", true),
            ("gzip;q=1e-999", false),
            ("gzip;q=0e5", false),
            ("gzip;q=0x0", false),
            ("gzip;q=0x1", true),
            ("gzip;q=inf", true),
            ("gzip;q=-inf", false),
            ("gzip;q=nan", true),
            // Not "q=", so q stays 1, as in C.
            ("gzip;q =0", true),
            ("gzip q=0", true),
            ("gzip;q", true),
            ("gžip, *;q=ž", false),
        ];
        for (header, expected) in cases {
            assert_eq!(accepts_gzip(header), expected, "{header:?}");
        }
    }

    #[test]
    fn compressible_types() {
        for mime in [
            "text/html; charset=utf-8",
            "text/x",
            "application/javascript; charset=utf-8",
            "application/json",
            "application/xml",
            "image/svg+xml",
            "application/wasm",
        ] {
            assert!(should_compress(mime), "{mime}");
        }
        for mime in [
            "",
            "text",
            "TEXT/plain",
            "image/png",
            "application/octet-stream",
            "application/gzip",
        ] {
            assert!(!should_compress(mime), "{mime}");
        }
    }

    #[test]
    fn round_trip() {
        let large: Vec<u8> = (0..1u32 << 20)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        for data in [&b""[..], b"hello hello hello", &large] {
            let packed = gzip(data);
            assert!(packed.as_ref().is_some_and(|p| p.starts_with(b"\x1f\x8b")));
            let mut out = Vec::new();
            let read = GzDecoder::new(&packed.unwrap_or_default()[..]).read_to_end(&mut out);
            assert!(read.is_ok());
            assert_eq!(out, data);
        }
    }
}
