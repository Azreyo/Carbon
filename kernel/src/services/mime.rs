//! MIME types: extension table first, content sniffing for unknown
//! extensions (port of get_mime_type in src/http_common.c, without libmagic).

const TABLE: &[(&str, &str)] = &[
    ("html", "text/html; charset=utf-8"),
    ("htm", "text/html; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("js", "application/javascript; charset=utf-8"),
    ("mjs", "application/javascript; charset=utf-8"),
    ("json", "application/json; charset=utf-8"),
    ("txt", "text/plain; charset=utf-8"),
    ("xml", "application/xml"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("avif", "image/avif"),
    ("ico", "image/x-icon"),
    ("woff", "font/woff"),
    ("woff2", "font/woff2"),
    ("ttf", "font/ttf"),
    ("otf", "font/otf"),
    ("pdf", "application/pdf"),
    ("wasm", "application/wasm"),
    ("mp4", "video/mp4"),
    ("webm", "video/webm"),
    ("mp3", "audio/mpeg"),
    ("zip", "application/zip"),
    ("gz", "application/gzip"),
];

const OCTET_STREAM: &str = "application/octet-stream";

/// MIME type for the file extension of `path`, if the extension is known.
pub fn from_extension(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = base.rsplit_once('.')?;
    TABLE
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(ext))
        .map(|&(_, mime)| mime)
}

/// MIME type guessed from the first bytes of a file.
pub fn sniff(head: &[u8]) -> &'static str {
    if head.is_empty() {
        return "application/x-empty";
    }
    if let Some(mime) = sniff_magic(head) {
        return mime;
    }
    if let Some(mime) = sniff_markup(head) {
        return mime;
    }
    if is_text(head) {
        "text/plain"
    } else {
        OCTET_STREAM
    }
}

fn sniff_magic(head: &[u8]) -> Option<&'static str> {
    const PREFIXES: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"%PDF-", "application/pdf"),
        (b"PK\x03\x04", "application/zip"),
        (b"PK\x05\x06", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
        (b"\0asm", "application/wasm"),
        (b"wOFF", "font/woff"),
        (b"wOF2", "font/woff2"),
        (b"\x7fELF", "application/x-executable"),
    ];
    if let Some(&(_, mime)) = PREFIXES.iter().find(|(magic, _)| head.starts_with(magic)) {
        return Some(mime);
    }

    match head {
        [b'R', b'I', b'F', b'F', _, _, _, _, rest @ ..] if rest.starts_with(b"WEBP") => {
            Some("image/webp")
        }
        [b'R', b'I', b'F', b'F', _, _, _, _, rest @ ..] if rest.starts_with(b"WAVE") => {
            Some("audio/x-wav")
        }
        [a, b, c, d, b'f', b't', b'y', b'p', brands @ ..] => {
            let box_len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            let len = box_len.saturating_sub(8).min(brands.len());
            // Major brand and compatible brands; bytes 4..8 are the minor version.
            let avif = brands[..len]
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
                .any(|(i, brand)| i != 1 && (brand == b"avif" || brand == b"avis"))
                || brands.starts_with(b"avif")
                || brands.starts_with(b"avis");
            Some(if avif { "image/avif" } else { "video/mp4" })
        }
        [0x1a, 0x45, 0xdf, 0xa3, rest @ ..] if contains(rest, b"webm") => Some("video/webm"),
        [0x1a, 0x45, 0xdf, 0xa3, rest @ ..] if contains(rest, b"matroska") => {
            Some("video/x-matroska")
        }
        [b'O', b'g', b'g', b'S', rest @ ..] => Some(
            if contains(rest, b"vorbis") || contains(rest, b"OpusHead") {
                "audio/ogg"
            } else {
                "application/ogg"
            },
        ),
        // "BM" alone also starts ordinary text, so check the DIB header size.
        [b'B', b'M', ..]
            if matches!(
                head.get(14..18),
                Some([12 | 40 | 52 | 56 | 64 | 108 | 124, 0, 0, 0])
            ) =>
        {
            Some("image/bmp")
        }
        [0, 0, 1, 0, lo, hi, ..] if (*lo, *hi) != (0, 0) => Some("image/vnd.microsoft.icon"),
        [b'I', b'D', b'3', 2..=4, ..] => Some("audio/mpeg"),
        // MPEG audio layer III frame header with no reserved field.
        [0xff, b, c, _, ..]
            if b & 0xe0 == 0xe0
                && b & 0x06 == 0x02
                && b & 0x18 != 0x08
                && c >> 4 != 0x0f
                && c & 0x0c != 0x0c =>
        {
            Some("audio/mpeg")
        }
        _ => None,
    }
}

fn sniff_markup(head: &[u8]) -> Option<&'static str> {
    let text = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    let text = &text[start..];

    if starts_with_ignore_case(text, b"<!doctype html") || is_tag(text, b"<html") {
        Some("text/html")
    } else if starts_with_ignore_case(text, b"<?xml") {
        let svg = (0..text.len()).any(|i| is_tag(&text[i..], b"<svg"));
        Some(if svg { "image/svg+xml" } else { "text/xml" })
    } else if is_tag(text, b"<svg") {
        Some("image/svg+xml")
    } else {
        None
    }
}

fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    data.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// `tag` followed by the end of the name, so that "<svgfoo" does not count.
fn is_tag(data: &[u8], tag: &[u8]) -> bool {
    starts_with_ignore_case(data, tag)
        && data
            .get(tag.len())
            .is_none_or(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w == needle)
}

fn is_text(head: &[u8]) -> bool {
    let valid = match std::str::from_utf8(head) {
        Ok(text) => text,
        // No error length: the last sequence was only cut off by the read size.
        Err(e) if e.error_len().is_none() => match std::str::from_utf8(&head[..e.valid_up_to()]) {
            Ok(text) => text,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    valid
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\x0c'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_entry_in_any_case() {
        assert_eq!(TABLE.len(), 27);
        for &(ext, mime) in TABLE {
            assert_eq!(from_extension(&format!("/www/a.{ext}")), Some(mime));
            let upper = ext.to_ascii_uppercase();
            assert_eq!(from_extension(&format!("a.{upper}")), Some(mime));
        }
    }

    #[test]
    fn extension_rule() {
        let html = Some("text/html; charset=utf-8");
        assert_eq!(from_extension("/.html"), html);
        assert_eq!(from_extension("/v1.2/index.HtMl"), html);
        assert_eq!(from_extension("a.tar.gz"), Some("application/gzip"));
        for path in [
            "",
            "html",
            "/html",
            "/a.html/file",
            "/a.html/",
            "file.",
            "a.html.",
            ".",
            ".bashrc",
            "a.unknown",
            "a.htmlx",
            "a.ž",
        ] {
            assert_eq!(from_extension(path), None, "{path}");
        }
    }

    #[test]
    fn real_headers() {
        let bmp = b"BM\x46\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0";
        let cases: &[(&[u8], &str)] = &[
            (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "image/png"),
            (b"\xff\xd8\xff\xe0\0\x10JFIF\0", "image/jpeg"),
            (b"GIF89a\x01\0\x01\0", "image/gif"),
            (b"GIF87a\x01\0\x01\0", "image/gif"),
            (b"RIFF\x24\0\0\0WEBPVP8 ", "image/webp"),
            (b"RIFF\x24\0\0\0WAVEfmt ", "audio/x-wav"),
            (b"\0\0\0\x1cftypavif\0\0\0\0avifmif1miaf", "image/avif"),
            (b"\0\0\0\x1cftypmif1\0\0\0\0mif1avifmiaf", "image/avif"),
            (b"\0\0\0\x18ftypisom\0\0\x02\0isommp42", "video/mp4"),
            (bmp, "image/bmp"),
            (b"\0\0\x01\0\x01\0\x10\x10", "image/vnd.microsoft.icon"),
            (b"%PDF-1.7\n%\xe2\xe3", "application/pdf"),
            (b"PK\x03\x04\x14\0\0\0", "application/zip"),
            (b"\x1f\x8b\x08\0\0\0\0\0", "application/gzip"),
            (b"\0asm\x01\0\0\0", "application/wasm"),
            (b"\x1a\x45\xdf\xa3\x9f\x42\x82\x84webm", "video/webm"),
            (
                b"\x1a\x45\xdf\xa3\xa3\x42\x82\x88matroska",
                "video/x-matroska",
            ),
            (b"ID3\x04\0\0\0\0\0\x23", "audio/mpeg"),
            (b"\xff\xfb\x90\x64\0\0", "audio/mpeg"),
            (b"OggS\0\x02\0\0\x01vorbis", "audio/ogg"),
            (b"OggS\0\x02\0\0", "application/ogg"),
            (b"wOFF\0\x01\0\0", "font/woff"),
            (b"wOF2\0\x01\0\0", "font/woff2"),
            (b"\x7fELF\x02\x01\x01\0", "application/x-executable"),
        ];
        for &(head, mime) in cases {
            assert_eq!(sniff(head), mime, "{head:?}");
        }
    }

    #[test]
    fn truncated_and_arbitrary_input() {
        assert_eq!(sniff(b""), "application/x-empty");
        for head in [
            &b"\x89PNG"[..],
            b"\xff\xd8",
            b"RIFF\0\0\0\0",
            b"\0\0\0\x18fty",
            b"\x1a\x45\xdf\xa3",
            b"\0\0\x01\0",
            b"\0asm"[..3].as_ref(),
            b"\xff\xfb",
        ] {
            assert_eq!(sniff(head), OCTET_STREAM, "{head:?}");
        }
        assert_eq!(sniff(b"GIF8"), "text/plain");
        assert_eq!(sniff(b"BM"), "text/plain");
        assert_eq!(sniff(b"BMW sells cars, not bitmaps"), "text/plain");
        assert_eq!(sniff(b"ID3 tags explained"), "text/plain");
        // Every length of every byte value, and a box size larger than the data.
        for byte in 0..=255u8 {
            for len in 0..24 {
                sniff(&vec![byte; len]);
            }
        }
        assert_eq!(sniff(b"\xff\xff\xff\xffftypisom"), "video/mp4");
        assert_eq!(sniff(b"\0\0\0\0ftyp"), "video/mp4");
    }

    #[test]
    fn markup() {
        let cases: &[(&[u8], &str)] = &[
            (b"<!DOCTYPE html>\n<html>", "text/html"),
            (b"\xef\xbb\xbf \r\n\t<!doctype HTML>", "text/html"),
            (b"<HTML lang=en>", "text/html"),
            (b"<html", "text/html"),
            (b"<?xml version=\"1.0\"?><feed/>", "text/xml"),
            (
                b"<?xml version=\"1.0\"?>\n<svg xmlns=\"x\">",
                "image/svg+xml",
            ),
            (b"  <svg/>", "image/svg+xml"),
            (b"<svgfoo>", "text/plain"),
            (b"<p>hi</p>", "text/plain"),
            (b"say <html>", "text/plain"),
        ];
        for &(head, mime) in cases {
            assert_eq!(sniff(head), mime, "{head:?}");
        }
    }

    #[test]
    fn text_or_binary() {
        for head in [
            &b"hello\tworld\r\n\x0c"[..],
            b"{\"a\": 1}",
            b"[1, 2]",
            b"   \n",
            b"\xef\xbb\xbf",
            "žltý kôň".as_bytes(),
            b"cut off \xc5",
            b"cut off \xf0\x9f\x98",
        ] {
            assert_eq!(sniff(head), "text/plain", "{head:?}");
        }
        for head in [
            &b"nul\0byte"[..],
            b"escape \x1b[0m",
            b"delete \x7f",
            b"latin-1 \xe9 text",
            b"bad \xff",
            b"\xff\xfeh\0i\0",
        ] {
            assert_eq!(sniff(head), OCTET_STREAM, "{head:?}");
        }
    }
}
