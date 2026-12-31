//! Proves that a mod cannot break out of its response: header injection,
//! headers the kernel owns, bad statuses, and the size, header and log limits.
//! The query picks the group; each line of the answer is `name=code`.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::fmt::Write;

use carbon_mod::{Reply, Request, Response, sys};

carbon_mod::carbon_mod!(serve);

fn header(name: &str, value: &[u8]) -> i32 {
    unsafe { sys::resp_header(name.as_ptr(), name.len(), value.as_ptr(), value.len()) }
}

fn log(level: i32, text: &str) -> i32 {
    unsafe { sys::log(level, text.as_ptr(), text.len()) }
}

const RESERVED: [&str; 17] = [
    "content-length",
    "Content-Length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "proxy-connection",
    "date",
    "strict-transport-security",
    "Strict-Transport-Security",
    "alt-svc",
    "clear-site-data",
    "nel",
    "report-to",
    "Service-Worker-Allowed",
];

fn serve(request: &Request, response: &mut Response) -> Reply {
    let mut report = String::new();
    match request.query().as_str() {
        "headers" => {
            let tries: [(&str, &str, &[u8]); 7] = [
                ("crlf_value", "x-a", b"ok\r\nX-Injected: 1"),
                ("lf_value", "x-a", b"ok\nX-Injected: 1"),
                ("split_value", "x-a", b"ok\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"),
                ("nul_value", "x-a", b"a\0b"),
                ("crlf_name", "x-b\r\nX-Injected", b"1"),
                ("colon_name", "X-Injected: 1", b"1"),
                ("empty_name", "", b"1"),
            ];
            for (label, name, value) in tries {
                writeln!(report, "{label}={}", header(name, value)).ok();
            }
            for name in RESERVED {
                writeln!(report, "reserved.{name}={}", header(name, b"1")).ok();
            }
            for status in [99, 100, 101, 199, 600, 1000] {
                let code = unsafe { sys::resp_status(status) };
                writeln!(report, "status.{status}={code}").ok();
            }
        }
        "value" => {
            let long = vec![b'a'; 8193];
            writeln!(report, "value8192={}", header("x-long", &long[..8192])).ok();
            writeln!(report, "value8193={}", header("x-longer", &long)).ok();
        }
        "name" => {
            let long = "x".repeat(257);
            writeln!(report, "name256={}", header(&long[..256], b"1")).ok();
            writeln!(report, "name257={}", header(&long, b"1")).ok();
        }
        "total" => {
            // 32 KiB of headers in all: three values of 8 KiB fit, a fourth does not
            let value = vec![b'a'; 8192];
            let accepted = (0..8)
                .filter(|i| header(&format!("x-big-{i}"), &value) == 0)
                .count();
            writeln!(report, "accepted={accepted}").ok();
            writeln!(report, "small_after={}", header("x-small", b"1")).ok();
        }
        "count" => {
            let accepted = (0..64)
                .filter(|i| header(&format!("x-n-{i}"), b"1") == 0)
                .count();
            writeln!(report, "accepted={accepted}").ok();
            writeln!(report, "header65={}", header("x-n-64", b"1")).ok();
        }
        "body" => {
            // The body fills up, so the report travels in a header
            let chunk = vec![b'b'; 1 << 20];
            let filled = (0..8).filter(|_| response.write(&chunk).is_ok()).count();
            let over = unsafe { sys::resp_body(chunk.as_ptr(), 1) };
            header("x-report", format!("{filled},{over}").as_bytes());
            return Reply::Done;
        }
        "log" => {
            writeln!(report, "bad_level={}", log(0, "no")).ok();
            let forged = "flood\r\nFORGED [ERROR] not a real line\u{2028}FORGED";
            writeln!(report, "newline={}", log(3, forged)).ok();
            let accepted = (1..32).filter(|_| log(3, "flood") == 0).count();
            writeln!(report, "accepted={accepted}").ok();
            writeln!(report, "line33={}", log(3, "flood")).ok();
            writeln!(report, "line34={}", log(3, "flood")).ok();
        }
        _ => {}
    }
    response.write(&report).ok();
    Reply::Done
}
