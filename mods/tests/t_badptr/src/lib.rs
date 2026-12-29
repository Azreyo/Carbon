//! Proves that the kernel trusts no pointer and no length: calls every host
//! function with bad ones and reports what each call returned.
#![no_std]

use core::arch::wasm32::memory_size;
use core::fmt::Write;

use carbon_mod::{Reply, Request, Response, sys};

carbon_mod::carbon_mod!(serve);

fn serve(_request: &Request, response: &mut Response) -> Reply {
    let mut report = |name: &str, code: i64| {
        writeln!(response, "{name}={code}").ok();
    };
    let mut buffer = [0u8; 64];
    let good = buffer.as_mut_ptr();
    let far = 0xFFFF_FFF0usize as *mut u8;
    let edge = (memory_size(0) * 65536 - 4) as *mut u8;
    let huge = 0xFFFF_FFFFusize;

    // (pointer, length) pairs that reach outside the memory
    let bad = [(far, 64), (edge, 16), (good, huge), (far, huge), (far, 0)];
    let labels = ["far", "edge", "hugelen", "farhuge", "farzero"];
    for ((ptr, len), label) in bad.into_iter().zip(labels) {
        let mut each = |function: &str, code: i32| {
            let mut line = Line {
                bytes: [0; 40],
                len: 0,
            };
            write!(line, "{function}.{label}").ok();
            report(line.text(), code as i64);
        };
        unsafe {
            each("req_method", sys::req_method(ptr, len));
            each("req_path", sys::req_path(ptr, len));
            each("req_query", sys::req_query(ptr, len));
            each("req_client_ip", sys::req_client_ip(ptr, len));
            each("req_header_name", sys::req_header(ptr, len, good, 64));
            each(
                "req_header_buf",
                sys::req_header(b"host".as_ptr(), 4, ptr, len),
            );
            each("req_body", sys::req_body(0, ptr, len));
            each(
                "resp_header_name",
                sys::resp_header(ptr, len, b"v".as_ptr(), 1),
            );
            each(
                "resp_header_value",
                sys::resp_header(b"x-bad".as_ptr(), 5, ptr, len),
            );
            each("resp_body", sys::resp_body(ptr, len));
            each("resp_file", sys::resp_file(ptr, len));
            each("random", sys::random(ptr, len));
            each("log", sys::log(3, ptr, len));
        }
    }

    unsafe {
        report("req_body.offset", sys::req_body(huge, good, 64) as i64);
        report(
            "req_header.badname",
            sys::req_header(b"a b".as_ptr(), 3, good, 64) as i64,
        );
        report(
            "req_header.absent",
            sys::req_header(b"x-no".as_ptr(), 4, good, 64) as i64,
        );
        report("req_method.cap0", sys::req_method(good, 0) as i64);
        report("resp_status.negative", sys::resp_status(-1) as i64);
        report("resp_status.min", sys::resp_status(i32::MIN) as i64);
        report(
            "random.toolong",
            sys::random(far.wrapping_sub(0xFFFF_FFF0), 4097) as i64,
        );
        report("log.level", sys::log(99, good, 1) as i64);
        report("mem_alloc.scope", sys::mem_alloc(16, 7) as i64);
        report(
            "mem_alloc.huge",
            sys::mem_alloc(huge, sys::SCOPE_MOD) as i64,
        );
        report(
            "mem_alloc.huge_request",
            sys::mem_alloc(huge, sys::SCOPE_REQUEST) as i64,
        );
        report("mem_free.null", sys::mem_free(core::ptr::null_mut()) as i64);
        report("mem_free.never", sys::mem_free(good) as i64);
        report("mem_free.far", sys::mem_free(far) as i64);
        report("mem_realloc.never", sys::mem_realloc(good, 32) as i64);
        report("mem_realloc.far", sys::mem_realloc(far, 32) as i64);
        let block = sys::mem_alloc(64, sys::SCOPE_MOD);
        report("mem_alloc.ok", !block.is_null() as i64);
        report(
            "mem_free.interior",
            sys::mem_free(block.wrapping_add(16)) as i64,
        );
        report("mem_realloc.huge", sys::mem_realloc(block, huge) as i64);
        report("mem_free.first", sys::mem_free(block) as i64);
        report("mem_free.double", sys::mem_free(block) as i64);
        report("mem_realloc.freed", sys::mem_realloc(block, 8) as i64);
    }
    Reply::Done
}

/// A label built without the heap, so that no allocation gets between the calls.
struct Line {
    bytes: [u8; 40],
    len: usize,
}

impl Line {
    fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("?")
    }
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len + text.len();
        let target = self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        target.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}
