//! Proves that memory stops at the mod's limit. Allocates until refused and
//! reports how much it got: `?alloc` (64 KiB blocks from the kernel),
//! `?small` (16 byte blocks, the most bookkeeping), `?grow` (`memory.grow`).
#![no_std]

use core::arch::wasm32::memory_grow;
use core::fmt::Write;

use carbon_mod::{Reply, Request, Response, sys};

carbon_mod::carbon_mod!(serve);

fn alloc_until_null(size: usize) -> usize {
    let mut got = 0;
    while !unsafe { sys::mem_alloc(size, sys::SCOPE_MOD) }.is_null() {
        got += size;
    }
    got
}

fn serve(request: &Request, response: &mut Response) -> Reply {
    let got = match request.query().as_str() {
        "alloc" => alloc_until_null(65536),
        "small" => alloc_until_null(16),
        "grow" => {
            let mut got = 0;
            while memory_grow(0, 1) != usize::MAX {
                got += 65536;
            }
            got
        }
        _ => 0,
    };
    // Formats straight into the kernel's buffer: no memory needed
    writeln!(response, "bytes={got}").ok();
    Reply::Done
}
