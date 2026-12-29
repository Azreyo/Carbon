//! Proves that a mod cannot keep the CPU. `?spin` loops in its own code,
//! `?host` loops over a cheap kernel call, `?scan` loops over a kernel call
//! that is made expensive on purpose.
#![no_std]

use core::hint::black_box;

use carbon_mod::{Reply, Request, Response, sys};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    match request.query().as_str() {
        "spin" => {
            let mut n = 0u64;
            loop {
                n = black_box(n.wrapping_add(1));
            }
        }
        "host" => loop {
            black_box(carbon_mod::time_ms());
        },
        "scan" => {
            // Many request-scoped blocks, then pointers the kernel has to
            // search all of them for before refusing
            for _ in 0..200_000 {
                black_box(unsafe { sys::mem_alloc(16, sys::SCOPE_REQUEST) });
            }
            loop {
                black_box(unsafe { sys::mem_free(8 as *mut u8) });
            }
        }
        _ => {
            response.write("idle\n").ok();
            Reply::Done
        }
    }
}
