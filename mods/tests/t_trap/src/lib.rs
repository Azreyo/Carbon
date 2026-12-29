//! Proves that a crash costs one instance and nothing else: `?panic` panics,
//! `?recurse` overflows the call stack. Otherwise it counts the requests its
//! instance has served, so a fresh instance is visible.
#![no_std]

use core::fmt::Write;
use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering};

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

static SERVED: AtomicU32 = AtomicU32::new(0);

#[allow(unconditional_recursion)]
fn recurse(depth: u64) -> u64 {
    // The black boxes keep this from becoming a loop
    let local = black_box([depth; 4]);
    recurse(depth + 1) + black_box(local)[3]
}

fn serve(request: &Request, response: &mut Response) -> Reply {
    match request.query().as_str() {
        "panic" => panic!("asked to"),
        "recurse" => {
            black_box(recurse(0));
        }
        _ => {}
    }
    let served = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
    writeln!(response, "served={served}").ok();
    Reply::Done
}
