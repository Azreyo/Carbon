//! Proves that the leak watcher sees a slow leak: every request leaves one
//! 40 byte block (the kernel's 48 byte class) behind.
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use core::fmt::Write;
use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering};

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

static SERVED: AtomicU32 = AtomicU32::new(0);

fn serve(_request: &Request, response: &mut Response) -> Reply {
    black_box(Box::leak(Box::new(black_box([0u8; 40]))));
    let served = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
    writeln!(response, "served={served}").ok();
    Reply::Done
}
