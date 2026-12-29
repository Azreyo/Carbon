//! Proves that the leak watcher leaves a healthy mod alone, however much its
//! memory moves: scratch buffers of varying size, and a cache that grows for
//! 1500 requests (almost six watcher windows) before it is emptied.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::hint::black_box;
use core::sync::atomic::{AtomicUsize, Ordering};

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

const CACHE_ENTRIES: usize = 1500;

struct Cache(UnsafeCell<Vec<Vec<u8>>>);
// SAFETY: an instance runs one request at a time, on one thread
unsafe impl Sync for Cache {}

static CACHE: Cache = Cache(UnsafeCell::new(Vec::new()));
static SERVED: AtomicUsize = AtomicUsize::new(0);

fn serve(_request: &Request, response: &mut Response) -> Reply {
    let served = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
    let scratch = black_box(Vec::<u8>::with_capacity(1 + served * 37 % 97 * 100));
    // SAFETY: the only reference, see above
    let cache = unsafe { &mut *CACHE.0.get() };
    if cache.len() >= CACHE_ENTRIES {
        *cache = Vec::new();
    }
    cache.push(Vec::with_capacity(200));
    writeln!(response, "served={served} cached={}", cache.len()).ok();
    drop(scratch);
    Reply::Done
}
