//! Proves that an answer that means nothing is a failure: with `?bad`,
//! `carbon_on_request` returns 7. The exports are written by hand, as the
//! SDK's macro cannot return anything but 0 and 1.
#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};

use carbon_mod::sys;

static SERVED: AtomicU32 = AtomicU32::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn carbon_abi_version() -> i32 {
    carbon_mod::ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn carbon_on_request() -> i32 {
    let served = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
    let mut query = [0u8; 8];
    let length = unsafe { sys::req_query(query.as_mut_ptr(), query.len()) };
    if length == 3 && &query[..3] == b"bad" {
        return 7;
    }
    let digit = [b'0' + (served % 10) as u8];
    unsafe { sys::resp_body(digit.as_ptr(), digit.len()) };
    0
}
