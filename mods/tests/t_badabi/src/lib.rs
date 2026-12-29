//! Must be refused at startup: built for a mod ABI that does not exist.
#![no_std]

// For the panic handler and the allocator
use carbon_mod as _;

#[unsafe(no_mangle)]
pub extern "C" fn carbon_abi_version() -> i32 {
    2
}

#[unsafe(no_mangle)]
pub extern "C" fn carbon_on_request() -> i32 {
    0
}
