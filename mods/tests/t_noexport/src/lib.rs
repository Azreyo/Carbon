//! Must be refused at startup: there is no `carbon_on_request`.
#![no_std]

// For the panic handler and the allocator
use carbon_mod as _;

#[unsafe(no_mangle)]
pub extern "C" fn carbon_abi_version() -> i32 {
    carbon_mod::ABI_VERSION
}
