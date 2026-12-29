//! Must be refused at startup: it wants a function from outside the ABI.
#![no_std]

use carbon_mod::{Reply, Request, Response};

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn system(command: *const u8) -> i32;
}

carbon_mod::carbon_mod!(serve);

fn serve(_request: &Request, _response: &mut Response) -> Reply {
    unsafe { system(c"id".as_ptr().cast()) };
    Reply::Done
}
