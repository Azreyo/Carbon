//! Adds response headers to static files: the kernel still finds, checks and
//! sends the file; the mod only decides what goes on top.
//!
//!   mod = headers mods/target/wasm32-unknown-unknown/release/headers.wasm
//!   mod_route = /site headers
//!
//! It needs no capability. A header set here replaces the kernel's header of
//! the same name, so the `Cache-Control` below takes the place of the default.
#![no_std]

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    // The kernel accepts these names and values, so the results cannot fail
    response.header("X-Served-By", "carbon").ok();
    // Pages change in place and must be fetched again; other files keep the
    // kernel's caching
    if request.path().ends_with(".html") {
        response.header("Cache-Control", "no-store").ok();
    }
    // "Not mine to answer": the kernel serves the request path as a file and
    // adds the headers set above
    Reply::Decline
}
