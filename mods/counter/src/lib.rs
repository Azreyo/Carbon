//! Counts the visits of every path below its route, in data that all
//! instances of the mod share.
//!
//!   mod = counter mods/target/wasm32-unknown-unknown/release/counter.wasm
//!   mod_route = /count counter
//!   mod_allow = counter kv
//!
//! A static variable would not do: the kernel runs several instances of a mod
//! and replaces them, so each would count on its own and forget.
#![no_std]

use core::fmt::Write;

use carbon_mod::{Reply, Request, Response, kv};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    let path = request.path();
    response
        .header("Content-Type", "text/plain; charset=utf-8")
        .ok();
    // One step for all instances: two visits at the same moment both count
    match kv::add(&path, 1) {
        Ok(visits) => writeln!(response, "{path} has been visited {visits} times.").ok(),
        // The store is full (mod_kv_limit) or the path is longer than a key may be
        Err(_) => {
            response.status(503).ok();
            writeln!(response, "The counter has no room for {path}.").ok()
        }
    };
    Reply::Done
}
