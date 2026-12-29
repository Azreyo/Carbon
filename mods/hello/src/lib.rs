//! The smallest useful mod: greets the caller.
//!
//!   mod = hello mods/target/wasm32-unknown-unknown/release/hello.wasm
//!   mod_route = /hello hello
//!   mod_allow = hello log
#![no_std]

use core::fmt::Write;

use carbon_mod::{Level, Reply, Request, Response};

carbon_mod::carbon_mod!(serve, init = setup);

/// Runs once in every new instance.
fn setup() {
    // Panic messages go to the server log (needs "mod_allow = hello log")
    carbon_mod::log_panics();
}

fn serve(request: &Request, response: &mut Response) -> Reply {
    let query = request.query();
    let name = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("name="))
        .filter(|name| !name.is_empty())
        .unwrap_or("world");

    response
        .header("Content-Type", "text/plain; charset=utf-8")
        .ok();
    writeln!(response, "Hello, {name}!").ok();
    writeln!(
        response,
        "You asked for {} {} from {}.",
        request.method(),
        request.path(),
        request.client_ip()
    )
    .ok();
    let body = request.body();
    if !body.is_empty() {
        writeln!(response, "Your request had a body of {} bytes.", body.len()).ok();
    }
    carbon_mod::log(Level::Debug, "said hello");
    Reply::Done
}
