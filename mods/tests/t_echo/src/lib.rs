//! Proves that a mod sees the request as the client sent it: method, path,
//! query, client address, headers (`?h=<name>`) and body.
#![no_std]

use core::fmt::Write;

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    let query = request.query();
    let wanted = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("h="))
        .unwrap_or("x-test");
    let header = request.header(wanted);
    writeln!(response, "method={}", request.method()).ok();
    writeln!(response, "path={}", request.path()).ok();
    writeln!(response, "query={query}").ok();
    writeln!(response, "ip={}", request.client_ip()).ok();
    writeln!(
        response,
        "header={}",
        header.as_deref().unwrap_or("<missing>")
    )
    .ok();
    writeln!(response, "body_len={}", request.body_len()).ok();
    writeln!(response).ok();
    response.write(request.body()).ok();
    Reply::Done
}
