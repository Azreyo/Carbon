//! Proves that `resp_file` stays inside the web root. `?p=<path>` names the
//! file, `&s=<status>` sets a status; the path is passed on as written.
#![no_std]

use core::fmt::Write;

use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    let query = request.query();
    let mut path = "";
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("p=") {
            path = value;
        } else if let Some(status) = pair.strip_prefix("s=").and_then(|s| s.parse().ok()) {
            response.status(status).ok();
        }
    }
    response.header("X-From-Mod", "file").ok();
    // Must not show up: the file replaces the body
    response.write("body of the mod\n").ok();
    if let Err(error) = response.file(path) {
        writeln!(response, "resp_file: {error:?}").ok();
    }
    Reply::Done
}
