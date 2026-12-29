//! Must be refused at startup when `log` is not granted: it imports it.
#![no_std]

use carbon_mod::{Level, Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

fn serve(_request: &Request, _response: &mut Response) -> Reply {
    carbon_mod::log(Level::Info, "not granted");
    Reply::Done
}
