//! WebSocket echo: every message goes back to its sender.
//!
//! Configuration:
//!   mod = ws_echo mods/target/wasm32-unknown-unknown/release/ws_echo.wasm
//!   mod_allow = ws_echo ws
//!   ws_route = / ws_echo
//!
//! `www/websocket-test.html` talks to it.
#![no_std]

use carbon_mod::{Message, Next, Reply, Request, Response, Socket};

carbon_mod::carbon_mod!(serve);
carbon_mod::carbon_ws!(echo);

/// Ordinary requests are not for this mod.
fn serve(_request: &Request, _response: &mut Response) -> Reply {
    Reply::Decline
}

fn echo(_request: &Request, socket: &mut Socket, message: Message) -> Next {
    // A message that cannot be queued is larger than mod_max_response
    match socket.send(&message) {
        Ok(()) => Next::Continue,
        Err(_) => {
            let _ = socket.close(1009, "message too large to echo");
            Next::Close
        }
    }
}
