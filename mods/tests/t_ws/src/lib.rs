//! WebSocket test mod. The query of the opening request picks what happens
//! when the connection opens; a text message picks what happens next.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

use carbon_mod::{Admit, Level, Message, Next, Reply, Request, Response, Socket, sys};

carbon_mod::carbon_mod!(serve);
carbon_mod::carbon_ws!(message, open = open, close = close);

/// Events this instance has handled, to show that instances are shared.
static EVENTS: AtomicU32 = AtomicU32::new(0);

fn serve(request: &Request, response: &mut Response) -> Reply {
    // Outside an event there is no connection to send to
    let sent = unsafe { sys::ws_send(1, "x".as_ptr(), 1) };
    let closed = unsafe { sys::ws_close(1000, "".as_ptr(), 0) };
    let id = unsafe { sys::ws_conn_id() };
    writeln!(response, "plain request {}", request.path()).ok();
    writeln!(
        response,
        "ws_send={sent}\nws_close={closed}\nws_conn_id={id}"
    )
    .ok();
    Reply::Done
}

fn open(request: &Request, response: &mut Response, socket: &mut Socket) -> Admit {
    match request.query().as_str() {
        "refuse" => Admit::Refuse,
        "refuse401" => {
            response.status(401).ok();
            response.header("WWW-Authenticate", "Bearer").ok();
            writeln!(response, "no token").ok();
            Admit::Refuse
        }
        "greet" => {
            socket.send_text(&format!("hello {}", socket.id())).ok();
            socket.send_binary(&[1, 2, 3]).ok();
            Admit::Accept
        }
        "proto" => {
            response.header("Sec-WebSocket-Protocol", "chat.v2").ok();
            // Not the mod's to set: must not reach the client
            response.header("Sec-WebSocket-Accept", "forged").ok();
            response
                .header("Sec-WebSocket-Extensions", "permessage-deflate")
                .ok();
            response.header("X-Opened-By", "t_ws").ok();
            Admit::Accept
        }
        "bye" => {
            socket.send_text("closing at once").ok();
            socket.close(4000, "not today").ok();
            Admit::Accept
        }
        "trap" => panic!("open"),
        // Takes a while to say yes: time for the client to go away meanwhile
        "slow" => {
            let start = carbon_mod::time_ms();
            while carbon_mod::time_ms() - start < 20 {
                core::hint::spin_loop();
            }
            Admit::Accept
        }
        _ => Admit::Accept,
    }
}

fn message(request: &Request, socket: &mut Socket, message: Message) -> Next {
    let events = EVENTS.fetch_add(1, Ordering::Relaxed) + 1;
    let text = match message {
        Message::Binary(data) => {
            // Binary comes back reversed, so an echo cannot pass for it
            let reversed: alloc::vec::Vec<u8> = data.iter().rev().copied().collect();
            socket.send_binary(&reversed).ok();
            return Next::Continue;
        }
        Message::Text(text) => text,
    };
    match text.as_str() {
        "id" => {
            socket.send_text(&format!("id={}", socket.id())).ok();
        }
        "info" => {
            let mut info = String::new();
            write!(
                info,
                "path={} query={} ip={} host={} events={events}",
                request.path(),
                request.query(),
                request.client_ip(),
                request.header("host").unwrap_or_default()
            )
            .ok();
            socket.send_text(&info).ok();
        }
        "three" => {
            for n in 1..=3 {
                socket.send_text(&format!("part {n}")).ok();
            }
        }
        "close" => {
            socket.send_text("last words").ok();
            socket.close(4001, "bye").ok();
        }
        "stop" => {
            socket.send_text("stopping").ok();
            return Next::Close;
        }
        "spin" => loop {
            core::hint::black_box(events);
        },
        "trap" => panic!("message"),
        "count" => {
            // 256 messages per event, the rest are refused
            let accepted = (0..300).filter(|_| socket.send_text("m").is_ok()).count();
            carbon_mod::log(Level::Info, &format!("accepted {accepted} messages"));
        }
        "bytes" => {
            // mod_max_response bytes per event (64K in the tests)
            let chunk = vec![b'b'; 16 * 1024];
            let accepted = (0..8)
                .filter(|_| socket.send_binary(&chunk).is_ok())
                .count();
            carbon_mod::log(Level::Info, &format!("accepted {accepted} chunks"));
        }
        "codes" => {
            let mut report = String::new();
            for code in [999, 1004, 1005, 1006, 1012, 1015, 2999, 5000, 70000, -1] {
                let result = unsafe { sys::ws_close(code, "".as_ptr(), 0) };
                write!(report, "{code}={result} ").ok();
            }
            let long = [b'r'; 124];
            let too_long = unsafe { sys::ws_close(1000, long.as_ptr(), 124) };
            let not_utf8 = unsafe { sys::ws_close(1000, [0xFFu8].as_ptr(), 1) };
            let bad_text = unsafe { sys::ws_send(1, [0xFFu8, 0xFE].as_ptr(), 2) };
            let bad_kind = unsafe { sys::ws_send(9, "x".as_ptr(), 1) };
            let bad_ptr = unsafe { sys::ws_send(1, usize::MAX as *const u8, 16) };
            write!(
                report,
                "long={too_long} not_utf8={not_utf8} bad_text={bad_text} \
                 bad_kind={bad_kind} bad_ptr={bad_ptr}"
            )
            .ok();
            socket.send_text(&report).ok();
        }
        other => {
            socket.send_text(&format!("you said {other}")).ok();
        }
    }
    Next::Continue
}

fn close(request: &Request, socket: &Socket) {
    carbon_mod::log(
        Level::Info,
        &format!("connection {} on {} ended", socket.id(), request.path()),
    );
    // Too late to say anything: must not reach anyone or count against the mod
    let _ = unsafe { sys::ws_send(1, "late".as_ptr(), 4) };
}
