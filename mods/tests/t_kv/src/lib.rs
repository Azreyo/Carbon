//! Exercises the key-value store, as a well-behaved and as a hostile mod.
//! The operation is the query: `op=<name>&k=<key>&v=<value>&d=<n>&ttl=<ms>`.
//!
//!   get, set, del, add   the SDK calls; the answer is the value or the error
//!   fill                 sets keys of 1000 bytes until the store refuses, answers the count
//!   sizes                the codes for keys and values at and over their limits
//!   badptr               the codes for pointers outside the mod's memory
//!   who                  an id that differs between instances
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use carbon_mod::{Error, Reply, Request, Response, kv, sys};

carbon_mod::carbon_mod!(serve);

/// Random per instance: shows that requests are answered by several.
static INSTANCE: AtomicU64 = AtomicU64::new(0);

fn instance() -> u64 {
    let mut id = INSTANCE.load(Ordering::Relaxed);
    if id == 0 {
        let mut bytes = [0u8; 8];
        carbon_mod::random(&mut bytes).ok();
        id = u64::from_le_bytes(bytes) | 1;
        INSTANCE.store(id, Ordering::Relaxed);
    }
    id
}

fn code(result: Result<(), Error>) -> String {
    match result {
        Ok(()) => "ok".into(),
        Err(error) => format!("{error:?}"),
    }
}

fn serve(request: &Request, response: &mut Response) -> Reply {
    let query = request.query();
    let arg = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or("")
    };
    let key = arg("k");
    let ttl: u64 = arg("ttl").parse().unwrap_or(0);
    response
        .header("X-Instance", &format!("{:x}", instance()))
        .ok();

    match arg("op") {
        "get" => match kv::get(key) {
            Some(value) => {
                response.write(value).ok();
            }
            None => {
                response.status(404).ok();
            }
        },
        "set" => {
            // The body is the value when there is one, so that any bytes can be stored
            let body = request.body();
            let value = if body.is_empty() {
                arg("v").as_bytes()
            } else {
                &body[..]
            };
            let result = match ttl {
                0 => kv::set(key, value),
                ttl => kv::set_for(key, value, ttl),
            };
            write!(response, "{}", code(result)).ok();
        }
        "del" => {
            write!(response, "{}", kv::delete(key)).ok();
        }
        "add" => {
            let delta: i64 = arg("d").parse().unwrap_or(1);
            let result = match ttl {
                0 => kv::add(key, delta),
                ttl => kv::add_for(key, delta, ttl),
            };
            match result {
                Ok(sum) => write!(response, "{sum}").ok(),
                Err(error) => write!(response, "{error:?}").ok(),
            };
        }
        "fill" => {
            let value = [b'x'; 1000];
            let mut count = 0u32;
            let last = loop {
                match kv::set(format!("{key}{count:06}"), value) {
                    Ok(()) => count += 1,
                    Err(error) => break error,
                }
                if count > 1_000_000 {
                    break Error::Other(0);
                }
            };
            write!(response, "{count} {last:?}").ok();
        }
        "sizes" => {
            let long_key = vec![b'k'; 257];
            let long_value = vec![b'v'; 64 * 1024 + 1];
            writeln!(response, "key256={}", code(kv::set(&long_key[..256], "x"))).ok();
            writeln!(response, "key257={}", code(kv::set(&long_key, "x"))).ok();
            writeln!(response, "key0={}", code(kv::set("", "x"))).ok();
            writeln!(
                response,
                "value64k={}",
                code(kv::set("big", &long_value[..64 * 1024]))
            )
            .ok();
            writeln!(response, "value64k1={}", code(kv::set("big", &long_value))).ok();
            writeln!(response, "get257={}", kv::get(&long_key).is_some()).ok();
            writeln!(response, "add257={:?}", kv::add(&long_key, 1).err()).ok();
            kv::delete(&long_key[..256]);
            kv::delete("big");
        }
        "badptr" => {
            // Pointers and lengths that reach outside the memory, to every call
            let far = usize::MAX - 8;
            let near = b"near".as_ptr();
            let mut out = 0i64;
            let mut buf = [0u8; 8];
            let codes = unsafe {
                [
                    sys::kv_get(far as *const u8, 4, buf.as_mut_ptr(), 8),
                    sys::kv_get(near, usize::MAX, buf.as_mut_ptr(), 8),
                    sys::kv_set(far as *const u8, 4, near, 4, 0),
                    sys::kv_set(near, 4, far as *const u8, 4, 0),
                    sys::kv_set(near, 4, near, usize::MAX, 0),
                    sys::kv_delete(far as *const u8, 4),
                    sys::kv_add(far as *const u8, 4, 1, 0, &mut out),
                    sys::kv_add(near, 4, 1, 0, far as *mut i64),
                ]
            };
            // None of the calls that failed left something behind
            let untouched = kv::get("near").is_none();
            // A value written to a buffer outside the memory
            kv::set("near", "value").ok();
            let outside = unsafe { sys::kv_get(near, 4, far as *mut u8, 8) };
            // A lifetime below zero
            let negative = unsafe {
                [
                    sys::kv_set(near, 4, near, 4, -1),
                    sys::kv_add(near, 4, 1, i64::MIN, &mut out),
                ]
            };
            let kept = kv::get("near").map(|v| v == b"value").unwrap_or(false);
            kv::delete("near");
            write!(
                response,
                "{codes:?} {outside} {negative:?} {untouched} {kept}"
            )
            .ok();
        }
        "who" => {
            write!(response, "{:x}", instance()).ok();
        }
        _ => {
            response.status(400).ok();
        }
    }
    Reply::Done
}
