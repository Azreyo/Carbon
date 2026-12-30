//! SDK for Carbon mods.
//!
//! A mod is a WebAssembly program the Carbon kernel runs in a sandbox. It has
//! no files, no sockets and no clock of its own: everything it can do is a
//! call to the kernel, and this crate wraps those calls.
//!
//! ```ignore
//! #![no_std]
//! use carbon_mod::{Reply, Request, Response};
//!
//! carbon_mod::carbon_mod!(serve);
//!
//! fn serve(request: &Request, response: &mut Response) -> Reply {
//!     response.write("hello\n").ok();
//!     Reply::Done
//! }
//! ```
//!
//! Build with `cargo build --release --target wasm32-unknown-unknown` as a
//! `cdylib`. Memory comes from the kernel: `alloc` types (`String`, `Vec`,
//! `Box`) work and are backed by `mem_alloc`, so the kernel sees every
//! long-lived block a mod holds.
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

/// The version of the mod ABI this SDK speaks.
pub const ABI_VERSION: i32 = 1;

/// The kernel's functions, as imported from the module `carbon_v1`.
/// Prefer the safe wrappers of this crate.
pub mod sys {
    #[link(wasm_import_module = "carbon_v1")]
    unsafe extern "C" {
        pub fn req_method(buf: *mut u8, cap: usize) -> i32;
        pub fn req_path(buf: *mut u8, cap: usize) -> i32;
        pub fn req_query(buf: *mut u8, cap: usize) -> i32;
        pub fn req_client_ip(buf: *mut u8, cap: usize) -> i32;
        pub fn req_header(name: *const u8, name_len: usize, buf: *mut u8, cap: usize) -> i32;
        pub fn req_body_len() -> i32;
        pub fn req_body(offset: usize, buf: *mut u8, cap: usize) -> i32;
        pub fn resp_status(code: i32) -> i32;
        pub fn resp_header(name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> i32;
        pub fn resp_body(ptr: *const u8, len: usize) -> i32;
        pub fn resp_file(path: *const u8, len: usize) -> i32;
        pub fn mem_alloc(size: usize, scope: i32) -> *mut u8;
        pub fn mem_free(ptr: *mut u8) -> i32;
        pub fn mem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
        pub fn time_ms() -> i64;
        pub fn random(buf: *mut u8, len: usize) -> i32;
        pub fn ws_send(kind: i32, ptr: *const u8, len: usize) -> i32;
        pub fn ws_close(code: i32, ptr: *const u8, len: usize) -> i32;
        pub fn ws_conn_id() -> i64;
        pub fn log(level: i32, ptr: *const u8, len: usize) -> i32;
        pub fn kv_get(key: *const u8, key_len: usize, buf: *mut u8, cap: usize) -> i32;
        pub fn kv_set(key: *const u8, key_len: usize, value: *const u8, value_len: usize, ttl_ms: i64) -> i32;
        pub fn kv_delete(key: *const u8, key_len: usize) -> i32;
        pub fn kv_add(key: *const u8, key_len: usize, delta: i64, ttl_ms: i64, out: *mut i64) -> i32;
    }

    /// `mem_alloc` scope: freed by the kernel when the request ends.
    pub const SCOPE_REQUEST: i32 = 0;
    /// `mem_alloc` scope: lives until freed.
    pub const SCOPE_MOD: i32 = 1;
}

/// Why the kernel refused a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A buffer was outside the mod's memory.
    Fault,
    /// What was asked for does not exist.
    NotFound,
    /// A limit of the kernel was reached (response size, header count, log lines).
    Limit,
    /// The kernel does not accept this value (a header it owns, a bad status).
    Invalid,
    /// A code this SDK does not know.
    Other(i32),
}

fn check(code: i32) -> Result<(), Error> {
    match code {
        0.. => Ok(()),
        -1 => Err(Error::Fault),
        -2 => Err(Error::NotFound),
        -3 => Err(Error::Limit),
        -4 => Err(Error::Invalid),
        other => Err(Error::Other(other)),
    }
}

/// Fetches a value the kernel copies out, growing the buffer if needed.
fn fetch(call: impl Fn(*mut u8, usize) -> i32) -> Result<Vec<u8>, Error> {
    let mut buffer: Vec<u8> = Vec::with_capacity(128);
    loop {
        let length = call(buffer.as_mut_ptr(), buffer.capacity());
        check(length)?;
        let length = length as usize;
        if length <= buffer.capacity() {
            // SAFETY: the kernel wrote `length` bytes, which fit the capacity
            unsafe { buffer.set_len(length) };
            return Ok(buffer);
        }
        buffer.reserve(length);
    }
}

fn text(bytes: Result<Vec<u8>, Error>) -> String {
    match bytes {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

/// The request being answered.
pub struct Request {
    _private: (),
}

impl Request {
    /// The method, such as `GET`.
    pub fn method(&self) -> String {
        text(fetch(|buf, cap| unsafe { sys::req_method(buf, cap) }))
    }

    /// The path without the query string.
    pub fn path(&self) -> String {
        text(fetch(|buf, cap| unsafe { sys::req_path(buf, cap) }))
    }

    /// The query string without the `?`; empty if there is none.
    pub fn query(&self) -> String {
        text(fetch(|buf, cap| unsafe { sys::req_query(buf, cap) }))
    }

    /// The client's address as text.
    pub fn client_ip(&self) -> String {
        text(fetch(|buf, cap| unsafe { sys::req_client_ip(buf, cap) }))
    }

    /// The first value of a header; the name is not case-sensitive.
    pub fn header(&self, name: &str) -> Option<String> {
        let value = fetch(|buf, cap| unsafe { sys::req_header(name.as_ptr(), name.len(), buf, cap) });
        value.ok().map(|bytes| text(Ok(bytes)))
    }

    /// Length of the request body in bytes.
    pub fn body_len(&self) -> usize {
        unsafe { sys::req_body_len() }.max(0) as usize
    }

    /// The whole request body.
    pub fn body(&self) -> Vec<u8> {
        let length = self.body_len();
        let mut body: Vec<u8> = Vec::with_capacity(length);
        let copied = unsafe { sys::req_body(0, body.as_mut_ptr(), length) };
        // SAFETY: the kernel wrote `copied` bytes, at most `length`
        unsafe { body.set_len((copied.max(0) as usize).min(length)) };
        body
    }
}

/// The response being built. Without a status it is 200; without a
/// Content-Type it is `text/plain; charset=utf-8`.
pub struct Response {
    _private: (),
}

impl Response {
    /// Sets the status, 200 to 599.
    pub fn status(&mut self, code: u16) -> Result<(), Error> {
        check(unsafe { sys::resp_status(code as i32) })
    }

    /// Adds a header. The kernel owns framing and the connection, so
    /// Content-Length, Transfer-Encoding, Connection and the like are refused.
    pub fn header(&mut self, name: &str, value: &str) -> Result<(), Error> {
        check(unsafe { sys::resp_header(name.as_ptr(), name.len(), value.as_ptr(), value.len()) })
    }

    /// Appends to the body.
    pub fn write(&mut self, bytes: impl AsRef<[u8]>) -> Result<(), Error> {
        let bytes = bytes.as_ref();
        check(unsafe { sys::resp_body(bytes.as_ptr(), bytes.len()) })
    }

    /// Answers with a file below the web root instead of a body, such as
    /// `/errors/404.html`. The path is a URL path: it starts with `/` and is
    /// percent-encoded where a URL would be. The file is looked up after the
    /// handler returns, so a missing file shows as the kernel's 404, not as
    /// an error here. Needs the `static` capability.
    pub fn file(&mut self, path: &str) -> Result<(), Error> {
        check(unsafe { sys::resp_file(path.as_ptr(), path.len()) })
    }
}

impl fmt::Write for Response {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.write(text).map_err(|_| fmt::Error)
    }
}

/// What a request handler tells the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The response is ready.
    Done,
    /// Not for this mod: the kernel serves the path as a static file and
    /// adds the headers the mod has set.
    Decline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

/// Writes a line to the server log. Needs the `log` capability; the kernel
/// keeps only a few lines per request.
pub fn log(level: Level, message: &str) {
    let _ = try_log(level, message);
}

/// Like [`log`], and says whether the kernel took the line.
pub fn try_log(level: Level, message: &str) -> Result<(), Error> {
    check(unsafe { sys::log(level as i32, message.as_ptr(), message.len()) })
}

/// The function a panic is reported to, as an address; 0 = none. Kept as a
/// pointer set at run time so that a mod which never calls [`log_panics`]
/// does not import `log` (the kernel refuses a mod that imports a function
/// it was not granted).
static PANIC_REPORT: AtomicUsize = AtomicUsize::new(0);

fn report_panic(info: &core::panic::PanicInfo) {
    log(Level::Error, &alloc::format!("{info}"));
}

/// Writes the message of a panic to the server log before the mod stops.
/// Call it from the `init` function. Needs the `log` capability.
pub fn log_panics() {
    let report: fn(&core::panic::PanicInfo) = report_panic;
    PANIC_REPORT.store(report as usize, Ordering::Relaxed);
}

/// Milliseconds since the Unix epoch.
pub fn time_ms() -> i64 {
    unsafe { sys::time_ms() }
}

/// Fills the buffer with random bytes from the kernel, up to 4096 at a time.
pub fn random(buffer: &mut [u8]) -> Result<(), Error> {
    for chunk in buffer.chunks_mut(4096) {
        check(unsafe { sys::random(chunk.as_mut_ptr(), chunk.len()) })?;
    }
    Ok(())
}

/// Data that every instance of the mod sees (needs `mod_allow = <name> kv`).
///
/// The kernel runs several instances of a mod, hands a request to whichever
/// is free and replaces them now and then, so a `static` is neither shared
/// nor kept. What a mod wants to remember goes here. A key is 1 to 256
/// bytes, a value up to 64 KiB, and all of a mod's data together up to
/// `mod_kv_limit`; a full store answers [`Error::Limit`] and drops nothing.
/// The data lives in the server's memory and is gone when the server stops.
pub mod kv {
    use alloc::vec::Vec;

    use super::{Error, check, fetch, sys};

    fn ttl(ttl_ms: u64) -> i64 {
        i64::try_from(ttl_ms).unwrap_or(i64::MAX)
    }

    /// The value of a key, if it has one.
    pub fn get(key: impl AsRef<[u8]>) -> Option<Vec<u8>> {
        let key = key.as_ref();
        fetch(|buf, cap| unsafe { sys::kv_get(key.as_ptr(), key.len(), buf, cap) }).ok()
    }

    /// Stores a value in place of what the key had. It stays until it is
    /// deleted or replaced.
    pub fn set(key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<(), Error> {
        set_for(key, value, 0)
    }

    /// Stores a value that is gone after `ttl_ms` milliseconds (0: kept).
    pub fn set_for(key: impl AsRef<[u8]>, value: impl AsRef<[u8]>, ttl_ms: u64) -> Result<(), Error> {
        let (key, value) = (key.as_ref(), value.as_ref());
        check(unsafe {
            sys::kv_set(key.as_ptr(), key.len(), value.as_ptr(), value.len(), ttl(ttl_ms))
        })
    }

    /// Removes a key. Says whether it was there.
    pub fn delete(key: impl AsRef<[u8]>) -> bool {
        let key = key.as_ref();
        unsafe { sys::kv_delete(key.as_ptr(), key.len()) == 0 }
    }

    /// Adds to the number a key holds and returns the sum; a key that is not
    /// there counts as 0. This is one step for all instances: two requests
    /// that add at the same moment both count, which `get` followed by `set`
    /// does not promise. The number is stored as decimal text.
    /// [`Error::Invalid`] if the key holds something else.
    pub fn add(key: impl AsRef<[u8]>, delta: i64) -> Result<i64, Error> {
        add_for(key, delta, 0)
    }

    /// Like [`add`]. If this creates the key, it is gone `ttl_ms`
    /// milliseconds later; a key that exists keeps the time it has. Counts
    /// events per window of time.
    pub fn add_for(key: impl AsRef<[u8]>, delta: i64, ttl_ms: u64) -> Result<i64, Error> {
        let key = key.as_ref();
        let mut sum = 0i64;
        check(unsafe { sys::kv_add(key.as_ptr(), key.len(), delta, ttl(ttl_ms), &mut sum) })?;
        Ok(sum)
    }
}

/// Allocates memory the kernel frees by itself when the request ends. Good
/// for scratch buffers: it cannot leak. Returns null when memory is out.
///
/// # Safety
/// The memory is uninitialised and must not be used after the request handler returns.
pub unsafe fn request_alloc(size: usize) -> *mut u8 {
    unsafe { sys::mem_alloc(size, sys::SCOPE_REQUEST) }
}

/// The allocator behind `alloc`: every block comes from the kernel.
pub struct KernelAlloc;

/// The kernel aligns every block to 16 bytes, and a block whose size is a
/// power of two up to 64 KiB to its size.
const KERNEL_ALIGN: usize = 16;
const KERNEL_MAX_ALIGN: usize = 65536;

unsafe impl GlobalAlloc for KernelAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= KERNEL_ALIGN {
            return unsafe { sys::mem_alloc(layout.size(), sys::SCOPE_MOD) };
        }
        if layout.align() > KERNEL_MAX_ALIGN {
            return core::ptr::null_mut();
        }
        let size = layout.size().max(layout.align()).next_power_of_two();
        unsafe { sys::mem_alloc(size, sys::SCOPE_MOD) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        unsafe { sys::mem_free(pointer) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= KERNEL_ALIGN {
            return unsafe { sys::mem_realloc(pointer, new_size) };
        }
        // SAFETY: the caller guarantees a valid layout for the new size
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let target = unsafe { self.alloc(new_layout) };
        if !target.is_null() {
            unsafe {
                core::ptr::copy_nonoverlapping(pointer, target, layout.size().min(new_size));
                self.dealloc(pointer, layout);
            }
        }
        target
    }
}

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOCATOR: KernelAlloc = KernelAlloc;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let report = PANIC_REPORT.load(Ordering::Relaxed);
    if report != 0 {
        // SAFETY: the only value ever stored is a function of this type
        let report: fn(&core::panic::PanicInfo) = unsafe { core::mem::transmute(report) };
        report(info);
    }
    // A trap: the kernel answers 500 and throws this instance away
    core::arch::wasm32::unreachable()
}

/// A WebSocket message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
}

/// The WebSocket connection of the event being handled. Needs the `ws`
/// capability and a `ws_route` to the mod.
///
/// Any free instance of the mod gets an event, so do not keep what belongs
/// to a connection in statics: tell connections apart by [`Socket::id`].
pub struct Socket {
    _private: (),
}

impl Socket {
    /// A number for the connection, the same in all its events.
    pub fn id(&self) -> i64 {
        unsafe { sys::ws_conn_id() }
    }

    /// Queues a text message. It is sent when the handler returns.
    pub fn send_text(&mut self, text: &str) -> Result<(), Error> {
        check(unsafe { sys::ws_send(1, text.as_ptr(), text.len()) })
    }

    /// Queues a binary message. It is sent when the handler returns.
    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), Error> {
        check(unsafe { sys::ws_send(2, data.as_ptr(), data.len()) })
    }

    pub fn send(&mut self, message: &Message) -> Result<(), Error> {
        match message {
            Message::Text(text) => self.send_text(text),
            Message::Binary(data) => self.send_binary(data),
        }
    }

    /// Closes the connection after the queued messages, with a code (1000
    /// for a normal end, 3000 to 4999 for the application's own) and a
    /// reason of at most 123 bytes.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<(), Error> {
        check(unsafe { sys::ws_close(code as i32, reason.as_ptr(), reason.len()) })
    }
}

/// What the handler of a new WebSocket connection tells the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Open the connection. Headers set on the response go into the
    /// handshake (`Sec-WebSocket-Protocol` to pick a subprotocol).
    Accept,
    /// Answer with the response instead; 403 if no status was set.
    Refuse,
}

/// What a WebSocket message handler tells the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Keep the connection open.
    Continue,
    /// Send what is queued, then close the connection.
    Close,
}

#[doc(hidden)]
pub fn __ws_open(handler: fn(&Request, &mut Response, &mut Socket) -> Admit) -> i32 {
    let request = Request { _private: () };
    let mut response = Response { _private: () };
    match handler(&request, &mut response, &mut Socket { _private: () }) {
        Admit::Accept => 0,
        Admit::Refuse => 1,
    }
}

#[doc(hidden)]
pub fn __ws_message(kind: i32, handler: fn(&Request, &mut Socket, Message) -> Next) -> i32 {
    let request = Request { _private: () };
    // During an event the request body is the message
    let payload = request.body();
    let message = match kind {
        1 => match String::from_utf8(payload) {
            Ok(text) => Message::Text(text),
            // The kernel only passes valid UTF-8 as text
            Err(error) => Message::Binary(error.into_bytes()),
        },
        _ => Message::Binary(payload),
    };
    match handler(&request, &mut Socket { _private: () }, message) {
        Next::Continue => 0,
        Next::Close => 1,
    }
}

#[doc(hidden)]
pub fn __ws_close(handler: fn(&Request, &Socket)) -> i32 {
    handler(&Request { _private: () }, &Socket { _private: () });
    0
}

#[doc(hidden)]
pub fn __serve(handler: fn(&Request, &mut Response) -> Reply) -> i32 {
    match handler(&Request { _private: () }, &mut Response { _private: () }) {
        Reply::Done => 0,
        Reply::Decline => 1,
    }
}

/// Declares the mod's entry points.
///
/// `carbon_mod!(serve)` exports a handler `fn(&Request, &mut Response) -> Reply`.
/// `carbon_mod!(serve, init = setup)` also runs `fn setup()` once in every
/// new instance, before its first request.
#[macro_export]
macro_rules! carbon_mod {
    ($handler:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_abi_version() -> i32 {
            $crate::ABI_VERSION
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_on_request() -> i32 {
            $crate::__serve($handler)
        }
    };
    ($handler:path, init = $init:path) => {
        $crate::carbon_mod!($handler);

        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_init() -> i32 {
            $init();
            0
        }
    };
}

/// Declares the mod's WebSocket handlers, next to [`carbon_mod!`].
///
/// `carbon_ws!(on_message)` exports a handler
/// `fn(&Request, &mut Socket, Message) -> Next` for every message.
/// `open = f` adds `fn(&Request, &mut Response, &mut Socket) -> Admit`, asked
/// before a connection is opened; `close = g` adds `fn(&Request, &Socket)`,
/// told when one has ended. Both may be given, `open` first.
#[macro_export]
macro_rules! carbon_ws {
    ($handler:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_on_ws_message(kind: i32) -> i32 {
            $crate::__ws_message(kind, $handler)
        }
    };
    ($handler:path, open = $open:path) => {
        $crate::carbon_ws!($handler);

        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_on_ws_open() -> i32 {
            $crate::__ws_open($open)
        }
    };
    ($handler:path, close = $close:path) => {
        $crate::carbon_ws!($handler);

        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_on_ws_close() -> i32 {
            $crate::__ws_close($close)
        }
    };
    ($handler:path, open = $open:path, close = $close:path) => {
        $crate::carbon_ws!($handler, open = $open);

        #[unsafe(no_mangle)]
        pub extern "C" fn carbon_on_ws_close() -> i32 {
            $crate::__ws_close($close)
        }
    };
}
