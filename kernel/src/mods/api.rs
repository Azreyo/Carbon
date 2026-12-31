//! The mod ABI, version 1: everything a mod can ask the kernel to do. A mod
//! imports these functions from the module `carbon_v1`; it has no other way
//! out of its sandbox.
//!
//! All arguments are 32-bit integers. A buffer is a pair (pointer, length) of
//! offsets into the mod's own memory and is checked against the memory size
//! on every call; nothing a mod passes is trusted. Functions return zero or
//! more on success and one of the `E_*` codes below on failure (the memory
//! functions return a pointer, and 0 on failure). "Copy out"
//! functions write at most `cap` bytes and return the full length, so a mod
//! can retry with a larger buffer.
//!
//! Always available:
//!   req_method(buf, cap)            request method
//!   req_path(buf, cap)              path without the query string
//!   req_query(buf, cap)             query string without '?'
//!   req_header(name, len, buf, cap) first value of a header, E_NOT_FOUND if absent
//!   req_body_len()                  length of the request body
//!   req_body(offset, buf, cap)      copies body bytes from offset, returns the count
//!   req_client_ip(buf, cap)         client address as text
//!   resp_status(code)               200..=599
//!   resp_header(name, nlen, value, vlen)
//!                                   name up to 256 bytes, value up to 8192, 64 headers and
//!                                   32 KiB in all; headers the kernel owns are E_INVALID
//!   resp_body(ptr, len)             appends to the response body, up to mod_max_response
//!   mem_alloc(size, scope)          scope 0 = request, 1 = mod; returns 0 when out of memory
//!                                   blocks are aligned to 16 bytes; a mod-scope block whose size
//!                                   is a power of two up to 64 KiB is aligned to its size
//!   mem_free(ptr)                   request-scope blocks need no free
//!   mem_realloc(ptr, size)          keeps the block's scope; ptr 0 allocates a mod-scope block;
//!                                   returns 0 when out of memory or ptr is unknown
//!   time_ms() -> i64                milliseconds since the Unix epoch
//!   random(buf, len)                fills the buffer with random bytes
//! Granted per mod with `mod_allow`:
//!   log(level, ptr, len)            [log]    level 1 error .. 5 trace
//!   resp_file(path, len)            [static] answer with a file below the web root; the path is
//!                                   a URL path starting with '/'. A status the mod set applies
//!                                   to the file unless it is one without a body (204, 205,
//!                                   206, 304)
//!   ws_send(kind, ptr, len)         [ws]     queues a message for the connection of the current
//!                                   WebSocket event: kind 1 text (UTF-8), 2 binary. Sent when
//!                                   the event returns; up to 256 messages and mod_max_response
//!                                   bytes per event
//!   ws_close(code, ptr, len)        [ws]     closes the connection after the queued messages,
//!                                   with a code (1000..=1003, 1007..=1011, 3000..=4999) and a
//!                                   reason of at most 123 bytes
//!   ws_conn_id() -> i64             [ws]     a number for the connection, the same in all its
//!                                   events; 0 outside a WebSocket event
//!   kv_get(key, klen, buf, cap)     [kv]     copies out the value of a key, E_NOT_FOUND if absent
//!   kv_set(key, klen, val, vlen, ttl_ms: i64)
//!                                   [kv]     stores a value that every instance of the mod sees;
//!                                   ttl_ms > 0: gone after that time, 0: kept. Key 1..=256
//!                                   bytes, value up to 64 KiB, the store up to mod_kv_limit:
//!                                   E_LIMIT beyond, and nothing is dropped to make room
//!   kv_delete(key, klen)            [kv]     E_NOT_FOUND if absent
//!   kv_add(key, klen, delta: i64, ttl_ms: i64, out)
//!                                   [kv]     adds to the number a key holds (decimal text; an
//!                                   absent key counts as 0) and writes the sum to the 8 bytes at
//!                                   `out`, little-endian. One step for all instances. ttl_ms
//!                                   applies when the key is created. E_INVALID if the value is
//!                                   not a number or the sum does not fit
//!
//! WebSocket connections on a `ws_route` reach the mod as events. Any free
//! instance takes an event, so what an instance remembers is not tied to a
//! connection. During an event the request functions describe the request
//! that opened the connection, and the body is the message.
//!   carbon_on_ws_open() -> i32      optional; 0 accepts the connection, 1 refuses it with the
//!                                   response the mod built (403 if it set no status)
//!   carbon_on_ws_message(kind) -> i32   0 keeps the connection, 1 closes it
//!   carbon_on_ws_close() -> i32     optional; the connection is gone, nothing can be sent
//!
//! A mod exports `memory`, `carbon_abi_version() -> i32` (returns 1),
//! `carbon_on_request() -> i32` (0 = the response is ready, 1 = decline: the
//! kernel serves the path as a static file and adds the headers the mod set)
//! and optionally `carbon_init() -> i32` (0 = ok), run once per instance.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use wasmtime::{Caller, Linker, Memory, ResourceLimiter};

use super::buffers::Held;
use super::kv::{self, Kv, KvError};
use super::mem::{Heap, Realloc, Scope};
use crate::logging::{self, Category, Level};

pub const ABI_VERSION: i32 = 1;
pub const IMPORT_MODULE: &str = "carbon_v1";

/// What `carbon_on_request` returns.
pub const DONE: i32 = 0;
pub const DECLINE: i32 = 1;

pub const E_FAULT: i32 = -1;
pub const E_NOT_FOUND: i32 = -2;
pub const E_LIMIT: i32 = -3;
pub const E_INVALID: i32 = -4;

/// Largest response body a mod can build.
const MAX_RESPONSE_HEADERS: usize = 64;
const MAX_HEADER_NAME: usize = 256;
const MAX_HEADER_VALUE: usize = 8192;
/// Names and values of all response headers of a mod together.
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_FILE_PATH: usize = 2048;
/// Log lines a mod may write per request, and their longest length.
const LOG_LINES_PER_REQUEST: u32 = 32;
const MAX_LOG_LINE: usize = 1024;
const MAX_RANDOM: usize = 4096;
const MAX_TABLE_ELEMENTS: usize = 20_000;
/// Messages a mod may queue in one WebSocket event.
const MAX_WS_MESSAGES: usize = 256;
/// Longest reason of a close frame (the frame's 125 bytes less the code).
const MAX_CLOSE_REASON: usize = 123;

/// WebSocket message kinds, as `carbon_on_ws_message` and `ws_send` use them.
pub const WS_TEXT: i32 = 1;
pub const WS_BINARY: i32 = 2;

/// What the kernel lets a mod do beyond answering requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub log: bool,
    pub static_files: bool,
    pub ws: bool,
    pub kv: bool,
}

impl Caps {
    /// Parses the names of a `mod_allow` line.
    pub fn parse(names: &[String]) -> Result<Caps, String> {
        let mut caps = Caps::default();
        for name in names {
            match name.as_str() {
                "log" => caps.log = true,
                "static" => caps.static_files = true,
                "ws" => caps.ws = true,
                "kv" => caps.kv = true,
                other => return Err(format!("unknown capability '{other}'")),
            }
        }
        Ok(caps)
    }
}

/// What a request says about itself, without its body. Shared between the
/// events of a WebSocket connection.
pub struct RequestHead {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub client_ip: String,
}

/// The request a mod is answering, or the WebSocket event it is handling.
pub struct ModRequest {
    pub head: Arc<RequestHead>,
    /// The request body, or the message of a WebSocket event.
    pub body: Bytes,
    /// The share of the mod's buffer budget the body takes; given back when
    /// the request is dropped.
    pub held: Option<Held>,
    /// The connection's number if this is a WebSocket event.
    pub ws: Option<i64>,
}

/// The response a mod has put together so far.
#[derive(Default)]
pub struct ResponseDraft {
    pub status: Option<u16>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    header_bytes: usize,
    pub body: Vec<u8>,
    pub file: Option<String>,
    /// Messages for the WebSocket connection of the event: (kind, payload).
    pub ws: Vec<(i32, Vec<u8>)>,
    pub ws_bytes: usize,
    /// Close the WebSocket connection with this code and reason.
    pub ws_close: Option<(u16, String)>,
}

/// The CPU budget of a running call, counted in real time: the time between
/// the moment the call was last resumed and the next clock tick it notices.
/// Time the call spends paused, so that other requests can run, is free.
pub struct Cpu {
    left: Duration,
    base: Instant,
    /// When the call was last resumed, in nanoseconds since `base`.
    resumed: Arc<AtomicU64>,
}

/// Marks a paused call as running again; made by [`Cpu::resumer`].
pub struct Resumer {
    base: Instant,
    resumed: Arc<AtomicU64>,
}

impl Resumer {
    pub fn resume(&self) {
        let now = self.base.elapsed().as_nanos() as u64;
        self.resumed.store(now, Ordering::Relaxed);
    }
}

impl Cpu {
    fn new() -> Self {
        Cpu {
            left: Duration::ZERO,
            base: Instant::now(),
            resumed: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Starts a call with this much CPU time.
    pub fn start(&mut self, budget: Duration) {
        self.left = budget;
        self.resumer().resume();
    }

    /// Takes the time since the call was resumed off the budget. False when
    /// nothing is left. One long step inside the kernel (a large copy, a
    /// `memory.fill`) is charged in full, however many ticks it took.
    pub fn charge(&mut self) -> bool {
        let now = self.base.elapsed().as_nanos() as u64;
        let since = self.resumed.swap(now, Ordering::Relaxed);
        let spent = Duration::from_nanos(now.saturating_sub(since));
        self.left = self.left.saturating_sub(spent);
        !self.left.is_zero()
    }

    pub fn resumer(&self) -> Resumer {
        Resumer {
            base: self.base,
            resumed: Arc::clone(&self.resumed),
        }
    }
}

/// The kernel's say over a mod's memory: every growth of the linear memory,
/// by the mod or by the kernel's allocator, is approved or refused here.
pub struct Limits {
    /// Most bytes of linear memory the instance may have.
    pub quota: usize,
    /// Set while the kernel's own allocator is growing the memory.
    kernel_growing: bool,
    /// Bytes the mod grew by itself, outside the kernel's allocator.
    pub untracked: u64,
    /// Growth requests of the mod itself refused because of the quota.
    pub refused: u64,
}

impl ResourceLimiter for Limits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.quota {
            // The kernel's allocator asks for more than it needs first and
            // counts its own failures, so only the mod's requests count here
            if !self.kernel_growing {
                self.refused += 1;
            }
            return Ok(false);
        }
        if !self.kernel_growing {
            self.untracked += desired.saturating_sub(current) as u64;
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _max: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= MAX_TABLE_ELEMENTS)
    }

    fn instances(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        4
    }

    fn memories(&self) -> usize {
        1
    }
}

/// Everything the kernel keeps for one mod instance.
pub struct ModState {
    pub name: Arc<str>,
    pub limits: Limits,
    pub heap: Heap,
    /// Set once the instance exists; host calls before that fail.
    pub memory: Option<Memory>,
    /// Number of the request being served, counted per instance.
    pub seq: u64,
    pub request: Option<ModRequest>,
    pub response: ResponseDraft,
    /// What the running call may still use before it is stopped.
    pub cpu: Cpu,
    /// Largest response body the mod may build.
    max_response: usize,
    log_lines: u32,
    /// The mod's key-value data, shared by its instances (`kv` capability).
    pub kv: Option<Arc<Kv>>,
}

impl ModState {
    pub fn new(name: Arc<str>, quota: usize, max_response: usize) -> Self {
        ModState {
            name,
            limits: Limits {
                quota,
                kernel_growing: false,
                untracked: 0,
                refused: 0,
            },
            heap: Heap::new(),
            memory: None,
            seq: 0,
            request: None,
            response: ResponseDraft::default(),
            cpu: Cpu::new(),
            max_response,
            log_lines: 0,
            kv: None,
        }
    }

    /// Hands the instance its next request and its CPU budget.
    pub fn begin(&mut self, request: ModRequest, budget: Duration) {
        self.seq += 1;
        self.cpu.start(budget);
        self.request = Some(request);
        self.response = ResponseDraft::default();
        self.log_lines = 0;
    }

    /// Takes the response and frees everything that belonged to the request.
    pub fn end(&mut self) -> ResponseDraft {
        self.request = None;
        self.heap.end_request();
        std::mem::take(&mut self.response)
    }
}

type Call<'a> = Caller<'a, ModState>;

/// The lifetime a mod asks for: none for 0, nothing below.
fn lifetime(ttl_ms: i64) -> Option<Option<Duration>> {
    match u64::try_from(ttl_ms) {
        Ok(0) => Some(None),
        Ok(ms) => Some(Some(Duration::from_millis(ms))),
        Err(_) => None,
    }
}

fn kv_code(error: KvError) -> i32 {
    match error {
        KvError::Limit => E_LIMIT,
        KvError::Invalid | KvError::NotANumber => E_INVALID,
    }
}

/// The mod's memory and the kernel's state for it, side by side.
fn parts<'a>(caller: &'a mut Call<'_>) -> Option<(&'a mut [u8], &'a mut ModState)> {
    let memory = caller.data().memory?;
    Some(memory.data_and_store_mut(caller))
}

fn range(len: usize, ptr: i32, size: i32) -> Option<std::ops::Range<usize>> {
    // Both are unsigned offsets in the guest's 32-bit address space
    let start = ptr as u32 as usize;
    let end = start.checked_add(size as u32 as usize)?;
    (end <= len).then_some(start..end)
}

fn read(data: &[u8], ptr: i32, len: i32) -> Option<&[u8]> {
    data.get(range(data.len(), ptr, len)?)
}

/// Copies as much of `value` as fits and returns its full length.
fn copy_out(data: &mut [u8], buf: i32, cap: i32, value: &[u8]) -> i32 {
    let Some(target) = range(data.len(), buf, cap).and_then(|r| data.get_mut(r)) else {
        return E_FAULT;
    };
    let n = value.len().min(target.len());
    target[..n].copy_from_slice(&value[..n]);
    i32::try_from(value.len()).unwrap_or(i32::MAX)
}

fn request_text(mut caller: Call<'_>, buf: i32, cap: i32, pick: fn(&RequestHead) -> &str) -> i32 {
    let Some((data, state)) = parts(&mut caller) else {
        return E_FAULT;
    };
    let Some(request) = &state.request else {
        return E_NOT_FOUND;
    };
    copy_out(data, buf, cap, pick(&request.head).as_bytes())
}

/// Headers a mod may not set: the kernel owns framing, the connection and
/// what holds for the whole host.
fn reserved_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "date"
            // Their effect covers the whole host, not only the mod's routes:
            // how browsers connect to it and where else they may find it,
            // what they have stored for it, where they report its errors to,
            // and a script that answers for paths above its own
            | "strict-transport-security"
            | "alt-svc"
            | "clear-site-data"
            | "nel"
            | "report-to"
            | "service-worker-allowed"
    )
}

/// Runs the kernel allocator with the right to grow the mod's memory.
fn with_heap<R>(
    caller: &mut Call<'_>,
    run: impl FnOnce(&mut Heap, u64, &mut dyn FnMut(u32) -> Option<u32>) -> R,
) -> Option<R> {
    let memory = caller.data().memory?;
    let seq = caller.data().seq;
    // The allocator is taken out so that growing can borrow the store
    let mut heap = std::mem::take(&mut caller.data_mut().heap);
    let mut grow = |pages: u32| {
        caller.data_mut().limits.kernel_growing = true;
        let grown = memory.grow(&mut *caller, pages as u64);
        caller.data_mut().limits.kernel_growing = false;
        grown
            .ok()
            .and_then(|old_pages| u32::try_from(old_pages).ok())
    };
    let result = run(&mut heap, seq, &mut grow);
    caller.data_mut().heap = heap;
    Some(result)
}

/// Defines the ABI for a mod with the given capabilities. A function the mod
/// is not granted is not defined, so a mod that imports it cannot start.
pub fn link(linker: &mut Linker<ModState>, caps: Caps) -> wasmtime::Result<()> {
    let m = IMPORT_MODULE;

    linker.func_wrap(m, "req_method", |caller: Call<'_>, buf: i32, cap: i32| {
        request_text(caller, buf, cap, |r| &r.method)
    })?;
    linker.func_wrap(m, "req_path", |caller: Call<'_>, buf: i32, cap: i32| {
        request_text(caller, buf, cap, |r| &r.path)
    })?;
    linker.func_wrap(m, "req_query", |caller: Call<'_>, buf: i32, cap: i32| {
        request_text(caller, buf, cap, |r| &r.query)
    })?;
    linker.func_wrap(
        m,
        "req_client_ip",
        |caller: Call<'_>, buf: i32, cap: i32| request_text(caller, buf, cap, |r| &r.client_ip),
    )?;
    linker.func_wrap(
        m,
        "req_header",
        |mut caller: Call<'_>, name: i32, name_len: i32, buf: i32, cap: i32| {
            let Some((data, state)) = parts(&mut caller) else {
                return E_FAULT;
            };
            let Some(request) = &state.request else {
                return E_NOT_FOUND;
            };
            let Some(name) = read(data, name, name_len) else {
                return E_FAULT;
            };
            let Ok(name) = HeaderName::from_bytes(name) else {
                return E_INVALID;
            };
            match request.head.headers.get(&name) {
                Some(value) => copy_out(data, buf, cap, value.as_bytes()),
                None => E_NOT_FOUND,
            }
        },
    )?;
    linker.func_wrap(m, "req_body_len", |caller: Call<'_>| {
        let body = caller.data().request.as_ref().map_or(0, |r| r.body.len());
        i32::try_from(body).unwrap_or(i32::MAX)
    })?;
    linker.func_wrap(
        m,
        "req_body",
        |mut caller: Call<'_>, offset: i32, buf: i32, cap: i32| {
            let Some((data, state)) = parts(&mut caller) else {
                return E_FAULT;
            };
            let Some(request) = &state.request else {
                return E_NOT_FOUND;
            };
            let Some(rest) = request.body.get(offset as u32 as usize..) else {
                return E_INVALID;
            };
            let Some(target) = range(data.len(), buf, cap).and_then(|r| data.get_mut(r)) else {
                return E_FAULT;
            };
            let n = rest.len().min(target.len());
            target[..n].copy_from_slice(&rest[..n]);
            n as i32
        },
    )?;

    linker.func_wrap(m, "resp_status", |mut caller: Call<'_>, code: i32| {
        // 1xx answers belong to the kernel (upgrades, continue)
        if !(200..=599).contains(&code) {
            return E_INVALID;
        }
        caller.data_mut().response.status = Some(code as u16);
        0
    })?;
    linker.func_wrap(
        m,
        "resp_header",
        |mut caller: Call<'_>, name: i32, name_len: i32, value: i32, value_len: i32| {
            let Some((data, state)) = parts(&mut caller) else {
                return E_FAULT;
            };
            let (Some(name), Some(value)) =
                (read(data, name, name_len), read(data, value, value_len))
            else {
                return E_FAULT;
            };
            let bytes = state.response.header_bytes + name.len() + value.len();
            if name.len() > MAX_HEADER_NAME
                || value.len() > MAX_HEADER_VALUE
                || state.response.headers.len() >= MAX_RESPONSE_HEADERS
                || bytes > MAX_HEADER_BYTES
            {
                return E_LIMIT;
            }
            // Both constructors refuse CR, LF and NUL, so a mod cannot split the response
            let (Ok(name), Ok(value)) =
                (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
            else {
                return E_INVALID;
            };
            if reserved_header(&name) {
                return E_INVALID;
            }
            state.response.headers.push((name, value));
            state.response.header_bytes = bytes;
            0
        },
    )?;
    linker.func_wrap(
        m,
        "resp_body",
        |mut caller: Call<'_>, ptr: i32, len: i32| {
            let Some((data, state)) = parts(&mut caller) else {
                return E_FAULT;
            };
            let Some(chunk) = read(data, ptr, len) else {
                return E_FAULT;
            };
            let draft = &state.response;
            if draft.body.len() + draft.ws_bytes + chunk.len() > state.max_response {
                return E_LIMIT;
            }
            state.response.body.extend_from_slice(chunk);
            0
        },
    )?;

    linker.func_wrap(
        m,
        "mem_alloc",
        |mut caller: Call<'_>, size: i32, scope: i32| {
            let Some(scope) = Scope::from_abi(scope) else {
                return 0;
            };
            with_heap(&mut caller, |heap, seq, grow| {
                heap.alloc(size as u32, scope, seq, grow)
            })
            .flatten()
            .map_or(0, |ptr| ptr as i32)
        },
    )?;
    linker.func_wrap(m, "mem_free", |mut caller: Call<'_>, ptr: i32| {
        if ptr == 0 || caller.data_mut().heap.free(ptr as u32) {
            0
        } else {
            E_INVALID
        }
    })?;
    linker.func_wrap(
        m,
        "mem_realloc",
        |mut caller: Call<'_>, ptr: i32, size: i32| {
            let plan = with_heap(&mut caller, |heap, seq, grow| {
                heap.realloc(ptr as u32, size as u32, seq, grow)
            });
            match plan.flatten() {
                Some(Realloc::Same(ptr)) => ptr as i32,
                Some(Realloc::Moved { from, to, copy }) => {
                    let Some((data, state)) = parts(&mut caller) else {
                        return 0;
                    };
                    let (from, to, copy) = (from as usize, to as usize, copy as usize);
                    // The allocator only hands out ranges inside the memory; checked anyway
                    if copy > 0 && from + copy <= data.len() && to + copy <= data.len() {
                        data.copy_within(from..from + copy, to);
                    }
                    if from != 0 {
                        state.heap.free(from as u32);
                    }
                    to as i32
                }
                None => 0,
            }
        },
    )?;

    linker.func_wrap(m, "time_ms", || {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        i64::try_from(now.as_millis()).unwrap_or(i64::MAX)
    })?;
    linker.func_wrap(m, "random", |mut caller: Call<'_>, buf: i32, len: i32| {
        let Some((data, _)) = parts(&mut caller) else {
            return E_FAULT;
        };
        let Some(target) = range(data.len(), buf, len).and_then(|r| data.get_mut(r)) else {
            return E_FAULT;
        };
        if target.len() > MAX_RANDOM {
            return E_LIMIT;
        }
        match rustix::rand::getrandom(&mut *target, rustix::rand::GetRandomFlags::empty()) {
            Ok(n) if n == target.len() => 0,
            _ => E_INVALID,
        }
    })?;

    if caps.log {
        linker.func_wrap(
            m,
            "log",
            |mut caller: Call<'_>, level: i32, ptr: i32, len: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let Some(text) = read(data, ptr, len) else {
                    return E_FAULT;
                };
                let level = match level {
                    1 => Level::Error,
                    2 => Level::Warn,
                    3 => Level::Info,
                    4 => Level::Debug,
                    5 => Level::Trace,
                    _ => return E_INVALID,
                };
                // A mod cannot flood the log: a few lines per request, each cut short
                if state.log_lines >= LOG_LINES_PER_REQUEST {
                    return E_LIMIT;
                }
                state.log_lines += 1;
                let text = String::from_utf8_lossy(&text[..text.len().min(MAX_LOG_LINE)]);
                logging::write(
                    level,
                    Category::Mod,
                    // "says" tells the mod's own words from what the kernel reports about it
                    format_args!("[{}] says: {}", state.name, text),
                );
                0
            },
        )?;
    }
    if caps.ws {
        linker.func_wrap(
            m,
            "ws_send",
            |mut caller: Call<'_>, kind: i32, ptr: i32, len: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let Some(payload) = read(data, ptr, len) else {
                    return E_FAULT;
                };
                // Only an event of a connection has somewhere to send to
                if state.request.as_ref().is_none_or(|r| r.ws.is_none()) {
                    return E_INVALID;
                }
                if !matches!(kind, WS_TEXT | WS_BINARY) {
                    return E_INVALID;
                }
                let draft = &mut state.response;
                // The body and the messages of one call share mod_max_response.
                // Checked before the text is: a mod could otherwise have all of
                // its memory read through as text, call after call.
                if draft.ws.len() >= MAX_WS_MESSAGES
                    || draft.body.len() + draft.ws_bytes + payload.len() > state.max_response
                {
                    return E_LIMIT;
                }
                if kind == WS_TEXT && std::str::from_utf8(payload).is_err() {
                    return E_INVALID;
                }
                draft.ws_bytes += payload.len();
                draft.ws.push((kind, payload.to_vec()));
                0
            },
        )?;
        linker.func_wrap(
            m,
            "ws_close",
            |mut caller: Call<'_>, code: i32, ptr: i32, len: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let Some(reason) = read(data, ptr, len) else {
                    return E_FAULT;
                };
                if state.request.as_ref().is_none_or(|r| r.ws.is_none()) {
                    return E_INVALID;
                }
                if reason.len() > MAX_CLOSE_REASON {
                    return E_LIMIT;
                }
                // The codes an application may send (RFC 6455, section 7.4)
                let code = match u16::try_from(code) {
                    Ok(code @ (1000..=1003 | 1007..=1011 | 3000..=4999)) => code,
                    _ => return E_INVALID,
                };
                match std::str::from_utf8(reason) {
                    Ok(reason) => {
                        state.response.ws_close = Some((code, reason.to_owned()));
                        0
                    }
                    Err(_) => E_INVALID,
                }
            },
        )?;
        linker.func_wrap(m, "ws_conn_id", |caller: Call<'_>| -> i64 {
            let request = caller.data().request.as_ref();
            request.and_then(|request| request.ws).unwrap_or(0)
        })?;
    }
    if caps.kv {
        linker.func_wrap(
            m,
            "kv_get",
            |mut caller: Call<'_>, key: i32, key_len: i32, buf: i32, cap: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let (Some(kv), Some(key)) = (&state.kv, range(data.len(), key, key_len)) else {
                    return E_FAULT;
                };
                if key.len() > kv::MAX_KEY {
                    return E_LIMIT;
                }
                // The key is copied: the value is written into the same memory
                let key = data[key].to_vec();
                kv.get(&key, |value| copy_out(data, buf, cap, value))
                    .unwrap_or(E_NOT_FOUND)
            },
        )?;
        linker.func_wrap(
            m,
            "kv_set",
            |mut caller: Call<'_>, key: i32, key_len: i32, value: i32, value_len: i32, ttl: i64| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let (Some(kv), Some(key), Some(value)) = (
                    &state.kv,
                    read(data, key, key_len),
                    read(data, value, value_len),
                ) else {
                    return E_FAULT;
                };
                let Some(ttl) = lifetime(ttl) else {
                    return E_INVALID;
                };
                kv.set(key, value, ttl).map_or_else(kv_code, |()| 0)
            },
        )?;
        linker.func_wrap(
            m,
            "kv_delete",
            |mut caller: Call<'_>, key: i32, key_len: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let (Some(kv), Some(key)) = (&state.kv, read(data, key, key_len)) else {
                    return E_FAULT;
                };
                if kv.delete(key) { 0 } else { E_NOT_FOUND }
            },
        )?;
        linker.func_wrap(
            m,
            "kv_add",
            |mut caller: Call<'_>, key: i32, key_len: i32, delta: i64, ttl: i64, out: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                // Checked before anything is counted
                let (Some(kv), Some(key), Some(out)) = (
                    &state.kv,
                    range(data.len(), key, key_len),
                    range(data.len(), out, 8),
                ) else {
                    return E_FAULT;
                };
                let Some(ttl) = lifetime(ttl) else {
                    return E_INVALID;
                };
                match kv.add(&data[key], delta, ttl) {
                    Ok(sum) => {
                        data[out].copy_from_slice(&sum.to_le_bytes());
                        0
                    }
                    Err(error) => kv_code(error),
                }
            },
        )?;
    }
    if caps.static_files {
        linker.func_wrap(
            m,
            "resp_file",
            |mut caller: Call<'_>, path: i32, len: i32| {
                let Some((data, state)) = parts(&mut caller) else {
                    return E_FAULT;
                };
                let Some(path) = read(data, path, len) else {
                    return E_FAULT;
                };
                if path.len() > MAX_FILE_PATH {
                    return E_LIMIT;
                }
                // A URL path; it is checked like a request path when the file is opened
                match std::str::from_utf8(path) {
                    Ok(path) if !path.starts_with('/') => E_INVALID,
                    Ok(path) => {
                        state.response.file = Some(path.to_owned());
                        0
                    }
                    Err(_) => E_INVALID,
                }
            },
        )?;
    }
    Ok(())
}

impl ModState {
    /// Called once the instance exists: from here on host calls can reach the
    /// mod's memory, and what the mod grows itself counts as untracked.
    pub fn settle(&mut self, memory: Memory) {
        self.memory = Some(memory);
        self.limits.untracked = 0;
    }
}

impl ModState {
    /// How often this instance was refused memory, by either path.
    pub fn memory_refusals(&self) -> u64 {
        self.limits.refused + self.heap.out_of_memory
    }
}
