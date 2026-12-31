# Writing Carbon mods

## What a mod is

A mod is a WebAssembly program that the Carbon kernel runs to answer requests.
The kernel loads it in a sandbox (Wasmtime) and limits it.

A mod can:

- read the request: method, path, query string, headers, body, client address;
- build a response: status, headers, body;
- decline, so that the kernel serves the path as a static file;
- ask the kernel for memory, the time and random bytes;
- write to the server log, if you allow it;
- answer with a file below the web root, if you allow it.

A mod cannot open files or sockets. It has no clock and no threads of its own.
The only way out of the sandbox is a call to a kernel function.
It can import functions only from the module `carbon_v1`. WASI is not provided.

The kernel loads each mod at startup and starts one instance of it.
If that fails, the server does not start.

## Quick start in Rust

Create a crate in `mods/hi/` and add `"hi"` to `members` in `mods/Cargo.toml`.

`mods/hi/Cargo.toml`:

```toml
[package]
name = "hi"
version.workspace = true
edition.workspace = true

[lib]
crate-type = ["cdylib"]

[dependencies]
carbon-mod = { workspace = true }
```

`mods/hi/src/lib.rs`:

```rust
#![no_std]

use core::fmt::Write;
use carbon_mod::{Reply, Request, Response};

carbon_mod::carbon_mod!(serve);

fn serve(request: &Request, response: &mut Response) -> Reply {
    writeln!(response, "Hello. You asked for {}.", request.path()).ok();
    Reply::Done
}
```

Build (`mods/.cargo/config.toml` selects the `wasm32-unknown-unknown` target):

```sh
cd mods && cargo build --release
```

Server config (paths are relative to the directory the server runs in):

```
mod = hi mods/target/wasm32-unknown-unknown/release/hi.wasm
mod_route = /hi hi
mod_allow = hi log
```

The third line is needed only if the mod logs. This example does not, so you
can leave it out. To log, call `carbon_mod::log`. To write panic messages to
the log, enable the `log` feature of `carbon-mod`. Both need `mod_allow`.

`carbon_mod!(serve, init = setup)` also runs `setup()` once in every new
instance. `mods/hello/` is a longer example.

## Quick start in C

The header is `sdk/c/carbon_mod.h`. It needs no libc.
The example is `mods/c/hello_c.c`.

A mod exports three things at least:

```c
#include "carbon_mod.h"

CARBON_EXPORT("carbon_abi_version") int32_t abi_version(void)
{
    return CARBON_ABI_VERSION;
}

CARBON_EXPORT("carbon_on_request") int32_t on_request(void)
{
    carbon_write_str("Hello from C!\n");
    return CARBON_DONE;
}
```

The third is the memory, under the name `memory`. `wasm-ld` exports it by default.

Build the example with `mods/c/build.sh`. It needs `clang` and a WebAssembly
linker. It uses `wasm-ld`, `wasm-ld-<version>` or the linker of the Rust
toolchain. The result is `mods/c/hello_c.wasm`.

Server config:

```
mod = hello_c mods/c/hello_c.wasm
mod_route = /c hello_c
mod_allow = hello_c log
```

As above, the third line is needed only if the mod calls `carbon_log`.
The example does not.

A function you never call is not imported. A mod that imports `log` or
`resp_file` without the capability is refused at startup.

## Request lifecycle

### Routing

`mod_route = /c hello_c` covers `/c` and `/c/x`, but not `/cx`. The longest
prefix wins, among mod routes and proxy routes. The path is matched and passed
to the mod as the client sent it. It is not percent-decoded or cleaned up, so
check it before you use it.

The HTTPS redirect and the rate limit apply before the mod runs.
All request methods reach the mod. The `Host` header is always there, also over
HTTP/2, where the client sends the host in another place.

The kernel reads the whole body before it calls the mod. A body larger than
`mod_max_body` gets 413. A client that needs more than 30 s to send it gets 408.

Request bodies being read and response bodies that clients have not taken yet
are kernel memory, outside the mod's own. `mod_buffer_limit` is the most of it
one mod may have in use. A request that does not fit gets 503 with
`Retry-After: 1`. One client address gets at most a quarter of the budget (but
always one body of the largest size), so one slow client cannot use it up. A
response counts from the moment the mod returns. While the mod still writes it,
it is bounded by `mod_max_response` for each instance.

### Instances

The kernel keeps a pool of instances for each mod (`mod_instances`).
One instance serves one request at a time. It has its own memory.
If all instances are busy for 500 ms, the request gets 503 with `Retry-After: 1`.

Instances are created when they are needed. `carbon_init`, if exported, runs once
in each new instance. It must return 0. There is no request during
`carbon_init`: the request functions return "not found", and the body length is 0.

State in statics or globals belongs to one instance. Other instances do not see
it. It disappears when the instance is replaced. An instance is replaced:

- after a trap, a CPU timeout or a return value the kernel does not know;
- after a request in which it reached the memory limit;
- after a leak report, if `mod_leak_action = recycle`;
- after `mod_max_requests` requests.

Do not keep anything in an instance that you cannot rebuild. What all
instances should see, and what should outlive an instance, goes into the
mod's [key-value data](#key-value-data).

### The response

`carbon_on_request` returns 0 (done) or 1 (decline). Any other value gives 500,
counts as a failure, and the instance is thrown away.

The body a mod builds may have `mod_max_response` bytes. Larger content belongs
in a file below the web root, sent with `resp_file`. A status the mod set applies
to that file too, for example a 404 with its own error page. The exceptions are
204, 205, 206 and 304: with those the file is served as any file is.

On done:

- The status is 200 if the mod sets none.
- `Content-Type` is `text/plain; charset=utf-8` if the mod sets none.
  Status 204 and 304 have no body and no default type.
- The kernel adds its security headers. A header the mod sets replaces the
  kernel's value. A name the mod sets twice is sent twice.
- For `HEAD` the mod runs as usual and the body is not sent.
- If the mod called `resp_file`, the file is sent and the mod's body is ignored.
  The mod's status applies only if the file was found. The mod's headers are added.

On decline, the kernel serves the request path as a static file and adds the
headers the mod set. The status and body of the mod are ignored. A declined
request that is not `GET` or `HEAD` gets 405.

## Memory

The kernel hands out all memory with `mem_alloc`. It keeps the bookkeeping
outside the mod's memory. There are two scopes:

| Scope | Value | Lifetime |
|---|---|---|
| request | 0 | The kernel frees it when the request ends. It cannot leak. |
| mod | 1 | Until `mem_free`, or until the instance is destroyed. |

`mem_free` on a request block does nothing and succeeds. `mem_realloc` keeps the
scope of the block. `mem_realloc` of a null pointer gives a mod-scope block.
Do not keep a pointer to a request block in a static.

Blocks are aligned to 16 bytes. A mod-scope block whose size is a power of two
up to 64 KiB is aligned to its size.

In Rust, `String`, `Vec` and `Box` use mod scope and are freed when dropped.
`carbon_mod::request_alloc` gives request scope.

### The limit

`mod_memory_limit` is the largest linear memory of one instance. It includes the
stack and static data of the mod. When it is reached, `mem_alloc` returns 0. The
log says `reached mod_memory_limit` and the instance is replaced after the
request. This is not a failure of the mod: the mod still answered, and a client
that sends large requests must not be able to switch a mod off.

The kernel grows memory in 64 KiB pages. A request in which every allocation
succeeded never counts as reaching the limit.

Rust mods get a 128 KiB stack (`mods/.cargo/config.toml`). The C example uses
64 KiB.

### The leak watcher

After each request the watcher looks at the long-lived memory of the instance:
live mod-scope blocks, plus memory the mod grew itself (`memory.grow`).
Request-scope memory is not counted.

It takes the lowest value of each window. A window is 256 requests or 10 s,
whichever ends first. It reports a leak when this floor has risen in 8 windows
in a row, by a total of at least 5 % of `mod_memory_limit` (64 KiB or more).

A healthy mod goes up during work and returns to the same floor. A cache that
stops growing resets the count. A cache that keeps growing is reported.

`LEAK_SUSPECT` in the log gives the rise in bytes and the number of requests.
It also gives the block size that grew most, the blocks per request, and the
request that created the oldest block of that size. If the growth is in memory
the mod grew itself, it gives the number of pages instead. With
`mod_leak_action = recycle` the instance is replaced. With `warn` it is only logged.

## WebSocket

The kernel has the WebSocket transport: the handshake, frames, pings, the close
handshake and the limits. What the messages mean is up to a mod. A connection
opened under a `ws_route` belongs to that mod:

```
enable_websocket = true
mod = chat mods/chat.wasm
mod_allow = chat ws
ws_route = /chat chat
```

The same prefix may also have a `mod_route`: upgrade requests become
connections, other requests stay requests. An upgrade request that no
`ws_route` covers is handled as an ordinary request. The kernel only opens
connections from the site's own origin: a request with an `Origin` header must
name the host of its `Host` header, and on a TLS connection the origin must be
`https`. Requests without `Origin` (not browsers) pass.

The mod gets events:

| Export | When | Returns |
|---|---|---|
| `carbon_on_ws_open()` (optional) | before the connection is opened | 0 accept, 1 refuse |
| `carbon_on_ws_message(kind)` | for each complete message; kind 1 text, 2 binary | 0 keep open, 1 close |
| `carbon_on_ws_close()` (optional) | after the connection has ended | ignored |

During an event the request functions describe the request that opened the
connection (path, query, headers, client address), and the request body is the
message. A refused connection gets the response the mod built in
`carbon_on_ws_open`, with status 403 if it set none. When it accepts, headers it
set go into the handshake response; of the `Sec-WebSocket-*` headers only
`Sec-WebSocket-Protocol` is the mod's to set, with one value, and only one the
client offered. Anything else in those headers is left out.

`ws_send` queues a message for the connection of the current event. The
messages are sent when the event returns. `ws_close` closes the connection
after them. Messages may also be queued in `carbon_on_ws_open`: they are sent
first. One event may queue 256 messages, and its messages and response body
together may have `mod_max_response` bytes. A message from the client may have
`mod_max_body` bytes, and never more than 1 MiB; a larger one closes the
connection with code 1009.

A message from the client is kernel memory while it arrives. More than 16 KiB of
an unfinished message is paid from `mod_buffer_limit`, like a request body, and
a message has 30 seconds from its first byte to its last. Each message counts
as one request for the client's rate limit, and so does each ping or pong the
client sends.

**Any free instance takes an event.** An instance does not belong to a
connection, and two events of one connection may run in different instances.
Do not keep what belongs to a connection in statics. `ws_conn_id` gives a
number that is the same in all events of a connection and different for every
connection of the mod. Events of one connection run one after the other.

`carbon_on_ws_close` is told about every connection the mod accepted, also one
whose client left before the handshake was complete. It is not a guarantee: a
mod that is busy is asked three times, and a mod that is switched off, or a
server that is stopping, is not told. Do not build on it what must not be lost.

Every event runs under the limits of a request: `mod_cpu_ms`, the memory limit,
the instance pool and the buffer budget. If an event fails, the connection is
closed:

| Event | Close code |
|---|---|
| Trap, CPU limit, unknown return value | 1011 |
| Mod switched off, all instances busy, `mod_buffer_limit` reached | 1013 |
| Message larger than `mod_max_body` | 1009 |
| Message not complete after 30 s, client over the rate limit | 1008 |

In Rust:

```rust
use carbon_mod::{Message, Next, Reply, Request, Response, Socket};

carbon_mod::carbon_mod!(serve);
carbon_mod::carbon_ws!(on_message);

fn serve(_: &Request, _: &mut Response) -> Reply {
    Reply::Decline
}

fn on_message(_: &Request, socket: &mut Socket, message: Message) -> Next {
    let _ = socket.send(&message);
    Next::Continue
}
```

`carbon_ws!(on_message, open = f, close = g)` adds the two optional handlers.
`mods/ws_echo` is this example as a complete mod.

## CPU limit

`mod_cpu_ms` is the time one request may run. A running mod is paused every
millisecond so that other requests can run; the time it waits for its turn is
not counted. A request that uses more than the limit is stopped with 504 at the
next pause, so about 1 ms late. One long step that cannot be paused, such as
filling a large block of memory, is charged in full when it ends.

Starting an instance, including `carbon_init`, may use ten times the limit. An
instance that was refused memory is replaced after the request, so a mod that
runs into `mod_memory_limit` on every request can cost eleven times the limit
for each.

## Failures

| Event | Response |
|---|---|
| Trap (including a Rust panic) | 500 |
| CPU limit | 504 |
| The instance cannot start | 500 |
| All instances busy | 503, `Retry-After: 1` |
| `mod_buffer_limit` reached | 503, `Retry-After: 1` |
| The mod is switched off | 503, `Retry-After: 5` |
| The mod keeps failing for this client | 503, `Retry-After: 5` |

After a trap or a timeout the instance is thrown away.

Traps, timeouts, failed starts and unknown return values count as failures.

A failure belongs to the client whose request or WebSocket event it happened
on. Five failures of one client within 60 s make the mod refuse that client
for 5 s; everybody else is served. A client is an IPv4 address or an IPv6
network of 64 bits. Without this, anyone who found a request your mod crashes
on could switch it off for all its users with five requests a minute. Fix the
crash all the same: every failure costs a fresh instance.

The mod as a whole is switched off for 5 s when both hold within 60 s: it has
failed for five different clients (one client counts once, a failed start
counts each time), and it has failed more often than it has answered. A mod
that is broken for everyone is switched off as before; a mod that works for
most requests stays on.

Both follow the same rules from there. Failures of requests that were already
running at that moment change nothing. After the pause the kernel tries the
mod with one request per second. If one succeeds, the mod is on again. If one
fails, it is off again at once, for twice as long, up to 300 s. Once requests
have been answered for 60 s without a failure, the pause is back at 5 s. For
the mod as a whole a client that has already counted within the last 60 s does
not count again, here either: the mod stays at one request per second until a
request succeeds or fails for another client.

The news that a connection has ended (`carbon_on_ws_close`) is delivered also
for a client that is being refused.

## Key-value data

With the `kv` capability a mod has a store of keys and values that all its
instances read and write. It is the place for counters, sessions, caches and
anything else a mod wants to remember between requests.

```
mod = counter mods/target/wasm32-unknown-unknown/release/counter.wasm
mod_route = /count counter
mod_allow = counter kv
```

```rust
use carbon_mod::kv;

kv::set("motd", "hello")?;                  // stays until deleted or replaced
kv::set_for("session:42", data, 3_600_000)?; // gone after an hour
let motd = kv::get("motd");                 // Option<Vec<u8>>
kv::delete("motd");                         // true if it was there
let visits = kv::add("visits", 1)?;         // counts in one step, returns the sum
let recent = kv::add_for("hits:1.2.3.4", 1, 60_000)?; // a count per minute
```

In C the functions are `carbon_kv_get`, `carbon_kv_set`, `carbon_kv_delete`
and `carbon_kv_add`. `mods/counter` is a complete example.

- A key is 1 to 256 bytes, a value up to 64 KiB. Both are plain bytes.
- **Each mod has its own store.** No mod can read or change another's.
- `kv_add` changes a number in one step for all instances. Two requests that
  add at the same moment both count. `kv_get` followed by `kv_set` does not
  promise that: another instance may write in between. The number is stored as
  decimal text, so `kv_get` returns `"42"`. A key that is not there counts as 0.
- A lifetime is given in milliseconds; 0 means none. `kv_set` replaces the
  lifetime together with the value. In `kv_add` the lifetime applies only when
  the call creates the key, so a counter ends a fixed time after its first
  count: that is a count per window of time.
- A mod's data may take `mod_kv_limit` bytes, counting keys, values and 200
  bytes for each entry. **A full store refuses the write (-3) and drops
  nothing.** The mod makes room by deleting or by giving values a lifetime.
- The data is in the server's memory. It is gone when the server stops, and
  it belongs to this one machine. For the same data on a site of several
  machines, run the mod on one and forward its routes to it: see "Several
  machines" in `DOCUMENTATION.md`.

## Capabilities

Some functions must be granted with `mod_allow`:

| Capability | Function |
|---|---|
| `log` | `log` |
| `static` | `resp_file` |
| `ws` | `ws_send`, `ws_close`, `ws_conn_id`; needed for a `ws_route` |
| `kv` | `kv_get`, `kv_set`, `kv_delete`, `kv_add` |

```
mod_allow = hello log,static
```

All other functions are always available.

## ABI reference (version 1)

Import module: `carbon_v1`. All arguments and results are `i32`, except the
result of `time_ms`, which is `i64`. A buffer is a pair of pointer and length in
the mod's memory. The kernel checks it on every call.

Exports: `memory`, `carbon_abi_version() -> i32` (returns 1),
`carbon_on_request() -> i32`, and optionally `carbon_init() -> i32`.

Error codes: -1 fault (buffer outside memory), -2 not found, -3 limit,
-4 invalid.

"Copy out" functions write at most `cap` bytes and return the full length.
Nothing is NUL-terminated.

C names have the prefix `carbon_`.

| Function | Result | Capability |
|---|---|---|
| `req_method(buf, cap)` | copy out: method | |
| `req_path(buf, cap)` | copy out: path without query string | |
| `req_query(buf, cap)` | copy out: query string without `?` | |
| `req_client_ip(buf, cap)` | copy out: client address as text; behind a `trusted_proxy`, the address that proxy reported | |
| `req_header(name, name_len, buf, cap)` | copy out: first value of the header; -2 if absent; -4 for a bad name. The name is not case-sensitive | |
| `req_body_len()` | length of the body | |
| `req_body(offset, buf, cap)` | number of bytes copied from `offset`; -4 if `offset` is past the end | |
| `resp_status(code)` | 0; -4 outside 200 to 599 | |
| `resp_header(name, name_len, value, value_len)` | 0; -3 too many, too long or too much in all; -4 bad or reserved header | |
| `resp_body(ptr, len)` | appends to the body; 0; -3 if the body gets larger than `mod_max_response` | |
| `resp_file(path, len)` | answer with a file below the web root, for example `/errors/404.html`; 0; -3 path too long; -4 not UTF-8 or not starting with `/` | `static` |
| `mem_alloc(size, scope)` | pointer; 0 if out of memory or the scope is unknown | |
| `mem_free(ptr)` | 0 (also for a null pointer); -4 for an unknown pointer | |
| `mem_realloc(ptr, size)` | pointer; 0 if out of memory or the pointer is unknown (the old block stays) | |
| `time_ms()` | milliseconds since the Unix epoch (`i64`) | |
| `random(buf, len)` | 0; -3 if `len` is over 4096; -4 if no random bytes | |
| `log(level, ptr, len)` | 0; level 1 error, 2 warn, 3 info, 4 debug, 5 trace; -4 bad level; -3 too many lines | `log` |
| `ws_send(kind, ptr, len)` | 0; kind 1 text, 2 binary; -3 too many or too much; -4 outside a WebSocket event, unknown kind, or text that is not UTF-8 | `ws` |
| `ws_close(code, ptr, len)` | 0; -3 reason over 123 bytes; -4 outside a WebSocket event, a code other than 1000 to 1003, 1007 to 1011 or 3000 to 4999, or a reason that is not UTF-8 | `ws` |
| `ws_conn_id()` | number of the connection (`i64`); 0 outside a WebSocket event | `ws` |
| `kv_get(key, key_len, buf, cap)` | copies out the value, returns its full length; -2 no such key; -3 key over 256 bytes | `kv` |
| `kv_set(key, key_len, value, value_len, ttl_ms)` | 0; `ttl_ms` is an `i64`, 0 for no lifetime; -3 key over 256 bytes, value over 64 KiB or store full; -4 empty key or negative lifetime | `kv` |
| `kv_delete(key, key_len)` | 0; -2 no such key | `kv` |
| `kv_add(key, key_len, delta, ttl_ms, out)` | 0, and the sum as 8 bytes (`i64`, little-endian) at `out`; `delta` and `ttl_ms` are `i64`; -3 key over 256 bytes or store full; -4 empty key, negative lifetime, a value that is not a number, or a sum that does not fit | `kv` |

All copy and write functions return -1 for a buffer outside the memory.

Reserved response headers: `Content-Length`, `Transfer-Encoding`, `Connection`,
`Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Proxy-Connection`, `Date`,
and those that hold for the whole host and not only for the mod's routes:
`Strict-Transport-Security`, `Alt-Svc`, `Clear-Site-Data`, `NEL`, `Report-To`,
`Service-Worker-Allowed`.

A line a mod writes to the log starts with `[<name>] says:`. Lines about a mod
that do not have `says:` come from the kernel.

### WebAssembly features

A mod may use core WebAssembly with bulk memory, multi-value, sign extension,
saturating float conversion, reference types, mutable globals and SIMD. These
are what Rust and clang use by default. Not available: threads, tail calls,
relaxed SIMD, 64-bit memory, several memories, GC types, exceptions, extended
constant expressions and wide arithmetic. A module that needs one of them is
refused at startup.

### Fixed limits

| Limit | Value |
|---|---|
| Response headers | 64, and 32 KiB of names and values in all |
| Response header name | 256 bytes |
| Response header value | 8192 bytes |
| `resp_file` path | 2048 bytes |
| Log lines per request | 32 |
| Log line | 1024 bytes, the rest is cut |
| `random` per call | 4096 bytes |
| Key, value in the key-value data | 256 bytes, 64 KiB |
| One allocation | 1 GiB |
| Table elements | 20 000 |
| Tables, memories | 4, 1 (no 64-bit memory) |
| `.wasm` file | 64 MiB |
| Functions, globals, imports in a module | 100 000, 1024, 256 |
| Data and element segments in a module | 100 000 |
| Instances of all mods together | 4096 |
| Mods | 32 |
| Mod routes | 64 |

## Config keys

| Key | Value | Default |
|---|---|---|
| `mod` | `<name> <file.wasm>`. The name is 1 to 32 of `a-z 0-9 _ -` | |
| `mod_route` | `<prefix> <name>`. The prefix starts with `/` | |
| `ws_route` | `<prefix> <name>`. WebSocket connections under the prefix; the mod needs `ws` | |
| `mod_allow` | `<name> <capability>[,<capability>]` | none |
| `mod_memory_limit` | size, 64K to 4G | 16M |
| `mod_cpu_ms` | 1 to 60000 | 50 |
| `mod_instances` | 0 to 1024; 0 = one per CPU, at most 64 | 0 |
| `mod_max_requests` | requests before an instance is replaced; 0 = never | 10000 |
| `mod_leak_action` | `warn` or `recycle` | `recycle` |
| `mod_max_body` | size up to 1G | 1M |
| `mod_max_response` | size up to 1G | 1M |
| `mod_buffer_limit` | size, 64K to 64G; not below `mod_max_body` or `mod_max_response` | 32M |
| `mod_kv_limit` | size, 4K to 1G: the mod's key-value data | 1M |

Sizes accept the suffixes `K`, `M` and `G` (powers of 1024).

The nine limit keys apply to all mods. With a mod name first, a key applies to
that mod only:

```
mod_cpu_ms = 20
mod_memory_limit = hello 32M
```

Lines may be in any order. A mod without a `mod_route` gets no requests, and the
server prints a warning.
