# Carbon Reference

This document describes how the Carbon server behaves, how it is configured and how the code is
organised. It covers the Rust server, version `3.0.0-dev`. For mods, see
[mods/README.md](mods/README.md).

The previous implementation, written in C, is kept on the `c-archive` branch. This document does
not describe it, except in [Differences from the C server](#14-differences-from-the-c-server).

Limits and timeouts named as constants are compile-time values in the source. They are not
configuration options.

## Contents

1. [Overview](#1-overview)
2. [Building and running](#2-building-and-running)
3. [Configuration](#3-configuration)
4. [Request handling](#4-request-handling)
5. [TLS and HTTP/2](#5-tls-and-http2)
6. [Reverse proxy](#6-reverse-proxy)
7. [WebSocket](#7-websocket)
8. [Mods](#8-mods)
9. [Sandbox](#9-sandbox)
10. [Logging](#10-logging)
11. [Limits and timeouts](#11-limits-and-timeouts)
12. [Docker](#12-docker)
13. [Testing](#13-testing)
14. [Differences from the C server](#14-differences-from-the-c-server)
15. [Source layout](#15-source-layout)

---

## 1. Overview

Carbon is a web server for Linux. It is split into a kernel and mods.

The **kernel** is the Rust crate `carbon` in `kernel/`. The crate forbids `unsafe` code of its own.
It holds what a web server needs:

- sockets and connections
- TLS, HTTP/1.1 and HTTP/2
- static files
- the reverse proxy
- the WebSocket transport
- rate limiting, logging and configuration
- the mod host

**Mods** are WebAssembly programs that the kernel runs with Wasmtime. They receive requests and
WebSocket events through a versioned interface, `carbon_v1`. A mod has no access to the operating
system. It gets its memory from the kernel under a quota, is stopped when it exceeds a CPU budget,
and is watched for memory leaks. A crash costs one instance of the mod, not the server.

The kernel has no application logic of its own. For example, it has no built-in WebSocket echo;
that is the `ws_echo` mod.

---

## 2. Building and running

### Requirements

- Linux
- Rust 1.101 or newer. `rust-toolchain.toml` selects 1.101.0 and the `wasm32-unknown-unknown`
  target.

### Build

```sh
cargo build --release -p carbon            # the server: target/release/carbon
cd mods && cargo build --release           # the mods
```

The mods form a workspace of their own. Their `.wasm` files are written to
`mods/target/wasm32-unknown-unknown/release/`. The C example mod is built with `mods/c/build.sh`,
which needs `clang` and a WebAssembly linker.

### Run

```sh
target/release/carbon [server.conf]
```

The argument is the path of the configuration file. The default is `server.conf`. Relative paths in
the configuration (`www_path`, `log_file`, certificate and key, mod files) are relative to the
working directory of the server.

### Startup

1. Read the configuration.
2. Open the log.
3. Open the web root and compute the rate limit.
4. Load the certificate and key, if `use_https` is set.
5. Resolve the addresses of the proxy backends.
6. Compile the mods. No mod code runs yet.
7. Enter the [sandbox](#9-sandbox).
8. Start the worker threads and one instance of every mod.
9. Bind the listeners.

A failure in any of these steps ends the process with a failure status.

### Shutdown

`SIGINT` or `SIGTERM` stops the server. The listeners stop accepting. Connections finish the
requests in flight and close. WebSocket connections are closed with code 1001. The server waits up
to 5 seconds for connections to close and then exits.

---

## 3. Configuration

### Syntax

- One setting per line, written as `key = value`. `key value` is also accepted.
- Lines that start with `#` or `;` are comments. Comments cannot follow a value.
- Single or double quotes around a value are removed.
- Keys are not case-sensitive.
- A key that holds one value may appear only once; a second line is an error. `proxy_pass`,
  `upstream`, `trusted_proxy`, `mod`, `mod_route`, `ws_route` and `mod_allow` lines add up.
  `mod_*` limits, `upstream_policy` and `upstream_check` may appear once without a name and once
  for each name. `verbose` and `log_mode` are one setting.
- Booleans are `true`, `yes`, `on`, `1` or `false`, `no`, `off`, `0`, in any case.
- Numbers are whole numbers in digits, without a suffix unless the key says it takes one.
- Nothing is guessed. An unknown key, a value that cannot be read, a line that cannot be split,
  and a carriage return (other than in a CRLF line ending) or NUL byte stop the start, with the
  line number in the message.

A configuration file that cannot be read stops the start. This includes the default `server.conf`
when no argument is given: the server does not run on defaults.

### Server

| Key | Values | Default | Meaning |
|---|---|---|---|
| `port` | 1 to 65535 | `8080` | Plain HTTP port. |
| `server_name` | text | `127.0.0.1` | Host used in the HTTPS redirect when the request has no usable `Host` header. The value `Your_domain/IP` prints a warning. |
| `www_path` | directory | `www` | The web root. It must exist. |
| `max_threads` | 0 to 2147483647 | `0` | Number of worker threads. 0 means one per CPU available to the process. It does not limit the number of requests in flight. |
| `max_connections` | 0 to 2147483647 | `1024` | Open connections, HTTP and HTTPS together. 0 is treated as 1. Also an input of the [rate limit](#rate-limit). At startup the server raises its limit of open files to twice this number plus 64, as far as the hard limit allows, and logs a warning when that is not enough. |
| `running` | boolean | `true` | A false value stops the start with an error. |
| `enable_http2` | boolean | `false` | Offer HTTP/2 over TLS. Requires `use_https`. |

### TLS

| Key | Values | Default | Meaning |
|---|---|---|---|
| `use_https` | boolean | `false` | Open the HTTPS listener and redirect plain HTTP requests to it. |
| `https_port` | 1 to 65535 | `443` | HTTPS port. A port below 1024 needs root or `CAP_NET_BIND_SERVICE`. |
| `ssl_cert_path` | file | `ssl/cert/cert.pem` | Certificate chain, PEM. |
| `ssl_key_path` | file | `ssl/key/key.key` | Private key, PEM. |

### Logging

| Key | Values | Default | Meaning |
|---|---|---|---|
| `log_file` | file | `log/server.log` | Log file. Its directory is created if needed. An empty value logs to the console only. |
| `log_mode` | `off`, `classic`, `debug`, `advanced` | `classic` | See [Logging](#10-logging). `0` means `off`. `true`, `yes` and `1` mean `classic`. |
| `verbose` | boolean | none | Old form of `log_mode`: true is `classic`, false is `off`. |

### Reverse proxy

| Key | Values | Default | Meaning |
|---|---|---|---|
| `proxy_pass` | `<prefix> http://host[:port][/path]` | none | A route to a backend. At most 16 lines. The backend port defaults to 80. |
| `proxy_timeout` | 1 to 3600 | `60` | Seconds. See [Reverse proxy](#6-reverse-proxy). |
| `proxy_max_body` | 0 to 9223372036854775807 | `10485760` | Largest request body in bytes that is forwarded. No suffix. |
| `trusted_proxy` | `<address> [<address> ...]` | none | Proxies in front of this server whose `X-Forwarded-For` names the client. Lines add up. At most 16 addresses. See [Client address](#client-address). |

In a `proxy_pass` line the prefix starts with `/`, is at most 127 bytes and contains no `?` or
`#`. The URL is at most 299 bytes, the host at most 127 bytes and the path at most 127 bytes. The
path contains no `?` or `#`. The scheme must be `http`.

A `trusted_proxy` value is the IPv4 or IPv6 address of one machine. Names, networks such as
`10.0.0.0/8`, and `0.0.0.0` are refused.

### Backend group keys

| Key | Values | Default | Meaning |
|---|---|---|---|
| `upstream` | `<name> <host[:port]> ...` | none | A group of backends. Lines with the same name add backends. At most 16 groups of at most 16 backends. The port defaults to 80. |
| `upstream_policy` | `[<name>] round_robin` or `least_connections` | `round_robin` | How the group spreads requests. |
| `upstream_check` | `[<name>] <path>` or `off` | `off` | Path of the periodic health check. |

The name is 1 to 32 of `a-z`, `0-9`, `_` and `-`. A `proxy_pass` whose URL has the name as its
host, without a port, sends its requests to the group: `proxy_pass = /api/ http://app/`. An
`upstream_policy` or `upstream_check` line without a name applies to every group. See
[Backend groups](#backend-groups).

### WebSocket

| Key | Values | Default | Meaning |
|---|---|---|---|
| `enable_websocket` | boolean | `false` | Accept WebSocket upgrades on `ws_route` prefixes. |
| `ws_route` | `<prefix> <name>` | none | WebSocket connections under the prefix go to the mod. At most 64 lines. |

### Sandbox

| Key | Values | Default | Meaning |
|---|---|---|---|
| `sandbox` | `on`, `off`, `required` | `on` | See [Sandbox](#9-sandbox). `true`, `yes` and `1` mean `on`; `false`, `no` and `0` mean `off`. Any other value is an error. |

### Mods

| Key | Values | Default | Meaning |
|---|---|---|---|
| `mod` | `<name> <file.wasm>` | none | Load a mod. The name is 1 to 32 of `a-z`, `0-9`, `_` and `-`. At most 32 mods. |
| `mod_route` | `<prefix> <name>` | none | Requests under the prefix go to the mod. At most 64 lines. |
| `mod_allow` | `<name> <capability>[,<capability>]` | none | Grant `log`, `static`, `ws` or `kv`. |

The following limit keys apply to every mod. If the value starts with a mod name, the line applies
to that mod only, for example `mod_memory_limit = hello 32M`. Sizes accept the suffixes `K`, `M`
and `G` (powers of 1024).

| Key | Values | Default | Meaning |
|---|---|---|---|
| `mod_memory_limit` | 64K to 4G | `16M` | Largest linear memory of one instance. |
| `mod_cpu_ms` | 1 to 60000 | `50` | Time one request may run, in milliseconds. |
| `mod_instances` | 0 to 1024 | `0` | Instances per mod, which is also its concurrency. 0 means one per CPU, at most 64. |
| `mod_max_requests` | 0 or more | `10000` | Requests after which an instance is replaced. 0 means never. |
| `mod_leak_action` | `warn`, `recycle` | `recycle` | What happens when a leak is suspected. |
| `mod_max_body` | up to 1G | `1M` | Largest request body handed to a mod. |
| `mod_max_response` | up to 1G | `1M` | Largest response body a mod may build. |
| `mod_buffer_limit` | 64K to 64G | `32M` | Kernel memory that may hold the bodies of one mod at a time. |
| `mod_kv_limit` | 4K to 1G | `1M` | Kernel memory that may hold the key-value data of one mod. |

### Validation

The following stop the server from starting.

- `running` is false.
- `enable_http2` is set without `use_https`.
- The configuration file cannot be read.
- A key is unknown, a key that holds one value is given twice, or a boolean, a number or a
  `log_mode` cannot be read.
- A number is not a whole number or is out of the range given above.
- `sandbox` has a value other than those listed.
- A `proxy_pass` line is malformed, or there are more than 16.
- An `upstream` line is malformed or names no backend, or there are more than 16 groups or more
  than 16 backends in a group.
- An `upstream_policy` or `upstream_check` line has an unknown value or names a group that no
  `upstream` line defines.
- A `proxy_pass` names a group and gives a port.
- A `mod` line is malformed, a name is invalid or defined twice, or there are more than 32.
- A `mod_route`, `ws_route`, `mod_allow` or per-mod limit line names a mod that no `mod` line
  defines.
- A route prefix does not start with `/`.
- A `mod_route` prefix is already used by another `mod_route` or a `proxy_pass`.
- Two `ws_route` lines have the same prefix.
- A `ws_route` names a mod without the `ws` capability.
- There are more than 64 `mod_route` or `ws_route` lines.
- A `mod_allow` line is malformed or names an unknown capability.
- A mod's `mod_buffer_limit` is smaller than its `mod_max_body` or `mod_max_response`.
- A `trusted_proxy` value is not the IP address of one machine, or there are more than 16.

Lines about mods may appear in any order. A mod without a `mod_route` or `ws_route` prints a
warning.

The start also fails if the web root is not an accessible directory, the configuration file, the
private key, the log file or the log directory is inside the web root (where the server would hand
them out), the certificate or key cannot be used, a proxy backend name has no IPv4 address, a mod cannot be loaded or started, a port cannot
be bound, or `sandbox = required` cannot be met.

The file `server.conf` in the repository root is a sample.

---

## 4. Request handling

### Routing

A request is served by one of three services: a static file, a proxy backend or a mod. A prefix
covers whole path segments: `/api` covers `/api` and `/api/x`, but not `/apiary`. Among
`proxy_pass` and `mod_route` prefixes the longest match wins. A path that no prefix covers is a
static file.

Proxy routes are matched against the path as the client sent it, because that is what the backend
gets. Mod routes and `ws_route` are matched against the path as sent and against the normalised
path (the one the static service reads), and the longest prefix over both wins. `//site/x` and
`/%73ite/x` therefore reach a mod routed over `/site`, also when another route (a mod on `/`, a
`proxy_pass` on `/`) covers the path as it was sent. A mod route wins over a proxy route that is
not longer.

A mod placed over part of a proxied prefix gets the spellings Carbon normalises: repeated slashes
and percent-encoded printable characters. A backend that reads paths more loosely than that (for
example one that treats `;` specially or decodes `%2f` into a slash) has to check them itself.

A request is a WebSocket upgrade only if `enable_websocket` is set, it asks for the upgrade and a
`ws_route` covers its path. Any other upgrade request is handled as an ordinary request.

### Order of checks

For proxy, mod and WebSocket requests:

1. **HTTPS redirect**, if `use_https` is set and the request arrived over plain HTTP.
2. **Rate limit**.
3. **Origin**, for WebSocket upgrades.
4. The service.

For static files:

1. **Method**: anything but `GET` and `HEAD` gets 405 with `Allow: GET, HEAD`, and the connection
   is closed.
2. **Body**: a `Content-Length` above 0 or any `Transfer-Encoding` gets 400, and the connection is
   closed.
3. **HTTPS redirect**.
4. **Rate limit**.
5. The file.

### HTTPS redirect

The server answers 301 to the same host, path and query string over `https`. The port is added if
`https_port` is not 443. The host comes from the `Host` header without its port; if it is missing
or not a plain host name or IP literal, `server_name` is used. A path that fails path
normalisation gets 403. A target with characters outside printable ASCII gets 400.

### Client address

The client of a request is the address its connection came from. The rate limit, the log, a
client's share of a mod's buffers and the address a mod is given all use it.

Where something is counted per client (the rate limit, the share of a mod's buffers, a mod's
failures), an IPv6 client is its network of 64 bits, not its full address: one IPv6 host is given
such a network and can send from any address in it. The log and mods see the full address.

Behind a proxy every connection comes from the proxy. `trusted_proxy` names such proxies:

```conf
trusted_proxy = 10.0.0.1 10.0.0.2
```

On a connection from a listed address, the client of each request is read from
`X-Forwarded-For`: the last address in it that is not a listed proxy itself. A listed proxy wrote
that entry. Entries before it may come from the client and are not read. If the header is missing,
or the entry is not an IP address, the request counts for the proxy.

Connections from other addresses are not affected: their `X-Forwarded-For` is not read. Whoever
can connect from a listed address can name any client, so list only proxies you run and let
nothing else on those machines reach this server. The log states the list at startup.

`X-Forwarded-Proto` is not read. A request counts as HTTPS only if its own connection is.

### Rate limit

Requests are counted per [client address](#client-address) in windows of 60 seconds, starting with the client's first
request. A request over the limit gets 429 with `Retry-After: 60`; on HTTP/1.x the connection is
closed. Each WebSocket message counts as one request; a message over the limit closes the WebSocket
connection with code 1008.

The limit is computed once at startup:

```
100 * min(1 + CPUs / 4, 4)
    * min(1 + RAM_MiB / 4096 * 2, 3)
    * min(1 + max_connections / 2048, 2)
```

The result is kept between 200 and 10000. CPUs are the online CPUs of the machine and RAM is its
total memory. The log states the value. The table of counters holds 8192 entries. When a part of
it is full of clients whose window is still running, a new client takes the place of the one that
has sent the fewest requests, so a client at its limit keeps its count while others come and go.

### Path normalisation

The query string is not part of a file name. The path is rejected with 403 if it:

- is empty or longer than 2048 bytes
- has more than 20 slashes, counting a run of slashes as one
- has a segment that starts with `..`, three consecutive dots, or a `.` segment
- contains a backslash or a byte outside printable ASCII
- contains an invalid percent escape, or an escape that decodes to `.`, `/`, `\` or a byte outside
  printable ASCII

Percent escapes are decoded once. Runs of slashes are merged.

### Static files

A path that ends in `/` serves `index.html` in that directory. A directory named without the
trailing slash gets 403. There are no directory listings. A path through a name that starts with a dot (`/.env`,
`/.git/config`) gets 404 whether the file exists or not; paths below `/.well-known/` are served.

Files are opened with `openat2` and `RESOLVE_BENEATH`, so symbolic links may not lead outside the
web root. Where `openat2` is missing (Linux before 5.6) or forbidden (the system call filter of
some container runtimes), the path is opened one name at a time and no symbolic link is followed
at all: a link inside the web root gets 403 there. Only regular files are served.

| Status | Cause |
|---|---|
| 200 | The file. |
| 304 | `If-None-Match` matches. |
| 403 | Rejected path, directory, permission denied, or a link that leaves the web root. |
| 404 | No such file, or not a regular file. |
| 414 | The file system path is too long. |
| 500 | The file cannot be read. |

A 200 response carries `Content-Type`, `Content-Length`, `ETag`, `Last-Modified` and
`Cache-Control: public, max-age=86400`. The `ETag` is built from the file size and modification
time. A file dated after the year 9999 gets no `Last-Modified`. A request whose `If-None-Match` is
`*` or contains the current `ETag` gets 304. `If-Modified-Since` and `Range` are not supported.

A file served on the route of a mod, because the mod declined the request or named the file, has
`Cache-Control: private, max-age=86400`: the mod may have let this client through and not others,
so caches shared by several clients must not keep it. A mod can set `Cache-Control` itself.

### MIME types

The type comes from the file extension:

| Extensions | Type |
|---|---|
| `html`, `htm` | `text/html; charset=utf-8` |
| `css` | `text/css; charset=utf-8` |
| `js`, `mjs` | `application/javascript; charset=utf-8` |
| `json` | `application/json; charset=utf-8` |
| `txt` | `text/plain; charset=utf-8` |
| `xml`, `svg` | `application/xml`, `image/svg+xml` |
| `png`, `jpg`, `jpeg`, `gif`, `webp`, `avif`, `ico` | `image/png`, `image/jpeg`, `image/gif`, `image/webp`, `image/avif`, `image/x-icon` |
| `woff`, `woff2`, `ttf`, `otf` | `font/woff`, `font/woff2`, `font/ttf`, `font/otf` |
| `pdf`, `wasm`, `zip`, `gz` | `application/pdf`, `application/wasm`, `application/zip`, `application/gzip` |
| `mp4`, `webm`, `mp3` | `video/mp4`, `video/webm`, `audio/mpeg` |

For other extensions the first 512 bytes are examined for common file signatures and markup. Text
without a match is `text/plain`, other data is `application/octet-stream`, and an empty file is
`application/x-empty`.

### File cache

Files of up to 10 MiB are held in memory, at most 100 of them. The least recently used entry is
removed first. An entry is used only while the size and modification time (in seconds) of the file
are unchanged: a file that is replaced within one second by another of the same size is served
from the cache with its old content. Larger files are streamed from disk in pieces of 128 KiB.

All file data in memory counts against one limit of 128 MiB: the cached files, their compressed
copies, and files that have left the cache while a response still sends them. When a file does not
fit, even after other entries were removed, it is streamed from disk like a large file, and
without compression. Slow readers of many different files therefore cannot make the server hold
more than this.

Files are read and compressed on threads of their own: four per worker thread, at least 8 and at
most 64. All of them are started at startup and none later, so the server does not depend on the
system allowing a new thread while it runs.

### Compression

A static file is sent with `Content-Encoding: gzip` if all of the following hold:

- the client's `Accept-Encoding` allows `gzip`
- the type is `text/*`, JavaScript, JSON, XML, SVG or WebAssembly
- the file is cached (10 MiB or less) and at least 1024 bytes
- the limit for file data in memory has room for the compressed copy
- compression saves more than a tenth of the size

The compressed body is made on first use and kept with the cache entry. Responses for compressible
types carry `Vary: Accept-Encoding`. Mod and proxy responses are not compressed by the kernel.

### Security headers

The kernel adds these headers to static file responses with status 200, to its own error and
redirect responses, and to mod responses:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` |
| `Content-Security-Policy` | `default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |

A 304 response and a relayed backend response do not get them.

### HTTP/1.x connections

HTTP/1.1 connections stay open unless the client sends `Connection: close`. HTTP/1.0 connections
close unless the client sends `Connection: keep-alive`, and HTTP/1.0 clients are answered in
HTTP/1.0. A connection serves at most 100 requests and is closed after 5 seconds of inactivity
between requests.

On the first request of a connection, an empty request line gets 400 and a version other than
`HTTP/1.x` gets 505.

---

## 5. TLS and HTTP/2

TLS is provided by rustls with the aws-lc-rs cryptography provider, with TLS 1.2 and
1.3. Client certificates are not requested. One
certificate chain and key are loaded at startup.

With `use_https` set, the server listens on both `port` and `https_port`. Requests on the plain
port are redirected. The listeners are IPv4 only.

The server offers `h2` through ALPN if `enable_http2` is set, and always offers `http/1.1`. HTTP/2
is available over TLS only.

HTTP/2 requests follow the same order of checks and use the same services as HTTP/1.1. A
connection allows 100 concurrent streams and a header list of 16 KiB.

An HTTP/2 connection is in use while a request is in flight. Frames that belong to no request
(`PING`, `SETTINGS`, `WINDOW_UPDATE`) do not count. A connection gets `GOAWAY` when its first
request has not arrived after 10 seconds, or when no request has been in flight for 30 seconds.
From then on it has 10 seconds without a request in flight to close, and is dropped after that
whether the client answered or not.

A response is handed to an HTTP/2 stream in pieces of 16 KiB, and at most 64 KiB of it wait in the
stream beyond what the client's window lets through. A stream whose client does not take the next
piece within 60 seconds is reset. The other streams of the connection go on.

WebSocket needs an HTTP/1.1 connection.

---

## 6. Reverse proxy

Requests below a `proxy_pass` prefix are forwarded to the backend over plain HTTP/1.x. Each
exchange uses a new backend connection. Bodies are passed through in pieces in both directions.
Backend names are resolved once, at startup, to an IPv4 address.

### Backend groups

A route can spread its requests over a group of backends:

```
upstream = app 10.0.0.11:3000 10.0.0.12:3000 10.0.0.13:3000
upstream_policy = app least_connections
upstream_check = app /health
proxy_pass = /api/ http://app/
```

| Policy | Choice |
|---|---|
| `round_robin` | Each backend in turn. |
| `least_connections` | The backend with the fewest requests in flight; among equals, in turn. |

Requests of one client are not kept on one backend.

**Failover.** If the chosen backend does not accept the connection, the request goes to the next
backend of the group, until one accepts or every backend has been tried. In a group of more than
one backend a connection attempt has 2 seconds; all attempts together have `proxy_timeout`. A
request is never sent twice: once a backend has accepted the connection, a failure is answered
with 502 or 504.

**Backends that do not connect.** A backend that refused a connection or did not accept it in
time gets no requests for 10 seconds. Then one request tries it. If it connects, it is back in the
group; if not, it is left out for another 10 seconds.

**Health checks.** With `upstream_check`, every backend of the group is asked for the path every 5
seconds: `GET <path>` with `Host: <host:port>`. A status from 200 to 399 within 2 seconds passes.
A backend that fails gets no requests until a check passes. Without `upstream_check` only
connection failures take a backend out.

If every backend of a group is out, requests are still tried on them, so that the group recovers
without waiting for a timer.

The log names each backend that goes out or comes back.

### Several machines

Carbon servers have no protocol of their own to talk to each other. Several machines serve one
site through the reverse proxy:

- **Front servers** take the clients' connections and forward routes to the machines behind them.
- **A data server** runs the mods that keep [key-value data](mods/README.md#key-value-data). Every
  front forwards the routes of those mods to it, so a client sees the same data through any front.

On each front server:

```conf
proxy_pass = /count/ http://10.0.0.20:8080/count/
```

On the data server:

```conf
port = 8080
trusted_proxy = 10.0.0.1 10.0.0.2
mod = counter mods/target/wasm32-unknown-unknown/release/counter.wasm
mod_route = /count counter
mod_allow = counter kv
```

- The data of a mod is on one machine. While that machine is down, its routes answer 502 on
  every front and the rest of the site works. The data is in memory and is empty after a restart.
- Without `trusted_proxy` the data server takes every request for one of the front: all clients
  share one rate limit and one share of a mod's buffers, and a mod is given the front's address.
- The servers talk plain HTTP and do not authenticate each other. Put them on a private network
  and let only the fronts reach the port of the data server.
- WebSocket upgrades are not forwarded. A mod with a `ws_route` runs on the server the clients
  connect to.
- Each server counts its own rate limit.
- Mods that keep no data can run on every machine, behind a [group](#backend-groups).

A front may also be another reverse proxy, if it appends the client address to `X-Forwarded-For`
or sets the header to it.

### Path rewriting

If the URL of the route has no path, the request target is forwarded unchanged. If it has a path,
the path replaces the matched prefix, and one slash joins it to the rest: with `/api/` and
`http://127.0.0.1:3000/v1`, `/api/users` becomes `/v1/users`. With
`proxy_pass = /api/ http://127.0.0.1:3000/`, the request `/api/users?id=1` reaches the backend as `/users?id=1`.

### Request headers

The kernel removes hop-by-hop headers and the headers named in `Connection`. It also removes what
a backend could take for its proxy's word about the client or the URL: every header whose name
starts with `X-Forwarded-`, and `Forwarded`, `Forwarded-For`, `X-Forwarded`, `X-Real-IP`,
`X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `X-Original-URL`, `X-Original-URI`,
`X-Original-Host`, `X-Rewrite-URL`, `X-Host` and `X-HTTP-Host-Override`. This also applies to
requests from a `trusted_proxy`. It sets:

| Header | Value |
|---|---|
| `X-Forwarded-For` | The client address. A value from the client is replaced. |
| `X-Forwarded-Proto` | `http` or `https`. |
| `X-Forwarded-Host` | The client's host. |
| `Connection` | `close` |

`Host` is passed on unchanged. For HTTP/2 it is taken from `:authority`.

### Refused requests

| Status | Cause |
|---|---|
| 400 | Method longer than 7 characters or not upper-case; absolute-form target on HTTP/1.x; target with control characters, `\` or `#`; path with an encoded slash or backslash (`%2f`, `%5c`), or with a `.` or `..` segment, also as `%2e` or with path parameters (`..;x`); invalid framing headers; missing or repeated `Host`; `Connection` values too long; trailers in the request. |
| 405 | `CONNECT` or `TRACE`. |
| 408 | The client sends no more of its body for 30 seconds. |
| 413 | Body larger than `proxy_max_body`. |
| 414 | Target longer than 2048 bytes. |
| 417 | `Expect` other than `100-continue`. |
| 502 | No backend can be reached, or the response cannot be used. |
| 504 | No backend connects in time, or the backend does not take data or answer in time. |

These responses carry the security headers and close an HTTP/1.x connection.

### Timeouts

`proxy_timeout` bounds the connection to the backend and each wait for the backend to take request
data. After the request has been sent, it is the total time for the backend's response head. While
the response body is relayed, it bounds each wait for more data; on expiry the client connection
is closed.

### Responses

The status, reason and end-to-end headers of the backend are relayed. Hop-by-hop headers and
response trailers are dropped. A response head larger than 16 KiB, an informational status, an
invalid `Content-Length`, or a chunked response to an HTTP/1.0 request gives 502. Protocol
upgrades are not forwarded.

A response that the backend ends by closing the connection reaches an HTTP/1.x client as an
HTTP/1.0 response with `Connection: close`.

---

## 7. WebSocket

The kernel provides the transport: handshake, frames, pings, closing and limits. A mod on a
`ws_route` decides what messages mean. See [WebSocket in the mod guide](mods/README.md#websocket).

```
enable_websocket = true
mod = ws_echo mods/target/wasm32-unknown-unknown/release/ws_echo.wasm
mod_allow = ws_echo ws
ws_route = / ws_echo
```

### Handshake

The request must be `GET` over HTTP/1.1 with `Upgrade: websocket`, `Connection: Upgrade`,
`Sec-WebSocket-Version: 13` and a `Sec-WebSocket-Key` of 1 to 128 bytes, and must not announce a
body. Otherwise it gets 400.

If an `Origin` header is present, the answer is 403 unless all of the following hold:

- there is one `Origin` header, and it has the form `scheme://host[:port]`
- the scheme is `http` or `https`; on a TLS connection it must be `https`
- its host and port equal the `Host` header

On a plain connection an `https` origin is accepted, because a proxy in front of the server may be
the one that speaks TLS. Clients that send no `Origin` are accepted; browsers always send it.

The mod may refuse the connection. It may confirm one subprotocol with `Sec-WebSocket-Protocol`,
which the kernel passes on only if the client offered it.

### Messages

Text and binary messages are delivered to the mod whole, including fragmented ones. A frame and a
message may each be at most 1 MiB, and no more than the mod's `mod_max_body`. Pings from the
client are answered by the kernel.

A message that is still arriving is held by the kernel. Beyond the first 16 KiB it is counted
against the mod's `mod_buffer_limit`, including the share of one client address, and the connection
is closed with 1013 when there is no room. A message must be complete 30 seconds after its first
byte; otherwise the connection is closed with 1008.

### Idle connections

A connection that receives nothing for 30 seconds is pinged. If it stays silent for two further
intervals, it is closed with code 1001. A connection counts against `max_connections` until it
ends.

A ping from the client is answered before anything more is read from the connection, so a client
that sends pings and takes no pongs is not read from and runs into the send timeout. Pings and
pongs from the client count for its rate limit, like messages.

The frame buffers of a connection grow to the largest message it received and the largest reply it
was sent, and stay that size until it ends. They are not part of `mod_buffer_limit`: the bound is
`max_connections` times (`mod_max_body`, at most 1 MiB, plus `mod_max_response`).

### Close codes sent by the server

| Code | Cause |
|---|---|
| 1001 | Server shutdown, or an unresponsive client. |
| 1002 | Protocol error. |
| 1007 | Invalid UTF-8 in a text message. |
| 1008 | A message was not complete after 30 seconds, or the client is over the rate limit with messages, pings or pongs. |
| 1009 | Message or frame too large. |
| 1011 | The mod failed. |
| 1013 | The mod is switched off or refuses this client after repeated failures, all instances are busy, or `mod_buffer_limit` is reached. |

A mod may close with its own code. When closing, the server waits up to 1 second for the peer.

The mod's close event is sent for every connection the mod accepted. If all instances are busy it
is tried three times, one second apart. It is not sent while the mod is switched off or the server
is stopping.

---

## 8. Mods

A mod is a WebAssembly module that imports functions only from `carbon_v1`. WASI is not provided.
Mods can be written with the Rust SDK (`sdk/carbon-mod`) or the C header (`sdk/c/carbon_mod.h`).
The complete guide, with the interface reference, is [mods/README.md](mods/README.md).

```
mod = headers mods/target/wasm32-unknown-unknown/release/headers.wasm
mod_route = /site headers
```

A mod can read the request, build a response, or decline so that the kernel serves the path as a
static file. With a capability granted by `mod_allow`, it can also write to the log (`log`),
answer with a file below the web root (`static`), use WebSocket (`ws`) or keep key-value data
(`kv`).

Each mod has a pool of instances. An instance serves one request at a time and keeps no state that
other instances can see. Data that all instances of a mod should see goes into its key-value
store: keys of up to 256 bytes with values of up to 64 KiB, with an optional lifetime and a
counter operation that is one step for all instances. Each mod has its own store. It is held in
memory, bounded by `mod_kv_limit`, refuses writes when full, and is empty after a restart.

The kernel:

| Guard | Behaviour |
|---|---|
| Memory | An instance cannot grow beyond `mod_memory_limit`. |
| CPU | A request that runs longer than `mod_cpu_ms` is stopped with 504. |
| Failures | A trap or a value the interface does not define gives 500 and discards the instance. |
| Breaker | A failure counts for the client whose request caused it. A client with 5 failures within 60 seconds is refused by that mod for 5 seconds (503); other clients are served. The mod is switched off for everybody when it has failed for 5 different clients within 60 seconds and has failed more often than it has answered in that time. The pause doubles on each further trip, up to 300 seconds. Details in [mods/README.md](mods/README.md#failures). |
| Leaks | Long-lived memory whose floor keeps rising is logged as `LEAK_SUSPECT`, and the instance is replaced unless `mod_leak_action = warn`. |
| Concurrency | If all instances stay busy for 500 ms, the request gets 503. |
| Buffers | Bodies held for a mod are bounded by `mod_buffer_limit`, and one client address may use at most a quarter of it (but always one body of the largest size). |

The example mods are in `mods/`: `hello`, `headers`, `ws_echo`, `counter` and the C example in
`mods/c/`.

---

## 9. Sandbox

Mods cannot reach the operating system. The sandbox is a second barrier around the server process
itself, for the case of a flaw in the server or one of its libraries.

### What is restricted

| Area | Mechanism | Allowed |
|---|---|---|
| Files | Landlock | Reading below the web root. Creating, writing, truncating and removing files in the log directory. No program execution. |
| Network | Landlock | Listening on `port` (and `https_port` with `use_https`). Connecting to the port numbers of the `proxy_pass` backends, including those of every `upstream` in use. |
| System calls | seccomp | A fixed list. Other calls fail with `EPERM`. Sockets are limited to TCP (no MPTCP, SCTP or SMC), plus local socket pairs. Data is sent on connections only, never to an address. Only the socket options `SO_REUSEADDR` and `TCP_NODELAY` can be set. `fcntl` is limited to reading and setting descriptor flags and duplicating a descriptor; `F_SETOWN`, `F_SETSIG` and `O_ASYNC` are refused. Threads can be created; processes and namespaces cannot (`clone` is allowed for threads only, `clone3` answers `ENOSYS`). No new executable memory. |
| Privileges and signals | Landlock, seccomp | No new privileges. No signals to other processes (seccomp; in addition Landlock from Linux 6.12, which also keeps abstract unix sockets inside). |

Files that are already open stay usable. The network rules restrict port numbers, not addresses.

### When it is entered

The sandbox is entered once, after the configuration and certificates are read, the mods are
compiled and the backend names are resolved, and before the first thread, listener or mod
instruction. It cannot be left.

### Settings

| Value | Behaviour | Log |
|---|---|---|
| `on` | Enforce what the system supports. | `Sandbox on: files, network and system calls are restricted` when everything is enforced. Otherwise a warning `Sandbox incomplete, this system cannot restrict: ... Restricted: ...` that names every missing part and what is in force. |
| `required` | Enforce everything, or do not start. | `sandbox = required, but this system cannot restrict: ...` |
| `off` | No restriction. | Warning `Sandbox off: the server process is not confined` |

File rules need Landlock (Linux 5.13 or newer); truncation is covered from Linux 6.2 and commands
to device files from Linux 6.10. Network rules need Linux 6.7. Keeping signals and abstract unix
sockets inside needs Linux 6.12. System call filtering needs seccomp. `sandbox = required` starts
only when all of this is enforced, so it needs Linux 6.12 or newer with Landlock enabled. It also
needs a readable `/proc`: the server counts its threads in `/proc/self/task` before it enters the
sandbox, and treats "cannot tell" as not verified.

Landlock does not restrict reading the attributes of a file (size, dates, owner) by name, so the
process can still ask whether a path outside the web root exists and what it is. It cannot open
or list it.

The server logs a warning when it is started as root. It does not give up root rights itself:
start it as a user of its own. A port below 1024 needs only `CAP_NET_BIND_SERVICE`.

### Log directory

The server may write in the directory of `log_file`. With an empty `log_file` or `log_mode = off`
it may write nowhere. The log directory should not contain the web root; otherwise the sandbox cannot keep the server from writing there, and a warning is logged.
This happens, for example, with `log_file = server.log` and a web root below the working
directory.

---

## 10. Logging

Each line has the form:

```
[YYYY-MM-DD HH:MM:SS.mmm] [LEVEL] [PID:n] [TID:n] [CATEGORY] message
```

Timestamps are UTC. Lines go to standard output, coloured if it is a terminal, and to `log_file`.

| `log_mode` | Levels written |
|---|---|
| `off` | none |
| `classic` | ERROR, WARN, INFO |
| `debug` | the above and DEBUG |
| `advanced` | the above and TRACE |

With `off`, an error that stops the server from starting is still written to standard error.

Categories: `GENERAL`, `SECURITY`, `NETWORK`, `HTTP`, `SSL`, `WEBSOCKET`, `CACHE`, `PERF`, `MOD`.

Each request that reaches the request handler is logged at INFO as
`<client> "<method> <target>" <status>`. The exception is a client over the rate limit: its first
refused request is logged, with a warning that names the client, and its further refused requests
in that window are not.

Control characters in messages are escaped, and so are characters that change the direction of
text or are not shown (direction marks and overrides, zero-width characters). A message is cut at
4095 bytes. A line that a mod
writes starts with `[<name>] says:`.

The log file is created readable by its owner and group only (mode 640, its directory 750). A
file or directory that exists keeps its mode.

A line is written to the console and the file before the request goes on, one line at a time for
the whole server. Output that is not taken (a console that is paused, a pipe nobody reads) makes
the server wait.

The file is rotated when it reaches 100 MiB (`MAX_FILE_SIZE`). Five backups are kept
(`MAX_BACKUPS`), `server.log.1` being the newest. If the file cannot be opened, the server logs to
the console and tries again on later lines.

---

## 11. Limits and timeouts

| Limit | Value | Constant |
|---|---|---|
| Time to send a request header block | 10 s | `REQUEST_HEADER_TIMEOUT` |
| Idle time between HTTP/1.x requests | 5 s | `KEEP_ALIVE_TIMEOUT` |
| Requests per HTTP/1.x connection | 100 | `MAX_KEEP_ALIVE_REQUESTS` |
| TLS handshake | 10 s | `TLS_HANDSHAKE_TIMEOUT` |
| Client not taking data | 30 s | `SEND_TIMEOUT` |
| Least a client must take while data waits for it | 16 KiB in 30 s | `MIN_SEND_BYTES` |
| First request on an HTTP/2 connection | 10 s | `REQUEST_HEADER_TIMEOUT` |
| HTTP/2 connection without a request in flight | 30 s | `HTTP2_IDLE_TIMEOUT` |
| HTTP/2 stream whose client takes no data | 60 s | `HTTP2_STREAM_TIMEOUT` |
| Response data waiting in an HTTP/2 stream | 64 KiB | `HTTP2_SEND_BUFFER` |
| Connection told to close, no request in flight | 10 s | `CLOSE_TIMEOUT` |
| Concurrent HTTP/2 streams | 100 | `HTTP2_MAX_STREAMS` |
| Header buffer (HTTP/1.x), header list (HTTP/2) | 16 KiB | `MAX_HEADER_BYTES` |
| First request line examined | 8 KiB | `MAX_FIRST_LINE` |
| Listen backlog | 1024 | `LISTEN_BACKLOG` |
| Wait for connections at shutdown | 5 s | `SHUTDOWN_GRACE` |
| Static path length | 2048 bytes | `MAX_URL_LENGTH` |
| Largest cached file | 10 MiB | `MAX_CACHED_FILE` |
| Cached files | 100 | `MAX_CACHED_ENTRIES` |
| File data in memory | 128 MiB | `MAX_LOADED_BYTES` |
| Threads for reading files | 4 per worker, 8 to 64 | `MIN_FILE_THREADS`, `MAX_FILE_THREADS` |
| Smallest compressed file | 1024 bytes | `MIN_COMPRESS_SIZE` |
| Rate limit window | 60 s | `WINDOW` |
| Client body stall (proxy) | 30 s | `CLIENT_TIMEOUT` |
| Backend response head | 16 KiB | `HEAD_MAX` |
| Unread body discarded after a proxy error | 1 MiB | `DRAIN_MAX` |
| Forwarded target | 2048 bytes | `TARGET_MAX` |
| Proxy routes | 16 | `PROXY_MAX_ROUTES` |
| Backend groups, backends in a group | 16 each | `MAX_UPSTREAMS`, `MAX_UPSTREAM_SERVERS` |
| Trusted proxies | 16 | `MAX_TRUSTED_PROXIES` |
| Connection attempt in a group of several backends | 2 s | `CONNECT_TRY` |
| Backend left out after a failed connection | 10 s | `DOWN_TIME` |
| Health check interval, time for an answer | 5 s, 2 s | `CHECK_INTERVAL`, `CHECK_TIMEOUT` |
| WebSocket frame and message | 1 MiB | `MAX_FRAME_PAYLOAD`, `MAX_MESSAGE_SIZE` |
| WebSocket message, first byte to last | 30 s | `MESSAGE_TIMEOUT` |
| Unfinished WebSocket message held for free | 16 KiB | `UNFINISHED_FREE` |
| WebSocket ping interval | 30 s | `PING_INTERVAL` |
| Unanswered pings | 2 | `MAX_MISSED_PINGS` |
| WebSocket close | 1 s | `CLOSE_TIMEOUT` |
| Mods | 32 | `MAX_MODS` |
| Mod routes, WebSocket routes | 64 each | `MAX_MOD_ROUTES` |
| Wait for a free mod instance | 500 ms | `QUEUE_WAIT` |
| Request body for a mod | 30 s | `BODY_TIMEOUT` |
| `.wasm` file | 64 MiB | `MAX_MODULE_BYTES` |

Further limits on mods are listed in [mods/README.md](mods/README.md#fixed-limits).

When `max_connections` is reached, a new plain HTTP connection gets 503 and is closed, and a new
HTTPS connection is closed without a response.

---

## 12. Docker

The `Dockerfile` builds an image with a static musl binary at `/app/carbon`. `entrypoint.sh` writes
the configuration from environment variables.

| Variable | Configuration |
|---|---|
| `SERVER_NAME` | `server_name` |
| `PORT` | `port`; default 8080 |
| `HTTPS_PORT` | `https_port`; default 8443 |
| `USE_HTTPS` | `use_https` |
| `ENABLE_HTTP2` | `enable_http2` |
| `ENABLE_WEBSOCKET` | `enable_websocket` |
| `WS_ECHO` | Default false. With `ENABLE_WEBSOCKET=true`, puts the bundled `ws_echo` mod on `/`. |
| `MAX_THREADS` | `max_threads` |
| `MAX_CONNECTIONS` | `max_connections` |
| `LOG_MODE` | `log_mode` |
| `PROXY_PASS` | `proxy_pass` lines; routes are separated by `;` |
| `PROXY_TIMEOUT` | `proxy_timeout` |
| `PROXY_MAX_BODY` | `proxy_max_body` |
| `SSL_CERT_PATH` | `ssl_cert_path` |
| `SSL_KEY_PATH` | `ssl_key_path` |
| `SANDBOX` | `sandbox`: `on`, `off` or `required`; default `on` |
| `KEEP_CONFIG` | `true` keeps an existing configuration file instead of generating one |

Every `*.conf` file in `/app/conf.d/` is appended to the generated configuration. This is how mods
are configured in a container. A fragment cannot set a key again that the generated configuration
already has; use the variable for it. The entrypoint refuses a boolean variable that is neither
true nor false, a numeric variable that is not a number, and any value with a line break. The image
includes `/app/mods/hello.wasm`, `/app/mods/headers.wasm` and `/app/mods/ws_echo.wasm`.

The server runs as user `carbon` (uid 1000), which can write in `/app/log` only. The generated
configuration is `/tmp/server.conf`. A mounted key must be readable by that user.

```sh
docker build -t carbon .
docker run -p 8080:8080 -v "$PWD/conf.d:/app/conf.d:ro" carbon
```

---

## 13. Testing

```sh
cargo test                      # unit and integration tests of the kernel
tests/rust_tests.sh             # build, then the black-box suites
tests/rust_tests.sh stress      # the same, plus the load test
tests/mod_test.sh               # mod suite only
```

`cargo test` includes `kernel/tests/heap_fuzz.rs`, which runs random operations against the
allocator for mod memory, and `kernel/tests/sandbox.rs`, which enters the sandbox in a child
process and checks what it can still do.

`tests/rust_tests.sh` runs:

| Script | Checks |
|---|---|
| `tests/run_tests.sh` | `smoke_test.py` and `slow_client_test.py` against a server on a scratch port |
| `tests/tls_test.sh` | HTTPS, HTTP/2 and WebSocket over TLS with a self-signed certificate |
| `tests/mod_test.sh` | `mod_test.py`, rejection of bad mods, and mods over HTTPS and HTTP/2 |
| `tests/lb_test.py` | Backend groups: round robin, failover, least connections, health checks |
| `tests/cluster_test.py` | Two front servers and a data server: the same key-value data through both, `trusted_proxy`, the rate limit per client |
| `tests/timeout_test.py` | HTTP/2 connections that send nothing or only `PING`, streams whose window stays shut, slow readers that must not be cut. Takes about 90 seconds |
| `tests/run_tests.sh stress` | `stress_test.py`, only with the `stress` argument |

`run_tests.sh` and `tls_test.sh` test `target/release/carbon` unless `CARBON_SERVER` names another
binary, and put the `ws_echo` mod on `/` unless `CARBON_EXTRA_CONF` names a file with other
configuration to append. `rust_tests.sh` builds the server and the mods first;
`CARBON_PROFILE=debug` makes it test the debug build. The `Makefile` holds shortcuts: `make`,
`make test`, `make stress`, `make lint`. The ports are 18080
(HTTP), 18443 (HTTPS) and 18081 (proxy test backend) and can be changed with `CARBON_TEST_PORT`,
`CARBON_TEST_HTTPS_PORT` and `CARBON_TEST_BACKEND_PORT`.

---

## 14. Differences from the C server

The C server is the previous implementation, on the `c-archive` branch. The Rust server reads the
same configuration keys, plus `sandbox` and the mod keys. Behaviour differs as follows.

| Area | Rust server |
|---|---|
| Logging | Timestamps are UTC. |
| MIME types | No libmagic. The extension table and a small content check are used. |
| File cache | An entry may be removed while in use; the reader keeps its copy. |
| HTTP/2 | Responses are gzip-compressed and carry the full security headers. |
| HTTP/2 and proxy | Requests on `proxy_pass` prefixes are proxied. The C server refused them with `HTTP_1_1_REQUIRED`. |
| HTTP/1.0 | Clients are answered in HTTP/1.0. |
| Malformed request line | 400 or 505 only on a connection's first request. |
| `Content-Length` with `Transfer-Encoding` | Read as chunked, and the connection is closed afterwards. The C server answered 400. Static files still answer 400, because they accept no body. |
| Backend response ended by close | Reaches HTTP/1.x clients as HTTP/1.0 with `Connection: close`. |
| Proxy errors | Carry the security headers. The 413 text is "Payload Too Large". |
| Proxy client stall | A client that stalls while sending a proxied body gets 408. |
| `proxy_timeout` | The total time for the backend's response head. |
| Backend responses | Parsed more strictly; invalid ones give 502. Chunk extensions are accepted. |
| Backend requests | Header names are sent in Title-Case. |
| WebSocket echo | Not built in. It is the `ws_echo` mod on a `ws_route`. |
| WebSocket limits | An oversized frame closes with 1009 (C: 1002). A message may total 1 MiB. |
| WebSocket messages | A fragmented message is delivered as one. Fragment and UTF-8 rules are enforced. |
| WebSocket handshake and close | The handshake requires HTTP/1.1 and no body. On TLS the `Origin` must be `https`. Closing waits up to 1 second for the peer. |
| WebSocket and the rate limit | Messages, pings and pongs count as requests. An unfinished message has 30 seconds. |
| Worker threads | `max_threads = 0` means one per CPU. |
| Sandbox | The process confines itself (`sandbox`). |
| Backend groups | `upstream` groups with failover and health checks. |
| Client address behind a proxy | `trusted_proxy`: read from `X-Forwarded-For` on connections from the listed proxies. |
| Extensions | Mods. |

---

## 15. Source layout

| File | Contents |
|---|---|
| `kernel/src/main.rs` | Startup order, runtime, sandbox entry |
| `kernel/src/config.rs` | Configuration keys, defaults and validation |
| `kernel/src/net.rs` | Listeners, TLS, connection limit, timeouts, shutdown |
| `kernel/src/http.rs` | Order of checks, redirect, security headers, access log |
| `kernel/src/route.rs` | Route table |
| `kernel/src/rate_limit.rs` | Per-client rate limit |
| `kernel/src/logging.rs` | Levels, categories, format, rotation |
| `kernel/src/sandbox.rs` | Landlock and seccomp rules |
| `kernel/src/services/static_files.rs` | Path normalisation and file responses |
| `kernel/src/services/cache.rs` | File cache |
| `kernel/src/services/compress.rs` | `Accept-Encoding` and gzip |
| `kernel/src/services/mime.rs` | MIME types |
| `kernel/src/services/proxy.rs` | Reverse proxy |
| `kernel/src/services/websocket.rs` | WebSocket transport |
| `kernel/src/mods/host.rs` | Loading mods, instance pools, running requests and events |
| `kernel/src/mods/api.rs` | The `carbon_v1` functions |
| `kernel/src/mods/mem.rs` | Allocator for mod memory |
| `kernel/src/mods/watch.rs` | Leak watcher |
| `kernel/src/mods/supervisor.rs` | Breaker for failing mods |
| `kernel/src/mods/buffers.rs` | Buffer budget |
| `kernel/src/mods/kv.rs` | Key-value data of mods |
| `kernel/tests/` | Allocator fuzz test and sandbox test |
| `sdk/carbon-mod/` | Rust SDK for mods |
| `sdk/c/carbon_mod.h` | C header for mods |
| `mods/` | Example and test mods |
| `tests/` | Black-box test scripts |
