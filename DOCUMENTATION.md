# Carbon Reference

This document describes how Carbon behaves, how it is configured and how the code is organised.
For installation and a quick start, see [README.md](README.md).

Everything here describes the code in this repository. Limits and timeouts listed as constants are
compile-time values in the source, not configuration options.

## Contents

1. [Overview](#1-overview)
2. [Architecture](#2-architecture)
3. [Configuration](#3-configuration)
4. [HTTP/1.1 request handling](#4-http11-request-handling)
5. [TLS](#5-tls)
6. [HTTP/2](#6-http2)
7. [WebSocket](#7-websocket)
8. [Logging](#8-logging)
9. [Docker](#9-docker)
10. [Internal API](#10-internal-api)
11. [Development](#11-development)
12. [Troubleshooting](#12-troubleshooting)
13. [References](#13-references)

---

## 1. Overview

Carbon is a static file server. It serves files from one directory (the web root) over:

- HTTP/1.0 and HTTP/1.1, with keep-alive and pipelining
- HTTPS (TLS 1.2 and 1.3, via OpenSSL)
- HTTP/2 over TLS, negotiated with ALPN (via nghttp2)
- WebSocket (RFC 6455) over plain HTTP and over HTTPS, as an echo endpoint

Static paths serve only `GET` and `HEAD`. Paths under a configured `proxy_pass` prefix are forwarded
to a backend (see [Reverse proxy](#reverse-proxy)). Carbon does not run scripts, list directories or
host more than one site.

### Requirements

| Component | Notes                                                                              |
| --------- | ---------------------------------------------------------------------------------- |
| Linux     | `openat2(2)` (Linux 5.6+) is used when available; older kernels use a fallback    |
| GCC, Make | The Makefile calls `gcc` and uses GCC-specific flags                               |
| OpenSSL   | 1.1.1 or newer (TLS 1.3, `SSL_OP_NO_RENEGOTIATION`)                                |
| nghttp2   | `libnghttp2`                                                                       |
| libmagic  | MIME detection for files with unknown extensions                                  |
| zlib      | gzip compression                                                                   |

Listeners are IPv4 only.

---

## 2. Architecture

### Threads

```
  listener thread (HTTP port)  ──┐
                                 ├──>  worker_queue  ──>  worker threads (max_threads)
  listener thread (HTTPS port) ──┘     (task_queue_t,       each runs handle_connection()
                                        up to 2048)         until the connection closes
```

- One **listener thread** per port polls its socket every 250 ms, accepts connections with
  `accept4()` and pushes the socket onto a shared queue.
- **Worker threads** take connections off the queue and do whatever work is ready on them: the
  TLS handshake, HTTP/1.1 requests, WebSocket frames, HTTP/2 frames.
- The **idle poller thread** (`src/idle.c`) holds connections that have nothing to do in an
  `epoll` set: TLS handshakes waiting for the client's next message, HTTP/1.1 connections between
  requests, in the middle of a request that has not fully arrived, or with a response the client
  has not read yet, WebSocket connections between frames, and HTTP/2 connections that are waiting
  for the client to send something or to read what it was sent. When the socket is ready the
  connection goes back onto the queue.
- The **main thread** sleeps until `SIGINT` or `SIGTERM`, then shuts the server down.

A connection holds a worker only while there is work to do on it. When there is none, the worker
waits 1 ms if no other connection is queued, then hands the connection to the idle poller and
takes the next one. The number of workers therefore limits how many requests are processed at the
same moment, not how many connections are open. What the poller does when a parked connection
stays idle depends on the protocol:

| Waiting for                          | Time  | Action                                               |
| ------------------------------------ | ----- | ---------------------------------------------------- |
| TLS handshake message                | 10 s  | The poller closes the connection                     |
| HTTP/1.1 request, or the rest of one | 5 s   | The poller closes the connection                     |
| HTTP/1.1 client to read a response   | 30 s  | The poller closes the connection                     |
| WebSocket frame                      | 30 s  | A worker sends a ping, or closes after two unanswered pings |
| HTTP/2 activity                      | 30 s  | A worker sends `GOAWAY` and closes the connection    |

Client sockets are non-blocking, so a client that is slow to finish the TLS handshake, to send a
request or to read a response does not keep a worker. The exception is a WebSocket connection
while a frame is being read or written: its socket is blocking, with the timeouts below.

At most `max_connections` connections are parked at a time (fewer if the file descriptor limit is
lower); beyond that a worker keeps the connection and waits on it.

Connections that find no free worker wait in the queue. When the queue is full, plain HTTP
connections receive `503 Service Unavailable` and are closed; HTTPS connections are closed without
a response.

### Startup sequence

`main()` in `src/server.c` runs these steps in order. A failure in any step marked *fatal* ends the
process with a non-zero exit status.

1. `init_config()` sets the built-in defaults.
2. `load_config()` reads the configuration file. If the file cannot be opened, the defaults are kept
   and `Using default configuration.` is printed.
3. Port numbers are checked (1–65535). *Fatal.*
4. `log_init()` opens the log file, creating its directory if needed.
5. `SIGPIPE` is ignored; `SIGINT` and `SIGTERM` handlers are installed.
6. `resolve_web_root()` resolves `www_path` with `realpath()` and opens it as a directory file
   descriptor. *Fatal* if the path does not exist or is not a directory.
7. The per-IP rate limit is computed (see [Rate limiting](#rate-limiting)).
8. The file cache is initialised.
9. If `use_https` is set, the TLS context is created and the certificate and key are loaded.
   *Fatal* on any error.
10. The HTTP listener, and the HTTPS listener if enabled, are bound. Binding happens before workers
    start, so a port conflict fails immediately. *Fatal.*
11. The worker pool and listener threads start.

### Shutdown

On `SIGINT` or `SIGTERM`, the signal handler clears a flag. The listeners stop within one poll
interval, and `shutdown_server()` then:

1. marks the queue as shutting down, which wakes idle workers;
2. calls `shutdown(2)` on the socket each busy worker is serving, so workers blocked in a read
   return at once instead of waiting for a timeout;
3. joins all workers, stops the idle poller and closes every connection parked in it, then closes
   the listening sockets, unmaps the cache and frees the TLS context.

Connections parked in the idle poller are told before they are closed: WebSocket clients get a
close frame with code 1001, HTTP/2 clients get `GOAWAY`, and TLS connections get a `close_notify`.
Each is a single non-blocking write, so a client that is not reading misses it. A connection that
a worker is serving at that moment is cut off without notice.

### Timeouts

| Constant                     | Value | Applies to                                                  |
| ---------------------------- | ----- | ----------------------------------------------------------- |
| `TLS_HANDSHAKE_TIMEOUT_SEC`  | 10 s  | Completing the TLS handshake                                |
| `KEEP_ALIVE_TIMEOUT_SEC`     | 5 s   | Waiting for the next request on a keep-alive connection     |
| `REQUEST_HEADER_TIMEOUT_SEC` | 10 s  | Delivering a complete header block once it has started      |
| `SEND_TIMEOUT_SEC`           | 30 s  | A client that does not read any of a response               |
| `HTTP2_IDLE_TIMEOUT_SEC`     | 30 s  | An HTTP/2 connection with no activity (then `GOAWAY`)       |
| `WS_PING_INTERVAL_SEC`       | 30 s  | Silence on a WebSocket before the server sends a ping       |
| `WS_MAX_MISSED_PINGS`        | 2     | Unanswered pings before a WebSocket is closed               |

### Limits

| Constant                | Value      | Meaning                                                   |
| ----------------------- | ---------- | --------------------------------------------------------- |
| `MAX_REQUEST_SIZE`      | 16 KiB     | Request line plus headers (larger: `431`)                 |
| `MAX_URL_LENGTH`        | 2048       | Request target length (longer: `414`)                     |
| `MAX_KEEP_ALIVE_REQUESTS` | 100      | Requests per HTTP/1.1 connection                          |
| `WORKER_QUEUE_SIZE`     | 2048       | Accepted connections waiting for a worker                 |
| `MAX_THREAD_POOL_SIZE`  | 64         | Upper bound for `max_threads`                             |
| `SOCKET_BACKLOG`        | 256        | `listen(2)` backlog                                       |
| `MAX_MMAP_FILE_SIZE`    | 10 MiB     | Largest file kept in the file cache                       |
| `MAX_MMAP_CACHE_SIZE`   | 100        | Number of files in the file cache                         |
| `MIN_COMPRESS_SIZE`     | 1024 bytes | Smallest file that is gzip-compressed                     |
| `WS_MAX_FRAME_PAYLOAD`  | 1 MiB      | Largest WebSocket frame payload accepted from a client    |

### Socket options

Listening sockets use `SO_REUSEADDR`, `TCP_DEFER_ACCEPT` and `TCP_FASTOPEN` (queue length 128)
where the platform supports them, and bind to all IPv4 addresses (`INADDR_ANY`). `server_name` does
not restrict which address is bound. Client sockets use `TCP_NODELAY` and `SO_KEEPALIVE`.

---

## 3. Configuration

### Loading

Carbon reads the file named by its first argument, or `server.conf` in the current working
directory:

```sh
./server                      # ./server.conf
./server /etc/carbon/server.conf
```

Relative paths inside the file (`www_path`, `log_file`, `ssl_cert_path`, `ssl_key_path`) are
resolved against the working directory, not the directory containing the configuration file.

Each recognised key is echoed to standard output as it is read, for example
`load_config: port = 8080`.

### Syntax

- One `key = value` pair per line. If a line has no `=`, the first space separates key and value.
- Lines are limited to 511 characters.
- Lines whose first non-blank character is `#` or `;` are comments. Comments cannot follow a value
  on the same line.
- Keys are case-insensitive. Leading and trailing whitespace is ignored.
- A value wrapped in matching single or double quotes has the quotes removed.
- Unknown keys produce a warning and are ignored. If a key appears twice, the later value wins.
- String values are limited to 255 characters and are truncated beyond that.
- Integers are parsed with `strtol`; a non-numeric value becomes `0`.
- Booleans are true for `true`, `yes`, `on` or `1` (case-insensitive). **Any other value is false.**

### Keys

| Key                | Type    | Default             | Description                                    |
| ------------------ | ------- | ------------------- | ---------------------------------------------- |
| `port`             | integer | `8080`              | Plain HTTP port                                |
| `https_port`       | integer | `443`               | HTTPS port (only bound when `use_https` is set) |
| `use_https`        | boolean | `false`             | Start the HTTPS listener and redirect HTTP to it |
| `enable_http2`     | boolean | `false`             | Offer `h2` via ALPN. Requires `use_https`      |
| `enable_websocket` | boolean | `false`             | Accept WebSocket upgrades                      |
| `server_name`      | string  | `127.0.0.1`         | Host used in the HTTPS redirect `Location`     |
| `max_threads`      | integer | `0`                 | Worker threads; `0` or negative means automatic |
| `max_connections`  | integer | `1024`              | Idle connections kept open; input to the rate limit |
| `www_path`         | string  | `www`               | Web root directory                             |
| `log_file`         | string  | `log/server.log`    | Log file                                       |
| `log_mode`         | string  | `classic`           | `off`, `classic`, `debug` or `advanced`        |
| `verbose`          | boolean | –                   | Legacy: `true` sets `log_mode = classic`, `false` sets `off` |
| `ssl_cert_path`    | string  | `ssl/cert/cert.pem` | PEM certificate, optionally followed by the chain |
| `ssl_key_path`     | string  | `ssl/key/key.key`   | PEM private key                                |
| `proxy_pass`       | string  | –                   | `<prefix> <url>`; may be repeated up to 16 times. See [Reverse proxy](#reverse-proxy) |
| `proxy_timeout`    | integer | `60`                | Seconds (1–3600) a backend may take to accept the connection or send more data |
| `proxy_max_body`   | integer | `10485760`          | Largest request body in bytes forwarded to a backend |
| `running`          | boolean | `true`              | If `false`, the server exits immediately with a failure status |

Notes:

- **`max_threads`**: automatic sizing uses two threads per online CPU (eight if the CPU count is
  unavailable). Any value is capped at 64.
- **`max_connections`** is the number of idle HTTP/1.1 keep-alive connections that may wait in the
  idle poller (HTTP/1.1, WebSocket and HTTP/2 together), and an input to the per-IP rate limit. It does not cap the total number of open
  connections. The number of requests handled at once is bounded by `max_threads`.
- **`server_name`**: the shipped `server.conf` sets the placeholder `Your_domain/IP`, which produces
  a warning at startup. Set it to the host name clients use if `use_https` is enabled.
- **`log_mode`** also accepts `0` (off) and `1`, `true` or `yes` (classic). Unrecognised values fall
  back to `classic`.

### Validation

These checks run after the whole file has been read, so keys may appear in any order:

| Condition                                             | Result                            |
| ----------------------------------------------------- | --------------------------------- |
| `enable_http2 = true` without `use_https = true`      | Error, exit                       |
| `port` or `https_port` outside 1–65535                | `Invalid port configuration`, exit |
| `www_path` missing or not a directory                 | Error, exit                       |
| `use_https = true` and the certificate or key cannot be loaded, or they do not match | Error, exit |
| `running = false`                                     | Exit (checked while parsing)      |
| Invalid `proxy_pass` line, more than 16 of them, or `proxy_timeout` outside 1–3600 or negative `proxy_max_body` | Error, exit |
| A `proxy_pass` host name that cannot be resolved      | Error, exit                       |

### Example

```conf
# Network
port = 8080
use_https = true
https_port = 8443
enable_http2 = true
enable_websocket = true
server_name = example.com

# Performance
max_threads = 0
max_connections = 1024

# Paths
www_path = www
log_file = log/server.log
log_mode = classic
ssl_cert_path = ssl/cert/cert.pem
ssl_key_path = ssl/key/key.key

# Reverse proxy
proxy_pass = /api/ http://127.0.0.1:3000/
proxy_timeout = 60
proxy_max_body = 10485760
```

---

## 4. HTTP/1.1 request handling

### Parsing

- The request line must be `METHOD SP target SP HTTP/1.x`. The method must be 1–7 letters.
  Anything else is answered with `400` and the connection is closed.
- Versions other than `HTTP/1.0` to `HTTP/1.9` receive `505`.
- Empty lines before the request line are skipped.
- HTTP/1.1 connections are persistent unless the client sends `Connection: close`. HTTP/1.0
  connections are closed after one response unless the client sends `Connection: keep-alive`.
- Pipelined requests are kept in a per-connection buffer and served in order.
- Responses always use `HTTP/1.1` in the status line.

### Order of checks

For each request, the first matching rule decides the response:

0. **Reverse proxy**, if the target matches a `proxy_pass` prefix: the HTTPS redirect and the rate
   limit below apply, then the request is forwarded and none of the other rules are used. See
   [Reverse proxy](#reverse-proxy).
1. **WebSocket upgrade**, if `enable_websocket` is set and the request has `Connection: upgrade` and
   `Upgrade: websocket`. See [WebSocket](#7-websocket).
2. **Method** other than `GET` or `HEAD`: `405` with `Allow: GET, HEAD`; the connection is closed.
3. **Request body** (`Content-Length` greater than zero, or any `Transfer-Encoding`): `400`; the
   connection is closed. Bodies are never read.
4. **HTTPS redirect**, if `use_https` is set and the request arrived on the plain HTTP port.
5. **Rate limit** exceeded: `429` with `Retry-After: 60`; the connection is closed.
6. **Static file**.

A header block must arrive within 10 seconds of its first byte; otherwise the request is answered
with `408` and the connection is closed.

### Path mapping

The request target is normalised by `sanitize_url()` before it is used:

- An absolute-form target (`http://host/path`) is reduced to its path.
- The query string and fragment are removed.
- Repeated slashes are collapsed.
- `%XX` escapes are decoded. A target is rejected if an escape decodes to `.`, `/`, `\`, a control
  character or a non-ASCII byte, or if the escape is malformed.
- A target is rejected if it contains a `.` or `..` path segment, three or more consecutive dots,
  a raw backslash, a control character, a non-ASCII byte, or more than 20 slashes.
- Other printable ASCII characters, such as `+`, `@` and `,`, are kept as they are. `/a+b.html`
  and `/a%2Bb.html` both look up the file `a+b.html`.

A rejected target is answered with `403` and logged under the `SECURITY` category.

The normalised path is then opened relative to the web root:

- A path that ends in `/` maps to the `index.html` in that directory: `/` to `/index.html`,
  `/docs/` to `/docs/index.html`. A directory requested without the trailing slash (`/docs`)
  returns `403`. There are no directory listings.
- The file is opened with `openat2()` and `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, relative to a
  file descriptor for the web root. Symbolic links inside the web root are followed. A link that
  resolves outside the web root is refused by the kernel.
- If `openat2()` is unavailable (built without `<linux/openat2.h>`, or the kernel returns
  `ENOSYS`), Carbon uses `openat()` and checks the `realpath()` of the file against the web root
  instead.
- Only regular files are served.

| Condition                                  | Status |
| ------------------------------------------ | ------ |
| `EACCES`, `EPERM`, `ELOOP`, `EXDEV`        | `403`  |
| Path is a directory                        | `403`  |
| `ENOENT`, `ENOTDIR`, or not a regular file | `404`  |
| `ENAMETOOLONG`, or path too long           | `414`  |
| Any other error                            | `500`  |

### MIME types

The extension is matched case-insensitively against a built-in table:

| Extensions                  | Content-Type                              |
| --------------------------- | ----------------------------------------- |
| `html`, `htm`               | `text/html; charset=utf-8`                |
| `css`                       | `text/css; charset=utf-8`                 |
| `js`, `mjs`                 | `application/javascript; charset=utf-8`   |
| `json`                      | `application/json; charset=utf-8`         |
| `txt`                       | `text/plain; charset=utf-8`               |
| `xml`                       | `application/xml`                         |
| `svg`                       | `image/svg+xml`                           |
| `png`, `jpg`, `jpeg`, `gif`, `webp`, `avif`, `ico` | `image/*` (`ico` is `image/x-icon`) |
| `woff`, `woff2`, `ttf`, `otf` | `font/*`                                |
| `pdf`, `wasm`, `zip`, `gz`  | `application/pdf`, `application/wasm`, `application/zip`, `application/gzip` |
| `mp4`, `webm`, `mp3`        | `video/mp4`, `video/webm`, `audio/mpeg`   |

Other files are identified by libmagic. Because libmagic is not thread-safe, these lookups are
serialised. If libmagic cannot be loaded, the type is `application/octet-stream`.

### Response headers

A successful response carries:

```
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 1234
ETag: "4d2-6745c0a1"
Last-Modified: Wed, 27 Nov 2026 10:15:02 GMT
Cache-Control: public, max-age=86400
Content-Encoding: gzip                      (only when compressed)
Vary: Accept-Encoding                       (only for compressible types)
Connection: keep-alive
Keep-Alive: timeout=5, max=100
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), microphone=(), camera=()
Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'
  https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self';
  img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self';
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

(The `Content-Security-Policy` value is sent on a single line.)

- The `ETag` is the file size and modification time in hexadecimal, so it changes whenever either
  changes.
- The security headers are fixed in the `SECURITY_HEADERS` macro in `src/http1.c`. They are sent
  on `200` responses and on error and redirect responses, but not on `304` or on the `101`
  WebSocket handshake. `Strict-Transport-Security` is sent on plain HTTP responses too; browsers
  ignore it there.
- Every HTTP/1.1 response except the `101` WebSocket handshake carries a `Date` header. No
  `Server` header is sent.

Error, redirect and rate-limit responses have a short `text/plain` body such as `404 Not Found`.

### Conditional requests

If the request carries `If-None-Match` and its value contains the file's current `ETag` (or is
`*`), Carbon answers `304 Not Modified` with `ETag`, `Last-Modified`, `Cache-Control` and the
connection headers, and no body. `If-Modified-Since` is ignored. Range requests are not supported;
`Range` headers are ignored and the full file is sent.

### File cache

Files from 1 byte to 10 MiB are copied into memory and kept in a cache of up to 100 entries
(`cache_acquire()` in `src/performance.c`). The cache holds a copy, not a mapping of the file, so
a file that is truncated or replaced on disk while it is being sent cannot crash the server.

- Every lookup compares the cached size and modification time with a fresh `fstat()` of the open
  file. If either differs, the entry is replaced, so a changed file is never served from a stale
  mapping.
- Entries are reference-counted. When the cache is full, the least recently used entry with no
  references is evicted. If every entry is in use, the file is served without caching.
- Files over 10 MiB are never cached.

### Compression

The body is gzip-compressed when all of these hold:

- the client's `Accept-Encoding` contains `gzip`;
- the MIME type starts with `text/` or contains `application/javascript`, `application/json`,
  `application/xml`, `image/svg+xml` or `application/wasm`;
- the file is in the file cache (so at most 10 MiB) and at least 1024 bytes;
- the compressed body is at least 10% smaller than the original.

The compressed body is stored with the cache entry, so each version of a file is compressed once.
HTTP/2 responses are never compressed.

### Sending

- Cached files are sent from memory when the connection uses TLS, the body is compressed, or the
  file is at most 64 KiB. On plain sockets the header and body go out in one `writev()`.
- Other files on plain HTTP are sent with `sendfile()`.
- Uncached files over TLS are read and written in 64 KiB chunks.

### Status codes

| Status | Sent when                                                       |
| ------ | --------------------------------------------------------------- |
| `200`  | File served                                                     |
| `301`  | Plain HTTP request while `use_https` is enabled                 |
| `304`  | `If-None-Match` matches the current `ETag`                      |
| `400`  | Malformed request, request with a body, failed WebSocket handshake |
| `403`  | Rejected path, directory, permission denied, symlink escape     |
| `404`  | File not found                                                  |
| `405`  | Method other than `GET` or `HEAD`                               |
| `408`  | Header block not completed in time                              |
| `414`  | Request target or resolved path too long                        |
| `429`  | Per-IP rate limit exceeded                                      |
| `413`  | Proxied request body larger than `proxy_max_body`               |
| `417`  | Proxied request with an `Expect` value other than `100-continue` |
| `431`  | Header block larger than 16 KiB                                 |
| `500`  | Unexpected error opening the file                               |
| `502`  | Proxy backend unreachable, refused the connection or sent an unusable response |
| `504`  | Proxy backend silent for longer than `proxy_timeout`            |
| `503`  | Worker queue full (plain HTTP only)                             |
| `505`  | HTTP version other than 1.x                                     |

### Rate limiting

Each client IPv4 address may make a fixed number of requests per 60-second window. The window starts
with the address's first request and resets 60 seconds later; it is not a sliding window. The
limit is computed once at startup and logged:

```
limit = 100 × cpu_factor × ram_factor × conn_factor, clamped to 200–10000

cpu_factor  = min(1 + cpu_cores / 4,            4)
ram_factor  = min(1 + (ram_mb / 4096) × 2,      3)
conn_factor = min(1 + max_connections / 2048,   2)
```

The counters are kept in a table of fixed size (8192 slots), so memory use and the work per
request do not grow with the number of client addresses. When more addresses are active within
one minute than fit, the address whose window is oldest loses its place and starts a new window
with its next request.

| Machine                                    | Limit per minute |
| ------------------------------------------ | ---------------- |
| 1 CPU, 1 GiB RAM, `max_connections = 1024` | 281              |
| 4 CPUs, 8 GiB, `max_connections = 1024`    | 900              |
| 12+ CPUs, 8+ GiB, `max_connections = 2048` | 2400 (maximum)   |

What counts toward the limit:

- every HTTP/1.1 request that reaches the static-file step;
- every HTTP/2 stream.

HTTPS redirects and WebSocket upgrades are not counted. State is kept in memory and lost on restart.

### HTTPS redirect

When `use_https` is enabled, every request on the plain HTTP port (except WebSocket upgrades) is
answered with:

```
HTTP/1.1 301 Moved Permanently
Location: https://<host>[:<https_port>]<path>[?<query>]
```

`<host>` is the host name from the request's `Host` header, without its port. If the header is
missing or contains anything but letters, digits, `.`, `-` and an IPv6 literal in brackets,
`server_name` is used instead. The port is omitted when `https_port` is 443. The query string is
kept; a target with a space, control character or non-ASCII byte in it gets `400`.

### Reverse proxy

`proxy_pass` forwards requests below a path prefix to a backend instead of serving a file.

```conf
proxy_pass = /api/ http://127.0.0.1:3000/
proxy_timeout = 60
proxy_max_body = 10485760
```

**Syntax.** `proxy_pass = <prefix> <url>`, where `<url>` is `http://host[:port][/path]`. The line
may be repeated, up to 16 times. Only plain HTTP backends over IPv4 are supported. The port
defaults to 80. The host name is resolved once at startup, and the server does not start if it
cannot be resolved. An invalid line or an out-of-range value also stops the server at startup.

**Matching.** The route with the longest matching prefix wins. A prefix ending in `/` matches
everything below it, so `/api/` does not match `/api`. A prefix without a trailing slash matches
the path itself, paths below it and the path with a query string: `/api` matches `/api`,
`/api/users` and `/api?x=1`, but not `/apiary`.

**Path rewriting.** If the URL has a path part, the matched prefix is replaced by it. With the
example above, `/api/users?id=1` reaches the backend as `/users?id=1`. If the URL has no path
part (`http://127.0.0.1:3000`), the request target is forwarded unchanged.

**Scope.** Proxying applies to HTTP/1.0 and HTTP/1.1 clients, over plain HTTP and over HTTPS. TLS
ends at Carbon; the connection to the backend is plain HTTP. On a proxied path every method except
`CONNECT` and `TRACE` (`405`) is forwarded, with the request body (`Content-Length` or chunked).
Static paths are unchanged and still serve only `GET` and `HEAD`. The HTTPS redirect and the
per-IP rate limit apply to proxied requests in the same way as to static ones.

**Request headers.** Carbon removes the hop-by-hop headers `Connection`, `Keep-Alive`,
`Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, `Proxy-Authorization` and `Proxy-Authenticate`, and
every header named in `Connection`. It also drops any client-sent `X-Forwarded-For`,
`X-Forwarded-Proto`, `X-Forwarded-Host`, `Forwarded` and `X-Real-IP`, and adds its own:

| Header              | Value                       |
| ------------------- | --------------------------- |
| `X-Forwarded-For`   | The client IP address       |
| `X-Forwarded-Proto` | `http` or `https`           |
| `X-Forwarded-Host`  | The original `Host` header  |

The original `Host` header is passed on. `Expect: 100-continue` is answered by Carbon itself. Every
request uses a new backend connection and carries `Connection: close`.

**Responses.** The response is streamed to the client, not buffered, whether the backend frames it
with `Content-Length`, with chunked encoding or by closing the connection. Hop-by-hop response
headers are removed. Carbon does not add the security headers it sends with static files
(`Content-Security-Policy` and the others); setting them is up to the backend. Client keep-alive
and pipelining continue to work after a proxied response.

**Errors produced by Carbon.**

| Status | Cause                                                                          |
| ------ | ------------------------------------------------------------------------------ |
| `400`  | Ambiguous or malformed request framing or headers (see [SECURITY.md](SECURITY.md)) |
| `413`  | Request body larger than `proxy_max_body`                                      |
| `417`  | `Expect` with a value other than `100-continue`                                |
| `431`  | Header block larger than 16 KiB                                                |
| `502`  | Backend refused the connection, is unreachable or sent an unusable response    |
| `504`  | Backend did not accept the connection or send more data within `proxy_timeout` |

Chunked request bodies must be in canonical form, without chunk extensions or trailers. The
framing headers are rewritten in one canonical form for the backend.

**Concurrency.** A proxied exchange never waits inside a worker thread. While the backend or the
client is not ready, the connection is parked in the idle poller, so a slow backend does not block
other requests. Each exchange in flight uses two file descriptors.

**Limitations.**

- Proxied paths are not served over HTTP/2; see [HTTP/2](#6-http2).
- WebSocket upgrades are not proxied. The `Upgrade` header is removed and the backend sees a plain
  `GET`.
- Backend connections are not reused: each request opens a new TCP connection.
- Backends over HTTPS, IPv6 or Unix sockets are not supported.
- There is no load balancing or health checking: each prefix has one backend.
- An HTTP/1.0 client's request is forwarded as HTTP/1.0. If the backend answers it with a chunked
  body anyway, the client gets `502`.
- If a client disconnects while the backend is still working, Carbon notices only when the backend
  answers or `proxy_timeout` expires.

---

## 5. TLS

| Setting                | Value                                                              |
| ---------------------- | ------------------------------------------------------------------ |
| Protocol versions      | TLS 1.2 and TLS 1.3                                                |
| TLS 1.3 suites         | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` |
| TLS 1.2 suites         | ECDHE with AES-GCM or ChaCha20-Poly1305 (ECDSA or RSA certificates); no CBC suites |
| Key exchange groups    | X25519, P-256, P-384                                               |
| Disabled               | TLS compression, renegotiation, session tickets                    |
| Cipher order           | Server preference                                                  |
| Handshake timeout      | 10 seconds                                                         |

The certificate file is loaded with `SSL_CTX_use_certificate_chain_file()`, so it may contain the
server certificate followed by intermediate certificates. The key must be PEM and must match the
certificate.

A self-signed certificate for testing:

```sh
mkdir -p ssl/cert ssl/key
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout ssl/key/key.key -out ssl/cert/cert.pem -subj "/CN=localhost"
```

For a public server, use a certificate from a trusted CA such as
[Let's Encrypt](https://letsencrypt.org/) and point `ssl_cert_path` at the full chain.

---

## 6. HTTP/2

### Negotiation

HTTP/2 is only available over TLS. When `enable_http2` is set, the server registers an ALPN
callback that selects `h2` if the client offers it and `http/1.1` otherwise. Cleartext HTTP/2
(`h2c`, upgrade or prior knowledge) is not supported.

### Session settings

| Setting                   | Value  |
| ------------------------- | ------ |
| `MAX_CONCURRENT_STREAMS`  | 100    |
| `INITIAL_WINDOW_SIZE`     | 65535  |
| `MAX_HEADER_LIST_SIZE`    | 16384  |

The socket is non-blocking. A worker runs the session while frames can be read or written and
hands the connection to the idle poller whenever the socket is not ready, including in the middle
of a download when the client is slow to read. After 30 seconds without activity the server sends
`GOAWAY` and closes the connection.

### Differences from HTTP/1.1

HTTP/2 requests go through the same `sanitize_url()`, `open_static_file()`, `get_mime_type()` and
`check_rate_limit()` functions, so path and rate-limit rules are identical. The responses differ:

- no gzip compression and no file cache: files are read from disk for each request;
- no `If-None-Match` handling, so no `304`, and no `Last-Modified` header;
- the response headers are `content-type`, `content-length`, `etag`, `cache-control`,
  `x-content-type-options`, `x-frame-options`, `referrer-policy`, `strict-transport-security` and
  `server: Carbon/2.0`; `Content-Security-Policy` and `Permissions-Policy` are not sent;
- error responses have no body;
- a `:path` longer than 2047 bytes is truncated;
- a request whose `:path` matches a `proxy_pass` prefix is not proxied: the stream is refused with
  `HTTP_1_1_REQUIRED` so that the client retries over HTTP/1.1.

### Testing

```sh
curl -kI --http2 https://localhost:8443/
openssl s_client -connect localhost:8443 -alpn h2 </dev/null 2>/dev/null | grep ALPN
h2load -n 1000 -c 10 https://localhost:8443/
```

Load tests from a single machine will reach the per-IP rate limit.

---

## 7. WebSocket

### Handshake

With `enable_websocket = true`, a request is treated as a WebSocket upgrade when it has
`Connection: upgrade` (the value may contain other tokens) and `Upgrade: websocket`. The upgrade
succeeds when:

- the method is `GET`;
- `Sec-WebSocket-Key` is present;
- `Sec-WebSocket-Version` is `13`.

Otherwise the server answers `400` and closes the connection. On success it replies:

```
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: <key>
```

Upgrades are accepted on any path and on both ports (`ws://` on the HTTP port, `wss://` on the HTTPS
port over HTTP/1.1). An upgrade request goes through these checks first:

- With `use_https` set, an upgrade on the plain HTTP port gets the same `301` as any other request.
- It counts against the per-IP rate limit and gets `429` when the limit is exceeded.
- If the request has an `Origin` header, the host and port in it must equal the `Host` header;
  otherwise the upgrade is refused with `403`. This stops pages on other sites from opening a
  WebSocket to the server through a visitor's browser. Clients that send no `Origin`, such as
  command line tools, are not affected. A page opened from a local file sends `Origin: null` and is
  refused.

No subprotocols or extensions are negotiated. WebSocket over HTTP/2 (RFC 8441) is not supported.

### Frames

Incoming frames are buffered and parsed by `ws_parse_frame()`. A frame is rejected, and the
connection closed with `1002`, if:

- any RSV bit is set;
- it is not masked (RFC 6455 requires clients to mask every frame);
- it is a control frame that is fragmented or has more than 125 bytes of payload;
- the opcode is not one of the six defined opcodes.

A payload larger than 1 MiB (`WS_MAX_FRAME_PAYLOAD`) closes the connection with `1009`.

### Echo behaviour

| Received                    | Server action                                             |
| --------------------------- | --------------------------------------------------------- |
| Text, binary, continuation  | Sends the same frame back, with the same opcode and FIN bit |
| Ping                        | Sends a pong with the same payload                        |
| Pong                        | Ignored (any received data resets the idle counter)       |
| Close                       | Replies with a close frame carrying the client's code     |

An unfragmented text frame must be valid UTF-8, or the connection is closed with `1007`. Fragmented
text messages are echoed without UTF-8 validation.

### Idle connections

Between frames the connection waits in the idle poller and does not occupy a worker. If nothing
is received for 30 seconds, the server sends a ping. After two unanswered pings, the next timeout
closes the connection with `1001`, about 90 seconds after the last data.

### Close codes sent by the server

| Code   | Reason                                                   |
| ------ | -------------------------------------------------------- |
| `1000` | Normal closure (default)                                 |
| `1001` | Client stopped answering pings, or server shutting down  |
| `1002` | Protocol error                                           |
| `1007` | Invalid UTF-8 in a text frame                            |
| `1009` | Frame larger than 1 MiB                                  |
| `1011` | Out of memory                                            |

When the client sent a close frame with a valid code, that code is echoed back instead.

### Testing

`www/websocket-test.html` is a browser test client. From the command line:

```sh
npx wscat -c ws://localhost:8080/
npx wscat -c wss://localhost:8443/ --no-check
```

From a browser console:

```js
const ws = new WebSocket("ws://localhost:8080/");
ws.onmessage = (e) => console.log("echo:", e.data);
ws.onopen = () => ws.send("hello");
```

---

## 8. Logging

### Modes

| `log_mode` | Levels written                       | Extras                                |
| ---------- | ------------------------------------ | ------------------------------------- |
| `off`      | None                                 |                                       |
| `classic`  | `ERROR`, `WARN`, `INFO`              |                                       |
| `debug`    | adds `DEBUG`                         |                                       |
| `advanced` | adds `TRACE`                         | Source file, line and function        |

Log lines go to both standard output and the log file. Console output is coloured when standard
output is a terminal.

### Format

```
[2026-11-27 10:15:02.481] [INFO ] [PID:4120] [TID:139912345] [HTTP] 192.0.2.10 "GET /index.html" 200
```

Timestamps are local time with millisecond precision. In `advanced` mode the source location
(`http1.c:527:handle_http1`) appears before the message.

Categories: `GENERAL`, `SECURITY`, `NETWORK`, `HTTP`, `SSL`, `WEBSOCKET`, `CACHE`, `PERF`.

Every HTTP/1.1 request produces one `INFO` line in the `HTTP` category with the client address,
method, target and status. HTTP/2 requests are logged as
`HTTP/2 <method> <file path> -> 200 (<bytes> bytes)`. Blocked paths are logged as `WARN` in the
`SECURITY` category.

### File and rotation

- The log file stays open and is line-buffered.
- If the log file's parent directory does not exist, it is created. Only one level is created, so
  `log_file = logs/carbon/server.log` requires `logs/` to exist.
- When the file reaches 100 MiB it is rotated: `server.log` becomes `server.log.1`, `.1` becomes
  `.2`, and so on. Five rotated files are kept.

---

## 9. Docker

### Image

The `Dockerfile` builds in two stages on Alpine 3.24:

1. The builder stage installs the toolchain and libraries and runs `make release`.
2. The runtime stage installs only the shared libraries Carbon links against, creates the user
   `carbon` (UID and GID 1000), and copies the binary, `www/`, `server.conf` and `entrypoint.sh`
   into `/app`.

| Path                    | Purpose                                     |
| ----------------------- | ------------------------------------------- |
| `/app/server`           | Server binary                               |
| `/app/server.conf`      | Configuration, generated at startup         |
| `/app/www`              | Web root                                    |
| `/app/log/server.log`   | Log file                                    |
| `/app/ssl/cert`, `/app/ssl/key` | Certificate and key (mode `700`, owned by `carbon`) |

The container runs as `carbon`, exposes ports 8080 and 8443, and has a health check that requests
`http://127.0.0.1:$PORT/` with busybox `wget` every 30 seconds.

The image is built with `make release MARCH=x86-64-v2 MTUNE=generic`, so it runs on any x86-64 CPU
with SSE4.2 and POPCNT (roughly 2009 onwards). For a build tuned to the build host, pass
`--build-arg MARCH=native --build-arg MTUNE=native`.

### Entrypoint

`entrypoint.sh` runs on every start:

1. Normalises `USE_HTTPS`, `ENABLE_HTTP2` and `ENABLE_WEBSOCKET` to `true` or `false`.
2. Exits with an error if HTTP/2 is enabled without HTTPS.
3. Writes `/app/server.conf` from the environment, unless `KEEP_CONFIG=true` and the file exists.
4. If HTTPS is enabled, checks that the certificate and key exist and are readable.
5. Prints a summary and runs `/app/server`.

### Environment variables

| Variable           | Config key         | Default                  |
| ------------------ | ------------------ | ------------------------ |
| `SERVER_NAME`      | `server_name`      | `0.0.0.0`                |
| `PORT`             | `port`             | `8080`                   |
| `HTTPS_PORT`       | `https_port`       | `8443`                   |
| `USE_HTTPS`        | `use_https`        | `false`                  |
| `ENABLE_HTTP2`     | `enable_http2`     | `false`                  |
| `ENABLE_WEBSOCKET` | `enable_websocket` | `false`                  |
| `MAX_THREADS`      | `max_threads`      | `0`                      |
| `MAX_CONNECTIONS`  | `max_connections`  | `1024`                   |
| `LOG_MODE`         | `log_mode`         | `classic`                |
| `PROXY_PASS`       | `proxy_pass`       | empty (no routes)        |
| `PROXY_TIMEOUT`    | `proxy_timeout`    | `60`                     |
| `PROXY_MAX_BODY`   | `proxy_max_body`   | `10485760`               |
| `SSL_CERT_PATH`    | `ssl_cert_path`    | `/app/ssl/cert/cert.pem` |
| `SSL_KEY_PATH`     | `ssl_key_path`     | `/app/ssl/key/key.key`   |
| `KEEP_CONFIG`      | –                  | `false`                  |

`PROXY_PASS` holds one or more routes separated by `;`, each written as `<prefix> <url>`. Every
route becomes one `proxy_pass` line, for example
`PROXY_PASS="/api/ http://backend:3000/;/auth http://auth:4000"`. Nothing is written when the
variable is empty. The backend host name must resolve inside the container at startup.

`www_path` and `log_file` are always `/app/www` and `/app/log/server.log` in the generated file.
To change them, mount your own configuration and set `KEEP_CONFIG=true`.

Set `SERVER_NAME` to the public host name when `USE_HTTPS` is enabled; the default `0.0.0.0` makes
HTTPS redirects unusable.

### Docker Compose

`docker-compose.yml` builds the image and runs it with:

- ports 8080 and 8443 published;
- `./www` mounted read-only at `/app/www`;
- a named volume `carbon-logs` at `/app/log`;
- `MAX_THREADS=4`;
- `read_only: true`, a 64 MB `tmpfs` at `/tmp`, `no-new-privileges` and all capabilities dropped.

With `read_only: true`, `/app/server.conf` cannot be written, so the entrypoint writes the
generated configuration to `/tmp/server.conf` and starts the server with that file.

### HTTPS in a container

Mount the certificate and key, readable by UID 1000:

```sh
docker build -t carbon .
docker run -d --name carbon \
  -p 8080:8080 -p 8443:8443 \
  -e USE_HTTPS=true -e ENABLE_HTTP2=true -e SERVER_NAME=example.com \
  -v "$PWD/ssl/cert:/app/ssl/cert:ro" \
  -v "$PWD/ssl/key:/app/ssl/key:ro" \
  -v "$PWD/www:/app/www:ro" \
  carbon
```

---

## 10. Internal API

These are the interfaces between source files. They are not a stable public API and may change
with any commit.

### `server_config.h`

```c
typedef enum { LOG_MODE_OFF, LOG_MODE_CLASSIC, LOG_MODE_DEBUG, LOG_MODE_ADVANCED } LogMode;

typedef struct
{
    int port;
    int https_port;
    bool use_https;
    char log_file[256];
    int max_threads;
    bool running;
    bool automatic_startup;   // not set by any config key
    char server_name[256];
    LogMode log_mode;
    bool enable_http2;
    bool enable_websocket;
    char www_path[256];
    int max_connections;
    char ssl_cert_path[256];
    char ssl_key_path[256];
} ServerConfig;

void init_config(ServerConfig* config);
int load_config(const char* filename, ServerConfig* config);
```

- `init_config()` fills in the defaults listed in [Keys](#keys).
- `load_config()` applies the file on top of the current values. It returns `0` on success and `1`
  if the file name is invalid or the file cannot be opened. It calls `exit()` when `running` is
  false or when `enable_http2` is set without `use_https`.

### `http_common.h`

Helpers implemented in `http_common.c` and `rate_limit.c` and used by both the HTTP/1.1 and
HTTP/2 code.

```c
char* sanitize_url(const char* url);
void get_mime_type(const char* filepath, const struct stat* st, char* out, size_t out_len);
int open_static_file(const char* sanitized_url, char* filepath, size_t filepath_len,
                     struct stat* st, int* http_status);
int check_rate_limit(uint32_t ip);
int should_compress(const char* mime_type);
int is_supported_method(const char* method);
```

| Function             | Behaviour                                                                 |
| -------------------- | ------------------------------------------------------------------------- |
| `sanitize_url`       | Returns a newly allocated normalised path, or `NULL` if the target is unsafe. The caller frees it. |
| `get_mime_type`      | Writes the MIME type for `filepath` into `out`; always NUL-terminated. For an unknown extension the content is sniffed with libmagic and the answer is remembered until the file's size or modification time (taken from `st`) changes. |
| `open_static_file`   | Opens the regular file for a sanitised path. Returns an fd and fills `filepath` and `st`, or returns `-1` and sets `*http_status` (403, 404, 414 or 500). |
| `check_rate_limit`   | Counts a request for `ip` (IPv4, network byte order). Returns `1` if allowed, `0` if over the limit. |
| `should_compress`    | Returns `1` for MIME types worth compressing.                            |
| `is_supported_method`| Returns `1` for `GET` and `HEAD`.                                         |

Security checks on paths live in these functions only; change them here and both protocols follow.

### `performance.h`

Task queue:

```c
void init_task_queue(task_queue_t* queue);
bool enqueue_task(task_queue_t* queue, int socket_fd, uint32_t client_ip, bool is_https);
connection_task_t* dequeue_task(task_queue_t* queue);
void shutdown_task_queue(task_queue_t* queue);
void destroy_task_queue(task_queue_t* queue);
```

- `enqueue_task()` returns `false` when the queue holds `WORKER_QUEUE_SIZE` tasks; the caller keeps
  ownership of the socket.
- `dequeue_task()` blocks until a task is available and returns `NULL` once the queue is shutting
  down. The caller frees the returned task.
- `shutdown_task_queue()` wakes every blocked `dequeue_task()` call.

File cache:

```c
void init_mmap_cache(void);
mmap_cache_entry_t* cache_acquire(const char* path, int fd, const struct stat* st,
                                  const char* mime_type);
void cache_release(mmap_cache_entry_t* entry);
int cache_get_compressed(mmap_cache_entry_t* entry, const void** data, size_t* len);
const void* cache_set_compressed(mmap_cache_entry_t* entry, void* data, size_t* len);
void cleanup_mmap_cache(void);
```

- `cache_acquire()` returns an entry with a reference held, or `NULL` if the file is empty, larger
  than 10 MiB, or every cache slot is in use. `st` must come from `fstat()` on `fd`. Release the
  entry with `cache_release()` (passing `NULL` is allowed).
- `cache_get_compressed()` returns `1` and sets `data` and `len` if a gzip body is stored.
- `cache_set_compressed()` takes ownership of `data`. If another thread stored a body first, `data`
  is freed and the existing body is returned. `*len` is updated to the size of the returned body.

### `http2.h`

```c
http2_session_t* http2_session_new(int client_socket, SSL* ssl, uint32_t client_ip);
bool http2_serve(conn_t* c, http2_session_t* session, bool timed_out);
bool http2_resume(conn_t* c, void* state, bool timed_out);
void http2_session_free(void* state);
int alpn_select_proto_cb(SSL* ssl, const unsigned char** out, unsigned char* outlen,
                         const unsigned char* in, unsigned int inlen, void* arg);
```

- `http2_session_new()` allocates the session, creates the nghttp2 server session and queues the
  initial `SETTINGS`. Returns `NULL` on error. The socket must be non-blocking.
- `http2_serve()` runs the session while the socket is ready. It returns `true` when the connection
  was handed to the idle poller, which then owns the socket, the TLS session and the HTTP/2
  session. It returns `false` when the session is over; the session has been freed and the caller
  closes the connection.
- `http2_resume()` continues a connection coming back from the idle poller. With `timed_out` set it
  sends `GOAWAY` and ends the session.
- `http2_session_free()` frees the session and any streams still open on it. It does not close the
  socket or free `ssl`.
- `alpn_select_proto_cb()` is the OpenSSL ALPN callback; it prefers `h2`.

### `websocket.h`

Constants: `WS_OPCODE_CONTINUATION` (0x0), `WS_OPCODE_TEXT` (0x1), `WS_OPCODE_BINARY` (0x2),
`WS_OPCODE_CLOSE` (0x8), `WS_OPCODE_PING` (0x9), `WS_OPCODE_PONG` (0xA), `WS_MAX_FRAME_PAYLOAD`.

```c
int ws_handle_handshake(int client_socket, const char* request, char* response,
                        size_t response_size);
int ws_handle_handshake_ssl(const SSL* ssl, const char* request, char* response,
                            size_t response_size);
int ws_parse_frame(const uint8_t* data, size_t len, ws_frame_header_t* header, uint8_t** payload);
int ws_create_frame(uint8_t* buffer, size_t buffer_size, uint8_t opcode, const uint8_t* payload,
                    size_t payload_len);
int ws_send_frame(const ws_connection_t* conn, uint8_t opcode, const uint8_t* payload,
                  size_t payload_len);
int ws_send_frame_ex(const ws_connection_t* conn, uint8_t opcode, bool fin,
                     const uint8_t* payload, size_t payload_len);
int ws_send_text(ws_connection_t* conn, const char* text);
int ws_send_ping(ws_connection_t* conn);
int ws_send_pong(ws_connection_t* conn, const uint8_t* payload, size_t payload_len);
int ws_send_close(const ws_connection_t* conn, uint16_t status_code);
char* ws_generate_accept_key(const char* client_key);
bool ws_is_valid_utf8(const uint8_t* data, size_t len);
```

| Function                  | Behaviour                                                            |
| ------------------------- | -------------------------------------------------------------------- |
| `ws_handle_handshake`     | Validates the upgrade request and writes the `101` response into `response`. It does not write to the socket; `client_socket` is unused. Returns `0` or `-1`. |
| `ws_handle_handshake_ssl` | Same as above; `ssl` is unused.                                      |
| `ws_parse_frame`          | Parses one frame. Returns the bytes consumed, `0` if more data is needed, or `-1` if the frame is invalid. On success `*payload` is a newly allocated, unmasked copy (`NULL` when empty) that the caller frees. |
| `ws_create_frame`         | Writes an unmasked frame into `buffer`. Returns its length, or `-1` if the buffer is too small. |
| `ws_send_frame`, `ws_send_frame_ex` | Send a complete frame of any size, retrying partial writes. `_ex` sets the FIN bit explicitly. Return `0` or `-1`. |
| `ws_send_text`, `ws_send_ping`, `ws_send_pong` | Wrappers around `ws_send_frame`.                    |
| `ws_send_close`           | Sends a close frame with a 2-byte status code. The caller closes the socket. |
| `ws_generate_accept_key`  | Returns the base64 SHA-1 accept value for a client key; the caller frees it. |
| `ws_is_valid_utf8`        | Returns `true` if the buffer is valid UTF-8.                         |

### `logging.h`

```c
void log_init(const LogConfig* config);
void log_cleanup(void);
void log_set_level(LogLevel level);
void log_set_categories(LogCategory categories);
void log_write(LogLevel level, LogCategory category, const char* file, int line,
               const char* func, const char* fmt, ...);
void log_event(const char* message);            // legacy wrapper
void log_perf_start(const char* operation);
void log_perf_end(const char* operation);
void log_hexdump(const char* label, const void* data, size_t len);
const char* log_level_to_string(LogLevel level);
LogLevel log_level_from_string(const char* str);
const char* log_mode_to_string(LogLevel level);
```

Use the macros rather than calling `log_write()` directly; they add the source location:

```c
LOG_ERROR(LOG_CAT_SSL, "Failed to load %s", path);
LOG_WARN(LOG_CAT_SECURITY, "Blocked URL from %s", ip);
LOG_INFO(LOG_CAT_HTTP, "%s \"%s %s\" %d", ip, method, target, status);
LOG_DEBUG(LOG_CAT_CACHE, "...");
LOG_TRACE(LOG_CAT_PERFORMANCE, "...");
```

`LogConfig` also supports JSON and syslog output formats, category filtering, a configurable
rotation size and backup count. The server always uses plain text, all categories, 100 MiB and the
settings described in [Logging](#8-logging); these are not exposed in `server.conf`.

### Connection I/O

Request code must use the `conn_t` helpers declared in `conn.h`. They choose between plain socket
calls and OpenSSL based on `conn_t.ssl`. Do not call `send()` or `SSL_write()` directly from
request handling.

Client sockets are non-blocking. `conn_read`, `conn_write_some`, `conn_write2_some` and
`conn_sendfile_some` transfer what the socket takes at that moment; when it takes nothing they
return `-1` with `errno == EAGAIN` and store the direction to wait for in `conn_t.want`. Code that
can continue later parks the connection with `idle_park()` at that point. `conn_write_all`,
`conn_write2` and `conn_send_file` finish the whole transfer and wait up to 30 seconds whenever
the client is not reading; use them only for output that is small or cannot be resumed.

---

## 11. Development

### Build targets

| Target              | Flags and effect                                                     |
| ------------------- | -------------------------------------------------------------------- |
| `make`              | `-O3 -march=native -mtune=native -flto -Werror`, plus hardening (`-fstack-protector-strong`, `-fstack-clash-protection`, `-D_FORTIFY_SOURCE=3`, `-ftrivial-auto-var-init=zero`, `-fcf-protection=full`, PIE, full RELRO, non-executable stack). Flags the compiler does not support are skipped |
| `make debug`        | `-g -O0 -DDEBUG`, no `-Werror`. `DEBUG` is not used by the source; for more log output use `log_mode = debug` |
| `make release`      | `make clean`, then the same flags as `make`, linked with `-s` (stripped) |
| `make asan`         | `-g -O1` with AddressSanitizer and UndefinedBehaviorSanitizer        |
| `make pgo`          | Profile-guided build in one step: instrumented build, both test suites as the training workload, then a rebuild using the profile |
| `make pgo-generate` | Only the instrumented build. Run `./server` under your own workload and stop it with SIGTERM to write the profile to `pgo-data/` |
| `make pgo-use`      | Rebuild using the profile in `pgo-data/`                             |
| `make clean`        | Removes `src/bin/` and `./server`. `make pgo-clean` removes `pgo-data/` |
| `MARCH=`, `MTUNE=`  | Override `-march` and `-mtune` (default `native`) for any target, e.g. `make release MARCH=x86-64-v2 MTUNE=generic` |
| `make install-deps` | Installs build dependencies with `apt-get` (Debian and Ubuntu)       |

Objects are written to `src/bin/`, the binary to `./server`. If `pkg-config` is installed it is used
to locate OpenSSL and nghttp2.

The default build treats warnings as errors, so new code must compile cleanly with `-Wall -Wextra`.

### Tests

There are no unit tests. The scripts in `tests/` start a server in a temporary directory and test it
over the network:

| Command                          | What it does                                                     |
| -------------------------------- | ---------------------------------------------------------------- |
| `make test`                      | `tests/run_tests.sh`: starts `./server` on port 18080 and runs `tests/smoke_test.py` |
| `make test-tls`                  | `tests/tls_test.sh`: self-signed certificate; HTTPS, HTTP/2 and WSS checks on 18080 and 18443 |
| `make asan && make test && make test-tls` | The same suites under sanitizers; any sanitizer report fails the run |
| `python3 tests/smoke_test.py HOST PORT` | HTTP checks against a server that is already running      |

`CARBON_TEST_PORT` and `CARBON_TEST_HTTPS_PORT` override the ports. `run_tests.sh` adds a few
fixtures to the temporary web root (`large.bin`, `subdir/`, and a symlink `escape.conf` that points
outside it). New checks in `smoke_test.py` should depend only on those fixtures and files in
`www/`, and skip when a file is missing, so the script still works against a plain `./server`.

### Static analysis

CI runs:

```sh
cppcheck --enable=all --inconclusive --suppress=missingIncludeSystem src/
flawfinder --minlevel=1 src/
```

### Adding a configuration option

1. Add a field to `ServerConfig` in `src/server_config.h`.
2. Set its default in `init_config()` in `src/server_config.c`.
3. In `src/config_parser.c`, add a `ConfigKey` value, a `key_map` entry and a `case` in the switch.
4. Add it to the generated configuration in `entrypoint.sh` and a matching `ENV` in the
   `Dockerfile`.

Checks that involve more than one option belong at the end of `load_config()`, after the file has
been read, because keys may appear in any order.

Code style and the pull request process are described in [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 12. Troubleshooting

### `Error binding port 443: Permission denied`

Ports below 1024 require root or `CAP_NET_BIND_SERVICE`. `https_port` defaults to 443, so this
appears as soon as `use_https` is enabled. Use a port of 1024 or higher, or grant the capability:

```sh
sudo setcap 'cap_net_bind_service=+ep' ./server
```

The capability is lost when the binary is rebuilt.

### `Error binding port 8080: Address already in use`

Another process holds the port:

```sh
ss -ltnp 'sport = :8080'
```

### `www_path 'www' is not accessible`

`www_path` is relative to the working directory. Start the server from the directory that contains
`www/`, or use an absolute path.

### `Failed to load certificate`, `Failed to load private key`, `Private key does not match certificate`

Check that the paths are correct relative to the working directory and that the files are PEM:

```sh
openssl x509 -in ssl/cert/cert.pem -noout -subject -dates
openssl pkey -in ssl/key/key.key -noout && echo "key OK"
```

To check that they match, compare the public keys:

```sh
diff <(openssl x509 -in ssl/cert/cert.pem -noout -pubkey) \
     <(openssl pkey -in ssl/key/key.key -pubout)
```

### `Error: enable_http2 requires use_https = true`

HTTP/2 is only offered over TLS. Enable `use_https` or disable `enable_http2`.

### The server exits immediately without an error message

Check for `running = false` in the configuration.

### Every request returns `403`

- The path contains a character the sanitiser rejects (see [Path mapping](#path-mapping)).
- The request is for a directory without a trailing slash, or the directory has no `index.html`
  (that case returns `404`).
- The file is a symlink that points outside the web root.
- The server user cannot read the file.

### HTTPS redirect points to the wrong host

The `Location` header is built from `server_name`, not from the request's `Host` header. Set
`server_name` to the public host name.

### HTTP/2 is not negotiated

Check that `enable_http2 = true`, that you are connecting to `https_port`, and that the client
offers `h2`:

```sh
curl -v --http2 -k https://localhost:8443/ 2>&1 | grep -i alpn
```

### `429 Too Many Requests` during load tests

The per-IP limit applies to all requests from one address, including benchmark tools. The limit is
derived from the hardware at startup (see [Rate limiting](#rate-limiting)) and is not configurable;
run load tests from several addresses, or change `base_rate` in `calculate_dynamic_rate_limit()`
for testing.

### Requests stall when many clients are connected

Connections that are idle or waiting for a slow client do not occupy workers, up to
`max_connections` of them. If you have more such connections than `max_connections`, raise it (and
the file descriptor limit). If the workers are busy with real work, raise `max_threads` (up to 64).

### `Illegal instruction` on startup

The binary was built with `-march=native` on a CPU with instructions the current machine lacks.
Rebuild on the target machine, or build with `MARCH=x86-64-v2 MTUNE=generic`. The Docker image
targets x86-64-v2 unless it was built with `--build-arg MARCH=native`.

### Log file is not created

Only the last directory in `log_file` is created automatically. Create any parent directories
first, and check that the server user can write there.

---

## 13. References

- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) – HTTP Semantics
- [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) – HTTP/1.1
- [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113) – HTTP/2
- [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455) – The WebSocket Protocol
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) – TLS 1.3
- [nghttp2 documentation](https://nghttp2.org/documentation/)
- [OpenSSL documentation](https://www.openssl.org/docs/)
