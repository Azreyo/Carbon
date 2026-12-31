# Security Policy

## Supported versions

| Version                          | State                                                |
| -------------------------------- | ---------------------------------------------------- |
| 3.0.0-dev, `rust-kernel` branch  | In development; security fixes are made here         |
| C server, `c-archive` branch     | Archived as a way back; not developed further        |

This document describes the Rust server.

## Reporting a vulnerability

Do not report an undisclosed vulnerability in a public issue, pull request or discussion.

Report it privately through GitHub's private vulnerability reporting: open the **Security** tab of
the repository and choose **Report a vulnerability**. Please include:

- the commit you tested
- the `server.conf` settings (and mods) needed to trigger the problem
- steps to reproduce, or a proof of concept
- the impact you observed (crash, memory disclosure, file read outside the web root, and so on)

The maintainer will acknowledge the report, work with you on a fix and a disclosure date, and
credit you in the fix unless you prefer to stay anonymous.

### Scope

In scope:

- the server code in `kernel/` and the mod SDKs in `sdk/`
- a mod escaping its limits or reaching something it was not granted
- the Docker image built from this repository's `Dockerfile` and `entrypoint.sh`

Out of scope:

- vulnerabilities in dependencies such as Wasmtime, rustls or hyper; please report those upstream
  (do tell us if Carbon uses one in a way that makes it exploitable)
- problems that require an attacker to control `server.conf` or write to the web root
- exhausting the connection limit (`max_connections`), which is a known limitation

## Security measures

### Memory safety

The kernel is written in Rust and `unsafe` is forbidden in its crate. This does not extend to its
dependencies, some of which contain `unsafe` code or C. Release builds keep integer overflow
checks and abort on a panic.

### Mods

Mods are treated as untrusted code. They run as WebAssembly in Wasmtime, without WASI, and can
call only the functions of the `carbon_v1` interface; every buffer they pass is bounds-checked.
Each mod runs under a memory quota per instance (`mod_memory_limit`, 16M), a CPU budget per
request (`mod_cpu_ms`, 50), a limited pool of instances, body size limits and a cap on the kernel
memory held for its requests (`mod_buffer_limit`). An instance that traps or times out is thrown
away. A client whose requests make a mod fail five times within 60 seconds is refused by that
mod for a while; the mod is switched off for everybody only when it fails for several clients and
more often than it works, so one client that knows a crashing request cannot take a mod away from
the others.

### Kernel sandbox

With `sandbox = on` (the default) the server confines itself after reading its configuration and
certificates and compiling the mods, before it starts a thread, listens or runs mod code:

- **Files** (Landlock, Linux 5.13): reading below the web root and writing in the log directory.
  No program can be executed.
- **Network** (Landlock, Linux 6.7): listening on the configured ports and connecting to the port
  numbers of the `proxy_pass` and `upstream` backends.
- **System calls** (seccomp): an allowlist; others fail with `EPERM`. Only TCP sockets can be
  created (no MPTCP, SCTP or SMC), data cannot be sent to an address (no TCP Fast Open connect),
  only `SO_REUSEADDR` and `TCP_NODELAY` can be set, `fcntl` cannot direct signals, no process and
  no namespace can be created, and no new executable memory can be mapped.
- **Signals and abstract unix sockets** (Landlock, Linux 6.12): none reach a process outside.

On a system that cannot enforce all of it, `on` applies what it can and logs what is missing;
`required` refuses to start unless every part is enforced (Linux 6.12 or newer, Landlock enabled,
`/proc` readable). A warning is logged when the server runs as root. The sandbox does not protect what the server legitimately holds: the
files in the web root, the log directory and the TLS key in its memory.

### Static files

Request paths are normalised and then opened with `openat2(RESOLVE_BENEATH)` relative to the web
root. Where `openat2` is missing or forbidden, the path is opened one name at a time without
following any symbolic link. Neither `..` segments nor symlinks lead outside the web root. Files and directories whose name
starts with a dot are not served, except below `/.well-known/`. File
data held in memory is limited to 128 MiB in total, whatever clients request and however slowly
they read; a file that does not fit is sent from disk. Only `GET` and `HEAD` are served; other methods get `405`
and a request that announces a body gets `400`, and in both cases the connection is closed.

### TLS

TLS is provided by rustls with the aws-lc-rs provider, using the library's default protocol
versions and cipher suites, which here means TLS 1.2 and 1.3. Carbon does not change the suite
list. HTTP/2 is offered only over TLS, through ALPN.

### Timeouts and limits

- 10 seconds for the TLS handshake and 10 seconds for a header block
- 5 seconds of idle time between keep-alive requests, 100 requests per HTTP/1.1 connection
- a client must take data that waits for it: nothing taken for 30 seconds, or less than 16 KiB
  in 30 seconds, ends the connection
- an HTTP/2 connection is closed when its first request does not arrive within 10 seconds or no
  request has been in flight for 30 seconds, whatever other frames the client sends; a
  connection that was told to close is dropped 10 seconds later if it is still there
- an HTTP/2 stream whose client does not take the response for 60 seconds is reset, which frees
  the backend connection, file or mod buffer behind it
- request headers up to 16 KB, request paths for static files up to 2048 bytes
- at most 100 concurrent streams per HTTP/2 connection
- at most `max_connections` connections; further ones are refused

### Rate limiting

Requests are counted per client address (per network of 64 bits for IPv6) in a 60-second window. The limit is computed at startup
from the CPU count, memory and `max_connections`, lies between 200 and 10,000, and is written to
the log. Clients over it receive `429` with `Retry-After: 60`. A WebSocket message counts as a
request; over the limit the connection is closed with code 1008. The counters live in a table of
fixed size, so requests from many addresses do not make the server use more memory; in a full
table older counters are overwritten.

### Response headers

Static file responses, the server's own error pages and mod responses carry:

| Header                      | Value                                      |
| --------------------------- | ------------------------------------------ |
| `X-Content-Type-Options`    | `nosniff`                                  |
| `X-Frame-Options`           | `DENY`                                     |
| `Referrer-Policy`           | `strict-origin-when-cross-origin`          |
| `Permissions-Policy`        | `geolocation=(), microphone=(), camera=()` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`      |
| `Content-Security-Policy`   | see below                                  |

```
default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;
font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:;
frame-ancestors 'none'; base-uri 'self'; form-action 'self';
```

`304 Not Modified` responses, WebSocket `101` responses and proxied responses do not carry this
set. The values are compiled in (`kernel/src/http.rs`).

### WebSocket

- The upgrade handshake is validated, including the version and `Sec-WebSocket-Key`. A request
  that announces a body is refused.
- If the request carries an `Origin` header, its host and port must match the `Host` header, and
  on a TLS connection its scheme must be `https`; otherwise the upgrade is refused with `403`. So
  is an `Origin` that is empty, repeated or not an `http`/`https` origin. Clients that send no
  `Origin` are let through, so this protects browser users and is not authentication.
- Messages are limited to 1 MiB, or `mod_max_body` if that is smaller.
- A message that is still arriving is counted against the mod's `mod_buffer_limit` once it
  exceeds 16 KiB, and must be complete within 30 seconds. Connections that hold unfinished
  messages therefore cannot use more memory than that limit.
- A subprotocol chosen by a mod is confirmed only if the client offered it.
- Idle connections are pinged every 30 seconds and closed when pings stay unanswered.
- Pings and pongs from a client count for its rate limit, and a pong is sent before more is
  read, so answers to a flood of pings cannot pile up in memory.
- The frame buffers of a connection keep the size of the largest message and reply it has seen
  and are outside `mod_buffer_limit`. Lower `mod_max_body` and `mod_max_response` for a mod whose
  connections are many and whose messages are small.

### Reverse proxy

A proxied request is refused if, among other things, its framing is ambiguous (differing lengths,
a coding other than `chunked`), it has a duplicate or missing `Host`, or its path contains `.` or
`..` segments (also written as `%2e`, or with path parameters as in `..;x`), a backslash, an
encoded slash or backslash, or `#`. A request with both `Content-Length` and `Transfer-Encoding`
is read as chunked, sent on without the `Content-Length`, and its connection is closed. `CONNECT`
and `TRACE` are refused. Hop-by-hop headers are removed, and so are client-sent headers that name
the client's address or another URL or host (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`,
`X-Original-URL` and others); the server sets its own `X-Forwarded-For`, `-Proto` and `-Host`. Request bodies are limited by `proxy_max_body`, backend response headers to 16 KB, and a
silent backend by `proxy_timeout`. The connection to the backend is plain HTTP, so keep backends
on a loopback or otherwise trusted network.

In a group of backends (`upstream`), a backend is left out only when it does not accept a
connection or fails its health check. What a client sends, and how a backend answers a client's
request, does not take a backend out. A request is passed to another backend only before any of
it has been sent, so no request reaches two backends.

With `trusted_proxy`, the server reads the client address from `X-Forwarded-For` on connections
from the listed addresses, and only the entry such a proxy wrote. It is off unless configured and
accepts single IP addresses, not names or networks. Whoever can connect from a listed address can
pose as any client to the rate limit, the log and the mods. List only proxies you run, and let
nothing else on those machines reach the server. Servers that work together talk plain HTTP and
do not authenticate each other: keep that traffic on a private network.

### Docker

The image runs the server as the unprivileged `carbon` user. `docker-compose.yml` also drops all
capabilities, sets `no-new-privileges`, mounts the web root read-only and uses a read-only root
filesystem.

## What a mod can and cannot do

A mod **cannot** open files or sockets, make system calls, run programs, start threads, read the
memory of the kernel or of another mod, or set the headers that frame the response and those that
hold for the whole host (`Strict-Transport-Security`, `Alt-Svc`, `Clear-Site-Data`, `NEL`,
`Report-To`, `Service-Worker-Allowed`).

To a browser all mods and files of one host are the same site. A page from one mod can send
requests to the others with the visitor's cookies and read the answers, and any mod can set
cookies for the whole host. Mods that must not trust each other's pages need host names of their
own.

A mod **can**, for the requests routed to it:

- read everything in them, including cookies, `Authorization` headers and bodies
- answer with any status and body, and replace the other security headers, including the
  `Content-Security-Policy`
- keep data in its instance memory and use it in a later request, possibly from another client
- with `static`, answer with any file below the web root
- with `log`, write to the server log; with `ws`, send and close WebSocket messages and connections
- with `kv`, keep data in the kernel's memory that all its instances see: at most `mod_kv_limit`
  bytes (1 MiB by default), in keys of up to 256 bytes and values of up to 64 KiB. A full store
  refuses writes. Each mod has its own store and cannot read or change another's

## Deployment notes

- **Run as an unprivileged user.** For port 443, grant `CAP_NET_BIND_SERVICE` or use a high port
  behind a reverse proxy.
- **Keep the log directory separate from the web root**, and give it a directory of its own: the
  sandbox allows writing to the whole directory that holds the log file. The server refuses to
  start if the configuration file, the private key or the log is inside the web root.
- **A configuration that is not understood does not start.** An unknown key, a mistyped value or
  a key given twice is an error, so a typo cannot silently switch off HTTPS, the sandbox or a
  mod's route.
- **Set `sandbox = required`** on systems that should never run unconfined.
- **Only load mods you have a reason to load.** Confinement limits the damage a mod can do; it
  does not make its answers trustworthy. Grant only the capabilities a mod needs.
- **Limit exposure.** The server listens on all IPv4 interfaces; `server_name` does not restrict
  this. Use a firewall or a reverse proxy, which can also limit connections per client.
- **Protect the key and the web root.** Make the private key readable only by the server's user
  and the web root not writable by it.
- **Treat logs as sensitive.** Access lines contain the client address and the full request
  target, including the query string. A new log file is readable by its owner and group only.
- **Make sure the console output is taken.** Log lines are written one at a time while the
  request waits; a pipe that nobody reads stops the server.
- **Keep dependencies current** and rebuild after security updates to Wasmtime, rustls, hyper or
  aws-lc.

## Known limitations

- `max_connections` is a global limit, not a per-client one, and rate limiting counts requests,
  not connections. One client can occupy all connections.
- One client address may hold a quarter of a mod's `mod_buffer_limit`. Four addresses that send
  bodies or WebSocket messages slowly, or read replies slowly, can hold all of it; other clients
  of that mod get `503` or close code 1013 meanwhile. Other mods and static files are not
  affected. A client that reads nothing is cut off after 30 seconds (60 seconds on an HTTP/2
  stream). One that keeps reading just above the minimum rate (16 KiB in 30 seconds) can hold a
  reply for as long as it takes to read it at that rate: about half an hour for a reply of
  1 MiB. The minimum rate is a compromise with clients on slow links.
- Several client addresses that work together can still switch a mod off when they know a request
  it crashes on and the mod has little other traffic: five addresses with one such request each
  within 60 seconds, while the mod answers fewer requests than that. An IPv6 network of 64 bits
  counts as one client here.
- Carbon has not had an external security audit.
