# Carbon

HTTP and HTTPS server made in Rust with high opportunity to mod it to your liking.

Carbon is a web server for Linux that serves static files over HTTP/1.1, HTTPS, HTTP/2 and
WebSocket and forwards requests to backends. It is written in Rust and can be extended with mods:
WebAssembly programs that run inside the server under limits it sets.

> **Status:** Carbon is in early development. Version 3.0.0-dev is a rewrite of the earlier C
> server, developed on the `rust-kernel` branch. Configuration keys, the mod interface and
> behaviour may change between commits, and the code has not had an external security audit. If
> you expose it to the internet, put it behind a reverse proxy.

## Design

The server is split like an operating system.

The **kernel** (the `carbon` crate in `kernel/`) holds what a web server needs: listeners, TLS,
HTTP, static files, the reverse proxy, the WebSocket transport, rate limiting, logging,
configuration and the mod host. It is built on tokio, hyper, rustls and tungstenite, and its own
code contains no `unsafe`.

**Mods** hold everything specific to an application. They are WebAssembly programs run by
Wasmtime, and they answer requests and WebSocket events through a versioned interface
(`carbon_v1`). A mod cannot open files or sockets or make system calls. It gets its memory from
the kernel under a quota, is stopped when it exceeds its CPU budget and may only use what the
configuration grants. A crash or an endless loop costs one instance of the mod, not the server,
and a mod that keeps failing is switched off for a while.

The kernel also **sandboxes itself** at startup, in case there is a hole in the layer above.
Landlock limits it to reading below the web root, writing in the log directory and using the
configured TCP ports, and a seccomp filter refuses the system calls a running server does not
need, so it cannot execute programs. See [SECURITY.md](SECURITY.md).

## Features

- HTTP/1.1 with keep-alive and pipelining
- HTTPS with TLS 1.2 and 1.3 through rustls, and HTTP/2 negotiated over ALPN
- Static files with an in-memory cache (files up to 10 MB) that checks size and modification time
  on every hit, gzip for text-like types, and `ETag` with `304 Not Modified`
- Path resolution with `openat2(RESOLVE_BENEATH)`, so that neither request paths nor symlinks
  reach files outside the web root
- Reverse proxy from path prefixes to plain-HTTP backends, with streamed bodies and strict request
  framing checks
- Load balancing over groups of backends: round robin or least connections, failover and health
  checks
- WebSocket (RFC 6455) over `ws://` and `wss://`, with messages handled by a mod
- Mods written in Rust or C, with memory, CPU, concurrency and body size limits, and a watcher
  that reports, and can replace, instances whose memory keeps growing
- Per-IP rate limiting, security headers, timeouts on every connection
- Logging with levels, categories and size-based rotation

## Build and run

You need Linux, a Rust toolchain (`rust-toolchain.toml` selects 1.101.0, which `rustup` installs
on first use) and a C compiler for the cryptography library used by TLS.

```sh
git clone https://github.com/Azreyo/Carbon.git
cd Carbon
cargo build --release -p carbon
./target/release/carbon server.conf
```

The server listens on port 8080 and serves the `www/` directory. Open <http://localhost:8080> to
check that it is running. The path to the configuration file is optional and defaults to
`server.conf`. Relative paths in the file are resolved against the working directory.

## Configuration

The configuration file contains `key = value` lines; lines starting with `#` are comments. These
are the most used keys:

| Key                | Default             | Description                                                          |
| ------------------ | ------------------- | -------------------------------------------------------------------- |
| `port`             | `8080`              | Port for plain HTTP                                                  |
| `use_https`        | `false`             | Start the HTTPS listener; plain HTTP requests are redirected to it   |
| `https_port`       | `443`               | Port for HTTPS. Ports below 1024 need extra privileges               |
| `ssl_cert_path`    | `ssl/cert/cert.pem` | TLS certificate chain (PEM)                                          |
| `ssl_key_path`     | `ssl/key/key.key`   | TLS private key (PEM)                                                |
| `enable_http2`     | `false`             | Offer HTTP/2. Requires `use_https`                                   |
| `enable_websocket` | `false`             | Accept WebSocket upgrades on `ws_route` paths                        |
| `www_path`         | `www`               | Web root                                                             |
| `log_file`         | `log/server.log`    | Log file                                                             |
| `log_mode`         | `classic`           | `off`, `classic`, `debug` or `advanced`                              |
| `max_threads`      | `0`                 | Worker threads; `0` means one per available CPU                      |
| `max_connections`  | `1024`              | Connections open at once                                             |
| `sandbox`          | `on`                | `on`, `off` or `required`                                            |
| `proxy_pass`       | none                | `<prefix> <url>`, repeatable, up to 16                               |
| `mod`              | none                | `<name> <file.wasm>`, repeatable; see [Mods](#mods)                  |

All keys, including the proxy and mod limits, are described in [DOCUMENTATION.md](DOCUMENTATION.md).

With `sandbox = on`, a system that cannot enforce every restriction gets those it can and a
warning in the log: file rules need Linux 5.13, network rules Linux 6.7 and signal rules Linux 6.12. With `required`, the
server refuses to start instead.

For HTTPS on a test machine, generate a self-signed certificate:

```sh
mkdir -p ssl/cert ssl/key
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout ssl/key/key.key -out ssl/cert/cert.pem -subj "/CN=localhost"
```

and set `use_https = true`, `https_port = 8443` and `enable_http2 = true`. In production, use a
certificate from a trusted CA such as [Let's Encrypt](https://letsencrypt.org/).

A reverse proxy route looks like this; `/api/users` reaches the backend as `/users`:

```conf
proxy_pass = /api/ http://127.0.0.1:3000/
```

To spread the requests over several backends, name a group and point the route at it:

```conf
upstream = app 10.0.0.11:3000 10.0.0.12:3000
upstream_check = app /health
proxy_pass = /api/ http://app/
```

A backend that does not connect or fails its health check is left out until it works again.

Several Carbon machines can serve one site this way. A machine behind another names it in
`trusted_proxy` to learn the addresses of the clients. See
[Several machines](DOCUMENTATION.md#several-machines).

## Mods

A complete mod in Rust:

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

Mods are built for WebAssembly in their own workspace. To build the examples:

```sh
rustup target add wasm32-unknown-unknown
cd mods && cargo build --release    # -> mods/target/wasm32-unknown-unknown/release/*.wasm
```

Then load one in the configuration:

```conf
port = 8080
www_path = www
log_file = log/server.log
mod = hello mods/target/wasm32-unknown-unknown/release/hello.wasm
mod_route = /hello hello
mod_allow = hello log
```

A mod can also decline a request, which is then served as a static file with the headers the mod
added. Mods are loaded at startup; a changed mod needs a restart.

[mods/README.md](mods/README.md) is the guide: the Rust SDK (`sdk/carbon-mod`), the C header
(`sdk/c/carbon_mod.h`), the capabilities (`log`, `static`, `ws`), the limits and the interface.
Examples are in `mods/hello`, `mods/headers`, `mods/ws_echo`, `mods/counter` and `mods/c/`.

## WebSocket

The kernel handles the handshake, frames, pings and closing; a mod on a `ws_route` decides what
the messages mean. The echo endpoint of the earlier C server is now the `ws_echo` mod:

```conf
enable_websocket = true
mod = ws_echo mods/target/wasm32-unknown-unknown/release/ws_echo.wasm
mod_allow = ws_echo ws
ws_route = / ws_echo
```

A browser page may only connect to the host it was loaded from: an upgrade whose `Origin` header
names another host is refused with `403`, and so is a page loaded over `http` that connects over
TLS. Each message counts as one request for the rate limit. `www/websocket-test.html` is a small browser client;
open it through the server, not as a local file. From the command line:

```sh
npx wscat -c ws://localhost:8080/
```

## Docker

```sh
docker-compose up --build
```

`docker-compose.yml` builds the image, mounts `./www` read-only and runs the container with all
capabilities dropped. `docker build -t carbon .` builds the image alone, with a static binary on
Alpine. At startup, `entrypoint.sh` generates `server.conf` from these environment variables:

| Variable           | Default                  | Notes                                                       |
| ------------------ | ------------------------ | ----------------------------------------------------------- |
| `SERVER_NAME`      | `0.0.0.0`                |                                                             |
| `PORT`             | `8080`                   |                                                             |
| `HTTPS_PORT`       | `8443`                   |                                                             |
| `USE_HTTPS`        | `false`                  | Needs a certificate and key mounted under `/app/ssl`        |
| `ENABLE_HTTP2`     | `false`                  |                                                             |
| `ENABLE_WEBSOCKET` | `false`                  |                                                             |
| `WS_ECHO`          | `false`                  | With `ENABLE_WEBSOCKET=true`, serves the echo mod on `/`    |
| `SANDBOX`          | `on`                     | `on`, `off` or `required`                                   |
| `MAX_THREADS`      | `0`                      | `docker-compose.yml` sets this to `4`                       |
| `MAX_CONNECTIONS`  | `1024`                   |                                                             |
| `LOG_MODE`         | `classic`                |                                                             |
| `SSL_CERT_PATH`    | `/app/ssl/cert/cert.pem` |                                                             |
| `SSL_KEY_PATH`     | `/app/ssl/key/key.key`   |                                                             |
| `PROXY_PASS`       | empty                    | `"<prefix> <url>"`; separate several routes with `;`        |
| `PROXY_TIMEOUT`    | `60`                     |                                                             |
| `PROXY_MAX_BODY`   | `10485760`               |                                                             |
| `KEEP_CONFIG`      | `false`                  | Set to `true` to use a mounted `/app/server.conf` unchanged |

Every `*.conf` file mounted into `/app/conf.d/` is appended to the generated configuration; this
is how mods are configured in a container. A fragment cannot repeat a key the generated
configuration already sets. The bundled mods are in `/app/mods/` (`hello.wasm`,
`headers.wasm`, `ws_echo.wasm`).

For HTTPS, mount your certificate and key as shown in the commented lines of `docker-compose.yml`.

## Testing

```sh
cargo test -p carbon          # unit tests, allocator fuzz test, sandbox test
tests/rust_tests.sh           # black-box suites: HTTP, TLS with HTTP/2, mods
tests/rust_tests.sh stress    # the same, plus a load test
```

The black-box suites build the server and the mods, start the server on port 18080 (and 18443 for
TLS) and talk to it over the network. Set `CARBON_TEST_PORT` and `CARBON_TEST_HTTPS_PORT` to use
other ports.

## Limitations

- Linux only. The listeners are IPv4 only.
- No HTTP/3. HTTP/1.1 parsing, pipelining and HTTP/2 behave as the hyper library implements them.
- Static files are served for `GET` and `HEAD` only. There are no range requests, no directory
  listings and no virtual hosts, and `If-Modified-Since` is ignored.
- A directory is served only through its `index.html` and only when the path ends in `/`. There is
  no redirect from `/docs` to `/docs/`.
- A mod's request and response bodies are buffered whole, not streamed, within `mod_max_body` and
  `mod_max_response`.
- An instance of a mod keeps no dependable state: instances are replaced from time to time, and
  two events of one WebSocket connection may run in different instances. What a mod wants to keep
  goes into its key-value data, which all its instances share. That data is held in memory on one
  machine and is lost on a restart. To use it from several machines, run the mod on one of them
  and forward its routes there. Mods do not share data with each other.
- Proxy backends must be plain HTTP over IPv4 and are resolved once at startup. Each request opens
  a new backend connection, and WebSocket upgrades are not forwarded. A group of backends has no
  weights and does not keep a client on one backend.
- Certificates and configuration are read at startup; changes need a restart.
- The full sandbox, and with it `sandbox = required`, needs Linux 6.12 or newer.
- The release binary is large for a static file server, about 15 MB, mostly because it contains a
  WebAssembly compiler, and it uses more memory than the earlier C server.

## The C version

The previous implementation, written in C on OpenSSL and nghttp2, is kept on the `c-archive`
branch as a way back. It has no mods and is not developed further. `git checkout c-archive`, then
follow the README there.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the code style and pull request process. Commit and pull
request titles start with a type prefix: `feat:`, `fix:`, `docs:`, `refactor:`, `perf:` or
`security:`.

Please report security vulnerabilities privately, as described in [SECURITY.md](SECURITY.md),
rather than in a public issue.

## License

Carbon is released under a modified MIT license that prohibits commercial use without written
permission from the copyright holders. Derivative works must be released under the same terms. See
[LICENSE](LICENSE) for the full text.
