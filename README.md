# Carbon

Carbon is a static file server for Linux, written in C. A single binary serves HTTP/1.1, HTTPS,
HTTP/2 and WebSocket, using OpenSSL for TLS and nghttp2 for HTTP/2.

> **Status:** Carbon is in early development. Configuration keys and behaviour may change between
> commits, and the code has not had an external security audit. If you expose it to the internet,
> put it behind a reverse proxy.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [HTTPS and HTTP/2](#https-and-http2)
- [WebSocket](#websocket)
- [Reverse proxy](#reverse-proxy)
- [Docker](#docker)
- [Building](#building)
- [Testing](#testing)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [License](#license)

## Features

- HTTP/1.1 with keep-alive and request pipelining
- HTTPS through OpenSSL, with HTTP/2 negotiated over ALPN and HTTP/1.1 as the fallback
- WebSocket (RFC 6455) over `ws://` and `wss://`, handled by a built-in echo endpoint
- Reverse proxy: forwards path prefixes to plain-HTTP backends, with streamed responses and
  strict request framing checks
- In-memory file cache (files up to 10 MB) that checks size and modification time on every hit, so
  changed files are never served stale
- gzip compression for text, JSON, JavaScript, XML, SVG and WebAssembly, cached with the file
- `ETag` and `Last-Modified` headers, with `304 Not Modified` for matching `If-None-Match`
  requests over HTTP/1.1
- Path resolution with `openat2(RESOLVE_BENEATH)`: neither request paths nor symlinks can reach
  files outside the web root
- Per-IP rate limiting, sized at startup from the CPU count and available memory
- Security headers on HTTP/1.1 file and error responses: `Content-Security-Policy`,
  `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and
  `Permissions-Policy`
- Logging with levels, categories and size-based rotation
- Alpine-based Docker image that runs as an unprivileged user

## Requirements

- Linux
- GCC and GNU Make
- Development headers for OpenSSL, libnghttp2, libmagic and zlib

On Debian or Ubuntu:

```sh
sudo apt-get install build-essential pkg-config libssl-dev libnghttp2-dev libmagic-dev zlib1g-dev
```

## Getting started

```sh
git clone https://github.com/Azreyo/Carbon.git
cd Carbon
make
./server
```

The server listens on port 8080 and serves the `www/` directory. Open <http://localhost:8080> to
check that it is running.

Carbon reads `server.conf` from the current directory. To use a different file, pass its path:

```sh
./server /etc/carbon/server.conf
```

Relative paths in the configuration (`www_path`, `log_file`, `ssl_cert_path`, `ssl_key_path`) are
resolved against the working directory, not against the location of the config file.

## Configuration

`server.conf` contains `key = value` lines. Lines starting with `#` are comments, values may be
quoted, and booleans accept `true`/`false`, `yes`/`no`, `on`/`off` and `1`/`0`.

| Key                | Default             | Description                                                                         |
| ------------------ | ------------------- | ----------------------------------------------------------------------------------- |
| `port`             | `8080`              | Port for plain HTTP                                                                 |
| `https_port`       | `443`               | Port for HTTPS. Ports below 1024 need root or `CAP_NET_BIND_SERVICE`                |
| `use_https`        | `false`             | Start the HTTPS listener. Plain HTTP requests are then answered with a 301 to HTTPS |
| `enable_http2`     | `false`             | Offer `h2` through ALPN. Requires `use_https`                                       |
| `enable_websocket` | `false`             | Accept WebSocket upgrade requests                                                   |
| `server_name`      | `127.0.0.1`         | Host name used in log lines and in the HTTPS redirect                               |
| `max_threads`      | `0`                 | Number of worker threads. `0` means two per CPU core, up to 64                      |
| `max_connections`  | `1024`              | Idle connections kept open; also used when sizing the per-IP rate limit             |
| `www_path`         | `www`               | Web root                                                                            |
| `log_file`         | `log/server.log`    | Log file                                                                            |
| `log_mode`         | `classic`           | `off`, `classic`, `debug` or `advanced`                                             |
| `ssl_cert_path`    | `ssl/cert/cert.pem` | TLS certificate (PEM)                                                               |
| `ssl_key_path`     | `ssl/key/key.key`   | TLS private key (PEM)                                                               |
| `proxy_pass`       | none                | `<prefix> <url>`; repeatable, up to 16. See [Reverse proxy](#reverse-proxy)         |
| `proxy_timeout`    | `60`                | Seconds a backend may take to accept the connection or send more data (then 504)    |
| `proxy_max_body`   | `10485760`          | Largest request body in bytes forwarded to a backend (larger gets 413)              |

The full reference, including log modes and internals, is in [DOCUMENTATION.md](DOCUMENTATION.md).

## HTTPS and HTTP/2

For local testing, generate a self-signed certificate:

```sh
mkdir -p ssl/cert ssl/key
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout ssl/key/key.key -out ssl/cert/cert.pem -subj "/CN=localhost"
```

Enable TLS and HTTP/2 in `server.conf`:

```conf
use_https = true
https_port = 8443
enable_http2 = true
```

Then check that HTTP/2 is negotiated:

```sh
curl -k --http2 -I https://localhost:8443/
```

In production, use a certificate from a trusted CA such as [Let's Encrypt](https://letsencrypt.org/).

## WebSocket

With `enable_websocket = true`, a request with a valid upgrade handshake is switched to the
WebSocket protocol. The server echoes every text and binary message back to the client, pings idle
connections every 30 seconds and closes connections that miss two pings. Client frames must be
masked, as RFC 6455 requires. A browser page may only connect to the host it was loaded from: an
upgrade whose `Origin` header names another host is refused with `403`.

`www/websocket-test.html` is a small browser client; open it through the server, not as a local
file. From the command line:

```sh
npx wscat -c ws://localhost:8080/
```

## Reverse proxy

`proxy_pass` forwards requests below a path prefix to a backend:

```conf
proxy_pass = /api/ http://127.0.0.1:3000/
```

`/api/users?id=1` reaches the backend as `/users?id=1`. The longest matching prefix wins. Without
a path in the URL (`http://127.0.0.1:3000`) the request target is forwarded unchanged. Carbon adds
`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`, replacing any values the client
sent. Responses are streamed to the client. Proxied responses do not get the security headers that
Carbon adds to static files. In Docker, set `PROXY_PASS="/api/ http://backend:3000/"`; separate
several routes with `;`.

Limitations: backends must be plain HTTP over IPv4, and the host name is resolved once at startup.
Proxied paths are not served over HTTP/2 (the client is told to retry over HTTP/1.1), WebSocket
upgrades are not proxied, every request opens a new backend connection, and there is no load
balancing or health checking. Details are in [DOCUMENTATION.md](DOCUMENTATION.md#reverse-proxy).

## Docker

```sh
docker compose up --build
```

`docker-compose.yml` builds the image, mounts `./www` read-only and runs the container with all
capabilities dropped. At startup, `entrypoint.sh` generates `server.conf` from these environment
variables:

| Variable           | Default                  | Notes                                              |
| ------------------ | ------------------------ | -------------------------------------------------- |
| `SERVER_NAME`      | `0.0.0.0`                |                                                    |
| `PORT`             | `8080`                   |                                                    |
| `HTTPS_PORT`       | `8443`                   |                                                    |
| `USE_HTTPS`        | `false`                  | Needs a certificate and key mounted under `/app/ssl` |
| `ENABLE_HTTP2`     | `false`                  |                                                    |
| `ENABLE_WEBSOCKET` | `false`                  |                                                    |
| `MAX_THREADS`      | `0`                      | `docker-compose.yml` sets this to `4`              |
| `MAX_CONNECTIONS`  | `1024`                   |                                                    |
| `LOG_MODE`         | `classic`                |                                                    |
| `SSL_CERT_PATH`    | `/app/ssl/cert/cert.pem` |                                                    |
| `SSL_KEY_PATH`     | `/app/ssl/key/key.key`   |                                                    |
| `KEEP_CONFIG`      | `false`                  | Set to `true` to use a mounted `/app/server.conf` unchanged |

For HTTPS, mount your certificate and key as shown in the commented lines of `docker-compose.yml`.

## Building

| Command                            | Result                                                           |
| ---------------------------------- | ---------------------------------------------------------------- |
| `make`                             | Optimised, hardened build (`-O3 -march=native -flto -Werror`) to `./server` |
| `make debug`                       | Debug build (`-g -O0 -DDEBUG`)                                   |
| `make release`                     | The same flags from a clean tree, with the binary stripped       |
| `make asan`                        | Build with AddressSanitizer and UndefinedBehaviorSanitizer       |
| `make tsan`                        | Build with ThreadSanitizer                                       |
| `make pgo`                         | Profile-guided build, trained by running the test suites         |
| `make clean`                       | Remove object files and the binary                               |

Because of `-march=native`, a binary built on one machine may not run on a CPU with fewer
instruction set extensions. Build on the target machine, pass a portable target such as
`make MARCH=x86-64-v2 MTUNE=generic`, or use the Docker image, which is built for x86-64-v2.

## Testing

The tests are black-box: they start a server and talk to it over the network.

```sh
make test                                # HTTP checks on port 18080
make test-tls                            # HTTPS, HTTP/2 and WSS checks on ports 18080 and 18443
make stress                              # 20 s load test, then file descriptor and memory checks
make asan && make test && make test-tls  # the same suites under ASan and UBSan
make tsan && make test && make test-tls  # the same suites under ThreadSanitizer
```

To run a suite under valgrind, build with `make debug` and set `CARBON_TEST_WRAPPER`:

```sh
CARBON_TEST_WRAPPER="valgrind --leak-check=full" tests/run_tests.sh
```

Set `CARBON_TEST_PORT` and `CARBON_TEST_HTTPS_PORT` to use other ports. To run the HTTP checks
against a server that is already running:

```sh
python3 tests/smoke_test.py localhost 8080
```

## Limitations

- Static paths serve only `GET` and `HEAD`. Other methods get `405 Method Not Allowed` and the connection
  is closed.
- A directory is served only through its `index.html` and only when the path ends in `/`. There
  is no redirect from `/docs` to `/docs/`.
- No range requests or directory listings. Conditional requests are limited to `If-None-Match` on
  HTTP/1.1; `If-Modified-Since` is ignored.
- No CGI or virtual hosts. Proxying is limited as described under [Reverse proxy](#reverse-proxy).

## Project layout

```
src/
  server.c          startup, listeners, worker pool, connection dispatch
  conn.c            socket setup and connection I/O over plain sockets or TLS
  tls.c             OpenSSL context and session setup
  http1.c           HTTP/1.1 request parsing and responses
  http2.c           HTTP/2 sessions on top of nghttp2
  websocket.c       WebSocket handshake, frame encoding and the echo handler
  performance.c     task queue and file cache
  idle.c            epoll poller for connections with nothing to do
  proxy.c           reverse proxy to plain-HTTP backends
  http_common.c     helpers shared by the HTTP/1.1 and HTTP/2 code paths
  rate_limit.c      per-IP rate limiting
  config_parser.c   server.conf parser
  server_config.c   configuration defaults
  logging.c         logging and log rotation
tests/              black-box test scripts
www/                default web root
```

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
