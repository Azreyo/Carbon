# Security Policy

## Supported versions

Carbon has no tagged releases yet. Security fixes are made on the `main` branch only, so run a
recent commit from `main`.

## Reporting a vulnerability

Do not report an undisclosed vulnerability in a public issue, pull request or discussion.

Report it privately through GitHub's private vulnerability reporting: open the **Security** tab of
the repository and choose **Report a vulnerability**. Please include:

- the commit you tested
- the `server.conf` settings needed to trigger the problem
- steps to reproduce, or a proof of concept
- the impact you observed (crash, memory disclosure, file read outside the web root, and so on)

The maintainer will acknowledge the report, work with you on a fix and a disclosure date, and
credit you in the fix unless you prefer to stay anonymous.

### Scope

In scope:

- the server code in `src/`
- the Docker image built from this repository's `Dockerfile` and `entrypoint.sh`

Out of scope:

- vulnerabilities in OpenSSL, nghttp2, libmagic or zlib themselves; please report those upstream
- problems that require an attacker to control `server.conf` or write to the web root
- exhausting the connection limit (`max_connections`) from many client addresses, which is a
  known limitation (see [Known limitations](#known-limitations))

## Security measures

### TLS

- TLS 1.2 is the minimum version. SSLv2, SSLv3, TLS 1.0 and TLS 1.1 are disabled.
- TLS 1.3 suites: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`,
  `TLS_AES_128_GCM_SHA256`.
- TLS 1.2 suites: ECDHE with AES-GCM or ChaCha20-Poly1305 only. CBC, RC4, 3DES, export and
  anonymous suites are excluded.
- TLS compression, renegotiation and session tickets are disabled, and the server's cipher order
  is preferred.
- HTTP/2 is only offered over TLS (`h2`). Cleartext HTTP/2 (`h2c`) is not supported.

### Request handling

- Static paths serve only `GET` and `HEAD`. Any other method gets `405` and the connection is
  closed; request bodies are never read. Paths under a `proxy_pass` prefix are handled as
  described under [Reverse proxy](#reverse-proxy).
- Request paths are normalised and then opened with `openat2(RESOLVE_BENEATH)` relative to the web
  root, with a `realpath` check as a fallback on kernels without `openat2`. Neither `..` segments
  nor symlinks can reach files outside the web root.
- Size limits: the request line and headers together may not exceed 16 KB (`431`), and the URL may
  not exceed 2048 bytes (`414`).
- Timeouts: 10 seconds to complete the TLS handshake, 10 seconds to send a full header block,
  5 seconds of idle time between keep-alive requests, and 30 seconds for the client to accept
  data. A keep-alive connection is closed after 100 requests.
- A client that is slow to finish the TLS handshake, to send its request or to read the response
  does not occupy a worker thread. The connection waits in a poller until the socket is ready or
  the timeout above closes it.
- The HTTPS redirect sends the client to the host named in its `Host` header only if that header
  is a plain host name or IP literal; otherwise `server_name` is used.

### Reverse proxy

Requests under a `proxy_pass` prefix are checked more strictly than static ones, to prevent request
smuggling and header spoofing towards the backend. A proxied request is rejected with `400` if it
has:

- both `Content-Length` and `Transfer-Encoding`;
- duplicate `Content-Length` headers with different values, or a non-numeric `Content-Length`;
- a `Transfer-Encoding` other than exactly `chunked`;
- a duplicate `Host` header, or (HTTP/1.1) no `Host` header;
- folded header lines, a header line without a name, or non-token characters before the colon;
- control characters in a header value;
- a path containing `.` or `..` segments (also written as `%2e`), a backslash or `#`.

Chunked request bodies must be in canonical form, without chunk extensions or trailers. Carbon
rewrites the framing headers in one canonical form before forwarding.

Hop-by-hop headers are removed in both directions. Client-sent `X-Forwarded-For`,
`X-Forwarded-Proto`, `X-Forwarded-Host`, `Forwarded` and `X-Real-IP` are dropped and replaced with
values set by Carbon, so a backend can trust them as long as the connection comes from Carbon.
Request bodies are limited by `proxy_max_body`, and a backend that stays silent for longer than
`proxy_timeout` is answered with `504`.

Proxied responses do not receive the security headers listed under
[Response headers](#response-headers); the backend is responsible for them. The connection to the
backend is plain HTTP, so keep backends on a loopback or otherwise trusted network.

### Rate limiting

Requests are counted per IPv4 address in a 60-second window. The limit is computed once at startup
from a base of 100 requests per minute, scaled by CPU count, memory and `max_connections`; the
chosen value is written to the log. Clients over the limit receive `429 Too Many Requests` with
`Retry-After: 60`, on both HTTP/1.1 and HTTP/2. WebSocket upgrade requests count as well. The
counters live in a table of fixed size, so a flood of requests from many addresses cannot make the
server use more memory or more time per request.

### WebSocket

- The upgrade handshake is validated, including `Sec-WebSocket-Key`.
- If the request carries an `Origin` header, its host and port must match the `Host` header;
  otherwise the upgrade is refused with `403`. Pages on other sites therefore cannot open a
  WebSocket to the server from a visitor's browser.
- With `use_https` set, upgrades on the plain HTTP port are redirected like other requests.
- Client frames must be masked, as RFC 6455 requires.
- Frame payloads are limited to 1 MiB.
- Text messages that arrive in a single frame are checked for valid UTF-8; invalid ones close the
  connection with code `1007`.

### Response headers

HTTP/1.1 file and error responses include the headers below. `304 Not Modified` responses, the
WebSocket `101` response and HTTP/2 responses do not carry the full set.

| Header                      | Value                                                  |
| --------------------------- | ------------------------------------------------------ |
| `X-Content-Type-Options`    | `nosniff`                                              |
| `X-Frame-Options`           | `DENY`                                                 |
| `Referrer-Policy`           | `strict-origin-when-cross-origin`                      |
| `Permissions-Policy`        | `geolocation=(), microphone=(), camera=()`             |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`                  |
| `Content-Security-Policy`   | see below                                              |

The Content Security Policy is:

```
default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com;
font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:;
frame-ancestors 'none'; base-uri 'self'; form-action 'self';
```

Pages that load scripts, styles or fonts from other origins will be blocked by this policy. It is
set at compile time in `src/http1.c` (`SECURITY_HEADERS`).

### Build hardening

The default `make` target builds with:

```makefile
-fstack-protector-strong -fstack-clash-protection -fPIE -D_FORTIFY_SOURCE=3
-ftrivial-auto-var-init=zero -fcf-protection=full -fno-strict-overflow
-Wformat -Wformat-security -Werror=format-security
-Wl,-z,relro,-z,now,-z,noexecstack -pie
```

Flags the compiler does not support are skipped.

`make asan` builds with AddressSanitizer and UndefinedBehaviorSanitizer, `make tsan` with
ThreadSanitizer. The test scripts fail on any sanitizer report, and CI runs the test suites and a
load test under both, and under valgrind.

### Docker

The image runs the server as the unprivileged `carbon` user. `docker-compose.yml` additionally
drops all capabilities, sets `no-new-privileges`, mounts the web root read-only and uses a
read-only root filesystem.

## Deployment recommendations

- **Limit exposure.** Carbon listens on all IPv4 interfaces. `server_name` only affects log lines
  and the HTTPS redirect; it does not restrict which address the server binds to. Use a firewall
  or a reverse proxy to control who can reach it.
- **Do not run as root.** To use port 443 without root, either grant the binary the capability
  (`sudo setcap cap_net_bind_service=+ep ./server`) or run Carbon on a high port behind a reverse
  proxy.
- **Use real certificates.** Self-signed certificates are for testing only. Keep the private key
  readable only by the user that runs the server (`chmod 600`).
- **Keep the web root read-only for the server.** The server only needs to read `www_path`.
  Make it owned by a different user, for example:

  ```sh
  find www -type d -exec chmod 755 {} +
  find www -type f -exec chmod 644 {} +
  ```

- **Treat logs as sensitive.** Access lines contain the client IP address, the method and the full
  request target, including any query string. Restrict access to the log directory and avoid
  `log_mode = debug` or `advanced` in production.
- **Enable only what you use.** Leave `enable_websocket` and `enable_http2` off unless you need
  them.
- **Keep dependencies current.** Rebuild Carbon after updating OpenSSL, nghttp2, libmagic or zlib.

## Known limitations

- A client that disconnects while a proxied request is in progress is noticed only when the backend
  answers or `proxy_timeout` expires. Each proxied exchange in flight uses two file descriptors.
- Carbon has not had an external security audit.
- At most `max_connections` connections wait in the poller at a time. This is a global limit, not
  a per-client one, and rate limiting counts requests, not connections. A client that opens that
  many connections and keeps them idle or slow makes further waiting connections fall back to
  occupying a worker thread each. Running behind a reverse proxy that limits connections per
  client mitigates this.
- A WebSocket connection occupies a worker while one frame is being read or written, so a client
  that sends a frame very slowly holds a worker for up to 30 seconds.
- Only IPv4 is supported.
