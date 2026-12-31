#!/usr/bin/env python3
"""Black-box smoke tests for the Carbon HTTP server.

Usage: tests/smoke_test.py [host] [port]

The server must already be running and serving the repo's www/ directory.
Each check prints PASS/FAIL; the exit status is non-zero if any check failed.
"""
import json
import socket
import ssl
import sys
import time
import os
import struct
import base64

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 18080
TIMEOUT = 3.0

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def connect():
    s = socket.create_connection((HOST, PORT), timeout=TIMEOUT)
    return s


def recv_response(s, max_bytes=1 << 20):
    """Read one HTTP response: headers, then Content-Length bytes of body."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            return data, b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    headers = {}
    lines = head.split(b"\r\n")
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.strip().lower().decode()] = v.strip().decode(errors="replace")
    length = int(headers.get("content-length", "0") or 0)
    while len(body) < length and len(body) < max_bytes:
        chunk = s.recv(65536)
        if not chunk:
            break
        body += chunk
    return head, body


def raw_request(payload, keep=False):
    s = connect()
    s.sendall(payload)
    head, body = recv_response(s)
    if keep:
        return s, head, body
    s.close()
    return head, body


def get(path, extra=""):
    return raw_request(
        f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n{extra}Connection: close\r\n\r\n".encode()
    )


def status_of(head):
    try:
        return int(head.split(b" ", 2)[1])
    except Exception:
        return -1


# --- basic serving -----------------------------------------------------------
head, body = get("/")
check("GET / returns 200", status_of(head) == 200, head[:80])
check("GET / body is index.html", b"<html" in body.lower(), body[:60])
check("GET / has security headers", b"X-Content-Type-Options" in head)
check("GET / has a Date header", b"\r\ndate: " in head.lower() and b" GMT" in head, head[:120])

head, body = get("/nonexistent-file.html")
check("GET missing file returns 404", status_of(head) == 404, head[:80])

# Query string must be stripped, not merged into the filename
head, body = get("/index.html?v=123")
check("GET /index.html?v=123 returns 200", status_of(head) == 200, head[:80])

# Directory traversal
for bad in ["/../server.conf", "/..%2fserver.conf", "/%2e%2e/server.conf", "/www/../../server.conf"]:
    head, body = get(bad)
    check(f"traversal {bad} blocked", status_of(head) in (403, 404) and b"port" not in body, head[:80])

# Requesting a directory must not hang or return a bogus body
try:
    head, body = get("/")  # index exists; use a subdir-less path check below
    s = connect()
    s.sendall(b"GET /. HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    head, body = recv_response(s)
    s.close()
    check("GET directory does not return 200", status_of(head) != 200, head[:80])
except socket.timeout:
    check("GET directory does not hang", False, "timed out")

# Malformed request line
head, body = raw_request(b"\r\n\r\n")
check("empty request line returns 400", status_of(head) == 400, head[:80])

# --- conditional requests ----------------------------------------------------
head, body = get("/index.html")
etag = None
for line in head.split(b"\r\n"):
    if line.lower().startswith(b"etag:"):
        etag = line.split(b":", 1)[1].strip().decode()
check("200 response carries an ETag", etag is not None)
if etag:
    # Ask twice: the second request is likely served from the mmap cache.
    for i in range(2):
        head, body = get("/index.html", f"If-None-Match: {etag}\r\n")
        check(f"If-None-Match returns well-formed 304 (try {i + 1})",
              status_of(head) == 304 and b"\\r\\n" not in head and body == b"", head[:120])

# --- gzip ------------------------------------------------------------------
head, body = get("/index.html")
check("no gzip without Accept-Encoding", b"content-encoding: gzip" not in head.lower())
head, body = get("/index.html", "Accept-Encoding: gzip;q=0, identity\r\n")
check("no gzip for Accept-Encoding: gzip;q=0", b"content-encoding: gzip" not in head.lower())
head, body = get("/index.html", "Accept-Encoding: gzip\r\n")
head, body = get("/index.html", "Accept-Encoding: gzip\r\n")  # second hit -> cached path
if b"content-encoding: gzip" in head.lower():
    import gzip
    try:
        check("gzip body decompresses", b"<html" in gzip.decompress(body).lower())
    except Exception as e:  # noqa
        check("gzip body decompresses", False, str(e))

# --- keep-alive -------------------------------------------------------------
s = connect()
ok = True
for i in range(3):
    s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
    try:
        head, body = recv_response(s)
    except socket.timeout:
        ok = False
        break
    if status_of(head) != 200:
        ok = False
        break
s.close()
check("3 requests on one keep-alive connection", ok)

# An HTTP/1.0 client that asks for keep-alive: the last response the server
# gives on a connection must say "close" and nothing else, or the client
# sends its next request into a connection that is going away
s = connect()
first = last = None
for i in range(100):
    try:
        s.sendall(f"GET /index.html HTTP/1.0\r\nHost: {HOST}\r\n"
                  f"Connection: Keep-Alive\r\n\r\n".encode())
        head, body = recv_response(s)
    except (socket.timeout, OSError):
        break
    tokens = [v.strip().lower() for line in head.split(b"\r\n")[1:]
              if line.lower().startswith(b"connection:")
              for v in line.split(b":", 1)[1].decode().split(",")]
    if i == 0:
        first = tokens
    last = (i + 1, status_of(head), tokens)
    if "close" in tokens:
        break
try:
    closed = s.recv(1) == b""
except (socket.timeout, OSError):
    closed = False
s.close()
check("HTTP/1.0 keep-alive is granted", first == ["keep-alive"], first)
check("HTTP/1.0 keep-alive ends with \"Connection: close\" alone and a closed connection",
      last is not None and last[1] == 200 and last[2] == ["close"] and closed, f"{last}, {closed}")

# Request split across two TCP segments
s = connect()
s.sendall(b"GET /index.html HTTP/1.1\r\nHo")
time.sleep(0.3)
s.sendall(f"st: {HOST}\r\nConnection: close\r\n\r\n".encode())
try:
    head, body = recv_response(s)
    check("fragmented request is served", status_of(head) == 200, head[:80])
except socket.timeout:
    check("fragmented request is served", False, "timed out")
s.close()

# --- worker-pool exhaustion ---------------------------------------------------
# Every connection used to kill its worker thread via pthread_exit(). Open many
# sequential connections (more than any plausible pool size) and make sure the
# server still answers.
N = 2 * (os.cpu_count() or 4) + 8
alive = True
for i in range(N):
    try:
        head, body = get("/index.html")
        if status_of(head) != 200:
            alive = False
            break
    except (socket.timeout, ConnectionError):
        alive = False
        break
check(f"server still serves after {N} sequential connections", alive, f"died at connection {i + 1}")

# Idle connections must not block the server forever: open a bunch of sockets
# that send nothing, then verify a real request still succeeds within the
# server's timeout window.
idle = []
for i in range(N):
    try:
        idle.append(socket.create_connection((HOST, PORT), timeout=TIMEOUT))
    except OSError:
        break
t0 = time.time()
served = False
deadline = t0 + 20
while time.time() < deadline:
    try:
        s = socket.create_connection((HOST, PORT), timeout=TIMEOUT)
        s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
        head, body = recv_response(s)
        s.close()
        if status_of(head) == 200:
            served = True
            break
    except (socket.timeout, ConnectionError):
        time.sleep(0.5)
for s in idle:
    s.close()
check(f"request served while {len(idle)} idle connections are open",
      served, f"not served within {int(time.time() - t0)}s")

# Keep-alive connections that are waiting for their next request must not
# occupy workers: with more of them open than the test server has workers, a
# new request is still served at once, and a parked connection can be reused.
parked = []
for i in range(24):
    try:
        s = connect()
        s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        head, body = recv_response(s)
        if status_of(head) == 200:
            parked.append(s)
        else:
            s.close()
    except (socket.timeout, OSError):
        break
t0 = time.time()
try:
    head, body = get("/index.html")
    fresh_ok = status_of(head) == 200 and time.time() - t0 < 1.0
except (socket.timeout, ConnectionError):
    fresh_ok = False
check(f"new request served at once while {len(parked)} keep-alive connections are idle",
      fresh_ok, f"took {time.time() - t0:.2f}s")
reuse_ok = bool(parked)
for s in parked[:3] + parked[-3:]:
    try:
        s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        head, body = recv_response(s)
        reuse_ok = reuse_ok and status_of(head) == 200
    except (socket.timeout, OSError):
        reuse_ok = False
for s in parked:
    s.close()
check("idle keep-alive connections can be reused", reuse_ok)

# --- websocket echo -----------------------------------------------------------
ws_ok = False
try:
    s = connect()
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head, _ = recv_response(s)
    ws_ok = status_of(head) == 101
    if ws_ok:
        msg = b"hello carbon"
        mask = os.urandom(4)
        frame = bytes([0x81, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg))
        s.sendall(frame)
        reply = b""
        while len(reply) < 2 + len(msg):
            chunk = s.recv(1024)
            if not chunk:
                break
            reply += chunk
        ws_ok = reply[:2] == bytes([0x81, len(msg)]) and reply[2:] == msg
        # Unmasked client frame must be rejected with close code 1002
        if ws_ok:
            s.sendall(bytes([0x81, 3]) + b"abc")
            reply = s.recv(64)
            ws_ok = reply[:2] == bytes([0x88, 2]) and reply[2:4] == struct.pack("!H", 1002)
        # close frame
        s.sendall(bytes([0x88, 0x80 | 2]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(struct.pack("!H", 1000))))
    s.close()
    check("websocket upgrade + text echo", ws_ok, head[:80])
except (socket.timeout, ConnectionError) as e:
    check("websocket upgrade + text echo", False, str(e))


# A browser page from another site must not be able to open a WebSocket here
def ws_upgrade_status(origin):
    s = connect()
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Origin: {origin}\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head, _ = recv_response(s)
    s.close()
    return status_of(head)


if ws_ok:
    try:
        check("WebSocket upgrade from the site's own origin is accepted",
              ws_upgrade_status(f"http://{HOST}") == 101)
        check("WebSocket upgrade from a foreign origin is refused",
              ws_upgrade_status("http://evil.example") == 403)
        check("WebSocket upgrade from an opaque origin is refused", ws_upgrade_status("null") == 403)
    except (socket.timeout, ConnectionError) as e:
        check("WebSocket origin checks", False, str(e))

# WebSocket connections that are waiting for a frame must not occupy workers:
# with more of them open than the test server has workers, a new request is
# still served at once and every connection still echoes.
def ws_open():
    s = connect()
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    head, _ = recv_response(s)
    if status_of(head) != 101:
        s.close()
        return None
    return s


def ws_echo(s, msg):
    mask = os.urandom(4)
    s.sendall(bytes([0x82, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
    reply = b""
    while len(reply) < 2 + len(msg):
        chunk = s.recv(1024)
        if not chunk:
            break
        reply += chunk
    return reply == bytes([0x82, len(msg)]) + msg


try:
    idle_ws = []
    for i in range(12):
        s = ws_open()
        if s is None:
            break
        idle_ws.append(s)
    if idle_ws:
        time.sleep(0.2)
        t0 = time.time()
        head, body = get("/index.html")
        check(f"new request served at once while {len(idle_ws)} WebSocket connections are idle",
              status_of(head) == 200 and time.time() - t0 < 1.0, f"took {time.time() - t0:.2f}s")
        check("idle WebSocket connections still echo",
              all(ws_echo(s, b"ping %d" % i) and ws_echo(s, b"again") for i, s in enumerate(idle_ws)))
    for s in idle_ws:
        s.close()
except (socket.timeout, OSError) as e:
    check("idle WebSocket connections", False, str(e))

# --- methods ----------------------------------------------------------------
head, body = raw_request(f"HEAD /index.html HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
check("HEAD returns 200 with empty body", status_of(head) == 200 and body == b"", head[:80])
head, body = raw_request(f"POST /index.html HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 3\r\n\r\nabc".encode())
check("POST returns 405 with Allow header", status_of(head) == 405 and b"allow:" in head.lower(), head[:80])
head, body = raw_request(f"GET /index.html HTTP/2.0\r\nHost: {HOST}\r\n\r\n".encode())
check("unsupported HTTP version returns 505", status_of(head) == 505, head[:80])

# --- files created by run_tests.sh (skipped when absent) -----------------------
head, body = get("/escape.conf")
if status_of(head) != 404:
    check("symlink escaping the web root is refused", status_of(head) == 403 and b"port" not in body, head[:80])
head, body = get("/.well-known/acme-challenge/token")
if status_of(head) == 200:
    check("a file below /.well-known/ is served", body == b"token\n", body[:80])
    for hidden in ("/.env", "/.git/config", "/%2eenv", "/.git%2fconfig", "//.env"):
        head, body = get(hidden)
        check(f"hidden file {hidden} is not served",
              status_of(head) in (403, 404) and b"HIDDEN" not in body, head[:80])
    head, _ = get("/.env")
    missing, _ = get("/.nothing")
    check("a hidden file is answered like one that does not exist",
          status_of(head) == status_of(missing) == 404, (head[:30], missing[:30]))
head, body = get("/future.txt")
if status_of(head) != 404:
    check("a file dated after the year 9999 is served, without Last-Modified",
          status_of(head) == 200 and body == b"far\n" and b"last-modified" not in head.lower()
          and b"etag" in head.lower(), head[:200])
    head, body = get("/index.html")
    check("... and the server is still there", status_of(head) == 200, head[:80])
head, body = get("/subdir")
if status_of(head) != 404:
    check("directory request returns 403", status_of(head) == 403, head[:80])
    head, body = get("/subdir/")
    check("directory with trailing slash serves its index.html",
          status_of(head) == 200 and body == b"subdir index\n", head[:80])
head, body = get("/a+b.txt")
if status_of(head) != 404:
    check("file name with a plus sign is served", status_of(head) == 200 and body == b"plus\n", head[:80])
    head, body = get("/a%2Bb.txt")
    check("the same name percent-encoded is served", status_of(head) == 200 and body == b"plus\n", head[:80])
head, body = get("/ab.txt")
check("characters are not dropped from the path", status_of(head) == 404, head[:80])

s = connect()
s.settimeout(30)
s.sendall(f"GET /large.bin HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
head, body = recv_response(s, max_bytes=16 << 20)
s.close()
if status_of(head) == 200:
    check("8MB file served completely via sendfile", len(body) == 8388608, f"got {len(body)} bytes")
    # Client that disconnects mid-transfer must not kill the server (SIGPIPE)
    for i in range(3):
        s = connect()
        s.sendall(f"GET /large.bin HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        s.recv(1024)
        s.close()
    time.sleep(0.5)

# --- reverse proxy (needs tests/proxy_backend.py behind /proxy/ and nothing behind /dead/) ---
class ProxyConn:
    """Raw HTTP/1.1 client connection that can read several responses in turn."""

    def __init__(self, timeout=5.0):
        self.s = socket.create_connection((HOST, PORT), timeout=timeout)
        self.buf = bytearray()

    def close(self):
        self.s.close()

    def send(self, data):
        self.s.sendall(data)

    def _more(self):
        chunk = self.s.recv(1 << 16)
        if not chunk:
            raise EOFError("connection closed")
        self.buf += chunk

    def _line(self):
        while b"\r\n" not in self.buf:
            self._more()
        i = self.buf.index(b"\r\n")
        line = bytes(self.buf[:i])
        del self.buf[:i + 2]
        return line

    def _exact(self, n):
        while len(self.buf) < n:
            self._more()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def response(self, method="GET"):
        """Returns (status, headers dict with lower-case names, body, closed_by_peer)."""
        while b"\r\n\r\n" not in self.buf:
            self._more()
        i = self.buf.index(b"\r\n\r\n")
        head = bytes(self.buf[:i]).split(b"\r\n")
        del self.buf[:i + 4]
        status = int(head[0].split(b" ", 2)[1])
        headers = {}
        for line in head[1:]:
            k, _, v = line.partition(b":")
            headers[k.strip().lower().decode()] = v.strip().decode(errors="replace")
        closed = False
        if method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            body = b""
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            body = b""
            while True:
                size = int(self._line().split(b";", 1)[0], 16)
                if size == 0:
                    while self._line():  # trailers
                        pass
                    break
                body += self._exact(size)
                if self._exact(2) != b"\r\n":
                    raise ValueError("bad chunk terminator")
        elif "content-length" in headers:
            body = self._exact(int(headers["content-length"]))
        else:
            while True:
                try:
                    self._more()
                except EOFError:
                    break
            body = bytes(self.buf)
            self.buf.clear()
            closed = True
        return status, headers, body, closed

    def at_eof(self, wait=TIMEOUT):
        """True if the peer closes the connection within `wait` seconds."""
        self.s.settimeout(wait)
        try:
            return self.s.recv(1) == b""
        except socket.timeout:
            return False
        except ConnectionError:
            return True


def preq(method, path, headers=(), body=b"", close=False, host="example.test"):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}"] + list(headers)
    if close:
        lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def pone(raw, method="GET", timeout=5.0):
    c = ProxyConn(timeout)
    try:
        c.send(raw)
        return c.response(method)
    finally:
        c.close()


def proxy_check(name):
    """Run the decorated function now; it returns (condition, detail)."""
    def deco(fn):
        try:
            cond, detail = fn()
        except (EOFError, OSError, ValueError, KeyError, IndexError) as e:
            cond, detail = False, f"{type(e).__name__}: {e}"
        check(name, cond, detail)
        return fn
    return deco


try:
    head, body = get("/proxy/ping")
    proxy_present = b"x-test-backend: 1" in head.lower()
except (socket.timeout, OSError):
    proxy_present = False

if not proxy_present:
    print("[SKIP] reverse-proxy checks (no test backend behind /proxy/)")
else:
    PX_CHUNKED = b"alpha-" + b"bravo-" * 50 + b"charlie-" + b"delta"
    PX_CLOSE = b"close-delimited body " * 20
    PX_LARGE = 5 * 1024 * 1024

    @proxy_check("proxy: GET /proxy/ping reaches the backend")
    def _():
        st, h, b, _c = pone(preq("GET", "/proxy/ping", close=True))
        return st == 200 and b == b"pong" and h.get("x-test-backend") == "1", f"{st} {b[:40]!r}"

    @proxy_check("proxy: prefix is replaced and the query string kept")
    def _():
        st, h, b, _c = pone(preq("GET", "/proxy/echo?x=1&y=a%20b", close=True))
        d = json.loads(b)
        return st == 200 and d["path"] == "/echo?x=1&y=a%20b" and d["method"] == "GET", f"{st} {d}"

    @proxy_check("proxy: forwarded headers are rewritten, hop-by-hop headers removed")
    def _():
        raw = preq("GET", "/proxy/echo", close=False, headers=[
            "X-Forwarded-For: 6.6.6.6", "X-Forwarded-Proto: spoofed", "X-Forwarded-Host: evil.test",
            "Connection: X-Foo, close", "X-Foo: bar", "X-Custom: keepme", "Keep-Alive: timeout=5",
            "Proxy-Connection: keep-alive", "TE: trailers", "Upgrade: foo", "Trailer: X-Bar",
            "Proxy-Authorization: Basic eDp5"])
        c = ProxyConn()
        try:
            c.send(raw)
            st, _h, b, _c = c.response()
            my_ip = c.s.getsockname()[0]
        finally:
            c.close()
        h = json.loads(b)["headers"]
        problems = []
        if h.get("x-forwarded-for") != my_ip:
            problems.append(f"x-forwarded-for={h.get('x-forwarded-for')!r}")
        if h.get("x-forwarded-proto") != "http":
            problems.append(f"x-forwarded-proto={h.get('x-forwarded-proto')!r}")
        if h.get("x-forwarded-host") != "example.test":
            problems.append(f"x-forwarded-host={h.get('x-forwarded-host')!r}")
        if h.get("host") != "example.test":
            problems.append(f"host={h.get('host')!r}")
        if h.get("connection", "").lower() != "close":
            problems.append(f"connection={h.get('connection')!r}")
        if h.get("x-custom") != "keepme":
            problems.append("x-custom lost")
        for name in ("x-foo", "keep-alive", "proxy-connection", "te", "upgrade", "trailer",
                     "proxy-authorization"):
            if name in h:
                problems.append(f"{name} forwarded")
        return st == 200 and not problems, "; ".join(problems) or st

    # What a backend may take for the word of its proxy about the client
    PX_CLAIMS = ("X-Forwarded-Port: 443", "X-Forwarded-Prefix: /admin", "X-Forwarded-Server: evil.test",
                 "X-Forwarded-Ssl: on", "X-Forwarded-Scheme: https", "X-Forwarded-Uri: /admin",
                 "X-Forwarded-Not-Invented-Yet: 1", "X-Forwarded: for=6.6.6.6",
                 "Forwarded: for=6.6.6.6;proto=https", "Forwarded-For: 6.6.6.6", "X-Real-IP: 6.6.6.6",
                 "X-Client-IP: 6.6.6.6", "X-Cluster-Client-IP: 6.6.6.6", "True-Client-IP: 6.6.6.6",
                 "X-Original-URL: /admin", "X-Original-URI: /admin", "X-Rewrite-URL: /admin",
                 "X-Original-Host: evil.test", "X-Host: evil.test", "X-HTTP-Host-Override: evil.test")

    @proxy_check("proxy: client-sent forwarding, client address and URL override headers are removed")
    def _():
        st, _h, b, _c = pone(preq("GET", "/proxy/echo", close=True,
                                  headers=PX_CLAIMS + ("X-Forward: kept", "X-Custom: kept")))
        h = json.loads(b)["headers"]
        passed_on = [line.split(":")[0] for line in PX_CLAIMS if line.split(":")[0].lower() in h]
        kept = h.get("x-forward") == "kept" and h.get("x-custom") == "kept"
        own = sorted(name for name in h if name.startswith("x-forwarded"))
        return (st == 200 and not passed_on and kept
                and own == ["x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"]), \
            f"{st} passed on: {passed_on} kept: {kept} own: {own}"

    @proxy_check("proxy: POST with Content-Length body is forwarded")
    def _():
        payload = b"hello world"
        st, _h, b, _c = pone(preq("POST", "/proxy/echo", close=True, body=payload,
                                  headers=[f"Content-Length: {len(payload)}"]))
        d = json.loads(b)
        return (st == 200 and d["method"] == "POST" and d["body"] == "hello world"
                and d["headers"].get("content-length") == "11"), f"{st} {d}"

    @proxy_check("proxy: POST with chunked body is forwarded chunked")
    def _():
        st, _h, b, _c = pone(preq("POST", "/proxy/echo", close=True, headers=["Transfer-Encoding: chunked"],
                                  body=b"3\r\nhel\r\n2\r\nlo\r\n6\r\n world\r\n0\r\n\r\n"))
        d = json.loads(b)
        return (st == 200 and d["body"] == "hello world"
                and d["headers"].get("transfer-encoding", "").lower() == "chunked"), f"{st} {d}"

    @proxy_check("proxy: binary POST body survives intact")
    def _():
        payload = bytes(range(256)) * 100
        st, _h, b, _c = pone(preq("POST", "/proxy/echo", close=True, body=payload,
                                  headers=[f"Content-Length: {len(payload)}"]))
        return st == 200 and json.loads(b)["body"].encode("latin-1") == payload, st

    for meth in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        @proxy_check(f"proxy: {meth} is forwarded")
        def _(meth=meth):
            payload = b"" if meth in ("DELETE", "OPTIONS") else b"data-" + meth.encode()
            hdrs = [f"Content-Length: {len(payload)}"] if payload else []
            st, _h, b, _c = pone(preq(meth, "/proxy/echo?m=1", close=True, body=payload, headers=hdrs))
            d = json.loads(b)
            return (st == 200 and d["method"] == meth and d["body"] == payload.decode()), f"{st} {d}"

    @proxy_check("proxy: POST on a static path is still 405")
    def _():
        st, h, _b, _c = pone(preq("POST", "/index.html", close=True, body=b"abc",
                                  headers=["Content-Length: 3"]))
        return st == 405, st

    @proxy_check("proxy: chunked response is relayed intact")
    def _():
        st, h, b, _c = pone(preq("GET", "/proxy/chunked", close=True))
        return st == 200 and b == PX_CHUNKED and h.get("x-test-backend") == "1", f"{st} {len(b)} bytes"

    @proxy_check("proxy: close-delimited response is relayed and the client connection closed")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/proxy/close"))  # keep-alive requested
            st, _h, b, closed = c.response()
        finally:
            c.close()
        return st == 200 and b == PX_CLOSE, f"{st} {len(b)} bytes"

    @proxy_check("proxy: client connection is closed after a close-delimited response")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/proxy/close"))
            st, _h, b, closed = c.response()
            # response() read to EOF, so the server did close; a second request must fail
            try:
                c.send(preq("GET", "/proxy/ping"))
                c.s.settimeout(TIMEOUT)
                more = c.s.recv(1)
            except OSError:
                more = b""
        finally:
            c.close()
        return closed and more == b"", f"closed={closed} more={more!r}"

    @proxy_check("proxy: 5 MB Content-Length response arrives complete and correct")
    def _():
        st, h, b, _c = pone(preq("GET", "/proxy/large", close=True), timeout=30)
        expected = (bytes(range(251)) * (PX_LARGE // 251 + 1))[:PX_LARGE]
        return (st == 200 and h.get("content-length") == str(PX_LARGE) and b == expected), \
            f"{st} {len(b)} bytes"

    @proxy_check("proxy: HEAD has no body and does not poison the connection")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("HEAD", "/proxy/ping") + preq("HEAD", "/proxy/chunked") + preq("GET", "/proxy/ping"))
            r1 = c.response("HEAD")
            r2 = c.response("HEAD")
            r3 = c.response()
        finally:
            c.close()
        return (r1[0] == 200 and r1[2] == b"" and r2[0] == 200 and r2[2] == b""
                and r3[0] == 200 and r3[2] == b"pong"), f"{r1[0]} {r2[0]} {r3[0]} {r3[2]!r}"

    for code in (204, 304):
        @proxy_check(f"proxy: backend {code} has no body and keep-alive continues")
        def _(code=code):
            c = ProxyConn()
            try:
                c.send(preq("GET", f"/proxy/status/{code}") + preq("GET", "/proxy/ping"))
                r1 = c.response()
                r2 = c.response()
            finally:
                c.close()
            return r1[0] == code and r1[2] == b"" and r2[0] == 200 and r2[2] == b"pong", f"{r1[0]} {r2[0]}"

    @proxy_check("proxy: 302 is passed through with its Location unchanged")
    def _():
        st, h, _b, _c = pone(preq("GET", "/proxy/redirect", close=True))
        return st == 302 and h.get("location") == "/proxy/ping", f"{st} {h.get('location')}"

    for code in (404, 500):
        @proxy_check(f"proxy: backend {code} is passed through")
        def _(code=code):
            st, h, b, _c = pone(preq("GET", f"/proxy/status/{code}", close=True))
            return st == code and b == b"status %d" % code and h.get("x-test-backend") == "1", f"{st} {b[:40]!r}"

    @proxy_check("proxy: two proxied requests on one keep-alive connection")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/proxy/ping"))
            r1 = c.response()
            c.send(preq("GET", "/proxy/echo?second=1"))
            r2 = c.response()
        finally:
            c.close()
        return (r1[0] == 200 and r1[2] == b"pong" and r2[0] == 200
                and json.loads(r2[2])["path"] == "/echo?second=1"), f"{r1[0]} {r2[0]}"

    @proxy_check("proxy: keep-alive continues after a chunked proxied response")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/proxy/chunked"))
            r1 = c.response()
            c.send(preq("GET", "/proxy/ping"))
            r2 = c.response()
        finally:
            c.close()
        return r1[2] == PX_CHUNKED and r2[0] == 200 and r2[2] == b"pong", f"{r1[0]} {r2[0]}"

    @proxy_check("proxy: proxied request followed by a pipelined static request")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/proxy/ping") + preq("GET", "/index.html", close=True))
            r1 = c.response()
            r2 = c.response()
        finally:
            c.close()
        return (r1[0] == 200 and r1[2] == b"pong" and r2[0] == 200
                and b"<html" in r2[2].lower()), f"{r1[0]} {r2[0]}"

    @proxy_check("proxy: static request followed by a pipelined proxied request")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("GET", "/index.html") + preq("GET", "/proxy/ping", close=True))
            r1 = c.response()
            r2 = c.response()
        finally:
            c.close()
        return r1[0] == 200 and r2[0] == 200 and r2[2] == b"pong", f"{r1[0]} {r2[0]}"

    @proxy_check("proxy: unreachable backend returns 502")
    def _():
        st, _h, _b, _c = pone(preq("GET", "/dead/ping", close=True))
        return st == 502, st

    @proxy_check("proxy: silent backend returns 504 after about proxy_timeout (2 s), not 5")
    def _():
        t0 = time.time()
        st, _h, _b, _c = pone(preq("GET", "/proxy/slow", close=True), timeout=10)
        dt = time.time() - t0
        return st == 504 and 1.5 <= dt <= 4.5, f"status {st} after {dt:.1f}s"

    @proxy_check("proxy: backend that stalls in its body is cut off after about proxy_timeout (2 s)")
    def _():
        c = ProxyConn(10)
        try:
            t0 = time.time()
            c.send(preq("GET", "/proxy/stall", close=True))
            got = b""
            try:
                while True:
                    chunk = c.s.recv(1 << 16)
                    if not chunk:
                        break
                    got += chunk
            except ConnectionError:
                pass  # cut off with a reset
            dt = time.time() - t0
        finally:
            c.close()
        head, _, body = got.partition(b"\r\n\r\n")
        return (head.startswith(b"HTTP/1.1 200 ") and body == b"first-" and 1.5 <= dt <= 4.5), \
            f"{head[:15]!r} body {body!r} after {dt:.1f}s"

    @proxy_check("proxy: Content-Length body over proxy_max_body returns 413")
    def _():
        payload = b"x" * 70000  # limit is 65536 in run_tests.sh
        c = ProxyConn(10)
        try:
            c.send(preq("POST", "/proxy/echo", body=payload, headers=[f"Content-Length: {len(payload)}"]))
            st = c.response()[0]
        finally:
            c.close()
        return st == 413, st

    @proxy_check("proxy: chunked body over proxy_max_body returns 413")
    def _():
        chunk = b"y" * 10000
        body = b"".join(b"%x\r\n" % len(chunk) + chunk + b"\r\n" for _ in range(7)) + b"0\r\n\r\n"
        c = ProxyConn(10)
        try:
            c.send(preq("POST", "/proxy/echo", body=body, headers=["Transfer-Encoding: chunked"]))
            st = c.response()[0]
        finally:
            c.close()
        return st == 413, st

    @proxy_check("proxy: body just under proxy_max_body is accepted")
    def _():
        payload = b"z" * 60000
        st, _h, b, _c = pone(preq("POST", "/proxy/echo", close=True, body=payload,
                                  headers=[f"Content-Length: {len(payload)}"]), timeout=10)
        return st == 200 and len(json.loads(b)["body"]) == len(payload), st

    # RFC 9112 6.1 allows two safe answers to a request with both headers:
    # refuse it, or read it as chunked and close the connection afterwards.
    # Either way no second request may be served from what follows.
    @proxy_check("proxy: Content-Length plus Transfer-Encoding is refused or ends the connection")
    def _():
        c = ProxyConn()
        try:
            c.send(preq("POST", "/proxy/echo", body=b"5\r\nhello\r\n0\r\n\r\n",
                        headers=["Content-Length: 15", "Transfer-Encoding: chunked"])
                   + preq("GET", "/proxy/ping"))
            st, _h, b, closed = c.response()
            if st == 400:
                return True, st
            read_as_chunked = st == 200 and json.loads(b)["body"] == "hello"
            return read_as_chunked and (closed or c.at_eof()), (st, bytes(c.buf[:40]))
        finally:
            c.close()

    @proxy_check("proxy: two different Content-Length headers return 400")
    def _():
        st = pone(preq("POST", "/proxy/echo", close=True, body=b"hello",
                       headers=["Content-Length: 5", "Content-Length: 4"]))[0]
        return st == 400, st

    @proxy_check("proxy: Transfer-Encoding other than chunked returns 400")
    def _():
        st = pone(preq("POST", "/proxy/echo", close=True, body=b"5\r\nhello\r\n0\r\n\r\n",
                       headers=["Transfer-Encoding: gzip, chunked"]))[0]
        return st == 400, st

    for bad in ("/proxy/../x", "/proxy/%2e%2e/x", "/proxy/a/%2E%2e/x", "/proxy/a/../../x"):
        @proxy_check(f"proxy: '..' segment in {bad} returns 400")
        def _(bad=bad):
            st, _h, b, _c = pone(preq("GET", bad, close=True))
            return st == 400 and "x-test-backend" not in _h, st

    # Paths a backend could read as leaving the prefix: an encoded slash or
    # backslash, and ".." with a path parameter (Tomcat, Jetty)
    for bad in ("/proxy/..;/x", "/proxy/a/..;v=1/..;/x", "/proxy/.;/x", "/proxy/%2e%2e;a/x",
                "/proxy/a%2f..%2f..%2fx", "/proxy/a%2Fb", "/proxy/a%5c..%5c..%5cx", "/proxy/a%5Cb"):
        @proxy_check(f"proxy: {bad} returns 400 and does not reach the backend")
        def _(bad=bad):
            st, _h, b, _c = pone(preq("GET", bad, close=True))
            return st == 400 and "x-test-backend" not in _h, st

    for good in ("/proxy/echo;v=1/a;b?next=%2Fx%5c..%2f", "/proxy/echo/..a/b..;x/...?..;/.."):
        @proxy_check(f"proxy: {good} is forwarded as it is")
        def _(good=good):
            st, _h, b, _c = pone(preq("GET", good, close=True))
            return st == 200 and json.loads(b)["path"] == good[len("/proxy"):], f"{st} {b[:80]!r}"

    @proxy_check("proxy: server still serves static files after the proxy checks")
    def _():
        st, _h, b, _c = pone(preq("GET", "/index.html", close=True))
        return st == 200 and b"<html" in b.lower(), st

# Server must still be alive after all that
try:
    head, body = get("/index.html")
    check("server alive at end", status_of(head) == 200)
except (socket.timeout, ConnectionError) as e:
    check("server alive at end", False, str(e))

print()
if failures:
    print(f"{len(failures)} check(s) failed:")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("all checks passed")
