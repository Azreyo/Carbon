#!/usr/bin/env python3
"""Black-box smoke tests for the Carbon HTTP server.

Usage: tests/smoke_test.py [host] [port]

The server must already be running and serving the repo's www/ directory.
Each check prints PASS/FAIL; the exit status is non-zero if any check failed.
"""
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
