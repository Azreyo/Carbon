#!/usr/bin/env python3
"""Checks that slow clients do not occupy the Carbon server's worker threads.

Usage: tests/slow_client_test.py [host] [port] [--tls]

The server under test should have fewer workers than CLIENTS (the test
scripts start it with 4) and must serve /large.bin, a file larger than the
socket buffers. Each scenario opens CLIENTS connections that stall in one
particular way, then expects a new request to be answered at once:

  - a request whose header block is never finished
  - a large response the client does not read
  - with --tls, a TLS handshake that stops half way

The stalled connections must then still work once the client carries on.
The exit status is non-zero if any check failed.
"""
import hashlib
import socket
import ssl
import sys
import threading
import time

args = [a for a in sys.argv[1:] if not a.startswith("--")]
HOST = args[0] if len(args) > 0 else "127.0.0.1"
PORT = int(args[1]) if len(args) > 1 else 18080
TLS = "--tls" in sys.argv
CLIENTS = 12
TIMEOUT = 20.0

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def tcp(rcvbuf=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if rcvbuf:
        # A small receive buffer makes the server's send buffer fill up early
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(TIMEOUT)
    s.connect((HOST, PORT))
    return s


def connect(rcvbuf=0):
    s = tcp(rcvbuf)
    if TLS:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(s)
    return s


def read_response(s):
    """Returns (status, body)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            return 0, b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split()[1])
    length = 0
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            length = int(value)
    parts = [body]
    received = len(body)
    while received < length:
        chunk = s.recv(min(1 << 20, length - received))
        if not chunk:
            break
        parts.append(chunk)
        received += len(chunk)
    return status, b"".join(parts)


def get(path):
    s = connect()
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
        return read_response(s)
    finally:
        s.close()


def served_at_once(name):
    started = time.time()
    try:
        status, _ = get("/index.html")
    except OSError as e:
        check(name, False, str(e))
        return
    elapsed = time.time() - started
    check(name, status == 200 and elapsed < 1.0, f"status {status} after {elapsed:.2f}s")


try:
    status, reference = get("/large.bin")
except OSError as e:
    print(f"cannot reach {HOST}:{PORT}: {e}")
    raise SystemExit(1)
if status != 200 or len(reference) < 1 << 20:
    print("[SKIP] slow client checks (no /large.bin of at least 1 MB in the web root)")
    raise SystemExit(0)
reference_digest = hashlib.md5(reference).hexdigest()

# A client that trickles its request must be cut off when the time allowed
# for a header block is up. Runs alongside the other scenarios.
trickle_result = {}


def trickle():
    try:
        s = connect()
        s.settimeout(1.0)
        started = time.time()
        s.sendall(b"GET /index.html HTTP/1.1\r\n")
        reply = None
        while time.time() - started < 30:
            try:
                s.sendall(b"X-Slow: 1\r\n")
                reply = s.recv(4096)
                break
            except socket.timeout:
                continue
            except OSError:
                reply = b""
                break
        trickle_result["seconds"] = time.time() - started
        trickle_result["reply"] = reply
        s.close()
    except OSError as e:
        trickle_result["error"] = str(e)


trickler = threading.Thread(target=trickle, daemon=True)
trickler.start()

# --- unfinished requests -------------------------------------------------------
stalled = []
try:
    for _ in range(CLIENTS):
        s = connect()
        s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\n".encode())
        stalled.append(s)
    time.sleep(0.3)
    served_at_once(f"new request served at once while {CLIENTS} requests are half sent")
    finished = 0
    for s in stalled:
        s.sendall(b"\r\n")
        status, _ = read_response(s)
        finished += status == 200
    check("half-sent requests are answered once they are completed",
          finished == CLIENTS, f"{finished} of {CLIENTS}")
except OSError as e:
    check("unfinished requests", False, str(e))
for s in stalled:
    s.close()

# --- responses nobody reads ----------------------------------------------------
stalled = []
try:
    for _ in range(CLIENTS):
        s = connect(rcvbuf=8192)
        s.sendall(f"GET /large.bin HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        stalled.append(s)
    time.sleep(0.5)
    served_at_once(f"new request served at once while {CLIENTS} clients do not read their response")
    intact = 0
    for s in stalled:
        status, body = read_response(s)
        intact += status == 200 and hashlib.md5(body).hexdigest() == reference_digest
    check("responses that were held back arrive complete", intact == CLIENTS, f"{intact} of {CLIENTS}")
    # The connection is still usable afterwards
    s = stalled[0]
    s.sendall(f"GET /index.html HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
    status, _ = read_response(s)
    check("connection is reusable after a held-back response", status == 200, f"status {status}")
except OSError as e:
    check("responses nobody reads", False, str(e))
for s in stalled:
    s.close()

# --- TLS handshakes that stop half way -----------------------------------------
if TLS:
    stalled = []
    try:
        for _ in range(CLIENTS):
            s = tcp()
            s.sendall(b"\x16\x03\x01\x02\x00\x01\x00")  # Start of a ClientHello record
            stalled.append(s)
        time.sleep(0.3)
        served_at_once(f"new request served at once while {CLIENTS} TLS handshakes are stalled")
    except OSError as e:
        check("stalled TLS handshakes", False, str(e))
    for s in stalled:
        s.close()

trickler.join(35)
if "error" in trickle_result:
    check("trickled request is cut off", False, trickle_result["error"])
else:
    seconds = trickle_result.get("seconds", 99)
    reply = trickle_result.get("reply")
    check("trickled request is cut off after the header timeout",
          reply is not None and 8 <= seconds <= 20 and (reply == b"" or b" 408 " in reply.split(b"\r\n")[0]),
          f"{seconds:.1f}s, reply {reply[:40] if reply else reply}")

if failures:
    print(f"\n{len(failures)} check(s) failed:")
    for name in failures:
        print(f"  - {name}")
    raise SystemExit(1)
print("\nall slow client checks passed")
