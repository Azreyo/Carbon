#!/usr/bin/env python3
"""Load test for the Carbon HTTP server.

Usage: tests/stress_test.py [host] [port] [--seconds N] [--pid PID]
                            [--max-rss-growth-mb M]

Runs several kinds of clients at once for N seconds: keep-alive requests, one
connection per request, downloads aborted half way, malformed requests and
idle WebSocket connections. Afterwards the server must still answer. With
--pid (a server on this machine) the script also checks that the server's
open file descriptors return to the starting count and that its memory use
stops growing once it is warm.

Keep N under 60: the idle WebSocket connections do not answer pings, and the
server closes a connection that misses two of them.

The exit status is non-zero if any check failed.
"""
import argparse
import base64
import itertools
import os
import socket
import struct
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("host", nargs="?", default="127.0.0.1")
parser.add_argument("port", nargs="?", type=int, default=18080)
parser.add_argument("--seconds", type=float, default=20.0)
parser.add_argument("--pid", type=int, default=0)
parser.add_argument("--max-rss-growth-mb", type=float, default=16.0,
                    help="0 disables the memory check (use under sanitizers)")
args = parser.parse_args()

HOST, PORT = args.host, args.port
TIMEOUT = 15.0
IDLE_WEBSOCKETS = 40
# Pause between the connections of one churning client. Without it the test
# opens tens of thousands of connections a second and fills the connection
# tracking table of the machine it runs on, and connects start to time out.
CHURN_PAUSE = 0.005

failures = []
lock = threading.Lock()
stats = {"ok": 0, "limited": 0, "rejected": 0, "aborted": 0, "errors": 0}
error_samples = []
stop = threading.Event()

# The per-IP rate limit would turn a load test from one address into a stream
# of 429 responses. Every 127.x.y.z address is local, so on loopback each
# connection is made from the next address of a fixed pool.
SOURCES = itertools.cycle(
    [f"127.{a}.{b}.{c}" for a in (1, 2) for b in range(4) for c in range(1, 255)]
) if HOST.startswith("127.") else None


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def count(key, n=1):
    with lock:
        stats[key] += n


def error(what):
    with lock:
        stats["errors"] += 1
        if len(error_samples) < 10:
            error_samples.append(what)


def connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if SOURCES is not None:
        with lock:
            source = next(SOURCES)
        s.bind((source, 0))
    s.connect((HOST, PORT))
    return s


def read_response(s, head_only=False):
    """Read one response. Returns (status, connection_closes) or None at EOF."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            return None
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    length = 0
    closes = False
    for line in lines[1:]:
        key, _, value = line.partition(b":")
        key = key.strip().lower()
        if key == b"content-length":
            length = int(value)
        elif key == b"connection" and value.strip().lower() == b"close":
            closes = True
    if not head_only:
        remaining = length - len(body)
        while remaining > 0:
            chunk = s.recv(min(remaining, 65536))
            if not chunk:
                return None
            remaining -= len(chunk)
    return status, closes


def record(status):
    if status in (200, 304):
        count("ok")
    elif status == 429:
        count("limited")
    else:
        error(f"unexpected status {status}")


def keep_alive_client(path):
    request = f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
    while not stop.is_set():
        try:
            s = connect()
        except OSError as e:
            error(f"keep-alive connect: {e}")
            time.sleep(0.05)
            continue
        try:
            while not stop.is_set():
                s.sendall(request)
                reply = read_response(s)
                if reply is None:
                    error("keep-alive: connection closed before the response")
                    break
                record(reply[0])
                if reply[1]:
                    break
        except (OSError, ValueError, IndexError) as e:
            error(f"keep-alive: {e}")
        finally:
            s.close()


def new_connection_client(path):
    request = f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
    while not stop.is_set():
        try:
            s = connect()
        except OSError as e:
            error(f"new connection, connect: {e}")
            time.sleep(0.05)
            continue
        try:
            s.sendall(request)
            reply = read_response(s)
            if reply is None:
                error("new connection: closed before the response")
            else:
                record(reply[0])
        except (OSError, ValueError, IndexError) as e:
            error(f"new connection, response: {e}")
        finally:
            s.close()
        time.sleep(CHURN_PAUSE)


def aborting_client():
    """Start a large download and drop the connection after the first bytes."""
    request = f"GET /large.bin HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode()
    while not stop.is_set():
        try:
            s = connect()
            try:
                s.sendall(request)
                s.recv(65536)
                # SO_LINGER 0 makes close() send a reset, as a killed client would
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            finally:
                s.close()
            count("aborted")
        except OSError as e:
            error(f"aborted download: {e}")
        time.sleep(0.01)


MALFORMED = [
    b"\r\n\r\n",
    b"GET\r\n\r\n",
    b"GET / HTTP/9.9\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
    b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
    b"GET /%00%ff%2e%2e/ HTTP/1.1\r\nHost: x\r\n\r\n",
    b"GET /" + b"a" * 4000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
    b"GET / HTTP/1.1\r\n" + b"X-Pad: " + b"b" * 20000 + b"\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    os.urandom(512),
    b"GET / HTTP/1.1\r\nHost: x\r\n",
]


def malformed_client():
    """Requests the server must refuse. Any reply or a close is acceptable."""
    for payload in itertools.cycle(MALFORMED):
        if stop.is_set():
            return
        try:
            s = connect()
            try:
                s.settimeout(1.0)
                s.sendall(payload)
                s.recv(4096)
            except (socket.timeout, ConnectionError):
                pass
            finally:
                s.close()
            count("rejected")
        except OSError as e:
            error(f"malformed request: {e}")
        time.sleep(0.01)


def ws_open():
    s = connect()
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    reply = read_response(s, head_only=True)
    if reply is None or reply[0] != 101:
        s.close()
        return None
    return s


def ws_echo(s, msg):
    mask = os.urandom(4)
    s.sendall(bytes([0x82, 0x80 | len(msg)]) + mask
              + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
    expected = bytes([0x82, len(msg)]) + msg
    reply = b""
    while True:
        # The server pings idle connections; skip pings that arrived meanwhile
        while reply.startswith(b"\x89\x00"):
            reply = reply[2:]
        if len(reply) >= len(expected):
            break
        chunk = s.recv(1024)
        if not chunk:
            break
        reply += chunk
    return reply == expected


def get_status(path):
    s = connect()
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
        reply = read_response(s)
        return reply[0] if reply else 0
    finally:
        s.close()


def open_fds():
    return len(os.listdir(f"/proc/{args.pid}/fd"))


def rss_mb():
    with open(f"/proc/{args.pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    return 0.0


def settle_fds(target, seconds=15.0):
    """Wait for the server to close what the clients left behind."""
    deadline = time.time() + seconds
    while time.time() < deadline and open_fds() > target:
        time.sleep(0.25)
    return open_fds()


def run_load(seconds):
    stop.clear()
    workers = (
        [threading.Thread(target=keep_alive_client, args=("/index.html",)) for _ in range(12)]
        + [threading.Thread(target=keep_alive_client, args=("/",)) for _ in range(4)]
        + [threading.Thread(target=new_connection_client, args=("/index.html",)) for _ in range(4)]
        + [threading.Thread(target=malformed_client) for _ in range(2)]
    )
    if has_large:
        workers += [threading.Thread(target=aborting_client) for _ in range(2)]
    for t in workers:
        t.daemon = True
        t.start()
    time.sleep(seconds)
    stop.set()
    for t in workers:
        t.join(TIMEOUT + 5)
    return not any(t.is_alive() for t in workers)


try:
    first = get_status("/index.html")
except OSError as e:
    first = 0
    print(f"cannot reach {HOST}:{PORT}: {e}")
check("server answers before the load", first == 200, f"status {first}")
if first != 200:
    raise SystemExit(1)

has_large = get_status("/large.bin") == 200
if not has_large:
    print("[SKIP] aborted downloads (no /large.bin in the web root)")

fds_before = open_fds() if args.pid else 0

# Idle WebSocket connections stay open for the whole run
websockets = []
ws_enabled = True
try:
    probe = ws_open()
    if probe is None:
        ws_enabled = False
        print("[SKIP] idle WebSocket connections (upgrade refused)")
    else:
        websockets.append(probe)
        for _ in range(IDLE_WEBSOCKETS - 1):
            s = ws_open()
            if s is not None:
                websockets.append(s)
        check(f"{IDLE_WEBSOCKETS} WebSocket connections opened",
              len(websockets) == IDLE_WEBSOCKETS, f"{len(websockets)} opened")
except OSError as e:
    check("WebSocket connections opened", False, str(e))

# A short first round fills the file cache and grows the allocator's pools, so
# the memory reading taken after it is the baseline for the rest of the run.
warmup = min(5.0, args.seconds / 4)
finished = run_load(warmup)
rss_warm = rss_mb() if args.pid else 0.0
started = time.time()
finished = run_load(args.seconds - warmup) and finished
elapsed = time.time() - started

total = stats["ok"] + stats["limited"]
print(f"requests: {total} ({stats['ok']} served, {stats['limited']} rate limited), "
      f"{stats['rejected']} malformed, {stats['aborted']} aborted downloads, "
      f"{stats['errors']} errors, about {int(total / max(elapsed + warmup, 0.1))} requests/s")

check("all client threads finished", finished)
check("no request failed", stats["errors"] == 0,
      f"{stats['errors']} errors, for example: {'; '.join(error_samples[:5])}")
check("requests were served under load", stats["ok"] > 0)

if ws_enabled and websockets:
    try:
        echoed = sum(1 for s in websockets if ws_echo(s, b"after-load"))
    except OSError as e:
        echoed = -1
        print(f"WebSocket echo failed: {e}")
    check("every idle WebSocket connection still echoes after the load",
          echoed == len(websockets), f"{echoed} of {len(websockets)}")
for s in websockets:
    s.close()

try:
    after = get_status("/index.html")
except OSError as e:
    after = 0
    print(f"request after the load failed: {e}")
check("server answers after the load", after == 200, f"status {after}")

if args.pid:
    fds_after = settle_fds(fds_before)
    check("open file descriptors return to the starting count",
          fds_after <= fds_before, f"{fds_before} before, {fds_after} after")
    if args.max_rss_growth_mb > 0:
        growth = rss_mb() - rss_warm
        print(f"memory: {rss_warm:.1f} MB after warm-up, {rss_warm + growth:.1f} MB at the end")
        check(f"memory grows less than {args.max_rss_growth_mb:g} MB after warm-up",
              growth < args.max_rss_growth_mb, f"grew {growth:.1f} MB")

if failures:
    print(f"\n{len(failures)} check(s) FAILED:")
    for name in failures:
        print(f"  - {name}")
    raise SystemExit(1)
print("\nAll stress checks passed.")
