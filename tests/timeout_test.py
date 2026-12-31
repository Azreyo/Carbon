#!/usr/bin/env python3
"""Black-box tests of the time limits that keep a client from holding a
connection or a stream for ever: HTTP/2 connections that send nothing or
only PING frames and HTTP/2 streams whose window is never opened. Slow
clients that do keep reading must not be cut.

Usage: tests/timeout_test.py [SERVER]

Starts the server (SERVER, or CARBON_SERVER, or target/release/carbon) in a
temporary directory on CARBON_TEST_PORT (18080) and CARBON_TEST_HTTPS_PORT
(18443). The cases wait for limits of up to a minute, so they run side by
side; the whole run takes about a minute and a half.
"""
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = (sys.argv[1] if len(sys.argv) > 1 else
          os.environ.get("CARBON_SERVER", os.path.join(ROOT, "target/release/carbon")))
PORT = int(os.environ.get("CARBON_TEST_PORT", "18080"))
HTTPS_PORT = int(os.environ.get("CARBON_TEST_HTTPS_PORT", "18443"))
HOST = "127.0.0.1"

# The limits of kernel/src/net.rs, in seconds
FIRST_REQUEST = 10
HTTP2_IDLE = 30
CLOSE = 10
STREAM = 60
SEND = 30
SLACK = 4

BIG = 48 * 1024 * 1024   # sent from the file, piece by piece
MID = 3 * 1024 * 1024    # sent from the cache, as one piece

DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
INITIAL_WINDOW_SIZE = 4

results = []
lock = threading.Lock()
sources = 0


def check(name, ok, detail=""):
    with lock:
        results.append((name, bool(ok), detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f" -- {detail}"), flush=True)


def source():
    """Another loopback address for each case, so no rate limit is shared."""
    global sources
    with lock:
        sources += 1
        return f"127.0.7.{sources}"


class Http2:
    """A minimal HTTP/2 client that sends exactly the frames a case asks for."""

    def __init__(self, window=65535, preface=True):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2"])
        raw = socket.create_connection((HOST, HTTPS_PORT), timeout=10, source_address=(source(), 0))
        self.sock = context.wrap_socket(raw, server_hostname=HOST)
        assert self.sock.selected_alpn_protocol() == "h2", "the server did not offer HTTP/2"
        self.buffer = b""
        self.next_stream = 1
        self.closed = False
        # Without the preface the client says nothing at all
        self.mute = not preface
        if preface:
            self.sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            self.frame(SETTINGS, 0, 0, struct.pack(">HI", INITIAL_WINDOW_SIZE, window))

    def frame(self, kind, flags, stream, payload=b""):
        header = struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream)
        try:
            self.sock.sendall(header + payload)
        except OSError:
            self.closed = True

    def get(self, path):
        """Asks for a path on a new stream and returns the stream's number."""
        stream, self.next_stream = self.next_stream, self.next_stream + 2
        authority = f"{HOST}:{HTTPS_PORT}".encode()
        block = (b"\x82\x87"                                   # :method GET, :scheme https
                 + b"\x04" + bytes([len(path)]) + path.encode()  # :path
                 + b"\x01" + bytes([len(authority)]) + authority)
        self.frame(HEADERS, 0x5, stream, block)                # END_HEADERS | END_STREAM
        return stream

    def window(self, stream, size):
        self.frame(WINDOW_UPDATE, 0, stream, struct.pack(">I", size))

    def ping(self):
        self.frame(PING, 0, 0, b"carbon!!")

    def read(self, wait, answer_pings=True):
        """Returns the frames that arrive within `wait` seconds as
        (kind, flags, stream, payload). Sets `closed` when the server closed."""
        frames = []
        until = time.monotonic() + wait
        while not self.closed:
            while len(self.buffer) >= 9:
                length = int.from_bytes(self.buffer[:3], "big")
                if len(self.buffer) < 9 + length:
                    break
                kind, flags = self.buffer[3], self.buffer[4]
                stream = int.from_bytes(self.buffer[5:9], "big") & 0x7FFFFFFF
                payload, self.buffer = self.buffer[9:9 + length], self.buffer[9 + length:]
                frames.append((kind, flags, stream, payload))
                if self.mute:
                    continue
                if kind == SETTINGS and not flags & 1:
                    self.frame(SETTINGS, 1, 0)
                elif kind == PING and not flags & 1 and answer_pings:
                    self.frame(PING, 1, 0, payload)
            left = until - time.monotonic()
            if left <= 0:
                break
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                break
            except OSError:
                data = b""
            if not data:
                self.closed = True
            self.buffer += data
        return frames

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def closed_after(conn, limit, every=3, do=None, answer_pings=True):
    """Seconds until the server closes the connection, or None if it is
    still open after `limit`. Calls `do` every few seconds meanwhile."""
    start = time.monotonic()
    while time.monotonic() - start < limit:
        conn.read(every, answer_pings)
        if conn.closed:
            return time.monotonic() - start
        if do:
            do()
    return None


def case_silent():
    """TLS handshake, then nothing: not even the HTTP/2 preface."""
    conn = Http2(preface=False)
    limit = FIRST_REQUEST + CLOSE + SLACK
    took = closed_after(conn, limit + 15)
    check("http2: a connection that sends nothing is closed",
          took is not None and took <= limit, f"closed after {took} s, limit {limit} s")
    conn.close()


def case_ping_only():
    """No request, a PING every few seconds, and no answer to the server's
    PING: the frames are no use of the connection, and the server does not
    wait for the client's agreement to close."""
    conn = Http2()
    limit = FIRST_REQUEST + CLOSE + SLACK
    took = closed_after(conn, limit + 15, do=conn.ping, answer_pings=False)
    check("http2: PING frames without a request do not keep a connection",
          took is not None and took <= limit, f"closed after {took} s, limit {limit} s")
    conn.close()


def case_ping_after_request():
    conn = Http2()
    stream = conn.get("/index.html")
    frames = conn.read(3)
    served = any(kind == DATA and number == stream for kind, _, number, _ in frames)
    check("http2: a request is served", served, [f[:3] for f in frames])
    limit = HTTP2_IDLE + CLOSE + SLACK
    took = closed_after(conn, limit + 15, do=conn.ping)
    check("http2: PING frames after a request do not keep the connection",
          took is not None and HTTP2_IDLE - SLACK <= took <= limit,
          f"closed after {took} s, expected {HTTP2_IDLE} to {limit} s")
    conn.close()


def case_stalled_streams():
    """Two responses whose stream window stays shut, on a connection that is
    otherwise in use. Each stream is reset on its own; the connection stays."""
    conn = Http2(window=0)
    stalled = {conn.get("/mid.bin"): "cached file", conn.get("/big.bin"): "large file"}
    start = time.monotonic()
    reset = {}
    other_served = 0
    early_data = 0
    while time.monotonic() - start < STREAM + 15 and len(reset) < len(stalled) and not conn.closed:
        # Another request every few seconds, with a window, is still served
        other = conn.get("/index.html")
        conn.window(other, 1 << 20)
        for kind, _, number, payload in conn.read(5):
            if kind == RST_STREAM and number in stalled:
                reset[number] = time.monotonic() - start
            elif kind == DATA and number in stalled:
                early_data += len(payload)
            elif kind == DATA and number == other:
                other_served += 1
                conn.window(0, len(payload))
    for number, name in stalled.items():
        took = reset.get(number)
        check(f"http2: a stream that never takes its response is reset ({name})",
              took is not None and STREAM - SLACK <= took <= STREAM + 2 * SLACK,
              f"reset after {took} s, expected about {STREAM} s")
    check("http2: nothing is sent into a shut window", early_data == 0, early_data)
    check("http2: the connection stays in use while streams are stalled",
          not conn.closed and other_served >= 10, f"closed={conn.closed}, served {other_served}")
    again = conn.get("/index.html")
    conn.window(again, 1 << 20)
    served = any(kind == DATA and number == again for kind, _, number, _ in conn.read(3))
    check("http2: the connection still serves after the resets", served)
    conn.close()


def case_slow_stream():
    """A client that takes a little every ten seconds is slow, not stuck."""
    conn = Http2(window=0)
    stream = conn.get("/big.bin")
    start = time.monotonic()
    received = 0
    reset = False
    while time.monotonic() - start < STREAM + 15 and not conn.closed and not reset:
        conn.window(stream, 32 * 1024)
        for kind, _, number, payload in conn.read(10):
            if kind == DATA and number == stream:
                received += len(payload)
                conn.window(0, len(payload))
            elif kind == RST_STREAM and number == stream:
                reset = True
    check("http2: a slow stream that keeps taking data is not reset",
          not reset and not conn.closed and received >= 6 * 32 * 1024,
          f"reset={reset}, closed={conn.closed}, received {received}")
    conn.close()


def case_slow_reader():
    """HTTP/1.1 over a connection that is slow but moving: the limit on slow
    readers (kernel/src/net.rs, unit tested there) must not cut it. Reads
    /big.bin at 64 KiB a second for longer than two send timeouts, then as
    fast as it can."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((HOST, HTTPS_PORT), timeout=20, source_address=(source(), 0))
    sock = context.wrap_socket(raw, server_hostname=HOST)
    sock.sendall(f"GET /big.bin HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
    received = 0
    head = b""
    start = time.monotonic()
    try:
        while True:
            slow = time.monotonic() - start < 2 * SEND + 3 * SLACK
            data = sock.recv(16 * 1024 if slow else 1 << 20)
            if not data:
                break
            if b"\r\n\r\n" not in head:
                head += data
                if b"\r\n\r\n" in head:
                    received += len(head.split(b"\r\n\r\n", 1)[1])
            else:
                received += len(data)
            if slow:
                time.sleep(0.25)
    except OSError:
        pass
    sock.close()
    check("http/1.1: a slow client that keeps reading gets the whole response",
          received == BIG, f"received {received} of {BIG} bytes")


def wait_for_port(port, server):
    for _ in range(100):
        if server.poll() is not None:
            return False
        try:
            socket.create_connection((HOST, port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def main():
    if not os.path.exists(SERVER):
        sys.exit(f"{SERVER} is missing: build the server first")
    for port in (PORT, HTTPS_PORT):
        probe = socket.socket()
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            sys.exit(f"port {port} is in use")
        finally:
            probe.close()

    run_dir = tempfile.mkdtemp(prefix="carbon_timeout_")
    os.makedirs(os.path.join(run_dir, "www"))
    os.makedirs(os.path.join(run_dir, "ssl"))
    os.makedirs(os.path.join(run_dir, "log"))
    shutil.copy(os.path.join(ROOT, "www/index.html"), os.path.join(run_dir, "www"))
    for name, size in (("big.bin", BIG), ("mid.bin", MID)):
        with open(os.path.join(run_dir, "www", name), "wb") as file:
            file.truncate(size)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", "ssl/key.pem", "-out", "ssl/cert.pem", "-subj", "/CN=localhost"],
                   cwd=run_dir, check=True, capture_output=True)
    with open(os.path.join(run_dir, "server.conf"), "w") as conf:
        conf.write(f"port = {PORT}\nhttps_port = {HTTPS_PORT}\nserver_name = {HOST}\n"
                   "use_https = true\nenable_http2 = true\n"
                   "ssl_cert_path = ssl/cert.pem\nssl_key_path = ssl/key.pem\n"
                   "log_file = log/server.log\nlog_mode = classic\nwww_path = www\n")
    with open(os.path.join(run_dir, "server.out"), "w") as out:
        server = subprocess.Popen([SERVER, "server.conf"], cwd=run_dir, stdout=out,
                                  stderr=subprocess.STDOUT)
    try:
        if not (wait_for_port(PORT, server) and wait_for_port(HTTPS_PORT, server)):
            print(open(os.path.join(run_dir, "server.out")).read())
            sys.exit("the server did not start")
        cases = [case_silent, case_ping_only, case_ping_after_request, case_stalled_streams,
                 case_slow_stream, case_slow_reader]
        threads = [threading.Thread(target=guarded, args=(case,)) for case in cases]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        check("the server is still running", server.poll() is None, server.returncode)
    finally:
        if server.poll() is None:
            server.send_signal(signal.SIGTERM)
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        if os.environ.get("CARBON_TEST_KEEP"):
            print(f"kept {run_dir}")
        else:
            shutil.rmtree(run_dir, ignore_errors=True)

    failed = [name for name, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


def guarded(case):
    try:
        case()
    except Exception as error:  # a case that cannot run has failed
        check(f"{case.__name__} ran", False, repr(error))


if __name__ == "__main__":
    main()
