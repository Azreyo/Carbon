#!/usr/bin/env python3
"""Tiny HTTP/1.1 backend for the reverse-proxy tests.

Usage: tests/proxy_backend.py PORT   (binds 127.0.0.1)

Every response carries "X-Test-Backend: 1" and "X-Backend-Port: PORT".
Endpoints:
  GET /ping            200 "pong"
  GET /health          200 "ok", or 503 "sick" between /sick and /well
  GET /sick, /well     make /health fail, or pass again
  ANY /echo            200 JSON {method, path, headers, body}; also /echo/... and /echo;...
  GET /chunked         chunked response, content is CHUNKED_PARTS joined
  GET /close           no Content-Length, body ends when the connection closes
  GET /large           5 MB body, byte n is n % 251
  GET /slow            sleeps 5 s, then 200 "slow"
  GET /stall           200 with Content-Length 100, sends "first-", then nothing for 5 s
  GET /status/<code>   that status (no body for 204 / 304)
  GET /redirect        302 with Location: /proxy/ping
HEAD works on all of them and sends no body. Every connection is closed after
one response (Carbon sends Connection: close anyway).
"""
import json
import socketserver
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

CHUNKED_PARTS = [b"alpha-", b"bravo-" * 50, b"charlie-", b"delta"]
CLOSE_BODY = b"close-delimited body " * 20
LARGE_SIZE = 5 * 1024 * 1024
SLOW_SECONDS = 5

_PATTERN = bytes(range(251))
LARGE_BODY = (_PATTERN * (LARGE_SIZE // 251 + 1))[:LARGE_SIZE]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "proxy-backend"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    # -- helpers -----------------------------------------------------------
    def _head(self, code, headers):
        self.wfile.write(
            f"HTTP/1.1 {code} {self.responses.get(code, ('',))[0]}\r\n".encode("latin-1")
        )
        self.wfile.write(b"X-Test-Backend: 1\r\n")
        self.wfile.write(f"X-Backend-Port: {self.server.server_port}\r\n".encode("latin-1"))
        for k, v in headers:
            self.wfile.write(f"{k}: {v}\r\n".encode("latin-1"))
        self.wfile.write(b"\r\n")

    def _simple(self, code, body, ctype="text/plain", extra=()):
        self._head(code, [("Content-Type", ctype), ("Content-Length", str(len(body)))] + list(extra))
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self):
        te = self.headers.get("Transfer-Encoding", "")
        if te.lower() == "chunked":
            body = b""
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    break
                size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                if size == 0:
                    # trailers until the empty line
                    while True:
                        t = self.rfile.readline(65537)
                        if t in (b"\r\n", b"\n", b""):
                            break
                    break
                body += self.rfile.read(size)
                self.rfile.readline(3)  # CRLF after the chunk
            return body
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length else b""

    # -- dispatch ----------------------------------------------------------
    def _handle(self):
        self.close_connection = True
        try:
            body = self._read_body()
        except (ValueError, OSError):
            return
        path = self.path.split("?", 1)[0]

        if path == "/echo" or path.startswith(("/echo/", "/echo;")):
            hdrs = {}
            for k, v in self.headers.items():
                k = k.lower()
                hdrs[k] = hdrs[k] + ", " + v if k in hdrs else v
            out = json.dumps(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": hdrs,
                    "body": body.decode("latin-1"),
                }
            ).encode()
            self._simple(200, out, "application/json")
        elif self.command not in ("GET", "HEAD"):
            self._simple(405, b"method not allowed")
        elif path == "/ping":
            self._simple(200, b"pong")
        elif path == "/health":
            sick = getattr(self.server, "sick", False)
            self._simple(503 if sick else 200, b"sick" if sick else b"ok")
        elif path in ("/sick", "/well"):
            self.server.sick = path == "/sick"
            self._simple(200, b"noted")
        elif path == "/chunked":
            self._head(200, [("Content-Type", "text/plain"), ("Transfer-Encoding", "chunked")])
            if self.command != "HEAD":
                for part in CHUNKED_PARTS:
                    self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.01)
                self.wfile.write(b"0\r\n\r\n")
        elif path == "/close":
            self._head(200, [("Content-Type", "text/plain"), ("Connection", "close")])
            if self.command != "HEAD":
                self.wfile.write(CLOSE_BODY)
        elif path == "/large":
            self._head(
                200,
                [("Content-Type", "application/octet-stream"), ("Content-Length", str(LARGE_SIZE))],
            )
            if self.command != "HEAD":
                self.wfile.write(LARGE_BODY)
        elif path == "/slow":
            time.sleep(SLOW_SECONDS)
            self._simple(200, b"slow")
        elif path == "/stall":
            self._head(200, [("Content-Type", "text/plain"), ("Content-Length", "100")])
            if self.command != "HEAD":
                self.wfile.write(b"first-")
                self.wfile.flush()
                time.sleep(SLOW_SECONDS)
        elif path.startswith("/status/"):
            try:
                code = int(path[len("/status/"):])
                self.responses[code]
            except (ValueError, KeyError):
                self._simple(400, b"bad status")
                return
            if code in (204, 304) or 100 <= code < 200:
                self._head(code, [])
            else:
                self._simple(code, b"status %d" % code)
        elif path == "/redirect":
            self._simple(302, b"", extra=[("Location", "/proxy/ping")])
        else:
            self._simple(404, b"backend: not found")
        try:
            self.wfile.flush()
        except OSError:
            pass

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request, client_address):
        pass  # clients that give up (timeouts, early close) are expected


def main():
    if len(sys.argv) != 2:
        print(__doc__.split("\n", 3)[2], file=sys.stderr)
        sys.exit(2)
    Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
