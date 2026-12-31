#!/usr/bin/env python3
"""Black-box tests of the Carbon mod host: what a mod may do, and what a
hostile mod cannot do to the server.

Usage: tests/mod_test.py HOST PORT [--log FILE] [--pid PID]

The server must run with the mods and routes that tests/mod_test.sh
configures. --log is the server's output, --pid its process; checks that
need one of them are skipped without it. Each check prints PASS/FAIL; the
exit status is non-zero if any check failed.
"""
import argparse
import base64
import http.client
import collections
import itertools
import os
import socket
import struct
import sys
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("host")
parser.add_argument("port", type=int)
parser.add_argument("--log")
parser.add_argument("--pid", type=int)
ARGS = parser.parse_args()
HOST, PORT = ARGS.host, ARGS.port
TIMEOUT = 20.0
MIB = 1 << 20
MAX_BODY = 64 * 1024            # mod_max_body
HOG_LIMIT = 4 * MIB             # mod_memory_limit of the hog mods
LEAK_TOTAL = 50_000

failures = []
passed = 0


def check(name, cond, detail=""):
    global passed
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" -- {detail}" if detail and not cond else ""), flush=True)
    if cond:
        passed += 1
    else:
        failures.append(name)


def note(text):
    print(f"       {text}", flush=True)


# --- client ------------------------------------------------------------------
# The server limits requests per client address, so on loopback every
# connection comes from its own 127.x.y.z address.
_sources = itertools.count()


def next_source():
    if not HOST.startswith("127."):
        return None
    n = next(_sources)
    return (f"127.{1 + n // 62500}.{n // 250 % 250}.{n % 250 + 1}", 0)


class Answer:
    def __init__(self, status, headers, body, seconds=0.0, source=None):
        self.status, self.headers, self.body = status, headers, body
        self.seconds, self.source = seconds, source

    def all(self, name):
        return self.headers.get_all(name) or [] if self.headers else []

    def get(self, name):
        values = self.all(name)
        return values[0] if values else None

    def fields(self):
        """The `name=value` lines at the start of a test mod's answer."""
        head = self.body.split(b"\n\n", 1)[0].decode(errors="replace")
        return dict(line.split("=", 1) for line in head.split("\n") if "=" in line)

    def __str__(self):
        return f"status {self.status}, body {self.body[:120]!r}"


def request(method, path, headers=None, body=None, chunked=False, source=None):
    source = source or next_source()
    conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT, source_address=source)
    start = time.monotonic()
    try:
        headers = dict(headers or {}, Connection="close")
        try:
            conn.request(method, path, body=body, headers=headers, encode_chunked=chunked)
        except (BrokenPipeError, ConnectionResetError):
            pass  # refused before the body was read; the answer may still be there
        response = conn.getresponse()
        data = response.read()
        return Answer(response.status, response.headers, data,
                      time.monotonic() - start, source and source[0])
    except (OSError, http.client.HTTPException) as error:
        return Answer(-1, None, repr(error).encode(), time.monotonic() - start)
    finally:
        conn.close()


def get(path, headers=None, source=None):
    return request("GET", path, headers, source=source)


def raw(payload):
    """Sends bytes, returns everything the server sends until it closes."""
    with socket.create_connection((HOST, PORT), timeout=TIMEOUT,
                                  source_address=next_source()) as s:
        s.sendall(payload)
        data = b""
        try:
            while chunk := s.recv(65536):
                data += chunk
        except ConnectionResetError:
            pass
        return data


def raw_request(method, path):
    return raw(f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())


def pipeline(path, count):
    """`count` requests over keep-alive connections, 100 (the server's limit)
    pipelined on each. Returns the statuses seen and the bodies in order."""
    statuses, bodies = set(), []
    one = f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
    while count > 0:
        batch = min(count, 100)
        count -= batch
        with socket.create_connection((HOST, PORT), timeout=TIMEOUT,
                                      source_address=next_source()) as s:
            s.sendall(one * batch)
            reader = s.makefile("rb")
            for _ in range(batch):
                line = reader.readline()
                if not line:
                    statuses.add("closed early")
                    break
                statuses.add(int(line.split()[1]))
                length = 0
                while (header := reader.readline()) not in (b"\r\n", b""):
                    name, _, value = header.partition(b":")
                    if name.lower() == b"content-length":
                        length = int(value)
                bodies.append(reader.read(length))
    return statuses, bodies


# --- the server process and its log ------------------------------------------
def log_lines():
    if not ARGS.log:
        return []
    time.sleep(0.2)
    with open(ARGS.log, "rb") as f:
        return f.read().decode(errors="replace").split("\n")


def log_has(*parts):
    return any(all(p in line for p in parts) for line in log_lines())


def rss():
    with open(f"/proc/{ARGS.pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    return 0


def started():
    """Start time of the server process, to tell it from a later one."""
    try:
        with open(f"/proc/{ARGS.pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except OSError:
        return None


# --- threads ------------------------------------------------------------------
def threads():
    return len(os.listdir(f"/proc/{ARGS.pid}/task"))


def test_threads():
    """All threads exist from the start. A server that starts one when a
    request needs it ends when the system refuses the thread."""
    if not ARGS.pid:
        return
    before = threads()
    seen = before
    statuses = []
    # A file that is not in the cache yet is read off the threads that serve
    for path in ("/index.html", "/site/data.txt", "/site/page.html"):
        statuses.append(get(path).status)
        seen = max(seen, threads())
    check("threads: a request for a file starts no thread",
          statuses == [200, 200, 200] and seen == before,
          f"{before} threads before, {seen} after, {statuses}")


# --- the kernel's own sandbox -------------------------------------------------
def test_sandbox():
    """The server under test confines itself (the default). What that means
    for the process is tested from inside by `cargo test --test sandbox`."""
    if not ARGS.log or not ARGS.pid:
        return
    if not log_has("Sandbox on:"):
        incomplete = [line for line in log_lines() if "Sandbox" in line]
        check("sandbox: the log says what is enforced", bool(incomplete), incomplete)
        print("       sandbox not complete on this system, process checks skipped")
        return
    check("sandbox: files, network and system calls are restricted", True)
    with open(f"/proc/{ARGS.pid}/status") as f:
        status = dict(line.rstrip("\n").split(":\t", 1) for line in f if ":\t" in line)
    check("sandbox: the process has a system call filter and no way to new privileges",
          status.get("Seccomp") == "2" and status.get("NoNewPrivs") == "1",
          {k: status.get(k) for k in ("Seccomp", "NoNewPrivs")})
    threads = os.listdir(f"/proc/{ARGS.pid}/task")
    filtered = 0
    for tid in threads:
        try:
            with open(f"/proc/{ARGS.pid}/task/{tid}/status") as f:
                filtered += "Seccomp:\t2\n" in f.read()
        except OSError:
            filtered += 1  # a thread that just ended
    check("sandbox: every thread is inside", filtered == len(threads) and len(threads) > 1,
          f"{filtered} of {len(threads)}")


# --- headers: a real mod on top of static files ------------------------------
def test_headers():
    a = get("/site/page.html")
    check("headers: static page is served", a.status == 200 and b"mod test page" in a.body, a)
    check("headers: X-Served-By is added", a.all("X-Served-By") == ["carbon"],
          a.all("X-Served-By"))
    check("headers: Cache-Control of .html is replaced, not duplicated",
          a.all("Cache-Control") == ["no-store"], a.all("Cache-Control"))
    check("headers: the kernel's ETag and type are kept",
          a.get("ETag") and "text/html" in (a.get("Content-Type") or ""), a.headers)
    a = get("/site/data.txt")
    # The mod may have let this client through and no other: not for a cache
    # between the server and its clients, unless the mod says so
    check("headers: a file on a mod's route is not marked for shared caches",
          a.status == 200 and a.all("Cache-Control") == ["private, max-age=86400"]
          and a.all("X-Served-By") == ["carbon"], a.all("Cache-Control"))
    b = get("/index.html")
    check("headers: a file on no mod's route is",
          b.status == 200 and b.all("Cache-Control") == ["public, max-age=86400"],
          b.all("Cache-Control"))
    a = request("HEAD", "/site/page.html")
    check("headers: HEAD has the headers and no body",
          a.status == 200 and a.body == b"" and a.get("X-Served-By") == "carbon", a)
    a = get("/site/missing.html")
    check("headers: a declined 404 is still a 404", a.status == 404, a)
    a = request("POST", "/site/page.html", body=b"x")
    check("headers: POST that the mod declines gets 405",
          a.status == 405 and a.get("Allow") == "GET, HEAD", a)
    a = get("/index.html")
    check("headers: paths outside the route are untouched",
          a.status == 200 and not a.all("X-Served-By"), a.headers)
    head = raw_request("GET", "/site/../server.conf")
    check("headers: declining does not open path traversal",
          head.startswith(b"HTTP/1.1 403") and b"mod_route" not in head, head[:100])
    # Both name the file of /site/page.html, so the mod of /site must see them
    for path in ("//site/page.html", "/%73ite/page.html"):
        a = get(path)
        check(f"headers: {path} does not slip past the route",
              a.status != 200 or a.get("X-Served-By") == "carbon",
              f"{a.status} without the mod's headers, Cache-Control {a.all('Cache-Control')}")
    # /site/private belongs to another mod, which answers by itself. No spelling
    # of a path below it may be answered by the mod of /site, which declines
    # and so would hand out the file.
    for path in ("/site/private/secret.txt", "/site//private/secret.txt",
                 "/site/%70rivate/secret.txt", "//site//private//secret.txt",
                 "/%73ite/private/secret.txt", "/site/./private/secret.txt"):
        a = get(path)
        check(f"routes: {path} cannot slip past the nested route",
              b"GUARDED" not in a.body, f"{a.status} {a.body[:40]!r}")


# --- echo: what a mod sees of a request --------------------------------------
def test_echo():
    a = get("/echo")
    f = a.fields()
    check("echo: GET", a.status == 200 and f.get("method") == "GET" and f.get("path") == "/echo"
          and f.get("query") == "" and f.get("body_len") == "0", a)
    if a.source:
        check("echo: client IP", f.get("ip") == a.source, f"{f.get('ip')} != {a.source}")
    check("echo: default type is plain text, security headers are there",
          a.get("Content-Type") == "text/plain; charset=utf-8"
          and a.get("X-Content-Type-Options") == "nosniff", a.headers)
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        a = request(method, "/echo", body=b"payload of " + method.encode())
        check(f"echo: {method} with a body",
              a.status == 200 and a.fields().get("method") == method
              and a.body.endswith(b"\n\npayload of " + method.encode()), a)
    a = get("/echo/a/b?x=1&y=%20z&empty=")
    check("echo: sub-path and query string as sent",
          a.fields().get("path") == "/echo/a/b"
          and a.fields().get("query") == "x=1&y=%20z&empty=", a)
    a = get("/echo?h=x-TeSt", {"X-Test": "Some Value"})
    check("echo: header lookup ignores case", a.fields().get("header") == "Some Value", a)
    a = get("/echo?h=x-absent", {"X-Test": "v"})
    check("echo: missing header", a.fields().get("header") == "<missing>", a)
    a = request("POST", "/echo", body=b"")
    check("echo: empty body", a.status == 200 and a.fields().get("body_len") == "0", a)
    binary = bytes(range(256)) * 4
    a = request("POST", "/echo", body=binary)
    check("echo: binary body", a.body.endswith(b"\n\n" + binary), a)
    a = request("POST", "/echo", body=iter([b"chunk one, ", b"chunk two"]), chunked=True)
    check("echo: chunked body", a.body.endswith(b"\n\nchunk one, chunk two"), a)
    a = request("POST", "/echo", body=b"m" * MAX_BODY)
    check("echo: body of exactly mod_max_body",
          a.status == 200 and a.fields().get("body_len") == str(MAX_BODY)
          and a.body.endswith(b"m" * MAX_BODY), a)
    # Only the headers are sent: the announced length is enough to refuse
    data = raw(f"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: {MAX_BODY + 1}\r\n\r\n"
               .encode())
    check("echo: one byte over mod_max_body gets 413", data.startswith(b"HTTP/1.1 413"),
          data[:80])
    chunk = b"%x\r\n" % (MAX_BODY + 1) + b"m" * (MAX_BODY + 1) + b"\r\n"
    data = raw(b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
               + chunk + b"0\r\n\r\n")
    check("echo: chunked body over mod_max_body gets 413", data.startswith(b"HTTP/1.1 413"),
          data[:80])
    head, _, body = raw_request("HEAD", "/echo").partition(b"\r\n\r\n")
    lengths = [int(line.split(b":")[1]) for line in head.lower().split(b"\r\n")
               if line.startswith(b"content-length:")]
    check("echo: HEAD has a Content-Length and no body",
          head.startswith(b"HTTP/1.1 200") and body == b"" and len(lengths) == 1
          and lengths[0] > 0, (head, body))
    a = get("/echox")
    check("route: /echox is not below /echo", a.status == 404, a)


# --- crashes -----------------------------------------------------------------
def test_trap():
    before = [get("/trap").fields().get("served") for _ in range(2)]
    check("trap: the same instance serves in turn", before == ["1", "2"], before)
    a = get("/trap?panic")
    check("trap: a panic gets 500", a.status == 500, a)
    a = get("/trap")
    check("trap: the next request gets a fresh instance",
          a.status == 200 and a.fields().get("served") == "1", a)
    a = get("/trap?recurse")
    check("trap: endless recursion gets 500", a.status == 500, a)
    a = get("/trap")
    check("trap: and the mod works again", a.status == 200, a)
    check("trap: other mods are unaffected", get("/echo").status == 200)
    if ARGS.log:
        check("trap: the crash is logged", log_has("[trap] crashed"))


def test_breaker():
    statuses = [get("/breaker?panic").status for _ in range(5)]
    check("breaker: five crashes answer 500", statuses == [500] * 5, statuses)
    a = get("/breaker")
    check("breaker: then the mod is off: 503 with Retry-After: 5",
          a.status == 503 and a.get("Retry-After") == "5", f"{a}, {a.all('Retry-After')}")
    check("breaker: the same .wasm under another name still answers",
          get("/trap").status == 200)
    if ARGS.log:
        check("breaker: the switch-off is logged", log_has("[breaker] keeps failing"))
    time.sleep(5.5)
    # After the pause the mod is tried with single requests
    first = get("/breaker?panic")
    second = get("/breaker")
    check("breaker: one failed request after the pause switches the mod off again",
          (first.status, second.status) == (500, 503), (first.status, second.status))
    time.sleep(10.5)
    statuses = [get("/breaker").status for _ in range(3)]
    check("breaker: the mod answers again after the longer pause",
          statuses == [200] * 3, statuses)


def test_poison():
    """One client that knows a request the mod crashes on must not be able
    to switch the mod off for everybody else."""
    attacker = next_source()
    if attacker is None:
        return
    others = []
    crashes = []
    for _ in range(8):
        crashes.append(get("/trap?panic", source=attacker).status)
        others.append(get("/trap").status)
    check("poison: one client's crashes do not switch the mod off for the others",
          others == [200] * 8, others)
    check("poison: ... but that client is refused after five of them",
          crashes[:5] == [500] * 5 and crashes[5:] == [503] * 3, crashes)
    a = get("/trap", source=attacker)
    check("poison: ... also for requests that would not crash, with Retry-After: 5",
          a.status == 503 and a.get("Retry-After") == "5", a)
    if ARGS.log:
        check("poison: the refusal is logged with the client's address",
              log_has("[trap] keeps failing for", attacker[0]))
        check("poison: the mod itself was never switched off",
              not log_has("[trap] keeps failing: switched off"))
    time.sleep(5.5)
    a = get("/trap", source=attacker)
    check("poison: after the pause the client is served again", a.status == 200, a)


def test_rate_log():
    """A client over the rate limit must not be able to fill the log: one
    line for its window, however many requests it goes on to send."""
    limit = None
    for line in log_lines() if ARGS.log else []:
        if "rate limit set to" in line:
            limit = int(line.split("rate limit set to")[1].split()[0])
    source = next_source()
    if not limit or source is None:
        return
    statuses = collections.Counter()
    conn = None
    for _ in range(limit + 40):
        try:
            if conn is None:
                conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT, source_address=source)
            conn.request("GET", "/site/data.txt?ratelog")
            response = conn.getresponse()
            response.read()
            statuses[response.status] += 1
            if response.status != 200:
                conn.close()
                conn = None
        except (OSError, http.client.HTTPException):
            statuses["error"] += 1
            conn = None
    if conn:
        conn.close()
    check("rate log: the requests over the limit are refused with 429",
          statuses[200] == limit and statuses[429] == 40, dict(statuses))
    lines = [line for line in log_lines() if source[0] in line and "ratelog" in line and " 429" in line]
    notes = [line for line in log_lines() if source[0] in line and "is over the rate limit" in line]
    check("rate log: 40 refused requests write one access line and one note",
          len(lines) == 1 and len(notes) == 1, (len(lines), len(notes)))


def test_buffers():
    # A request body is reserved in mod_buffer_limit (100K here) when its
    # length is known: one client that stalls leaves no room for another
    size = 60000
    head = f"POST /tight HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\n\r\n".encode()
    with socket.create_connection((HOST, PORT), timeout=TIMEOUT,
                                  source_address=next_source()) as stalled:
        stalled.sendall(head + b"s" * 100)
        time.sleep(0.3)
        # Refused before the body is read, so only its start is sent
        answer = raw(head + b"b" * 100).lower()
        check("buffers: no room for a second body: 503 with Retry-After: 1",
              answer.startswith(b"http/1.1 503") and b"retry-after: 1\r\n" in answer,
              answer[:200])
        check("buffers: a request without a body is still answered",
              get("/tight").status == 200)
    time.sleep(0.3)
    a = request("POST", "/tight", body=b"b" * size)
    check("buffers: the room is back when the stalled client is gone",
          a.status == 200 and a.fields().get("body_len") == str(size), a)
    if ARGS.log:
        check("buffers: the refusal is logged", log_has("[tight] mod_buffer_limit reached"))

    # A body sent in the smallest pieces is held once, not once per piece
    if ARGS.pid:
        before = rss()
        clients = []
        for _ in range(8):
            s = socket.create_connection((HOST, PORT), timeout=TIMEOUT,
                                         source_address=next_source())
            s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                      + b"1\r\nc\r\n" * (MAX_BODY - 1))
            clients.append(s)
        time.sleep(0.5)
        grown = rss() - before
        for s in clients:
            s.close()
        note(f"RSS growth with 8 bodies of {MAX_BODY - 1} one-byte chunks: {grown / MIB:.1f} MiB")
        check("buffers: one-byte chunks cost about the body size (< 8 MiB for 8 clients)",
              grown < 8 * MIB, f"{grown / MIB:.1f} MiB")


def test_badret():
    first = [get("/badret").body for _ in range(2)]
    check("badret: a well-behaved request works", first == [b"1", b"2"], first)
    a = get("/badret?bad")
    check("badret: return value 7 gets 500", a.status == 500, a)
    a = get("/badret")
    check("badret: the next request works", a.status == 200, a)
    # host.rs: "a broken answer costs one instance, which is thrown away"
    check("badret: the instance with the broken answer is thrown away", a.body == b"1",
          f"the instance counter is {a.body!r}, not b'1'")
    for _ in range(4):
        get("/badret?bad")
    a = get("/badret")
    # host.rs: "and a mod that keeps failing is switched off"
    check("badret: five broken answers switch the mod off", a.status == 503, a)
    if ARGS.log:
        check("badret: the bad return value is logged", log_has("[badret]", "returned 7"))


# --- CPU ---------------------------------------------------------------------
def test_spin():
    a = get("/spin?spin")
    check("spin: an endless loop ends with 504", a.status == 504, a)
    check("spin: after about mod_cpu_ms (50 ms), well under 2 s",
          0.04 <= a.seconds < 2, f"{a.seconds:.3f} s")
    note(f"spin ran {a.seconds * 1000:.0f} ms")
    check("spin: the mod works afterwards", get("/spin").status == 200)

    # More spinning requests than the machine has CPUs, each with 500 ms
    spins = []
    threads = [threading.Thread(target=lambda n=n: spins.append(get(f"/spin{n % 4 + 1}?spin")))
               for n in range(16)]
    for t in threads:
        t.start()
    time.sleep(0.15)
    quick = []
    others = [threading.Thread(target=lambda p=p: quick.append(get(p)))
              for p in ["/index.html", "/echo"] * 20]
    for t in others:
        t.start()
    for t in others:
        t.join()
    still_spinning = sum(t.is_alive() for t in threads)
    for t in threads:
        t.join()
    slowest = max(q.seconds for q in quick)
    note(f"16 spinning: slowest other request {slowest * 1000:.0f} ms, "
         f"spins ended after up to {max(s.seconds for s in spins) * 1000:.0f} ms")
    check("spin: 40 other requests are answered while 16 requests spin",
          all(q.status == 200 for q in quick) and still_spinning > 0,
          f"{[q.status for q in quick]}, {still_spinning} still spinning")
    check("spin: and quickly (under 250 ms)", slowest < 0.25, f"{slowest:.3f} s")
    check("spin: all 16 end with 504",
          len(spins) == 16 and all(s.status == 504 for s in spins), [s.status for s in spins])

    for mode, what in (("host", "a loop of kernel calls"),
                       ("scan", "a loop of expensive kernel calls")):
        a = get(f"/spin_{mode}?{mode}")
        note(f"{what} ran {a.seconds * 1000:.0f} ms")
        check(f"spin: {what} is stopped too", a.status == 504 and a.seconds < 2,
              f"{a}, {a.seconds:.3f} s")
    if ARGS.log:
        check("spin: the timeout is logged", log_has("[spin] stopped", "mod_cpu_ms"))


# --- memory ------------------------------------------------------------------
def test_hog():
    before = rss() if ARGS.pid else 0
    got = {}
    bad = []
    for n in range(1, 7):
        for mode in ("alloc", "small", "grow", "alloc"):
            a = get(f"/hog{n}?{mode}")
            size = int(a.fields().get("bytes", -1)) if a.status == 200 else -1
            if not 0 < size < HOG_LIMIT:
                bad.append((n, mode, str(a)))
            got.setdefault(mode, set()).add(size)
    for mode in ("alloc", "small", "grow"):
        note(f"hog {mode}: {sorted(got[mode])} bytes of {HOG_LIMIT}")
    check("hog: every allocation stops below the limit", not bad, bad[:3])
    check("hog: each request starts with a fresh instance (same amount every time)",
          all(len(sizes) == 1 for sizes in got.values()), got)
    if ARGS.pid:
        grown = rss() - before
        note(f"RSS growth after 24 hog requests: {grown / MIB:.1f} MiB")
        # The kernel's own records are a bit per block, so 250 000 small blocks
        # cost the server next to nothing beyond the mod's 4 MiB
        check("hog: server memory stays bounded (< 32 MiB growth)", grown < 32 * MIB,
              f"{grown / MIB:.1f} MiB")
    more = [get("/hog1?alloc").status for _ in range(4)]
    check("hog: reaching the limit costs the instance, the mod stays on",
          more == [200] * 4, more)
    if ARGS.log:
        check("hog: reaching the limit is logged", log_has("[hog1] reached mod_memory_limit"))


def leak_reports(mod):
    return [line for line in log_lines() if f"[{mod}] LEAK_SUSPECT" in line]


def test_leak():
    pipeline("/leak", 100)
    before = rss() if ARGS.pid else 0
    total, statuses = 100, set()
    while total < 10_000 and not leak_reports("leak"):
        seen, _ = pipeline("/leak", 100)
        statuses |= seen
        total += 100
    reports = leak_reports("leak")
    if ARGS.log:
        note(f"leak reported after about {total} requests")
        check("leak: LEAK_SUSPECT is logged", bool(reports), f"not within {total} requests")
        check("leak: the report names the 48 byte blocks",
              bool(reports) and "blocks of 48 bytes" in reports[0], reports[:1])
        check("leak: the instance is replaced",
              bool(reports) and "the instance is replaced" in reports[0], reports[:1])
    a = get("/leak")
    total += 1
    check("leak: the mod still answers, from a new instance",
          a.status == 200 and int(a.fields().get("served", 0)) < total, a)
    seen, _ = pipeline("/leak", LEAK_TOTAL - total)
    statuses |= seen
    check(f"leak: all of {LEAK_TOTAL} requests are answered with 200", statuses == {200},
          statuses)
    if ARGS.pid:
        grown = rss() - before
        note(f"RSS growth over {LEAK_TOTAL} leaking requests: {grown / MIB:.1f} MiB")
        check("leak: server memory stays small (< 20 MiB growth)", grown < 20 * MIB,
              f"{grown / MIB:.1f} MiB")
    if ARGS.log:
        note(f"{len(leak_reports('leak'))} reports in total")


def test_leak_warn():
    statuses, bodies = pipeline("/leakwarn", 6000)
    check("leakwarn: 6000 requests, one instance (mod_leak_action = warn)",
          statuses == {200} and bodies[-1] == b"served=6000\n", (statuses, bodies[-1:]))
    if ARGS.log:
        reports = leak_reports("leakwarn")
        check("leakwarn: the leak is reported and nothing is done",
              bool(reports) and "nothing is done" in reports[0], reports[:1])


def test_sawtooth():
    before = rss() if ARGS.pid else 0
    statuses, bodies = pipeline("/sawtooth", LEAK_TOTAL)
    cached = [int(b.split(b"cached=")[1]) for b in bodies if b"cached=" in b]
    check(f"sawtooth: {LEAK_TOTAL} requests, the cache fills and empties",
          statuses == {200} and max(cached) == 1500 and cached.count(1) > 10,
          (statuses, len(cached)))
    check("sawtooth: one instance served them all",
          bodies[-1].startswith(f"served={LEAK_TOTAL} ".encode()), bodies[-1])
    if ARGS.pid:
        grown = rss() - before
        check("sawtooth: server memory stays small (< 20 MiB growth)", grown < 20 * MIB,
              f"{grown / MIB:.1f} MiB")
    if ARGS.log:
        reports = leak_reports("sawtooth")
        check("sawtooth: never reported as a leak", not reports, reports[:2])


# --- bad arguments -----------------------------------------------------------
BAD_BUFFER_CALLS = (
    "req_method req_path req_query req_client_ip req_header_name req_header_buf req_body "
    "resp_header_name resp_header_value resp_body resp_file random log").split()
BADPTR_EXPECTED = {f"{call}.{label}": -1 for call in BAD_BUFFER_CALLS
                   for label in ("far", "edge", "hugelen", "farhuge", "farzero")}
BADPTR_EXPECTED.update({
    "req_body.offset": -4, "req_header.badname": -4, "req_header.absent": -2,
    "req_method.cap0": 3, "resp_status.negative": -4, "resp_status.min": -4,
    "random.toolong": -3, "log.level": -4,
    "mem_alloc.scope": 0, "mem_alloc.huge": 0, "mem_alloc.huge_request": 0,
    "mem_free.null": 0, "mem_free.never": -4, "mem_free.far": -4,
    "mem_realloc.never": 0, "mem_realloc.far": 0, "mem_alloc.ok": 1,
    "mem_free.interior": -4, "mem_realloc.huge": 0, "mem_free.first": 0,
    "mem_free.double": -4, "mem_realloc.freed": 0,
})


def test_badptr():
    a = get("/badptr")
    got = {k: int(v) for k, v in a.fields().items()}
    check("badptr: the mod survives every bad call", a.status == 200, a)
    wrong = {k: (got.get(k), v) for k, v in BADPTR_EXPECTED.items() if got.get(k) != v}
    check(f"badptr: all {len(BADPTR_EXPECTED)} calls return the right code", not wrong,
          f"(got, expected): {dict(list(wrong.items())[:8])}")
    check("badptr: nothing of the bad calls reaches the response",
          len(a.body.splitlines()) == len(BADPTR_EXPECTED) and not a.all("x-bad")
          and b"\0" not in a.body, a)
    again = [get("/badptr").status for _ in range(8)]
    check("badptr: refused calls are not failures", again == [200] * 8, again)


# --- injection and limits ----------------------------------------------------
def test_inject():
    data = raw_request("GET", "/inject?headers")
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.lower().split(b"\r\n")
    names = [line.split(b":")[0] for line in lines[1:]]
    report = dict(line.rsplit("=", 1) for line in body.decode().split("\n") if "=" in line)
    wrong = {k: v for k, v in report.items() if v != "-4"}
    check("inject: CR, LF, NUL, bad names, reserved headers and bad statuses get -4",
          len(report) == 25 and not wrong, f"{len(report)} results, not -4: {wrong}")
    check("inject: exactly one response comes back, with status 200",
          data.count(b"HTTP/1.1 ") == 1 and lines[0].startswith(b"http/1.1 200"), head)
    check("inject: no injected header",
          not any(n.startswith((b"x-injected", b"x-a", b"x-b")) for n in names)
          and b"x-injected" not in head.lower(), head)
    check("inject: framing headers are the kernel's alone",
          names.count(b"content-length") == 1 and names.count(b"date") == 1
          and names.count(b"connection") == 1 and b"connection: close" in lines
          and not {b"transfer-encoding", b"upgrade", b"te", b"trailer", b"keep-alive",
                   b"proxy-connection"} & set(names)
          and b"content-length: %d" % len(body) in lines, head)

    a = get("/inject?value")
    check("inject: header value of 8192 bytes is accepted, 8193 gets -3",
          a.fields() == {"value8192": "0", "value8193": "-3"}
          and len(a.get("x-long") or "") == 8192 and not a.all("x-longer"), a)
    a = get("/inject?name")
    check("inject: header name of 256 bytes is accepted, 257 gets -3",
          a.fields() == {"name256": "0", "name257": "-3"} and a.get("x" * 256) == "1", a)
    a = get("/inject?total")
    check("inject: headers stop at 32 KiB in all",
          a.fields() == {"accepted": "3", "small_after": "0"}
          and len(a.get("x-big-2") or "") == 8192 and not a.all("x-big-3"), a.fields())
    a = get("/inject?count")
    check("inject: 64 headers are accepted, the 65th gets -3",
          a.fields() == {"accepted": "64", "header65": "-3"}
          and a.get("x-n-63") == "1" and not a.all("x-n-64"), a)
    a = get("/inject?body")
    check("inject: the body stops at mod_max_response (8 MiB here)",
          a.status == 200 and len(a.body) == 8 * MIB and a.get("x-report") == "8,-3",
          f"{a.status}, {len(a.body)} bytes, x-report {a.get('x-report')}")
    a = get("/inject?log")
    check("inject: 32 log lines per request, the rest get -3",
          a.fields() == {"bad_level": "-4", "newline": "0", "accepted": "31",
                         "line33": "-3", "line34": "-3"}, a)
    if ARGS.log:
        lines = log_lines()
        written = [line for line in lines if "[inject] says: flood" in line]
        check("inject: only 32 lines reach the log", len(written) == 32, len(written))
        forged = [line for line in lines
                  if "FORGED" in line and "[MOD] [inject] says: flood" not in line]
        check("inject: a mod cannot forge a log line with a newline", not forged, forged[:2])
        own = [line for line in lines if "[MOD] [inject] " in line]
        check("inject: every line a mod writes is marked as the mod's words",
              own and all("[MOD] [inject] says: " in line for line in own), own[:2])


# --- resp_file ---------------------------------------------------------------
def test_file():
    page = get("/index.html").body
    a = get("/file?p=/index.html")
    check("file: an existing file is served instead of the mod's body",
          a.status == 200 and a.body == page and a.get("X-From-Mod") == "file"
          and "text/html" in (a.get("Content-Type") or ""), a)
    for status in (404, 201, 503):
        a = get(f"/file?p=/index.html&s={status}")
        check(f"file: with status {status}", a.status == status and a.body == page, a)
    for status in (204, 205, 206, 304):
        a = get(f"/file?p=/index.html&s={status}")
        check(f"file: status {status} has no body to carry a file: served as 200",
              a.status == 200 and a.body == page, a)
    etag = get("/file?p=/index.html").get("ETag")
    a = get("/file?p=/index.html&s=404", {"If-None-Match": etag or ""})
    check("file: the mod's status holds for a conditional request too",
          a.status == 404 and a.body == page, a)
    a = request("HEAD", "/file?p=/index.html")
    check("file: HEAD", a.status == 200 and a.body == b""
          and a.get("Content-Length") == str(len(page)), f"{a}, {a.get('Content-Length')}")
    a = get("/file?p=/no-such-file&s=200")
    check("file: a missing file is 404 whatever status the mod set", a.status == 404, a)
    for path in ("/../secret.txt", "/../../../../etc/passwd", "../secret.txt",
                 "/subdir/../../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt",
                 "/.%2e/secret.txt", "/%2e%2e%2fsecret.txt", "//etc/passwd",
                 "/..\\secret.txt", "file:///etc/passwd", "http://x/../secret.txt",
                 "/escape.txt", ""):
        a = get(f"/file?p={path}&s=200")
        # A path that does not start with "/" is refused at the call (-4), and
        # the mod then answers on its own; the others are refused by the kernel
        refused = a.status in (400, 403, 404) or b"resp_file: Invalid" in a.body
        check(f"file: traversal refused: {path!r}",
              refused and b"TOPSECRET" not in a.body and b"root:" not in a.body, a)


# --- WebSocket ---------------------------------------------------------------
class WS:
    """A WebSocket client: the handshake, masked frames out, frames in."""

    def __init__(self, path, extra="", source=None):
        self.source = source or next_source()
        self.s = socket.create_connection((HOST, PORT), timeout=TIMEOUT,
                                          source_address=self.source)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET {path} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n{extra}\r\n").encode())
        self.buffer = b""
        while b"\r\n\r\n" not in self.buffer:
            chunk = self.s.recv(65536)
            if not chunk:
                break
            self.buffer += chunk
        head, _, self.buffer = self.buffer.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        self.status = int(lines[0].split()[1]) if lines[0] else -1
        self.headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            self.headers.setdefault(name.strip().lower(), value.strip())

    def body(self):
        """The rest of a refused handshake's response."""
        length = int(self.headers.get("content-length", 0))
        while len(self.buffer) < length:
            chunk = self.s.recv(65536)
            if not chunk:
                break
            self.buffer += chunk
        return self.buffer

    def send(self, payload, opcode=None, fin=True):
        """Sends one frame. fin=False starts or continues a message that is
        not complete; opcode 0 continues one."""
        if opcode is None:
            opcode = 1 if isinstance(payload, str) else 2
        if isinstance(payload, str):
            payload = payload.encode()
        mask = os.urandom(4)
        n = len(payload)
        first = (0x80 if fin else 0) | opcode
        if n < 126:
            head = bytes([first, 0x80 | n])
        elif n < 65536:
            head = bytes([first, 0x80 | 126]) + struct.pack(">H", n)
        else:
            head = bytes([first, 0x80 | 127]) + struct.pack(">Q", n)
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _need(self, n):
        while len(self.buffer) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError
            self.buffer += chunk

    def recv(self, timeout=5.0):
        """The next frame as (opcode, payload); text is decoded, a close frame
        gives ("close", code, reason). None when the connection ended."""
        self.s.settimeout(timeout)
        try:
            self._need(2)
            opcode, n = self.buffer[0] & 0x0F, self.buffer[1] & 0x7F
            offset = 2
            if n == 126:
                self._need(4)
                n, offset = struct.unpack(">H", self.buffer[2:4])[0], 4
            elif n == 127:
                self._need(10)
                n, offset = struct.unpack(">Q", self.buffer[2:10])[0], 10
            self._need(offset + n)
        except (EOFError, OSError):
            return None
        payload, self.buffer = self.buffer[offset:offset + n], self.buffer[offset + n:]
        if opcode == 8:
            code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else None
            return ("close", code, payload[2:].decode(errors="replace"))
        return (opcode, payload.decode(errors="replace") if opcode == 1 else payload)

    def ask(self, text):
        self.send(text)
        return self.recv()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


SLOW = {}


def start_slow_message():
    """Opens a connection and sends the start of a message that never ends.
    The kernel gives a message 30 s; finish_slow_message looks at the end."""
    a = WS("/wsecho")
    a.send(b"the start of something", fin=False)
    a.send(b"", opcode=9)
    SLOW.update(ws=a, at=time.monotonic(), alive=a.recv() == (10, b""))


def finish_slow_message():
    if "ws" not in SLOW:
        return
    a = SLOW["ws"]
    # Not closed early: nothing may be waiting before the 30 s are over
    early = a.recv(timeout=0.05) if time.monotonic() - SLOW["at"] < 28 else None
    end = early or a.recv(timeout=max(1.0, 34 - (time.monotonic() - SLOW["at"])))
    check("ws: a message that is not finished within 30 s closes the connection (1008), "
          "a ping in between changes nothing",
          SLOW["alive"] and early is None
          and end == ("close", 1008, "message not finished in time"),
          f"{end}, early: {early}, ping answered: {SLOW['alive']}")
    a.close()


def test_kv():
    """Data that all instances of a mod share, and what a mod cannot do with it."""
    kv = lambda query, body=None: request("POST" if body else "GET", f"/kv?{query}", body=body)
    text = lambda answer: answer.body.decode(errors="replace")

    a = [kv("op=get&k=greeting"), kv("op=set&k=greeting&v=hello"), kv("op=get&k=greeting"),
         kv("op=set&k=greeting&v=bye"), kv("op=get&k=greeting"),
         kv("op=del&k=greeting"), kv("op=del&k=greeting"), kv("op=get&k=greeting")]
    check("kv: a value is stored, replaced and deleted",
          [(x.status, text(x)) for x in a] ==
          [(404, ""), (200, "ok"), (200, "hello"), (200, "ok"), (200, "bye"),
           (200, "true"), (200, "false"), (404, "")], [(x.status, text(x)) for x in a])
    blob = bytes(range(256)) * 16
    a = kv("op=set&k=blob", blob)
    check("kv: a value is any bytes", text(a) == "ok" and kv("op=get&k=blob").body == blob, a)

    # Many requests at once: several instances answer, and they count together
    answers = []
    threads = [threading.Thread(target=lambda: answers.extend(kv("op=add&k=hits") for _ in range(25)))
               for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    instances = {x.get("x-instance") for x in answers}
    sums = sorted(int(text(x)) for x in answers if x.status == 200 and text(x).isdigit())
    check("kv: 400 additions from several instances at once all count",
          len(instances) >= 2 and sums == list(range(1, 401)) and text(kv("op=get&k=hits")) == "400",
          f"{len(instances)} instances, {len(sums)} sums, value {text(kv('op=get&k=hits'))}")
    a = [text(kv("op=add&k=hits&d=-500")), text(kv("op=add&k=blob")),
         text(kv("op=set&k=text&v=12")), text(kv("op=add&k=text&d=30"))]
    check("kv: a number goes below zero; what is no number is not added to; a set number is",
          a == ["-100", "Invalid", "ok", "42"], a)

    # Lifetimes
    kv("op=set&k=brief&v=x&ttl=400")
    first = [text(kv("op=add&k=window&ttl=400")), text(kv("op=add&k=window&ttl=400"))]
    there = kv("op=get&k=brief").status
    time.sleep(0.6)
    check("kv: a value with a lifetime is gone after it",
          there == 200 and kv("op=get&k=brief").status == 404, there)
    check("kv: a counter with a lifetime starts again after it",
          first == ["1", "2"] and text(kv("op=add&k=window&ttl=400")) == "1", first)

    # Limits
    a = text(kv("op=sizes")).split()
    check("kv: keys up to 256 bytes and values up to 64 KiB, an empty key is refused",
          a == ["key256=ok", "key257=Limit", "key0=Invalid", "value64k=ok", "value64k1=Limit",
                "get257=false", "add257=Some(Limit)"], a)
    a = text(kv("op=badptr"))
    check("kv: pointers outside the mod's memory are refused by every call",
          a == "[-1, -1, -1, -1, -1, -1, -1, -1] -1 [-4, -4] true true", a)

    # Every mod has its own store, with its own limit
    small = lambda query: text(request("GET", f"/kvsmall?{query}"))
    kv("op=set&k=mine&v=1")
    check("kv: a mod does not see the data of another",
          request("GET", "/kvsmall?op=get&k=mine").status == 404)
    small("op=set&k=first&v=kept")
    a = small("op=fill&k=f")
    count = int(a.split()[0]) if a.split() and a.split()[0].isdigit() else -1
    check("kv: a full store (mod_kv_limit = 64K) refuses more",
          50 <= count <= 55 and a.endswith("Limit"), a)
    check("kv: ... and drops nothing to make room",
          small("op=get&k=first") == "kept" and small("op=get&k=f000000") == "x" * 1000
          and small(f"op=get&k=f{count - 1:06}") == "x" * 1000)
    check("kv: ... the mod can make room itself",
          small("op=set&k=more&v=" + "y" * 500) == "Limit" and small("op=del&k=f000000") == "true"
          and small("op=set&k=more&v=" + "y" * 500) == "ok")
    check("kv: ... and other mods are not affected", text(kv("op=set&k=mine&v=2")) == "ok")

    a = [text(get("/count/a")), text(get("/count/a")), text(get("/count/b"))]
    check("counter: the example mod counts visits per path",
          a == ["/count/a has been visited 1 times.\n", "/count/a has been visited 2 times.\n",
                "/count/b has been visited 1 times.\n"], a)


def test_ws_limits():
    """What a client cannot do to a mod through its WebSocket connections."""
    # A message that is still arriving is kernel memory, paid from the mod's
    # buffer budget. /wstight has 256K, of which one address may hold 128K.
    one, other = next_source(), next_source()
    if one is None:
        print("       ws: no spare source addresses, budget checks skipped")
    else:
        part = b"p" * (60 * 1024)
        a, b, c = (WS("/wstight", source=one) for _ in range(3))
        a.send(part, fin=False)
        b.send(part, fin=False)
        time.sleep(0.3)
        c.send(part, fin=False)
        end = c.recv()
        check("ws: unfinished messages of one address stop at its share of mod_buffer_limit",
              end == ("close", 1013, "") or end is None, end)
        d = WS("/wstight", source=other)
        d.send(part, fin=False)
        d.send(b"end", opcode=0)
        check("ws: another address is still served, fragments arrive as one message",
              d.recv() == (2, part + b"end"))
        # Finishing a message gives its part of the budget back
        a.send(b"", opcode=0)
        got = a.recv()
        e = WS("/wstight", source=one)
        e.send(part, fin=False)
        e.send(b"", opcode=0)
        check("ws: a finished message frees the budget for the address",
              got == (2, part) and e.recv() == (2, part), got and len(got[1]))
        for ws in (a, b, c, d, e):
            ws.close()

    # A message costs the mod what a request costs, and counts as one
    limit = None
    for line in log_lines() if ARGS.log else []:
        if "rate limit set to" in line:
            limit = int(line.split("rate limit set to")[1].split()[0])
    if limit is None or limit > 20000:
        print("       ws: rate limit unknown, message flood check skipped")
    else:
        a = WS("/wsecho")
        echoed = 0
        end = a.ask("m")
        while end == (1, "m") and echoed < limit + 100:
            echoed += 1
            end = a.ask("m")
        check(f"ws: messages count for the rate limit ({limit} a minute): the flood is cut off",
              end == ("close", 1008, "") and limit - 5 <= echoed <= limit, f"{echoed} echoed, {end}")
        a.close()
        b = WS("/wsecho")
        check("ws: ... and other addresses are not affected",
              b.status == 101 and b.ask("x") == (1, "x"))
        b.close()

        # A ping costs less than a message, but a client can send them
        # without end, and every one is answered
        a = WS("/wsecho")
        ponged = 0
        a.send(b"p", opcode=9)
        end = a.recv()
        while end == (10, b"p") and ponged < limit + 100:
            ponged += 1
            a.send(b"p", opcode=9)
            end = a.recv()
        check(f"ws: pings count for the rate limit too: the flood is cut off",
              end == ("close", 1008, "") and limit - 5 <= ponged <= limit, f"{ponged} answered, {end}")
        a.close()

    # A client that goes away while the mod is still deciding about its
    # connection: the mod accepts, and has to be told that the connection ended
    if ARGS.log:
        told = False
        for attempt in range(8):
            s = socket.create_connection((HOST, PORT), timeout=TIMEOUT, source_address=next_source())
            key = base64.b64encode(os.urandom(16)).decode()
            s.sendall((f"GET /ws/gone{attempt}?slow HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n"
                       f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                       f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
            time.sleep(0.005)
            s.close()
            time.sleep(0.5)
            if log_has("[ws] says: connection ", f"on /ws/gone{attempt} ended"):
                told = True
                break
        check("ws: a mod that accepted a connection the client had left is told it ended", told)

    # The handshake
    host = f"{HOST}:{PORT}"
    a = WS("/wsecho", f"Origin: https://{host}\r\n")
    check("ws: a page of this site may connect, also when a proxy in front speaks TLS",
          a.status == 101, a.status)
    a.close()
    for name, extra in (("another site", "Origin: http://evil.example\r\n"),
                        ("an unknown scheme", f"Origin: evil://{host}\r\n"),
                        ("an empty Origin", "Origin:\r\n"),
                        ("two Origins", f"Origin: http://{host}\r\nOrigin: http://evil.example\r\n")):
        a = WS("/wsecho", extra)
        check(f"ws: {name} is refused with 403", a.status == 403, a.status)
        a.close()
    a = WS("/ws?proto", "Sec-WebSocket-Protocol: other\r\n")
    check("ws: a subprotocol the client did not offer is not confirmed",
          a.status == 101 and "sec-websocket-protocol" not in a.headers, a.headers)
    a.close()
    a = WS("/wsecho", "Content-Length: 5\r\n")
    check("ws: an upgrade request that announces a body is refused with 400",
          a.status == 400, a.status)
    a.close()


def test_ws():
    a = WS("/ws")
    check("ws: a connection on a ws_route is opened", a.status == 101
          and a.headers.get("upgrade", "").lower() == "websocket", f"{a.status} {a.headers}")
    check("ws: a text message reaches the mod, its answer comes back",
          a.ask("hi") == (1, "you said hi"))
    a.send(bytes([1, 2, 3, 250]))
    check("ws: a binary message reaches the mod as binary", a.recv() == (2, bytes([250, 3, 2, 1])))
    info = a.ask("info")
    text = info[1] if info else ""
    check("ws: an event sees the request that opened the connection",
          f"path=/ws query= ip={a.source[0] if a.source else '127.0.0.1'} " in text
          and f"host={HOST}:{PORT}" in text, info)
    a.send("three")
    got = [a.recv(), a.recv(), a.recv()]
    check("ws: several messages from one event arrive in order",
          got == [(1, "part 1"), (1, "part 2"), (1, "part 3")], got)

    b = WS("/ws/room?x=1")
    first, again, other = a.ask("id"), a.ask("id"), b.ask("id")
    check("ws: a connection keeps its number, another one has its own",
          first == again and first != other and first and first[1].startswith("id=")
          and other and other[1].startswith("id="), (first, again, other))
    info = b.ask("info")
    check("ws: the route covers paths below it, with their query",
          info is not None and "path=/ws/room query=x=1 " in info[1], info)

    got = [a.ask("close"), a.recv(), a.recv()]
    check("ws: ws_close sends what is queued, then closes with the mod's code and reason",
          got == [(1, "last words"), ("close", 4001, "bye"), None], got)
    got = [b.ask("stop"), b.recv()]
    check("ws: returning 1 closes the connection normally",
          got == [(1, "stopping"), ("close", 1000, "")], got)
    a.close()
    b.close()

    # The mod decides who may connect
    a = WS("/ws?refuse")
    check("ws: a refused connection gets 403", a.status == 403, a.status)
    a.close()
    a = WS("/ws?refuse401")
    check("ws: the mod's own refusal: status, header and body",
          a.status == 401 and a.headers.get("www-authenticate") == "Bearer"
          and a.body() == b"no token\n", f"{a.status} {a.headers}")
    a.close()
    a = WS("/ws?greet")
    got = [a.recv(), a.recv()]
    check("ws: messages queued while opening arrive first",
          a.status == 101 and got[0] and got[0][0] == 1 and got[0][1].startswith("hello ")
          and got[1] == (2, bytes([1, 2, 3])), got)
    a.close()
    a = WS("/ws?proto", "Sec-WebSocket-Protocol: chat.v1, chat.v2\r\n")
    check("ws: the mod picks the subprotocol and adds headers to the handshake",
          a.status == 101 and a.headers.get("sec-websocket-protocol") == "chat.v2"
          and a.headers.get("x-opened-by") == "t_ws", a.headers)
    check("ws: the handshake itself stays the kernel's",
          a.headers.get("sec-websocket-accept") not in (None, "forged")
          and "sec-websocket-extensions" not in a.headers, a.headers)
    check("ws: ... and the connection works", a.ask("x") == (1, "you said x"))
    a.close()
    a = WS("/ws?bye")
    got = [a.recv(), a.recv()]
    check("ws: a mod may close a connection as it opens",
          a.status == 101 and got == [(1, "closing at once"), ("close", 4000, "not today")], got)
    a.close()

    # What a mod cannot do with a connection
    a = WS("/ws")
    report = a.ask("codes")
    fields = dict(pair.split("=") for pair in report[1].split()) if report else {}
    codes = {k: v for k, v in fields.items() if k.lstrip("-").isdigit()}
    check("ws: close codes that are not an application's are refused (-4)",
          len(codes) == 10 and set(codes.values()) == {"-4"}, codes)
    check("ws: long or broken reasons, broken text, unknown kinds and bad pointers are refused",
          {k: fields.get(k) for k in ("long", "not_utf8", "bad_text", "bad_kind", "bad_ptr")}
          == {"long": "-3", "not_utf8": "-4", "bad_text": "-4", "bad_kind": "-4",
              "bad_ptr": "-1"}, fields)
    check("ws: ... and the connection is still open", a.ask("ok") == (1, "you said ok"))
    a.send("count")
    count = 0
    while (frame := a.recv(timeout=1.0)) == (1, "m"):
        count += 1
    check("ws: 256 messages per event, no more", count == 256 and frame is None, (count, frame))
    a.send("bytes")
    sizes = []
    while (frame := a.recv(timeout=1.0)) is not None:
        sizes.append(len(frame[1]))
    check("ws: mod_max_response (64K here) bounds what one event sends",
          sizes == [16384] * 4, sizes)
    a.send(b"x" * (MAX_BODY + 1))
    check("ws: a message larger than mod_max_body closes with 1009",
          a.recv() == ("close", 1009, ""))
    a.close()

    a = WS("/ws")
    start = time.monotonic()
    got = a.ask("spin")
    took = time.monotonic() - start
    check("ws: an endless loop in an event closes the connection with 1011",
          got == ("close", 1011, "") and took < 2, f"{got} after {took:.2f} s")
    a.close()
    a = WS("/ws")
    check("ws: a crash in an event closes the connection with 1011",
          a.ask("trap") == ("close", 1011, ""))
    a.close()
    a = WS("/ws?trap")
    check("ws: a crash while opening answers 500", a.status == 500, a.status)
    a.close()
    a = WS("/ws")
    check("ws: the mod serves new connections after that",
          a.status == 101 and a.ask("still there") == (1, "you said still there"))
    a.close()

    # Requests and upgrades that are not WebSocket events
    a = get("/ws")
    check("ws: a plain request on the same prefix is an ordinary request; "
          "it has no connection to send to",
          a.status == 200 and a.body.startswith(b"plain request /ws\n")
          and a.fields() == {"ws_send": "-4", "ws_close": "-4", "ws_conn_id": "0"}, a)
    a = WS("/echo")
    check("ws: an upgrade request outside every ws_route is an ordinary request",
          a.status == 200 and "upgrade" not in a.headers, f"{a.status} {a.headers}")
    a.close()

    # The echo mod, which replaced the kernel's own echo
    a = WS("/wsecho")
    big = "é" * 20000
    got = [a.ask("hello"), a.ask(big)]
    a.send(bytes(range(256)))
    got.append(a.recv())
    check("ws_echo: text, large text and binary come back unchanged",
          got == [(1, "hello"), (1, big), (2, bytes(range(256)))],
          [(g[0], len(g[1])) if g else g for g in got])
    a.send(b"", opcode=9)
    check("ws_echo: the kernel answers a ping itself", a.recv() == (10, b""))
    a.send(struct.pack(">H", 1000), opcode=8)
    check("ws_echo: the kernel answers a close", a.recv() == ("close", 1000, ""))
    a.close()

    test_ws_limits()

    if ARGS.log:
        check("ws: the message limit was seen by the mod",
              log_has("[ws] says: accepted 256 messages"))
        check("ws: the byte limit was seen by the mod", log_has("[ws] says: accepted 4 chunks"))
        check("ws: the CPU limit is logged", log_has("[ws] stopped", "mod_cpu_ms"))
        check("ws: the crash is logged", log_has("[ws] crashed"))
        ended = [line for line in log_lines() if "[ws] says: connection " in line]
        check("ws: the mod is told when a connection has ended",
              len(ended) >= 8 and any("on /ws/room ended" in line for line in ended), len(ended))


def main():
    start = time.monotonic()
    first = started() if ARGS.pid else None
    try:
        start_slow_message()
    except Exception as error:
        check("start_slow_message ran to the end", False, repr(error))
    for test in (test_threads, test_sandbox, test_headers, test_echo, test_kv, test_ws, test_buffers, test_trap, test_breaker, test_poison, test_rate_log, test_badret, test_spin,
                 test_hog, test_badptr, test_inject, test_file, test_leak, test_leak_warn,
                 test_sawtooth):
        try:
            test()
        except Exception as error:  # a dead server must not hide the other checks
            check(f"{test.__name__} ran to the end", False, repr(error))
    try:
        finish_slow_message()
    except Exception as error:
        check("finish_slow_message ran to the end", False, repr(error))
    a = get("/index.html")
    check("end: static files are still served", a.status == 200 and b"<html" in a.body.lower(), a)
    if ARGS.pid:
        check("end: it is still the same server process",
              first is not None and started() == first)
    try:
        test_sandbox()  # again: the threads started under load are inside too
    except Exception as error:
        check("test_sandbox ran to the end", False, repr(error))
    if ARGS.log:
        panics = [line for line in log_lines() if "panicked at" in line]
        check("end: the kernel never panicked", not panics, panics[:2])
    print(f"\n{passed} passed, {len(failures)} failed in {time.monotonic() - start:.1f} s")
    for name in failures:
        print(f"  failed: {name}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
