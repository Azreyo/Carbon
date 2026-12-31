#!/usr/bin/env python3
"""Black-box tests of backend groups (upstream): round robin, failover,
least connections and health checks.

Usage: tests/lb_test.py [SERVER]

Starts four copies of tests/proxy_backend.py and the server (SERVER, or
CARBON_SERVER, or target/release/carbon) in a temporary directory. Ports:
CARBON_TEST_PORT (18080) for the server, and CARBON_TEST_BACKEND_PORT (18081)
+2 to +5 for the backends; nothing may listen on +5.
"""
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = (sys.argv[1] if len(sys.argv) > 1 else
          os.environ.get("CARBON_SERVER", os.path.join(ROOT, "target/release/carbon")))
PORT = int(os.environ.get("CARBON_TEST_PORT", "18080"))
BASE = int(os.environ.get("CARBON_TEST_BACKEND_PORT", "18081")) + 2
B0, B1, B2, DEAD = BASE, BASE + 1, BASE + 2, BASE + 3
HOST = "127.0.0.1"

passed = failed = 0
sources = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"[PASS] {name}")
    else:
        failed += 1
        print(f"[FAIL] {name} -- {detail}")


def next_source():
    """Each request from another loopback address: the rate limit is per address."""
    global sources
    sources += 1
    return (f"127.{1 + sources // 62500}.{sources // 250 % 250}.{1 + sources % 250}", 0)


def get(path, method="GET", body=None, port=PORT, timeout=15):
    """Returns (status, backend port or None, body)."""
    source = next_source() if port == PORT else None
    conn = http.client.HTTPConnection(HOST, port, timeout=timeout, source_address=source)
    try:
        conn.request(method, path, body=body, headers={"Connection": "close"})
        response = conn.getresponse()
        data = response.read()
        backend = response.getheader("X-Backend-Port")
        return response.status, int(backend) if backend else None, data
    finally:
        conn.close()


def backends_of(path, count):
    """Which backend answered each of `count` requests; None for a failure."""
    seen = []
    for _ in range(count):
        status, backend, _ = get(path)
        seen.append(backend if status == 200 else None)
    return seen


def listening(port):
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex((HOST, port)) == 0


def wait_for(condition, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.1)
    return False


class Backend:
    def __init__(self, port):
        self.port = port
        self.process = None
        self.start()

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "tests/proxy_backend.py"), str(self.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_for(lambda: listening(self.port), 10):
            raise RuntimeError(f"backend on port {self.port} did not start")

    def stop(self):
        if self.process:
            self.process.terminate()
            self.process.wait()
            self.process = None


def main():
    if not os.access(SERVER, os.X_OK):
        sys.exit(f"{SERVER} is not built")
    for port in (PORT, B0, B1, B2, DEAD):
        if listening(port):
            sys.exit(f"port {port} is in use")

    run_dir = tempfile.mkdtemp()
    os.makedirs(os.path.join(run_dir, "log"))
    shutil.copytree(os.path.join(ROOT, "www"), os.path.join(run_dir, "www"))
    log_path = os.path.join(run_dir, "log/server.log")
    with open(os.path.join(run_dir, "server.conf"), "w") as conf:
        conf.write(f"""running = true
port = {PORT}
server_name = 127.0.0.1
www_path = www
log_file = log/server.log
log_mode = classic
proxy_timeout = 8
upstream = app {HOST}:{B0} {HOST}:{B1}
upstream = app {HOST}:{B2}
upstream = busy {HOST}:{B0} {HOST}:{B1}
upstream_policy = busy least_connections
upstream = checked {HOST}:{B0} {HOST}:{B1}
upstream_check = checked /health
upstream = dead {HOST}:{DEAD}
proxy_pass = /app/ http://app/
proxy_pass = /busy/ http://busy/
proxy_pass = /checked/ http://checked/
proxy_pass = /dead/ http://dead/
proxy_pass = /single/ http://{HOST}:{B0}/
proxy_pass = /join/ http://{HOST}:{B0}/echo
proxy_pass = /joined/ http://{HOST}:{B0}/echo/
proxy_pass = /bare http://{HOST}:{B0}/echo
""")

    def log():
        try:
            with open(log_path, errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    backends = [Backend(port) for port in (B0, B1, B2)]
    server = subprocess.Popen([SERVER, "server.conf"], cwd=run_dir,
                              stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        if not wait_for(lambda: listening(PORT), 10):
            print(log())
            sys.exit("the server did not start")
        run(backends, log)
        server.send_signal(signal.SIGTERM)
        check("the server exits on SIGTERM", server.wait(timeout=10) == 0, server.returncode)
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()
        for backend in backends:
            backend.stop()
        if failed and os.environ.get("CARBON_TEST_KEEP"):
            print(f"kept: {run_dir}")
        else:
            shutil.rmtree(run_dir, ignore_errors=True)

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


def run(backends, log):
    check("the sandbox is on, with the backends' ports allowed",
          "Sandbox on: files, network and system calls are restricted" in log(), log()[-400:])
    check("the group is announced in the log",
          "Proxying /app/ to upstream 'app' (3 backends, round robin)/" in log())

    # --- round robin ---------------------------------------------------------
    seen = backends_of("/app/ping", 30)
    check("round robin: 30 requests are spread evenly over 3 backends",
          sorted(seen.count(port) for port in (B0, B1, B2)) == [10, 10, 10], seen)
    check("round robin: each backend in turn", seen[:3] == seen[3:6] and len(set(seen[:3])) == 3,
          seen[:6])
    check("a route to one backend still reaches that backend",
          set(backends_of("/single/ping", 5)) == {B0})

    # --- prefix and path are joined with one slash -----------------------------
    joins = {}
    for target in ("/join/users?id=1", "/join/", "/joined/users?id=1", "/joined/",
                   "/bare/users?id=1", "/bare?id=1", "/bare"):
        status, _, body = get(target)
        joins[target] = json.loads(body)["path"] if status == 200 else status
    check("path join: a URL path without a slash under a prefix with one",
          (joins["/join/users?id=1"], joins["/join/"]) == ("/echo/users?id=1", "/echo/"), joins)
    check("path join: no double slash when both end in one",
          (joins["/joined/users?id=1"], joins["/joined/"]) == ("/echo/users?id=1", "/echo/"), joins)
    check("path join: a prefix without a slash",
          (joins["/bare/users?id=1"], joins["/bare?id=1"], joins["/bare"])
          == ("/echo/users?id=1", "/echo?id=1", "/echo"), joins)

    # --- failover ------------------------------------------------------------
    backends[1].stop()
    seen = backends_of("/app/ping", 30)
    check("failover: with one backend gone every request is still answered",
          set(seen) == {B0, B2}, seen)
    check("failover: the log names the backend that does not connect",
          f"backend {HOST}:{B1} of upstream 'app' does not connect" in log())
    body = b"payload " * 2000
    echoed = [get("/app/echo", "POST", body) for _ in range(6)]
    check("failover: a request with a body arrives whole on another backend",
          all(status == 200 and json.loads(data)["body"] == body.decode()
              for status, _, data in echoed), [(s, b) for s, b, _ in echoed])
    started = time.monotonic()
    status, _, _ = get("/dead/ping")
    check("a group with no backend alive answers 502, at once",
          status == 502 and time.monotonic() - started < 2, status)

    backends[1].start()
    back = wait_for(lambda: get("/app/ping")[1] == B1, 15)
    check("failover: a backend that returns gets requests again within 15 s", back)
    check("failover: the log says it is back",
          f"backend {HOST}:{B1} of upstream 'app' is back" in log())
    seen = backends_of("/app/ping", 30)
    check("failover: and then its full share",
          sorted(seen.count(port) for port in (B0, B1, B2)) == [10, 10, 10], seen)

    # --- least connections ---------------------------------------------------
    slow = {}

    def slow_request():
        slow["answer"] = get("/busy/slow", timeout=20)

    thread = threading.Thread(target=slow_request)
    thread.start()
    time.sleep(0.5)
    seen = backends_of("/busy/ping", 8)
    thread.join()
    busy = slow["answer"][1]
    check("least connections: a backend with a request in flight is spared",
          slow["answer"][0] == 200 and len(set(seen)) == 1 and busy not in seen,
          f"slow on {busy}, others on {seen}")
    seen = backends_of("/busy/ping", 8)
    check("least connections: idle backends take turns", seen.count(B0) == seen.count(B1) == 4,
          seen)

    # --- health checks -------------------------------------------------------
    get("/sick", port=B0)
    noticed = wait_for(
        lambda: f"backend {HOST}:{B0} of upstream 'checked' fails its health check" in log(), 12)
    seen = backends_of("/checked/ping", 10)
    check("health check: a backend that answers 503 gets no requests",
          noticed and set(seen) == {B1}, f"noticed: {noticed}, {seen}")
    check("health check: other groups do not check and still use it",
          B0 in backends_of("/app/ping", 6))
    get("/well", port=B0)
    noticed = wait_for(
        lambda: f"backend {HOST}:{B0} of upstream 'checked' passes its health check" in log(), 12)
    seen = backends_of("/checked/ping", 10)
    check("health check: it gets requests again when the check passes",
          noticed and seen.count(B0) == seen.count(B1) == 5, f"noticed: {noticed}, {seen}")

    status, _, _ = get("/index.html")
    check("static files are still served", status == 200, status)


if __name__ == "__main__":
    main()
