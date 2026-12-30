#!/usr/bin/env python3
"""Black-box tests of several servers working as one site: two front servers
that forward to one data server, which runs the mods that keep data.

    client --> front A --+
                         +--> data server (mods, key-value data)
    client --> front B --+

Checks that the data is the same through either front, and that the data
server learns the address of the client from a front it trusts
(trusted_proxy) and from nobody else.

Usage: tests/cluster_test.py [SERVER]

Starts three copies of the server (SERVER, or CARBON_SERVER, or
target/release/carbon) in a temporary directory. Ports: CARBON_TEST_PORT
(18080) for front A, CARBON_TEST_BACKEND_PORT (18081) +2 for front B and +3
for the data server. Needs the mods in mods/target (counter, t_echo).
"""
import http.client
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = (sys.argv[1] if len(sys.argv) > 1 else
          os.environ.get("CARBON_SERVER", os.path.join(ROOT, "target/release/carbon")))
WASM = os.path.join(ROOT, "mods/target/wasm32-unknown-unknown/release")
FRONT_A = int(os.environ.get("CARBON_TEST_PORT", "18080"))
FRONT_B = int(os.environ.get("CARBON_TEST_BACKEND_PORT", "18081")) + 2
DATA = FRONT_B + 1
HOST = "127.0.0.1"
# The fronts reach the data server from this address
PROXY = "127.0.0.1"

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
    """Another loopback address each time, never the one of the fronts."""
    global sources
    sources += 1
    return f"127.{1 + sources // 62500}.{sources // 250 % 250}.{1 + sources % 250}"


def get(port, path, source=None, forwarded=None):
    """Returns (status, body) of one request from the address `source`."""
    conn = http.client.HTTPConnection(HOST, port, timeout=15,
                                      source_address=(source or next_source(), 0))
    headers = {"Connection": "close"}
    if forwarded is not None:
        headers["X-Forwarded-For"] = forwarded
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        return response.status, response.read().decode(errors="replace")
    except (OSError, http.client.HTTPException) as error:
        return -1, repr(error)
    finally:
        conn.close()


def seen_as(port, source=None, forwarded=None):
    """The client address a mod on the data server is given for a request."""
    status, body = get(port, "/echo", source, forwarded)
    found = re.search(r"^ip=(.*)$", body, re.M)
    return found.group(1) if status == 200 and found else f"status {status}"


def statuses(port, count, source, forwarded):
    """The statuses of `count` requests from one address, over kept connections."""
    seen = []
    conn = None
    for number in range(count):
        if number % 90 == 0:  # a connection serves 100 requests
            if conn:
                conn.close()
            conn = http.client.HTTPConnection(HOST, port, timeout=15, source_address=(source, 0))
        conn.request("GET", "/echo", headers={"X-Forwarded-For": forwarded})
        response = conn.getresponse()
        response.read()
        seen.append(response.status)
        if response.status != 200:  # refused: the server closes the connection
            conn.close()
            conn = http.client.HTTPConnection(HOST, port, timeout=15, source_address=(source, 0))
    conn.close()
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


class Server:
    def __init__(self, run_dir, name, port, conf):
        self.dir = os.path.join(run_dir, name)
        self.name, self.port, self.process = name, port, None
        os.makedirs(os.path.join(self.dir, "log"))
        shutil.copytree(os.path.join(ROOT, "www"), os.path.join(self.dir, "www"))
        with open(os.path.join(self.dir, "server.conf"), "w") as handle:
            handle.write(f"running = true\nport = {port}\nserver_name = 127.0.0.1\n"
                         "www_path = www\nlog_file = log/server.log\nlog_mode = classic\n"
                         "proxy_timeout = 8\n" + conf)

    def start(self):
        self.process = subprocess.Popen([SERVER, "server.conf"], cwd=self.dir,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        if not wait_for(lambda: listening(self.port), 10):
            print(self.log())
            raise RuntimeError(f"the {self.name} server did not start")

    def stop(self):
        """Returns the exit code, or None if it was not running."""
        if not self.process:
            return None
        self.process.send_signal(signal.SIGTERM)
        try:
            code = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = self.process.wait()
        self.process = None
        return code

    def log(self):
        try:
            with open(os.path.join(self.dir, "log/server.log"), errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""


def run(front_a, front_b, data):
    a, b, d = front_a.port, front_b.port, data.port

    # --- the same data through every front -----------------------------------
    seen = [get(port, "/count/page")[1] for port in (a, b, a, b)]
    check("a counter on the data server counts the visits of both fronts together",
          seen == [f"/count/page has been visited {n} times.\n" for n in (1, 2, 3, 4)], seen)

    # --- who the client is ---------------------------------------------------
    check("the data server announces whom it believes",
          f"The client address is read from X-Forwarded-For on connections from: {PROXY}"
          in data.log())
    seen = [seen_as(a, "127.77.0.1"), seen_as(b, "127.77.0.2")]
    check("a mod on the data server is given the client's address, not the front's",
          seen == ["127.77.0.1", "127.77.0.2"], seen)
    seen = seen_as(a, "127.77.0.3", forwarded="6.6.6.6")
    check("what a client says about its address does not pass a front", seen == "127.77.0.3", seen)
    seen = [seen_as(d, "127.77.0.4", forwarded="6.6.6.6"), seen_as(d, "127.77.0.5")]
    check("the data server believes no address that is not a trusted proxy",
          seen == ["127.77.0.4", "127.77.0.5"], seen)
    seen = seen_as(b, "127.77.0.6", forwarded=PROXY)
    check("a client that claims to be the proxy is still itself", seen == "127.77.0.6", seen)
    seen = [seen_as(d, PROXY, forwarded="6.6.6.6, 198.51.100.7"),
            seen_as(d, PROXY, forwarded=f"198.51.100.8, {PROXY}"),
            seen_as(d, PROXY, forwarded="2001:db8::9")]
    check("from a trusted proxy the last address that is no proxy counts",
          seen == ["198.51.100.7", "198.51.100.8", "2001:db8::9"], seen)
    seen = [seen_as(d, PROXY), seen_as(d, PROXY, forwarded="unknown"),
            seen_as(d, PROXY, forwarded="198.51.100.7:4711"),
            seen_as(d, PROXY, forwarded="198.51.100.7, x")]
    check("a trusted proxy that names no readable address counts as the client itself",
          seen == [PROXY] * 4, seen)
    check("the data server logs requests under the client's address",
          '198.51.100.7 "GET /echo" 200' in data.log() and '127.77.0.1 "GET /echo" 200' in data.log())

    # --- the rate limit per client -------------------------------------------
    found = re.search(r"rate limit set to (\d+) requests", data.log())
    limit = int(found.group(1)) if found else 0
    check("the data server states its rate limit", 200 <= limit <= 10000, limit)
    # More requests than one address may send, each from another client
    seen = {}
    for _ in range(limit + 300):
        status, _ = get(a, "/echo")
        seen[status] = seen.get(status, 0) + 1
    check(f"{limit + 300} clients through one front are not one client to the data server",
          seen == {200: limit + 300}, seen)
    # One client that sends too much, as a front would report it
    seen = statuses(d, limit + 5, PROXY, "198.51.100.50")
    check("a client over the limit is refused by the data server",
          seen == [200] * limit + [429] * 5, f"{seen.count(200)} x 200, {seen.count(429)} x 429")
    seen = [seen_as(d, PROXY, forwarded="198.51.100.51"), seen_as(a, "127.77.0.7"), seen_as(d, PROXY)]
    check("... and the other clients and the front are not",
          seen == ["198.51.100.51", "127.77.0.7", PROXY], seen)

    # --- the data server is away ---------------------------------------------
    check("the data server exits on SIGTERM", data.stop() == 0)
    seen = [get(a, "/count/page")[0], get(b, "/echo")[0], get(a, "/index.html")[0]]
    check("without the data server its routes answer 502 and the fronts serve the rest",
          seen == [502, 502, 200], seen)
    data.start()
    seen = [get(b, "/count/page"), get(a, "/count/page")]
    check("it is back: the fronts reach it again, and its data started anew",
          seen == [(200, f"/count/page has been visited {n} times.\n") for n in (1, 2)], seen)


def main():
    if not os.access(SERVER, os.X_OK):
        sys.exit(f"{SERVER} is not built")
    for mod in ("counter", "t_echo"):
        if not os.path.exists(os.path.join(WASM, f"{mod}.wasm")):
            sys.exit(f"{mod}.wasm is not built: (cd mods && cargo build --release)")
    for port in (FRONT_A, FRONT_B, DATA):
        if listening(port):
            sys.exit(f"port {port} is in use")

    run_dir = tempfile.mkdtemp()
    front = (f"proxy_pass = /count/ http://{HOST}:{DATA}/count/\n"
             f"proxy_pass = /echo http://{HOST}:{DATA}/echo\n")
    servers = [
        Server(run_dir, "data", DATA,
               f"trusted_proxy = {PROXY}\n"
               f"mod = counter {WASM}/counter.wasm\nmod_route = /count counter\n"
               "mod_allow = counter kv\n"
               f"mod = echo {WASM}/t_echo.wasm\nmod_route = /echo echo\n"),
        Server(run_dir, "front_a", FRONT_A, front),
        Server(run_dir, "front_b", FRONT_B, front),
    ]
    data, front_a, front_b = servers
    try:
        for server in servers:
            server.start()
        run(front_a, front_b, data)
        codes = [front_a.stop(), front_b.stop(), data.stop()]
        check("the servers exit on SIGTERM", codes == [0, 0, 0], codes)
    finally:
        for server in servers:
            server.stop()
        if failed and os.environ.get("CARBON_TEST_KEEP"):
            print(f"kept: {run_dir}")
        else:
            shutil.rmtree(run_dir, ignore_errors=True)

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
