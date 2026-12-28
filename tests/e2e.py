#!/usr/bin/env python3
"""Two engines on this computer meet through tests/gateway.py and exchange data.

    tests/e2e.py build/test-e2e             forwards, a session, a gateway restart
    tests/e2e.py build/test-e2e sessions    the ways to find a peer for a session
    tests/e2e.py build/test-e2e recovery    a session while networks fail and change

Everything stays on 127.0.0.1 and needs no privileges.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from gateway import Gateway, Probes, certificate

TOKEN = 9876543210123456  # above 2**53: a parser that uses floats breaks it
NAMES = ("testAlpha", "testBravo")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def echo():
    server = socket.create_server(("127.0.0.1", 0))

    def serve(c):
        with c:
            try:
                while data := c.recv(65536):
                    c.sendall(data)
            except OSError:
                pass

    def accept():
        while True:
            threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return server.getsockname()[1]


def transfer(port, size):
    with socket.create_connection(("127.0.0.1", port), timeout=20) as c:
        while size:
            data = os.urandom(min(size, 1 << 20))

            def push():
                try:
                    c.sendall(data)
                except OSError:
                    pass  # the reader reports it
            sender = threading.Thread(target=push, daemon=True)
            sender.start()
            got = bytearray()
            while len(got) < len(data):
                chunk = c.recv(65536)
                if not chunk:
                    raise OSError("closed early")
                got += chunk
            sender.join()
            if got != data:
                raise OSError("data corrupted")
            size -= len(data)


class Bench:
    """A gateway and the engines that use it."""

    def __init__(self, program, openssl, d, host="127.0.0.1", within=None):
        self.program, self.openssl, self.d, self.processes = program, openssl, d, {}
        self.host, self.within = host, within or {}  # what to put in front of the command of each engine
        self.key, self.cert = certificate(d, openssl, host)
        self.gateway = Gateway(self.key, self.cert, TOKEN, host=host)

    def restart_gateway(self):
        self.gateway.stop()
        self.gateway = Gateway(self.key, self.cert, TOKEN, self.gateway.port, self.host)

    def until(self, what, check, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            for name, p in self.processes.items():
                if p.poll() is not None:
                    raise SystemExit(f"FAIL {what}: {name} exited with {p.returncode}\n{self.out(name)}")
            if check():
                return
            time.sleep(.02)
        raise SystemExit(f"FAIL {what}: timed out")

    def out(self, name):
        return (self.d / f"{name}.out").read_text()

    def log(self, name):
        return (self.d / f"{name}.log").read_text(errors="replace")

    def start(self, name, *args, apps=(), port=None, env=None):
        config = {"network": {"Node": name, "ServerHost": self.host, "ServerPort": port or self.gateway.port,
                              "Token": TOKEN, "AutoPortMapping": False,
                              "UDPSTUNServers": [], "TCPSTUNServers": [], "TCPNatProbe": ""}, "apps": list(apps)}
        (self.d / f"{name}.json").write_text(json.dumps(config))
        self.gateway.online.pop(name, None)
        with open(self.d / f"{name}.out", "wb") as out, open(self.d / f"{name}.log", "wb") as log:
            self.processes[name] = subprocess.Popen([*self.within.get(name, ()), self.program, self.d / f"{name}.json",
                                                     self.cert, *args],
                                                    stdin=subprocess.PIPE, stdout=out, stderr=log,
                                                    env={**os.environ, **(env or {})})

    def say(self, name, line=""):
        self.processes[name].stdin.write(line.encode() + b"\n")
        self.processes[name].stdin.flush()

    def call(self, *names):
        """One session from each of them, at the same time. Returns ms until each was open."""
        before = {n: self.out(n).count("session passed") for n in names}
        for n in names:
            self.say(n)
        self.until("session of " + " and ".join(names),
                   lambda: all(self.out(n).count("session passed") > before[n] for n in names))
        return [int(re.findall(r"open after (\d+)", self.out(n))[-1]) for n in names]

    def kill(self, name):
        p = self.processes.pop(name)
        p.kill()
        p.wait()
        p.stdin.close()

    def close(self):
        for name in list(self.processes):
            self.kill(name)

    def show(self):
        for name in NAMES:
            if (self.d / f"{name}.log").exists():
                print(f"--- {name}\n" + "\n".join(self.log(name).splitlines()[-40:]))


def forwards(b):
    target, ports = echo(), {"tcp": free_port(), "quic": free_port()}

    def exercise(label):
        for transport, port in ports.items():
            def ready():
                try:
                    transfer(port, 1024)
                    return True
                except OSError:
                    return False
            b.until(f"{transport} forward {label}", ready)
            transfer(port, 4 << 20)
            print(f"PASS {transport} forward {label}", flush=True)
    b.start(NAMES[1], "answer")
    b.until("sign-in", lambda: b.gateway.signed_in == 1)
    b.start(NAMES[0], "call", NAMES[1], apps=[
        {"AppName": t, "Protocol": "tcp", "BindIP": "127.0.0.1", "SrcPort": p, "PeerNode": NAMES[1],
         "DstHost": "127.0.0.1", "DstPort": target, "UnderlayProtocol": t} for t, p in ports.items()])
    b.until("sign-in", lambda: b.gateway.signed_in == 2)
    print("PASS both nodes signed in", flush=True)
    b.call(NAMES[0])
    print("PASS session with proven keys: stream and datagrams", flush=True)
    exercise("before a gateway restart")
    b.restart_gateway()
    b.until("sign-in after a restart", lambda: b.gateway.signed_in == 2, 90)
    print("PASS both nodes signed in again", flush=True)
    exercise("after a gateway restart")


def without_direct(sub, body):
    """As if no port of the peer were open to everybody."""
    for key in ("udpDirect", "udpDirectPort", "udpReversePort", "udpReversePort6", "privIPs"):
        body.pop(key, None)
    return body


def sessions(b):
    alpha, bravo = NAMES

    def fresh(env=None):
        b.close()
        b.gateway.edit, b.gateway.keys = lambda sub, body: body, {}
        b.gateway.signed_in = 0
        for name, peer in ((alpha, bravo), (bravo, alpha)):
            b.start(name, "call", peer, env=env)
        b.until("sign-in", lambda: b.gateway.signed_in == 2)

    fresh()
    print(f"PASS straight to the open port: {b.call(alpha)[0]} ms", flush=True)
    print(f"PASS again on the same connection: {b.call(alpha)[0]} ms", flush=True)
    if b.log(alpha).count("connecting directly") != 1:
        raise SystemExit("FAIL the second session made another connection")

    # The other end starts again and calls. What the first still has is dead.
    b.kill(bravo)
    b.start(bravo, "call", alpha)
    b.until("sign-in", lambda: b.gateway.signed_in == 3)
    print(f"PASS after a restart of the peer: {b.call(bravo)[0]} ms", flush=True)
    b.call(alpha)
    print("PASS and in the other direction", flush=True)

    fresh()
    b.gateway.edit = without_direct
    print(f"PASS punched: {b.call(alpha)[0]} ms", flush=True)
    if "punch udppunch" not in b.log(alpha):
        raise SystemExit("FAIL it was not punched")

    # The open port turns out to be closed: the same socket goes on punching.
    fresh()
    closed = free_port()
    b.gateway.edit = lambda sub, body: {**body, "udpDirectPort": closed} if "udpDirectPort" in body else body
    print(f"PASS punched after a closed port: {b.call(alpha)[0]} ms", flush=True)
    if "falling back to UDP hole punching" not in b.log(alpha):
        raise SystemExit("FAIL the closed port was not tried")

    crossed = 0
    for edit, how in ((lambda sub, body: body, "straight"), (without_direct, "punched")):
        for _ in range(3):
            fresh()
            b.gateway.edit = edit
            met, asked = b.gateway.meetings, b.gateway.asked
            took = b.call(alpha, bravo)
            made = [b.log(n).count("connecting directly") for n in NAMES]
            if made != [1, 1] or b.gateway.meetings != met + 1:
                raise SystemExit(f"FAIL both at once made {made} connections in {b.gateway.meetings - met} rendezvous")
            crossed += b.gateway.asked == asked + 2
            print(f"PASS both at once, {how}: {took} ms", flush=True)

    if not crossed:
        raise SystemExit("FAIL their requests never crossed, so this proves nothing")

    # Away for a moment: the caller waits, and it goes on once the peer is back.
    fresh()
    b.kill(bravo)
    b.until("the end of the peer", lambda: bravo not in b.gateway.online)
    met = b.gateway.meetings
    b.processes[alpha].stdin.write(b"\n")
    b.processes[alpha].stdin.flush()
    time.sleep(5)
    b.start(bravo, "answer")
    b.until("a session with a peer that was away", lambda: "session passed" in b.out(alpha), 5)
    took = int(re.findall(r"open after (\d+)", b.out(alpha))[-1])
    if b.gateway.meetings != met + 1:
        raise SystemExit("FAIL it took more than one rendezvous")
    print(f"PASS the peer was away for 5 s: {took} ms", flush=True)

    def refused(why, what):
        b.say(alpha)
        b.processes.pop(alpha).wait(20)
        if why not in b.out(alpha):
            raise SystemExit("FAIL wrong answer: " + b.out(alpha))
        print("PASS " + what, flush=True)

    # Never seen, an old gateway, and an old engine that does not know a rendezvous.
    b.close()
    b.gateway.signed_in = 0
    b.start(alpha, "call", "testNobody")
    b.until("sign-in", lambda: b.gateway.signed_in == 1)
    refused("peer offline", "a peer that was never here is offline at once")
    b.gateway.knows_meetings = False
    fresh()
    refused("update the gateway", "an old gateway is told apart")
    b.close()
    b.gateway.signed_in = 0
    b.start(bravo, "answer")
    b.until("sign-in", lambda: b.gateway.signed_in == 1)
    b.gateway.knows_meetings = True
    b.start(alpha, "call", bravo)
    b.until("sign-in", lambda: b.gateway.signed_in == 2)
    refused("update the peer device", "a peer without rendezvous is told apart")

    # The gateway names another key than the peer has. Whoever expects the right
    # one does not even try.
    def key(name):
        return re.search(r"^key (\w{64})$", b.out(name), re.M)[1]

    fresh()
    b.gateway.keys[bravo] = key(alpha)
    refused("another device key", "a wrong key from the gateway")
    if "connecting directly" not in b.log(alpha):
        raise SystemExit("FAIL it was refused before the handshake")
    fresh()
    b.gateway.keys[bravo] = key(alpha)
    b.say(alpha, "pin " + key(bravo))
    refused("another device key", "a wrong key from the gateway, and the right one pinned")
    if "connecting directly" in b.log(alpha):
        raise SystemExit("FAIL it tried to connect")
    fresh()
    b.gateway.keys[alpha] = key(bravo)
    refused("expects another device key", "a wrong key of the caller")
    fresh()
    b.say(alpha, "pin " + key(bravo))
    b.call(alpha)
    b.say(alpha, "pin " + key(alpha))
    refused("another device key", "a pinned key, and then another on the same connection")
    fresh({"KEYLESS": "1"})
    keys = [b.gateway.online[n].report["deviceKey"] for n in NAMES]
    if keys[0] == keys[1]:
        raise SystemExit("FAIL both have the same key")
    print(f"PASS applications that set no key: {b.call(alpha)[0]} ms", flush=True)

    # Engines whose sessions differ. Each reads the version of the other as one
    # more or one less than its own.
    for by, advice in (((-1, 1), "update this device"), ((1, -1), "update the peer device")):
        fresh()
        b.gateway.edit = lambda sub, body, by=by: {
            **body, "link": {**body["link"], "version": body["link"]["version"] + by[sub - 1]}}
        refused(advice, "sessions of another version: " + advice)
        if "punch udppunch" in b.log(bravo):
            raise SystemExit("FAIL a request of another version was accepted")


class Network:
    """What one engine is connected to. All its packets pass through here.

    down: nothing passes, and what TCP has sent waits. move(): the engine is in
    another network now, and nothing that was open before works any more."""

    def __init__(self):
        self.down, self.age = False, 0

    def move(self):
        self.age += 1

    def works(self, age):
        return not self.down and age == self.age


class Between:
    """Two engines, their networks and the gateway."""

    def __init__(self, bench):
        self.networks = {name: Network() for name in NAMES}
        self.bench, self.pairs, self.paths_age, self.lose = bench, {}, 0, 0
        self.ports = {name: self.to_gateway(n) for name, n in self.networks.items()}
        bench.gateway.edit = self.edit

    def to_gateway(self, network):
        server = socket.create_server(("127.0.0.1", 0))

        def carry(a, b, age):
            try:
                while data := a.recv(65536):
                    while not network.works(age):
                        time.sleep(.01)  # for ever after a move
                    b.sendall(data)
            except OSError:
                pass
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def accept():
            while True:
                a = server.accept()[0]
                while network.down:
                    time.sleep(.01)
                b = socket.create_connection(("127.0.0.1", self.bench.gateway.port))
                for x, y in ((a, b), (b, a)):
                    threading.Thread(target=carry, args=(x, y, network.age), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        return server.getsockname()[1]

    def edit(self, sub, body):
        """Give each end a port of ours instead of the one of its peer."""
        if sub == 1 and self.lose:
            self.lose -= 1
            return None
        without_direct(sub, body)
        if sub == 1:
            here, there = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
            here.bind(("127.0.0.1", 0))
            there.bind(("127.0.0.1", 0))
            real = {here: None, there: body["coneNatPort"]}
            self.pairs[body["id"]] = here, there, real
            ages = [(n, n.age) for n in self.networks.values()] + [(self, self.paths_age)]

            def carry(a, b):
                while True:
                    data, _ = a.recvfrom(4096)
                    if real[b] and all(n.works(age) for n, age in ages):
                        b.sendto(data, ("127.0.0.1", real[b]))
            for x, y in ((here, there), (there, here)):
                threading.Thread(target=carry, args=(x, y), daemon=True).start()
            body["coneNatPort"] = here.getsockname()[1]
        elif body.get("coneNatPort") and body["id"] in self.pairs:
            here, there, real = self.pairs[body["id"]]
            real[here] = body["coneNatPort"]
            body["coneNatPort"] = there.getsockname()[1]
        return body

    def works(self, age):
        return age == self.paths_age

    def forget_paths(self):
        """As a router does that starts again: the gateway stays reachable."""
        self.paths_age += 1


def ride_out(b, happen, limit, ports=None):
    """Keep a session while something happens. limit: how many seconds it may
    then stand still in all. None: it must be given up after 15 s. Returns ms."""
    alpha, bravo = NAMES
    for name, peer in ((alpha, bravo), (bravo, alpha)):
        b.start(name, "call", peer, port=ports and ports[name])
    b.until("sign-in", lambda: b.gateway.signed_in == 2)
    stdin = b.processes[alpha].stdin
    stdin.write(b"keep\n")
    stdin.flush()
    b.until("a session", lambda: "keeping" in b.out(alpha))
    time.sleep(1.5)
    happen()
    if limit is None:
        b.until("the end", lambda: "closed with" in b.out(alpha), 25)
        after, code = re.search(r"closed after (\d+) ms\nclosed with (-?\d+)", b.out(alpha)).groups()
        if code != "-13" or not 14000 <= int(after) <= 17000:
            raise SystemExit(f"FAIL it ended with {code} after {after} ms")
        return int(after)
    b.until("recovery", lambda: re.search(r"recovered|closed", b.out(alpha)), limit)
    time.sleep(2)
    stdin.write(b"\n")
    stdin.flush()
    b.until("the rest", lambda: re.search(r"kept|closed", b.out(alpha)), 10)
    kept = re.search(r"kept (\d+) of \1, longest gap (\d+) ms", b.out(alpha))
    if not kept or int(kept[2]) > limit * 1000:
        raise SystemExit("FAIL it did not go on in time")
    return int(kept[2])


def together(cases):
    """Run them at the same time: they mostly wait."""
    failures = []

    def run(what, case):
        try:
            print(f"PASS {what}: {case()} ms", flush=True)
        except BaseException as e:
            failures.append(f"{what}: {e}")
    threads = [threading.Thread(target=run, args=case) for case in cases]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if failures:
        raise SystemExit("\n".join(failures))


def recovery(first):
    alpha, bravo = NAMES

    def outage(seconds):
        def run(b, between):
            for n in between.networks.values():
                n.down = True
            time.sleep(seconds)
            for n in between.networks.values():
                n.down = False
        return run

    def moves(*names):
        def run(b, between):
            for name in names:
                between.networks[name].move()
        return run

    def deaf(b, between):
        between.lose = 1
        between.forget_paths()

    cases = {  # what happens, and how long the session may then stand still in all
        "everything down for 3 s": (outage(3), 6),
        "everything down for 10 s": (outage(10), 14),
        "the path is lost": (lambda b, between: between.forget_paths(), 8),
        "the path is lost, and the first offer too": (deaf, 14),
        "the caller moves to another network": (moves(alpha), 12),
        "the other one moves to another network": (moves(bravo), 12),
        "both move to another network": (moves(alpha, bravo), 13),
        "nothing works any more": (outage(25), None),
    }

    def case(number, happen, limit):
        d = first.d / str(number)
        d.mkdir()
        b = Bench(first.program, first.openssl, d)
        between = Between(b)
        try:
            return ride_out(b, lambda: happen(b, between), limit, between.ports)
        except BaseException:
            print(b.out(alpha))
            b.show()
            raise
        finally:
            b.close()
    together([(what, lambda i=i, how=how: case(i, *how)) for i, (what, how) in enumerate(cases.items())])


def main():
    program = Path(sys.argv[1]).resolve()
    openssl = os.environ.get("OPENSSL_EXE") or shutil.which("openssl")
    if not openssl:
        raise SystemExit("openssl is needed to make a certificate")
    with tempfile.TemporaryDirectory(prefix="fastwire-") as d:
        try:
            Probes()
        except OSError as e:
            raise SystemExit(f"ports 27180-27183 on 127.0.0.1 are needed: {e}")
        b = Bench(program, openssl, Path(d))
        try:
            {"sessions": sessions, "recovery": recovery}.get(sys.argv[-1], forwards)(b)
        except BaseException:
            b.show()
            raise
        finally:
            b.close()


if __name__ == "__main__":
    main()
