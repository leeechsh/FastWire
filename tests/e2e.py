#!/usr/bin/env python3
"""Two engines on this computer meet through tests/gateway.py and exchange data.

    tests/e2e.py build/test-e2e             forwards, a session, a gateway restart
    tests/e2e.py build/test-e2e sessions    the ways to find a peer for a session
    tests/e2e.py build/test-e2e recovery    a session while networks fail and change
    tests/e2e.py build/test-e2e relay       sessions and forwards that have or need a relay site
    tests/e2e.py build/test-e2e-mesh mesh   the virtual network
    tests/e2e.py build/test-e2e-mesh rate   and how fast it is

All but the first and the last run their cases at the same time, or only those that contain the
next argument.

Everything stays on 127.0.0.1 and needs no privileges.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from gateway import Gateway, Probes, certificate
from relay_site import Site

TOKEN = 9876543210123456  # above 2**53: a parser that uses floats breaks it
NAMES = alpha, bravo = "testAlpha", "testBravo"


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


def sink():
    """Takes all, as fast as this process can."""
    server = socket.create_server(("127.0.0.1", 0))

    def swallow(c):
        while c.recv(1 << 20):
            pass

    def serve():
        while True:
            threading.Thread(target=swallow, args=(server.accept()[0],), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


def busy(full, small):
    """One connection sends without a pause. Another, and new ones, must not wait for it."""
    data, stop, worst = bytes(1 << 20), time.time() + 2, [0, 0]
    with socket.create_connection(("127.0.0.1", full), timeout=20) as c, \
            socket.create_connection(("127.0.0.1", small), timeout=20) as old:

        def push():
            while time.time() < stop:
                c.sendall(data)
        sender = threading.Thread(target=push, daemon=True)
        sender.start()
        time.sleep(.3)
        while time.time() < stop - .3:
            for i in range(2):
                begin = time.time()
                one = old if i == 0 else socket.create_connection(("127.0.0.1", small), timeout=20)
                one.sendall(b"?")
                if one.recv(1) != b"?":
                    raise OSError("a wrong answer")
                worst[i] = max(worst[i], time.time() - begin)
                if i:
                    one.close()
            time.sleep(.02)
        sender.join()
    if max(worst) > .5:
        raise SystemExit(f"FAIL while one connection was busy, another waited {worst[0]:.2f} s and a new one {worst[1]:.2f} s")
    return max(worst)


def udp_echo():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def serve():
        while True:
            data, who = server.recvfrom(65536)
            server.sendto(data, who)
    threading.Thread(target=serve, daemon=True).start()
    return server.getsockname()[1]


def udp_transfer(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(2)
        for size in (1, 1200, 1400, 8192):
            data = os.urandom(size)
            c.sendto(data, ("127.0.0.1", port))
            if c.recv(65536) != data:
                raise OSError("a wrong packet")


def socks_transfer(port, host, target):
    with socket.create_connection(("127.0.0.1", port), timeout=20) as c:
        c.sendall(b"\5\1\0")
        if c.recv(2) != b"\5\0":
            raise OSError("no SOCKS5")
        c.sendall(b"\5\1\0\3" + bytes([len(host)]) + host.encode() + target.to_bytes(2, "big"))
        if (answer := c.recv(10))[:2] != b"\5\0":
            raise OSError(f"SOCKS5 says {answer[1:2].hex()}")
        c.sendall(b"hello")
        if c.recv(5) != b"hello":
            raise OSError("a wrong answer")


def rule(port, target, protocol="tcp", **more):
    return {"AppName": f"{protocol} {port}", "Protocol": protocol, "BindIP": "127.0.0.1", "SrcPort": port,
            "PeerNode": NAMES[1], "DstHost": "127.0.0.1", "DstPort": target, **more}


class Ride:
    """Sends and gets back a little at a time over one TCP connection until it is told to stop."""

    def __init__(self, port):
        self.c = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.stopping, self.count, self.gap, self.error = False, 0, 0, None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        last = time.time()
        try:
            while not self.stopping:
                data, got = os.urandom(4096), b""
                self.c.sendall(data)
                while len(got) < len(data):
                    if not (chunk := self.c.recv(65536)):
                        raise OSError("closed early")
                    got += chunk
                if got != data:
                    raise OSError("data corrupted")
                self.count += 1
                self.gap, last = max(self.gap, time.time() - last), time.time()
                time.sleep(.01)
        except OSError as e:
            self.error = e

    def end(self):
        """The longest time without an answer, ms."""
        self.stopping = True
        self.thread.join(30)
        self.c.close()
        if self.error or not self.count:
            raise SystemExit(f"FAIL the connection: {self.error} after {self.count} answers")
        return int(self.gap * 1000)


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

    def start(self, name, *args, apps=(), socks5=(), port=None, env=None):
        config = {"network": {"Node": name, "ServerHost": self.host, "ServerPort": port or self.gateway.port,
                              "Token": TOKEN, "AutoPortMapping": False,
                              "UDPSTUNServers": [], "TCPSTUNServers": [], "TCPNatProbe": ""}, "apps": list(apps), "socks5": list(socks5)}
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
    target, ports, udp, socks, full = echo(), {"tcp": free_port(), "quic": free_port()}, free_port(), free_port(), free_port()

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
        udp_transfer(udp)
        for host in "127.0.0.1", "localhost":
            socks_transfer(socks, host, target)
        print(f"PASS UDP and SOCKS5 {label}", flush=True)
    b.start(NAMES[1], "answer")
    b.until("sign-in", lambda: b.gateway.signed_in == 1)
    b.start(NAMES[0], "call", NAMES[1], apps=[
        {"AppName": t, "Protocol": "tcp", "BindIP": "127.0.0.1", "SrcPort": p, "PeerNode": NAMES[1],
         "DstHost": "127.0.0.1", "DstPort": target, "UnderlayProtocol": t} for t, p in ports.items()] +
        [rule(udp, udp_echo(), "udp"), rule(full, sink())], socks5=[
            {"AppName": "socks", "BindIP": "127.0.0.1", "SrcPort": socks, "PeerNode": NAMES[1]}])
    b.until("sign-in", lambda: b.gateway.signed_in == 2)
    print("PASS both nodes signed in", flush=True)
    b.call(NAMES[0])
    print("PASS session with proven keys: stream and datagrams", flush=True)
    exercise("before a gateway restart")
    print(f"PASS others go on while one connection is busy: {busy(full, ports['quic']) * 1000:.0f} ms at most", flush=True)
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
    if "punch udp:" not in b.log(alpha):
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
    b.gateway.keys[bravo] = key(alpha)
    b.say(alpha, "pin " + key(bravo))
    b.say(alpha, "refused")
    b.until("the refusal", lambda: "refused session" in b.out(alpha), 3)
    del b.gateway.keys[bravo]
    took = b.call(alpha)[0]
    if took > 2000:
        raise SystemExit(f"FAIL it waited {took} ms")
    print(f"PASS and at once when the gateway names the right one: {took} ms", flush=True)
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
        b.gateway.versions = by
        refused(advice, "sessions of another version: " + advice)
        if "punch udp:" in b.log(bravo):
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
    """Two engines, their networks and the gateway. tcp: whether it works."""

    def __init__(self, bench):
        self.networks = {name: Network() for name in NAMES}
        self.bench, self.pairs, self.paths_age, self.lose, self.direct, self.tcp = bench, {}, 0, 0, True, False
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
                try:
                    b = socket.create_connection(("127.0.0.1", self.bench.gateway.port))
                except OSError:
                    a.close()
                    continue
                for x, y in ((a, b), (b, a)):
                    threading.Thread(target=carry, args=(x, y, network.age), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        return server.getsockname()[1]

    def edit(self, sub, body):
        """Give each end a port of ours instead of the one of its peer. For TCP
        there is none: it works past us, or not at all."""
        if self.bench.gateway.live[body["id"]][3]:
            return body if self.tcp else None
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
                    if self.direct and real[b] and all(n.works(age) for n, age in ages):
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


def ride_out(b, happen, limit, ports=None, env=None, breaks=True):
    """Keep a session while something happens. limit: how many seconds it may
    then stand still in all. None: it must be given up after 15 s. breaks:
    whether the session notices. Returns ms."""
    for name, peer in ((alpha, bravo), (bravo, alpha)):
        b.start(name, "call", peer, port=ports and ports[name], env=env)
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
    if breaks:
        b.until("recovery", lambda: re.search(r"recovered|closed", b.out(alpha)), limit)
    time.sleep(2)
    stdin.write(b"\n")
    stdin.flush()
    b.until("the rest", lambda: re.search(r"kept|closed", b.out(alpha)), 10)
    kept = re.search(r"kept (\d+) of \1, longest gap (\d+) ms", b.out(alpha))
    if not kept or int(kept[2]) > limit * 1000:
        raise SystemExit("FAIL it did not go on in time")
    return int(kept[2])


def check(ok, what):
    if not ok:
        raise SystemExit("FAIL " + what)


class Case:
    """Two engines whose direct paths can be closed, and relay sites."""

    def __init__(self, first, number, sites=1, direct=False, env=None, udp=True, loses=0):
        self.d = first.d / str(number)
        self.d.mkdir()
        b = self.b = Bench(first.program, first.openssl, self.d)
        self.sites = [Site(b.key, b.cert, udp=udp) for _ in range(sites)]
        for site in self.sites:
            site.loses = loses
        b.gateway.sites = self.sites
        self.between = Between(b)
        self.between.direct = direct
        self.env = {"FASTPEER_SITE_CA": str(b.cert), **(env or {})}

    def start(self, apps=()):
        for name, peer in ((alpha, bravo), (bravo, alpha)):
            self.b.start(name, "call", peer, port=self.between.ports[name], env=self.env,
                         apps=apps if name == alpha else ())
        self.b.until("sign-in", lambda: self.b.gateway.signed_in == 2)

    def out(self):
        return self.b.out(alpha)

    def paths(self):
        return re.findall(r"^path (\w+)", self.out(), re.M)

    def keep(self):
        self.start()
        self.b.say(alpha, "keep")
        self.b.until("a session", lambda: "keeping" in self.out())

    def path(self, name, seconds):
        self.b.until("the path " + name, lambda: self.paths()[-1] == name or "closed" in self.out(), seconds)
        check(self.paths()[-1] == name, "it was closed")

    def kept(self, limit):
        """Ends the session. All must have come through, never later than `limit` ms."""
        time.sleep(1)
        self.b.say(alpha)
        self.b.until("the rest", lambda: re.search(r"kept|closed", self.out()), 10)
        found = re.search(r"kept (\d+) of \1, longest gap (\d+) ms", self.out())
        check(found, "it did not go on")
        check(int(found[2]) <= limit, f"it stood still for {found[2]} ms")
        check(not any(s.wrong for s in self.sites), "a wrong packet")
        return int(found[2])

    def over_udp(self, seconds, more=50):
        """Both legs use UDP, and packets pass."""
        site = self.sites[0]
        before = site.over_udp
        self.b.until("UDP", lambda: site.over_udp >= before + more and
                     sum(bool(c.bound) for c in site.flows.values()) == 2, seconds)

    def refused(self, seconds):
        self.b.say(alpha)
        self.b.processes.pop(alpha).wait(seconds)
        check("could not reach the peer" in self.out(), "wrong answer: " + self.out())


def relay(first):
    if not ssl.HAS_TLSv1_3:
        raise SystemExit("this Python has no TLS 1.3, which relay sites need")

    def nothing_direct(c):
        c.start()
        took = c.b.call(alpha)[0]
        check(c.paths() == ["site"] and took < 1500, f"path {c.paths()} after {took} ms")
        return took

    def no_addresses(c):
        c.b.gateway.edit = lambda sub, body: None
        return nothing_direct(c)

    def both_at_once(c):
        c.start()
        took = max(c.b.call(alpha, bravo))
        made = [c.b.log(n).count("connecting through") for n in NAMES]
        check(made == [1, 1], f"{made} connections")
        return took

    def direct_dies(c):
        c.keep()
        c.path("direct", 10)
        time.sleep(1)
        c.between.direct = False
        c.path("site", 5)
        time.sleep(2)
        c.between.direct = True
        c.path("direct", 25)
        return c.kept(2500)

    def direct_later(c):
        c.keep()
        c.path("site", 1)
        c.over_udp(3)
        time.sleep(3)
        c.between.direct = True
        c.path("direct", 25)
        return c.kept(500)

    def tcp_instead(c):
        """UDP works for each of them, but not between them."""
        c.between.tcp = True
        c.keep()
        c.path("site", 1)
        c.path("tcp_direct", 45)
        check(c.b.gateway.over_tcp == 1, f"{c.b.gateway.over_tcp} times with TCP")
        return c.kept(500)

    def site_restarts(c):
        c.keep()
        time.sleep(1)
        old = c.sites[0]
        old.stop()
        time.sleep(1)
        c.b.gateway.sites[0] = c.sites[0] = Site(c.b.key, c.b.cert, old.port, secret=old.secret)
        c.b.until("the site", lambda: c.sites[0].forwarded > 100, 10)
        return c.kept(6000)

    def silent_connections(c):
        c.keep()
        time.sleep(1)
        c.sites[0].silence()
        c.b.until("new connections", lambda: c.sites[0].signed_in == 4, 10)
        return c.kept(7000)

    def one_of_two(c):
        c.keep()
        time.sleep(1.5)
        used = max(c.sites, key=lambda s: s.forwarded)
        used.stop()
        return c.kept(1500)

    def renewed(c):
        c.b.gateway.lifetime = 4
        c.keep()
        time.sleep(11)
        check(c.b.gateway.renewed >= 6 and not c.sites[0].refused, f"{c.b.gateway.renewed} renewals")
        return c.kept(500)

    def gateway_away(c):
        c.b.gateway.lifetime = 10
        c.keep()
        c.b.gateway.stop()
        time.sleep(7)  # it is time to renew, and nobody is there
        used = subprocess.run(["ps", "-o", "time=", "-p", str(c.b.processes[alpha].pid)],
                              capture_output=True, text=True).stdout
        check(sum(float(t) * 60 ** i for i, t in enumerate(reversed(used.split(":")))) < 3, "it is busy: " + used)
        c.b.restart_gateway()
        c.b.gateway.sites, c.b.gateway.edit = c.sites, c.between.edit
        c.b.until("a renewal", lambda: c.b.gateway.renewed or c.b.gateway.meetings, 10)
        time.sleep(4)
        return c.kept(1500)

    def revoked(c):
        c.b.gateway.lifetime = 5
        c.keep()
        time.sleep(1)
        c.b.gateway.permits = False
        c.b.until("the end of the relay", lambda: not c.sites[0].pairs, 8)
        time.sleep(.5)
        passed = c.sites[0].forwarded
        c.b.until("the end", lambda: "closed with -13" in c.out(), 25)
        check(c.sites[0].forwarded == passed, "it still forwarded")
        return 0

    def without_udp(c):
        c.keep()
        time.sleep(5)
        check(not c.sites[0].over_udp, "it used UDP")
        return c.kept(300)

    def udp_stops(c):
        """WSS takes over, and UDP again when it works."""
        c.keep()
        c.over_udp(3)
        time.sleep(1)
        c.sites[0].loses = 1
        c.b.until("the change to WSS", lambda: c.sites[0].stops == 2, 5)
        time.sleep(1)
        c.sites[0].loses = 0
        c.over_udp(14)
        check(c.paths() == ["site"] and c.sites[0].signed_in == 2, "it began again")
        return c.kept(1800)

    def one_way(c):
        """What the site sends still arrives."""
        c.keep()
        c.over_udp(3)
        time.sleep(1)
        c.sites[0].loses_up = 1
        c.b.until("the change to WSS", lambda: c.sites[0].stops == 2, 5)
        return c.kept(1800)

    def other_address(c):
        c.keep()
        c.over_udp(3)
        time.sleep(1)
        c.sites[0].forget_addresses()
        c.over_udp(3)
        check(not c.sites[0].stops, "it gave up")
        return c.kept(1000)

    def lossy_udp(c):
        c.keep()
        c.over_udp(3)
        c.sites[0].loses = .4
        c.b.until("the change to WSS", lambda: c.sites[0].stops == 2, 25)
        time.sleep(3)
        check(c.paths() == ["site"], "it lost the relay")
        # Until the change every resend is lost again with .4, and each waits longer.
        return c.kept(6000)

    def not_permitted(c):
        c.b.gateway.permits = False
        c.start()
        c.refused(15)
        check(not c.sites[0].signed_in, "it went to the site")
        return 0

    def not_wanted(c):
        c.start()
        c.b.say(alpha, "direct")
        c.refused(15)  # it stays for a while
        check(not c.sites[0].forwarded, "it used the site")
        return 0

    def forged(c):
        """Permits for others and of another gateway get nobody anywhere."""
        wrong = Site(c.b.key, c.b.cert)
        right = c.sites[0].permit
        wrong.url = c.sites[0].url
        c.sites[0].permit = lambda own, peer, seconds: \
            wrong.permit(own, peer, seconds) if own < peer else right(peer, own, seconds)
        c.start()
        c.refused(15)
        check(not c.sites[0].forwarded and not c.sites[0].pairs, "it was let in")
        return 0

    def forward_moves(c):
        """From the relay to a direct path. A rule without relay waits for that."""
        target, port, strict = echo(), free_port(), free_port()
        c.start([rule(port, target), rule(strict, target, NoRelay=True)])
        ride = Ride(port)
        c.b.until("the relay", lambda: ride.count > 50, 5)
        done = []
        waiting = threading.Thread(target=lambda: done.append(transfer(strict, 1 << 20)), daemon=True)
        waiting.start()
        time.sleep(2)
        check(not done, "the strict rule used the relay")
        c.between.direct = True
        c.b.until("the strict rule", lambda: done, 20)
        return ride.end()

    def forward_direct_dies(c):
        port = free_port()
        c.start([rule(port, echo())])
        ride = Ride(port)

        def direct():
            passed, count = c.sites[0].forwarded, ride.count
            time.sleep(1)
            return c.sites[0].forwarded - passed < 20 < ride.count - count
        c.b.until("the direct path", direct, 20)
        c.between.direct, passed = False, c.sites[0].forwarded
        c.b.until("the relay", lambda: c.sites[0].forwarded > passed + 200, 8)
        gap = ride.end()
        check(100 < gap < 3000, f"it stood still for {gap} ms")
        return gap

    def forward_strict(c):
        port = free_port()
        c.start([rule(port, echo(), NoRelay=True)])
        begin = time.time()
        try:
            transfer(port, 1024)
        except OSError:
            check(not c.sites[0].forwarded, "it used the site")
            return int((time.time() - begin) * 1000)
        raise SystemExit("FAIL it got through")

    short = {"env": {"WAIT_MS": "8000"}}
    cases = {
        "no direct path": (nothing_direct, {}),
        "the peer never tells an address": (no_addresses, {}),
        "both at once": (both_at_once, {}),
        "the direct path dies and comes back": (direct_dies, {"direct": True}),
        "a direct path later": (direct_later, {}),
        "only TCP works between them": (tcp_instead, {}),
        "the site starts again": (site_restarts, {}),
        "the connections to the site go silent": (silent_connections, {}),
        "one of two sites stops": (one_of_two, {"sites": 2}),
        "permits are renewed": (renewed, {}),
        "the gateway is away for a while": (gateway_away, {}),
        "permits are not renewed": (revoked, {}),
        "the site has no UDP": (without_udp, {"udp": False}),
        "UDP to the site is blocked": (without_udp, {"loses": 1}),
        "UDP to the site stops for a while": (udp_stops, {}),
        "UDP reaches only us": (one_way, {}),
        "the site sees another address": (other_address, {}),
        "UDP to the site loses a lot": (lossy_udp, {}),
        "not permitted": (not_permitted, short),
        "the session wants no relay": (not_wanted, short),
        "wrong permits": (forged, short),
        "a forward goes from the relay to a direct path": (forward_moves, {}),
        "the direct path of a forward dies": (forward_direct_dies, {"direct": True}),
        "a forward wants no relay": (forward_strict, {}),
    }

    def case(number, check_case, options):
        c = Case(first, number, **options)
        try:
            return check_case(c)
        except BaseException:
            print(c.out(), [getattr(s, "why", None) for s in c.sites])
            c.b.show()
            raise
        finally:
            c.b.close()
    together([(what, lambda i=i, how=how: case(i, *how)) for i, (what, how) in enumerate(cases.items())])


def tcp(first):
    """The gateway never answers over UDP, so both ends find that UDP is blocked."""

    def known(c):
        """Both have measured, as they have long before most connections."""
        c.start()
        c.b.until("the reports", lambda: all(c.b.gateway.online[n].report.get("udpBlocked") == 1 for n in NAMES), 15)

    def kept(c):
        known(c)
        c.b.say(alpha, "keep")
        c.b.until("a session", lambda: "keeping" in c.out())
        c.path("tcp_direct", 20)
        check(c.b.gateway.over_tcp == c.b.gateway.meetings, "a punch with UDP")
        check(c.paths() in (["tcp_direct"], ["site", "tcp_direct"][-1 - len(c.sites):]), f"paths {c.paths()}")
        return c.kept(800)

    def both_at_once(c):
        known(c)
        took = max(c.b.call(alpha, bravo))
        made = [c.b.log(n).count("connecting directly over TCP") for n in NAMES]
        check(made == [1, 1] and c.b.gateway.meetings == 1, f"{made} connections in {c.b.gateway.meetings} rendezvous")
        return took

    def not_known(c):
        c.start()
        return c.b.call(alpha)[0]

    def restarted(c):
        known(c)
        c.b.call(alpha)
        c.b.kill(bravo)
        c.b.start(bravo, "call", alpha, port=None, env=c.env)
        c.b.until("sign-in", lambda: c.b.gateway.signed_in == 3)
        took = c.b.call(bravo)[0]
        c.b.call(alpha)
        return took

    def forwards(c):
        port, bulk, target = free_port(), free_port(), echo()
        c.start([rule(port, target), rule(bulk, target)])
        ride = Ride(port)
        transfer(bulk, 32 << 20)
        check("connecting directly over TCP" in c.b.log(alpha), "it was not TCP")
        return ride.end()

    cases = {
        "forwards over TCP": (forwards, 0),
        "before anybody has measured": (not_known, 0),
        "straight over TCP": (kept, 0),
        "a relay first, then TCP": (kept, 1),
        "both at once over TCP": (both_at_once, 0),
        "the peer starts again over TCP": (restarted, 0),
    }

    def case(number, how, sites):
        c = Case(first, number, sites=sites)
        c.b.gateway.edit, c.b.gateway.apart = lambda sub, body: body, True
        try:
            return how(c)
        except BaseException:
            print(c.out())
            c.b.show()
            raise
        finally:
            c.b.close()
    together([(what, lambda i=i, how=how: case(i, *how)) for i, (what, how) in enumerate(cases.items())])


def ports(b):
    """The first probe port of the gateway is mute, for UDP and for TCP."""
    def start():
        b.start(alpha, "call", bravo)
        b.start(bravo, "answer")
        b.until("sign-in", lambda: all(n in b.gateway.online for n in NAMES))

    start()
    b.until("the reports", lambda: all(b.gateway.online[n].report.get("udpBlocked") == 0 for n in NAMES), 20)
    print("over UDP, open after", b.call(alpha)[0], "ms")
    b.gateway.udp, b.gateway.apart = False, True
    for name in NAMES:
        b.kill(name)
    start()
    print("over TCP, open after", b.call(alpha)[0], "ms")
    check(b.gateway.over_tcp, "it was not TCP")
    check(any("trying the second" in b.log(n) for n in NAMES), "no other port was tried")


def mesh(first):
    """The virtual network, with packets that tests/test_e2e_mesh.c makes."""
    names = (*NAMES, "testCharly")
    address = {n: f"10.3.2.{i + 1}" for i, n in enumerate(names)}

    def config(own, count=2, **more):
        return json.dumps({"Subnet": "10.3.2.0/24", "Address": address[own],
                           "Peers": [{"Node": n, "Address": address[n]} for n in names[:count] if n != own], **more})

    class Net(Case):
        def begin(self, count=2, **more):
            for n in names[:count]:
                self.b.start(n, config(n, count, **more), port=self.between.ports.get(n), env=self.env)
            self.b.until("sign-in", lambda: self.b.gateway.signed_in == count)

        def send(self, own, to, count=100):
            """Starts, and gives what tells how it went."""
            before = len(re.findall("^answered", self.b.out(own), re.M))
            self.b.say(own, f"send {address[to]} {count}")

            def result(least=.95, gap=None, seconds=20):
                found = []

                def ready():
                    found[:] = re.findall(r"^answered (\d+) of \d+ in (\d+) ms, longest gap (\d+)", self.b.out(own), re.M)
                    return len(found) > before
                self.b.until("the answers", ready, seconds)
                got, _, longest = map(int, found[-1])
                check(got >= least * count, f"{own} got {got} of {count} answers from {to}")
                check(gap is None or longest <= gap, f"it stood still for {longest} ms")
                return longest
            return result

        def member(self, own, to):
            count = self.b.out(own).count("\nreport") + self.b.out(own).startswith("report")
            self.b.say(own, "report")
            self.b.until("a report", lambda: self.b.out(own).count("report {") > count and self.b.out(own).endswith("\n"), 5)
            last = json.loads(self.b.out(own).split("report ")[-1].splitlines()[0])
            return next((p for p in last["peers"] if p["name"] == to), {})

        def link(self, own, to):
            return self.member(own, to).get("link")

    def direct(c):
        c.begin(OnDemand=True)
        time.sleep(.5)
        check(not c.b.gateway.asked, "it connected without a reason")
        there, back = c.send(alpha, bravo), c.send(bravo, alpha)
        gap = max(there(.98), back(.98))
        check(c.link(alpha, bravo) == c.link(bravo, alpha) == "direct", "not a direct link")
        check(c.b.gateway.meetings == 1, "more than one connection")
        return gap

    def kept(c):
        """Without a packet, and again after one of them was away."""
        c.begin(OnDemand=False)
        for again in range(2):
            c.b.until("a link", lambda: c.link(alpha, bravo) == c.link(bravo, alpha) == "direct", 20)
            check(c.member(alpha, bravo).get("kept"), "it does not say so")
            if not again:
                c.b.kill(bravo)
                c.b.start(bravo, config(bravo, OnDemand=False), port=c.between.ports[bravo], env=c.env)
                c.b.until("sign-in", lambda: c.b.gateway.signed_in == 3)
                time.sleep(1)
        return c.send(alpha, bravo)(.98)

    def by_relay(c):
        c.begin()
        c.send(alpha, bravo)(.98)
        check(c.link(alpha, bravo) == "relay" and c.sites[0].forwarded, "not a relay")
        seen = c.member(alpha, bravo)
        check(seen.get("siteHost") == c.sites[0].url.split("/")[2] and seen.get("rttUs"), f"nothing about the site: {seen}")
        later = c.send(alpha, bravo, 3000)
        time.sleep(1)
        c.between.direct = True
        c.b.until("the direct path", lambda: c.link(alpha, bravo) == "direct", 25)
        check("siteHost" not in c.member(alpha, bravo), "it still names the site")
        return later(.99, 500, 40)

    def direct_dies(c):
        c.begin()
        c.send(alpha, bravo)(.98)
        c.b.until("the direct path", lambda: c.link(alpha, bravo) == "direct", 25)
        later = c.send(alpha, bravo, 1000)
        time.sleep(1)
        c.between.direct = False
        return later(.6, 3000, 20)

    def strict(c):
        c.begin(Relay="forbid")
        c.send(alpha, bravo, 20)(0)
        check(not c.sites[0].forwarded, "it used the site")
        c.between.direct = True
        c.b.until("the direct path", lambda: c.send(alpha, bravo, 20)(0) or c.link(alpha, bravo) == "direct", 40)
        return c.send(alpha, bravo)(.98)

    def center(c):
        c.begin(3, Mode="central", Center=names[2])
        there, back = c.send(alpha, bravo), c.send(bravo, names[2])
        gap = max(there(.98), back(.98))
        check(c.b.gateway.meetings == 2, f"{c.b.gateway.meetings} connections")
        return gap

    def restarts(c):
        """One of them starts again, then the gateway."""
        c.begin()
        c.send(alpha, bravo)(.98)
        c.b.kill(bravo)
        c.b.start(bravo, config(bravo), port=c.between.ports[bravo], env=c.env)
        c.b.until("sign-in", lambda: c.b.gateway.signed_in == 3)
        begin = time.time()
        while c.send(alpha, bravo, 20)(0) is None or not re.findall(r"answered 20 of 20", c.b.out(alpha)):
            check(time.time() - begin < 20, "no new connection")
        took = int((time.time() - begin) * 1000)
        later = c.send(alpha, bravo, 1000)
        c.b.restart_gateway()
        c.b.gateway.sites, c.b.gateway.edit = c.sites, c.between.edit
        later(.99, 500)
        return took

    def changed(c):
        """Another member joins, and one leaves."""
        c.begin()
        later = c.send(alpha, bravo, 600)
        time.sleep(1)
        c.b.say(alpha, "mesh " + config(alpha, 3))
        gap = later(.99, 300)
        c.b.start(names[2], config(names[2], 3), env=c.env)
        c.b.until("sign-in", lambda: c.b.gateway.signed_in == 3)
        c.send(alpha, names[2])(.98)
        c.b.say(alpha, "mesh " + json.dumps({**json.loads(config(alpha, 3)),
                                             "Peers": [{"Node": names[2], "Address": address[names[2]]}]}))
        c.b.until("the change", lambda: c.b.out(alpha).count("configured") == 2, 5)
        c.send(bravo, alpha, 50)(0)
        check(re.findall(r"^answered 0 of 50", c.b.out(bravo), re.M), "a stranger was answered")
        c.send(alpha, names[2])(.98)
        return gap

    cases = {
        "a mesh over a direct path": (direct, {"direct": True, "sites": 0}),
        "a mesh keeps its links": (kept, {"direct": True, "sites": 0}),
        "a mesh over a relay, then a direct path": (by_relay, {}),
        "the direct path of a mesh dies": (direct_dies, {"direct": True}),
        "a mesh wants no relay": (strict, {}),
        "a mesh with a center": (center, {"direct": True}),
        "a member starts again, and the gateway": (restarts, {"direct": True}),
        "the mesh is changed": (changed, {"direct": True}),
    }

    def case(number, check_case, options):
        c = Net(first, number, **options)
        try:
            return check_case(c)
        except BaseException:
            print({n: c.b.out(n)[-600:] for n in c.b.processes})
            c.b.show()
            raise
        finally:
            c.b.close()
    together([(what, lambda i=i, how=how: case(i, *how)) for i, (what, how) in enumerate(cases.items())])


def rate(b):
    """How much a mesh carries between two engines, straight over the loopback."""
    for own, peer, a, z in ((alpha, bravo, 1, 2), (bravo, alpha, 2, 1)):
        b.start(own, json.dumps({"Subnet": "10.3.2.0/24", "Address": f"10.3.2.{a}",
                                 "Peers": [{"Node": peer, "Address": f"10.3.2.{z}"}]}))
    b.until("sign-in", lambda: b.gateway.signed_in == 2)
    b.say(alpha, "send 10.3.2.2 50")
    b.until("the link", lambda: "answered" in b.out(alpha))
    for kb in 256, 1024:
        for _ in range(3):
            count = b.out(alpha).count("rate ")
            b.say(alpha, f"rate 10.3.2.2 3000 {kb}")
            b.until("the result", lambda: b.out(alpha).count("rate ") > count)
            print(f"{kb} KB under way: {b.out(alpha).splitlines()[-1]}", flush=True)


def together(cases):
    """Run them at the same time: they mostly wait. But all gateways, relay sites
    and wires are in this process, and a slow computer would disturb the times."""
    failures, chosen, places = [], "".join(sys.argv[3:4]), threading.Semaphore(max(3, 2 * (os.cpu_count() or 1) - 4))

    def run(what, case):
        with places:
            try:
                print(f"PASS {what}: {case()} ms", flush=True)
            except BaseException as e:
                failures.append(f"{what}: {e}")
    threads = [threading.Thread(target=run, args=case) for case in cases if chosen in case[0]]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if failures:
        raise SystemExit("\n".join(failures))


def recovery(first):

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
            probes = Probes(udp=sys.argv[2:3] != ["tcp"], mute=(27180,) if sys.argv[2:3] == ["ports"] else ())
        except OSError as e:
            raise SystemExit(f"ports 27180-27183 on 127.0.0.1 are needed: {e}")
        b = Bench(program, openssl, Path(d))
        try:
            {"sessions": sessions, "recovery": recovery, "relay": relay, "tcp": tcp, "ports": ports, "mesh": mesh, "rate": rate}.get("".join(sys.argv[2:3]), forwards)(b)
        except BaseException:
            b.show()
            raise
        finally:
            b.close()


if __name__ == "__main__":
    main()
