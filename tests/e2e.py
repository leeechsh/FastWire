#!/usr/bin/env python3
"""Two engines on this computer meet through tests/gateway.py and exchange data.

    tests/e2e.py build/test-e2e             forwards, a session, a gateway restart
    tests/e2e.py build/test-e2e sessions    the ways to find a peer for a session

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

    def __init__(self, program, openssl, d):
        self.program, self.d, self.processes = program, d, {}
        self.key, self.cert = certificate(d, openssl)
        try:
            Probes()
        except OSError as e:
            raise SystemExit(f"ports 27180-27183 on 127.0.0.1 are needed: {e}")
        self.gateway = Gateway(self.key, self.cert, TOKEN)

    def restart_gateway(self):
        self.gateway.stop()
        self.gateway = Gateway(self.key, self.cert, TOKEN, self.gateway.port)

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

    def start(self, name, *args, apps=()):
        config = {"network": {"Node": name, "ServerHost": "127.0.0.1", "ServerPort": self.gateway.port,
                              "Token": TOKEN, "AutoPortMapping": False,
                              "UDPSTUNServers": [], "TCPSTUNServers": [], "TCPNatProbe": ""}, "apps": list(apps)}
        (self.d / f"{name}.json").write_text(json.dumps(config))
        self.gateway.online.pop(name, None)
        with open(self.d / f"{name}.out", "wb") as out, open(self.d / f"{name}.log", "wb") as log:
            self.processes[name] = subprocess.Popen([self.program, self.d / f"{name}.json", self.cert, *args],
                                                    stdin=subprocess.PIPE, stdout=out, stderr=log)

    def call(self, *names):
        """One session from each of them, at the same time. Returns ms until each was open."""
        before = {n: self.out(n).count("session passed") for n in names}
        for n in names:
            self.processes[n].stdin.write(b"\n")
            self.processes[n].stdin.flush()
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

    def fresh():
        b.close()
        b.gateway.edit = lambda sub, body: body
        b.gateway.signed_in = 0
        for name, peer in ((alpha, bravo), (bravo, alpha)):
            b.start(name, "call", peer)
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

    for edit, how in ((lambda sub, body: body, "straight"), (without_direct, "punched")):
        for _ in range(3):
            fresh()
            b.gateway.edit = edit
            took = b.call(alpha, bravo)
            made = [b.log(n).count("connecting directly") for n in NAMES]
            if made != [1, 1]:
                raise SystemExit(f"FAIL both at once made {made} connections")
            print(f"PASS both at once, {how}: {took} ms", flush=True)

    # Peers with another engine. The first knows nothing of it, the second more.
    for edit, advice in ((lambda sub, body: {k: v for k, v in body.items() if k != "link"}, "update the peer device"),
                         (lambda sub, body: {**body, "link": {**body["link"], "version": 2}}, "update this device")):
        fresh()
        b.gateway.edit = lambda sub, body, edit=edit: edit(sub, body) if sub == 2 else body
        b.processes[alpha].stdin.write(b"\n")
        b.processes[alpha].stdin.flush()
        p = b.processes.pop(alpha)
        p.wait(20)
        if advice not in b.out(alpha):
            raise SystemExit("FAIL wrong answer: " + b.out(alpha))
        print("PASS " + advice, flush=True)
    fresh()
    # What it reads as its own version is one more than ours.
    b.gateway.edit = lambda sub, body: {**body, "link": {"version": body["link"]["version"] + (1 if sub == 1 else -1)}}
    b.processes[alpha].stdin.write(b"\n")
    b.processes[alpha].stdin.flush()
    p = b.processes.pop(alpha)
    p.wait(20)
    if "update the peer device" not in b.out(alpha) or "tunnel created" in b.log(bravo):
        raise SystemExit("FAIL a request of a later engine was accepted")
    print("PASS a request of a later engine is turned down", flush=True)


def main():
    program = Path(sys.argv[1]).resolve()
    openssl = os.environ.get("OPENSSL_EXE") or shutil.which("openssl")
    if not openssl:
        raise SystemExit("openssl is needed to make a certificate")
    with tempfile.TemporaryDirectory(prefix="fastwire-") as d:
        b = Bench(program, openssl, Path(d))
        try:
            (sessions if sys.argv[2:] == ["sessions"] else forwards)(b)
        except BaseException:
            b.show()
            raise
        finally:
            b.close()


if __name__ == "__main__":
    main()
