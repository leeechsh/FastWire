#!/usr/bin/env python3
"""Two engines on this computer meet through tests/gateway.py and exchange data.

    tests/e2e.py build/test-e2e

Everything stays on 127.0.0.1 and needs no privileges.
"""
import json
import os
from pathlib import Path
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


def main():
    program = Path(sys.argv[1]).resolve()
    openssl = os.environ.get("OPENSSL_EXE") or shutil.which("openssl")
    if not openssl:
        raise SystemExit("openssl is needed to make a certificate")
    processes = {}
    with tempfile.TemporaryDirectory(prefix="fastwire-") as d:
        d = Path(d)
        key, cert = certificate(d, openssl)
        try:
            Probes()
        except OSError as e:
            raise SystemExit(f"ports 27180-27183 on 127.0.0.1 are needed: {e}")
        gateway = Gateway(key, cert, TOKEN)
        target, ports = echo(), {"tcp": free_port(), "quic": free_port()}

        def until(what, check, seconds=60):
            end = time.time() + seconds
            while time.time() < end:
                for name, p in processes.items():
                    if p.poll() is not None:
                        raise SystemExit(f"FAIL {what}: {name} exited with {p.returncode}")
                if check():
                    return
                time.sleep(.1)
            raise SystemExit(f"FAIL {what}: timed out")

        def exercise(label):
            for transport, port in ports.items():
                def ready():
                    try:
                        transfer(port, 1024)
                        return True
                    except OSError:
                        return False
                until(f"{transport} forward {label}", ready)
                transfer(port, 4 << 20)
                print(f"PASS {transport} forward {label}", flush=True)

        def session(label):
            def passed():
                text = (d / "testAlpha.out").read_text()
                if "FAILED" in text:
                    raise SystemExit("FAIL session " + label + ": " + text)
                return "session passed" in text
            until("session " + label, passed)
            print("PASS session " + label, flush=True)

        def start(name, *args):
            with open(d / f"{name}.out", "wb") as out, open(d / f"{name}.log", "ab") as log:
                processes[name] = subprocess.Popen([program, d / f"{name}.json", cert, *args], stdin=subprocess.DEVNULL,
                                                   stdout=out, stderr=log)
        try:
            for name in NAMES:
                config = {"network": {"Node": name, "ServerHost": "127.0.0.1", "ServerPort": gateway.port,
                                      "Token": TOKEN, "AutoPortMapping": False,
                                      "UDPSTUNServers": [], "TCPSTUNServers": [], "TCPNatProbe": ""}}
                if name == NAMES[0]:
                    config["apps"] = [{"AppName": t, "Protocol": "tcp", "BindIP": "127.0.0.1", "SrcPort": p,
                                       "PeerNode": NAMES[1], "DstHost": "127.0.0.1", "DstPort": target,
                                       "UnderlayProtocol": t} for t, p in ports.items()]
                (d / f"{name}.json").write_text(json.dumps(config))
            start(NAMES[1], "answer")
            until("sign-in", lambda: gateway.signed_in == 1)
            start(NAMES[0], "call", NAMES[1])
            until("sign-in", lambda: gateway.signed_in == 2)
            print("PASS both nodes signed in", flush=True)
            session("with proven keys: stream and datagrams")
            exercise("before a gateway restart")
            gateway.stop()
            gateway = Gateway(key, cert, TOKEN, gateway.port)
            until("sign-in after a restart", lambda: gateway.signed_in == 2, 90)
            print("PASS both nodes signed in again", flush=True)
            exercise("after a gateway restart")
        except BaseException:
            for name in NAMES:
                log = d / f"{name}.log"
                if log.exists():
                    print(f"--- {name}\n" + "\n".join(log.read_text(errors="replace").splitlines()[-40:]))
            raise
        finally:
            for p in processes.values():
                p.terminate()
            for p in processes.values():
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()


if __name__ == "__main__":
    main()
