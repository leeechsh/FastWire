#!/usr/bin/env python3
"""A session while real networks fail and change: tests/e2e.py recovery, but with
Linux network namespaces, and each engine behind a NAT of its own.

    tests/netns.py build/test-e2e

Needs root, or sudo without a password. Every case has its own namespaces, so
nothing else on this computer is touched.

    bravo -- nat3 -- hub, 11.0.0.1 -- nat1 -- alpha
                        `------------ nat2 ----'     used after a move
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from e2e import NAMES, Bench, ride_out, together
from gateway import Probes

HOST = "11.0.0.1"
SKIPPED = 77


def run(command, check=True):
    p = subprocess.run(command.split(), capture_output=True, text=True)
    if check and p.returncode:
        raise SystemExit(f"FAIL {command}: {p.stderr.strip()}")
    return p.returncode


class World:
    def __init__(self, owner, number):
        self.names = {n: f"fw{owner}-{number}-{n}" for n in ("hub", "alpha", "bravo", "nat1", "nat2", "nat3")}

    def at(self, where, command, check=True):
        return run(f"ip netns exec {self.names[where]} {command}", check)

    def link(self, a, a_name, a_address, b, b_name, b_address):
        run(f"ip link add {a_name} netns {self.names[a]} type veth peer name {b_name} netns {self.names[b]}")
        for where, name, address in ((a, a_name, a_address), (b, b_name, b_address)):
            self.at(where, f"ip addr add {address} dev {name}")
            self.at(where, f"ip link set {name} up")

    def build(self):
        for name in self.names.values():
            run(f"ip netns add {name}")
        for where in self.names:
            self.at(where, "ip link set lo up")
        self.at("hub", f"ip addr add {HOST}/32 dev lo")
        self.at("hub", "sysctl -qw net.ipv4.ip_forward=1")
        for i, inside in ((1, "alpha"), (2, "alpha"), (3, "bravo")):
            nat = f"nat{i}"
            self.link("hub", f"wan{i}", f"11.0.{i}.1/24", nat, "wan", f"11.0.{i}.2/24")
            self.link(nat, "lan", f"10.{i}.0.1/24", inside, f"up{i}", f"10.{i}.0.2/24")
            self.at(nat, "sysctl -qw net.ipv4.ip_forward=1")
            self.at(nat, f"ip route add default via 11.0.{i}.1")
            self.at(nat, "iptables -w 10 -t nat -A POSTROUTING -o wan -j MASQUERADE")
            # As routers do. A stray packet that is let in takes the port: what
            # comes from inside then gets another one.
            for chain in ("FORWARD", "INPUT"):
                self.at(nat, f"iptables -w 10 -A {chain} -i wan -m conntrack --ctstate NEW -j DROP")
            # Not every kernel has it. The rest works without a delay too.
            self.at("hub", f"tc qdisc add dev wan{i} root netem delay 20ms", check=False)
        self.at("alpha", "ip route add default via 10.1.0.1")
        self.at("bravo", "ip route add default via 10.3.0.1")

    def remove(self):
        for name in self.names.values():
            run(f"ip netns del {name}", check=False)

    # what can happen
    def cut(self, seconds=None):
        for chain in ("FORWARD", "INPUT"):
            self.at("hub", f"iptables -w 10 -I {chain} -j DROP")
        if seconds:
            time.sleep(seconds)
            for chain in ("FORWARD", "INPUT"):
                self.at("hub", f"iptables -w 10 -D {chain} 1")

    def move(self):
        self.at("alpha", "ip link set up1 down")
        self.at("alpha", "ip route replace default via 10.2.0.1")

    def new_public_address(self):
        self.at("nat3", "ip addr add 11.0.3.9/24 dev wan")
        self.at("nat3", "iptables -w 10 -t nat -F POSTROUTING")
        self.at("nat3", "iptables -w 10 -t nat -A POSTROUTING -o wan -j SNAT --to-source 11.0.3.9")
        # What the old address had is forgotten, as after a new dial-in.
        self.at("nat3", "ip addr del 11.0.3.2/24 dev wan")
        self.at("nat3", "ip addr replace 11.0.3.9/24 dev wan")
        self.at("nat3", "ip route replace default via 11.0.3.1")


CASES = {
    "everything down for 3 s": (lambda w: w.cut(3), 7),
    "everything down for 10 s": (lambda w: w.cut(10), 15),
    "alpha moves to another network": (World.move, 13),
    "bravo gets another public address": (World.new_public_address, 13),
    "nothing works any more": (World.cut, None),
}


def inside(program, owner, number):
    """Runs in the hub of this case, where the gateway is."""
    happen, limit = list(CASES.values())[number]
    world = World(owner, number)
    with tempfile.TemporaryDirectory(prefix="fastwire-") as d:
        Probes(HOST)
        b = Bench(program, shutil.which("openssl"), Path(d), HOST,
                  {n: ("ip", "netns", "exec", world.names[w]) for n, w in zip(NAMES, ("alpha", "bravo"))})
        try:
            took = ride_out(b, lambda: happen(world), limit)
            if any("punch udppunch" not in b.log(n) for n in NAMES):
                raise SystemExit("FAIL the NATs were not punched")
            print(took)
        except BaseException:
            print(b.out(NAMES[0]))
            b.show()
            raise
        finally:
            b.close()


def main():
    program = Path(sys.argv[1]).resolve()
    if sys.argv[2:]:
        return inside(program, *map(int, sys.argv[2:]))
    missing = [t for t in ("ip", "iptables", "openssl") if not shutil.which(t)]
    if os.geteuid() and (not shutil.which("sudo") or run("sudo -n true", check=False)):
        missing.append("root")
    if missing:
        print("not tested, this needs " + ", ".join(missing))
        sys.exit(1 if os.environ.get("CI") else SKIPPED)
    if os.geteuid():
        os.execvp("sudo", ["sudo", "-n", sys.executable, __file__, str(program)])

    def case(number):
        world = World(os.getpid(), number)
        try:
            world.build()
            p = subprocess.run(["ip", "netns", "exec", world.names["hub"], sys.executable, __file__, program,
                                str(os.getpid()), str(number)],
                               capture_output=True, text=True, timeout=90)
            if p.returncode:
                print(p.stdout + p.stderr)
                raise SystemExit(p.stderr.strip().splitlines()[-1])
            return p.stdout.strip()
        finally:
            world.remove()
    together([(what, lambda i=i: case(i)) for i, what in enumerate(CASES)])


if __name__ == "__main__":
    main()
