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
import re
import shutil
import subprocess
import sys
import tempfile
import time

from e2e import NAMES, Bench, ride_out, together
from gateway import Probes
from relay_site import Site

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

    def build(self, one_lan=False):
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
        if not one_lan:
            self.at("bravo", "ip route add default via 10.3.0.1")
            return
        # bravo is at the same router as alpha.
        self.at("bravo", "ip link set up3 down")
        run(f"ip link add lan2 netns {self.names['nat1']} type veth peer name up1 netns {self.names['bravo']}")
        for command in ("ip link add br0 type bridge", "ip addr del 10.1.0.1/24 dev lan", "ip addr add 10.1.0.1/24 dev br0",
                        "ip link set lan master br0", "ip link set lan2 master br0", "ip link set lan2 up", "ip link set br0 up"):
            self.at("nat1", command)
        for command in ("ip addr add 10.1.0.3/24 dev up1", "ip link set up1 up", "ip route add default via 10.1.0.1"):
            self.at("bravo", command)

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

    def udp(self, passes, chains=("FORWARD", "INPUT")):
        for chain in chains:
            self.at("hub", f"iptables -w 10 -{'D' if passes else 'I'} {chain} -p udp -j DROP")

    def udp_stops(self):
        self.udp(False)
        time.sleep(6)

    def udp_stops_for_a_while(self):
        self.udp_stops()
        self.udp(True)
        time.sleep(15)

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
    "UDP never works, without a site": (lambda w: None, 1),
    "UDP works only inside the network of both": (lambda w: time.sleep(6), 1),
    "UDP does not even work inside the network of both": (lambda w: None, 1),
}
# The path without a site, if the gateway cannot be reached over UDP.
NO_UDP = {
    "UDP never works, without a site": "tcp_direct",
    "UDP works only inside the network of both": "lan",
    "UDP does not even work inside the network of both": "tcp_lan",
}
# With a relay site at the address of the gateway. The paths that must follow.
RELAYED = {
    "UDP stops": (World.udp_stops, 3, "direct site"),
    "UDP stops for a while": (World.udp_stops_for_a_while, 3, "direct site direct"),
    "UDP never works": (lambda w: None, 1, "site tcp_direct"),
    "UDP never works and alpha moves": (World.move, 9, "tcp_direct site tcp_direct"),
    "UDP reaches only the site": (lambda w: time.sleep(3), 1, "site"),
    "UDP reaches only the site, then nothing": (World.udp_stops, 2, "site"),
    "UDP reaches only the site and alpha moves": (World.move, 9, "site"),
    "UDP reaches only the site and bravo gets another address": (World.new_public_address, 9, "site"),
}
CASES.update(RELAYED)


def inside(program, owner, number):
    """Runs in the hub of this case, where the gateway is."""
    name = list(CASES)[number]
    happen, limit = CASES[name][:2]
    world = World(owner, number)
    with tempfile.TemporaryDirectory(prefix="fastwire-") as d:
        Probes(HOST)
        b = Bench(program, shutil.which("openssl"), Path(d), HOST,
                  {n: ("ip", "netns", "exec", world.names[w]) for n, w in zip(NAMES, ("alpha", "bravo"))})
        try:
            env = {}
            if name in RELAYED:
                b.gateway.sites = [Site(b.key, b.cert, host=HOST)]
                env["FASTPEER_SITE_CA"] = str(b.cert)
            if "never" in name or name in NO_UDP:
                world.udp(False)
            if "not even" in name:
                world.at("alpha", "iptables -w 10 -A INPUT -p udp -j DROP")
            if "only the site" in name:
                world.udp(False, ["FORWARD"])

            def act():
                want = NO_UDP.get(name, "tcp_direct" if "never" in name else "")
                if want:
                    b.until("the path " + want, lambda: f"path {want}\n" in b.out(NAMES[0]), 25)
                    time.sleep(1)
                if RELAYED.get(name, ("", 0, ""))[2].startswith("direct"):
                    b.until("a direct path", lambda: "path direct" in b.out(NAMES[0]), 15)
                    time.sleep(1)
                if "only the site" in name:
                    site = b.gateway.sites[0]
                    b.until("UDP to the site", lambda: site.over_udp > 50, 10)
                happen(world)
                if "never works and" in name:
                    b.until("TCP again", lambda: b.out(NAMES[0]).count("path tcp") == 2, 25)
                if "only the site and" in name:
                    before = site.over_udp
                    b.until("UDP to the site again", lambda: site.over_udp > before + 50, 15)
            took = ride_out(b, act, limit, env=env, breaks="moves" in name if name in RELAYED else name not in NO_UDP)
            paths = re.findall(r"^path (\w+)", b.out(NAMES[0]), re.M)
            if name in RELAYED and " ".join(paths[paths[0] != RELAYED[name][2].split()[0]:]) != RELAYED[name][2]:
                raise SystemExit(f"FAIL it took the paths {paths}")
            if RELAYED.get(name, ("", 0, ""))[2] == "site":
                took = f"open after {re.search(r'open after (.*) ms', b.out(NAMES[0]))[1]}, longest gap {took}"
            elif name in NO_UDP:
                if paths[-1] != NO_UDP[name]:
                    raise SystemExit(f"FAIL it took the paths {paths}")
            elif "never" in name:
                pass
            elif any("punch udppunch" not in b.log(n) for n in NAMES):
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
            world.build("network of both" in list(CASES)[number])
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
