#!/usr/bin/env python3
"""Compare how two engines connect real devices in real networks.

    tests/realnet.py PLAN.json OUT_DIR

Needs a gateway that serves nothing else, and test-realnet on each device, built
once with each engine. PLAN.json, which is private since it names devices:

    {"config": "client.json of the gateway", "ca": "ca.pem", "count": 10,
     "devices": {"a": {"dir": "/tmp/x"}, "b": {"ssh": "host", "dir": "/tmp/x"}},
     "rounds": [[["a", "b"]]],
     "keep": 0}

`dir` holds test-realnet-old and test-realnet-new. The pairs of one round run at
the same time, so a device behind a difficult NAT should be in one of them only.
A device with the address of the gateway is no use: engines refuse to punch to it.

Each pair makes `count` calls in both directions with each engine, in turns, so
that both meet the same network. Every call is a new process with a new name and
key. Devices in `only_answer` make no calls.

`"engines": ["new"]` leaves the old one out; other names work too, for
test-realnet-NAME. `"stamp"` fixes the middle of the node names,
rn<stamp>-<engine>-<a>-<b>-<number> and rn<stamp>-<engine>-<a>-ans, for a gateway
that must know them beforehand. A gateway that remembers keys takes each stamp
once only, and may admit new names after some seconds. `"site_ca"` is a PEM file
for relay sites.

`keep` > 0 instead cuts the addresses of a session that often, with the new
engine only, and times its recovery. It needs cut.so in `dir`, see tests/cut.c.
`"send": ["media", 12, 6000]` or `["bulk", 10]` measures what a session carries,
`["forward", 6, 0]` what a forwarded port does, and `["forwardkeep", 3]` how a
forwarded connection survives cuts. Both engines can do the last two.
No UDP leaves the devices in `no_udp`. This needs cut.so too.
"""
import json
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import threading
import time

ENGINES = ("old", "new")
PRELOAD = "LD_PRELOAD=./cut.so DYLD_INSERT_LIBRARIES=./cut.so"


class Device:
    def __init__(self, name, spec, stamp):
        self.name, self.dir, self.host, self.stamp = name, spec["dir"], spec.get("ssh"), stamp

    def command(self, script):
        return ["ssh", "-o", "BatchMode=yes", self.host, script] if self.host else ["sh", "-c", script]

    def put(self, path, text):
        subprocess.run(self.command(f"umask 077; cat > {shlex.quote(self.dir + '/' + path)}"),
                       input=text.encode(), check=True, timeout=30)

    def script(self, engine, node, arguments, before=""):
        """Make the configuration of this node, run, and remove it."""
        return (f"umask 077; cd {shlex.quote(self.dir)} && sed s/@NODE@/{node}/ rn{self.stamp}.json > {node}.json && "
                f"{{ FASTPEER_SITE_CA=rn{self.stamp}-site.pem {before} ./test-realnet-{engine} {node}.json rn{self.stamp}.pem {arguments}; }}")


def lines(text):
    found = {}
    for line in text.splitlines():
        if line.startswith("{"):
            value = json.loads(line)
            if "back" in value:
                found.setdefault("back", []).append(value["back"])
                found.setdefault("over", []).append(value.get("over"))
                found.setdefault("kept", []).append(value.get("kept", 1))
                if value["back"] is None:
                    found["lost"] = value
            elif "direct_again" in value:
                found.setdefault("direct_again", []).append(value["direct_again"])
            else:
                found.update(value)
    return found


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # clean up then too
    plan, out = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    stamp = plan.get("stamp") or f"{int(time.time()) % 100000:05d}"
    devices = {n: Device(n, s, stamp) for n, s in plan["devices"].items()}
    config = json.loads(Path(plan["config"]).read_text())
    host = config["network"]["ServerHost"]
    config = {"network": {**config["network"], "Node": "@NODE@", "AutoNode": False, "AutoPortMapping": False},
              "apps": []}
    ca = Path(plan["ca"]).read_text()
    used = {n for r in plan["rounds"] for pair in r for n in pair}
    engines = plan.get("engines") or (ENGINES[1:] if plan.get("keep") else ENGINES)
    answerers, results, lock = [], [], threading.Lock()

    def call(pair, a, b, engine, number):
        node = f"rn{stamp}-{engine}-{a.name}-{b.name}-{number}"
        arguments, before = f"call {answerer(b, engine)}", ""
        if plan.get("keep"):
            arguments = f"keep {answerer(b, engine)} {plan['keep']}"
            before = f"CUT_KEEP={host} {PRELOAD}"
        if plan.get("send"):
            what, *numbers = plan["send"]
            arguments = " ".join(map(str, (what, answerer(b, engine), *numbers)))
            if what == "forwardkeep":
                before = f"CUT_KEEP={host} {PRELOAD}"
        if a.name in plan.get("no_udp", ()):
            before = f"CUT_ALL=1 {PRELOAD}"
        script = a.script(engine, node, arguments, before) + f"; rm -f {node}.json"
        try:
            p = subprocess.run(a.command(script), capture_output=True, text=True, errors="replace",
                               stdin=subprocess.DEVNULL, timeout=180 + 80 * (plan.get("keep") or (plan.get("send") or [""])[0] == "forwardkeep" and plan["send"][1]))
            result, log = lines(p.stdout), p.stderr
        except subprocess.TimeoutExpired as e:
            result, log = {"stuck": True}, (e.stderr or b"").decode(errors="replace")
        result.update(pair="-".join(pair), caller=a.name, engine=engine, at=time.strftime("%H:%M:%S"))
        (out / f"{node}.log").write_text(log)
        with lock:
            results.append(result)
            with open(out / "results.jsonl", "a") as f:
                f.write(json.dumps(result) + "\n")

    def answerer(device, engine):
        return f"rn{stamp}-{engine}-{device.name}-ans"

    def run_pair(pair):
        a, b = devices[pair[0]], devices[pair[1]]
        for i in range(plan["count"]):
            for x, y in ((a, b), (b, a)):
                if x.name in plan.get("only_answer", ()):
                    continue
                for engine in engines if i % 2 == 0 else engines[::-1]:
                    call(pair, x, y, engine, i)

    try:
        for n in used:
            devices[n].put(f"rn{stamp}.json", json.dumps(config))
            devices[n].put(f"rn{stamp}.pem", ca)
            devices[n].put(f"rn{stamp}-site.pem", Path(plan.get("site_ca") or plan["ca"]).read_text())
            for engine in engines:
                node = answerer(devices[n], engine)
                # Ends when this script does, also if that is killed.
                script = devices[n].script(engine, node, f"answer > {node}.out 2> {node}.log < /dev/null & "
                                                         "p=$!; cat > /dev/null; kill $p",
                                           f"CUT_ALL=1 {PRELOAD}" if n in plan.get("no_udp", ()) else "")
                answerers.append(subprocess.Popen(devices[n].command(script), stdin=subprocess.PIPE))
        time.sleep(12)
        for r in plan["rounds"]:
            threads = [threading.Thread(target=run_pair, args=(pair,), daemon=True) for pair in r]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
    finally:
        for p in answerers:
            p.stdin.close()
        for p in answerers:
            p.wait(20)
        for n in used:
            d = devices[n]
            for engine in engines:
                log = subprocess.run(d.command(f"cat {d.dir}/{answerer(d, engine)}.log"), capture_output=True).stdout
                (out / f"{answerer(d, engine)}.log").write_bytes(log)
            subprocess.run(d.command(f"cd {shlex.quote(d.dir)} && rm -f rn{stamp}.json rn{stamp}.pem rn{stamp}-*"))
    report(results)


def report(results):
    def middle(v):
        return sorted(v)[len(v) // 2] if v else None
    for key in sorted({(r["pair"], r["caller"], r["engine"]) for r in results}):
        mine = [r for r in results if (r["pair"], r["caller"], r["engine"]) == key]
        took = [r["open"] for r in mine if r.get("open") is not None]
        text = f"{key[0]:14} from {key[1]:8} {key[2]}: {len(took)}/{len(mine)} open"
        if took:
            text += (f", ms median {middle(took)}, worst {max(took)}, path {sorted({r['path'] for r in mine if 'path' in r})}"
                     f", rtt {middle([r['rtt'] for r in mine if 'rtt' in r])}")
        for name in "tcp", "udp", "tcp_up", "tcp_down":
            all_ = [r[name] for r in mine if r.get(name)]
            if all_:
                text += (f"\n    {name}: ms p50 {[r['p50'] for r in all_]}, p95 {[r['p95'] for r in all_]}, "
                         f"came {sum(r['came'] for r in all_)}/{sum(r['sent'] for r in all_)}")
        for name in "up", "down":
            if any(name in r for r in mine):
                text += f"\n    {name}: Mbit/s {[r.get(name) for r in mine]}"
        direct = [r.get("direct", r["open"]) for r in mine if r.get("open") is not None and "path" in r]
        if any("direct" in r for r in mine):
            ok = [d for d in direct if d is not None]
            text += f"; direct {len(ok)}/{len(direct)}, ms median {middle(ok)}, worst {max(ok, default=None)}"
        back = [b for r in mine for b in r.get("back", ())]
        if back:
            ok = [b for b in back if b is not None]
            text += f"; back {len(ok)}/{len(back)}, ms median {middle(ok)}, worst {max(ok, default=None)}"
            over = [o for r in mine for o in r.get("over", ())]
            later = [d for r in mine for d in r.get("direct_again", ())]
            text += f", over a relay {over.count(4)}, direct again after {later}"
            if kept := [k for r in mine for k in r.get("kept", ())]:
                text += f", connection kept {kept.count(1)}"
        print(text)


if __name__ == "__main__":
    main()
