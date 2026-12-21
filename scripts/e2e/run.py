#!/usr/bin/env python3
"""Real end-to-end checks of GraphNet's TCP sessions, with real Agents.

Agents run in network namespaces (topo.sh) over kernel TCP Links with 100 ms
RTT; clients and servers are real processes (peer.py, iperf3) and every
transfer is verified byte for byte.

  run.py --bin BIN [--peer-bin BIN] [--only E1,E2,...] [--label NAME]

--peer-bin runs node b (and the relays) on another build, for mixed
versions. Prints one line per check and a summary; exits 1 if any failed.

Scenarios
  E1  idle connections do not slow other streams
  E2  stalled downloads: the receiver holds the backlog, the sender nothing
  E3  stalled uploads: the same, the other way
  E4a a Link killed while the receiver holds a backlog: no byte lost
  E4b a Link down past the streams' 30 s: the session rebuilds from what
      the receiver holds, without the sender sending the backlog again
  E5a stalled downloads through a relay: the relay holds nothing
  E5b the relay killed mid-transfer: the session moves to the other relay
  E5c a route change mid-transfer: the session moves, no byte lost
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(os.environ["HOME"], "graphnet-e2e")
API = "https://10.253.0.1:8443"
SERVER, PORT, STALL_PORT = "10.99.0.2", 7100, 7101
MiB = 1 << 20
WINDOW = 32 * MiB
RESULTS = []


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def ns(node, cmd):
    return f"ip netns exec e2e-{node} {cmd}"


def result(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)


def info(name, detail):
    RESULTS.append((name, None, detail))
    print(f"INFO {name}: {detail}", flush=True)


class Controller:
    def __init__(self):
        self.token = open(f"{D}/token").read().strip()
        self.live = subprocess.Popen(["curl", "-sN", "--cacert", f"{D}/ctl/ca.pem", "-H", f"Authorization: Bearer {self.token}",
                                      f"{API}/api/v1/events"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def get(self, path):
        return json.loads(sh(f"curl -s --cacert {D}/ctl/ca.pem -H 'Authorization: Bearer {self.token}' {API}{path}"))

    def put(self, path, body):
        for _ in range(20):
            rev = self.get("/api/v1/state")["revision"]
            out = sh(f"curl -s --cacert {D}/ctl/ca.pem -X PUT -H 'Authorization: Bearer {self.token}' -H 'Content-Type: application/json' "
                     f"-H 'If-Match: \"{rev}\"' -d @- {API}{path}", input=json.dumps(body))
            if "If-Match" not in out and "changed" not in out:
                return out
            time.sleep(0.3)
        raise RuntimeError(out)

    def counters(self):
        names = {a["id"]: a["name"] for a in self.get("/api/v1/state")["agents"]}
        return {names.get(s["agent_id"], s["agent_id"]): s.get("counters") or {} for s in self.get("/api/v1/telemetry")}

    def close(self):
        self.live.terminate()


def rss(node):
    for pid in sh(f"ip netns pids e2e-{node}", check=False).split():
        try:
            if b"agent\0run" in open(f"/proc/{pid}/cmdline", "rb").read():
                for line in open(f"/proc/{pid}/status"):
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) // 1024
        except OSError:
            pass
    return -1


def client(node, *args):
    return subprocess.Popen(ns(node, f"python3 -I {HERE}/peer.py " + " ".join(map(str, args))), shell=True, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)


def outcome(p, timeout=600):
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return {"ok": False, "err": f"not done in {timeout} s", "mbps": 0}
    lines = [l for l in out.splitlines() if l.startswith("{")]
    return json.loads(lines[-1]) if lines else {"ok": False, "err": (err or out).strip()[-300:]}


def stop(procs):
    for p in procs:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    for p in procs:
        try:
            p.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)


def settle(ctl, keys, least=8, most=60):
    """Waits until counters keys ((node, name), ...) stop changing; returns them."""
    t0, last, same = time.time(), None, 0
    while True:
        time.sleep(2)
        c = ctl.counters()
        now = tuple(c.get(n, {}).get(k, -1) for n, k in keys)
        same = same + 1 if now == last else 0
        last = now
        if (same >= 2 and time.time() - t0 >= least) or time.time() - t0 >= most:
            return dict(zip(keys, now))


def iperf(*args):
    out = json.loads(sh(ns("a", f"iperf3 -c {SERVER} -J " + " ".join(args)), check=False) or "{}")
    total = out.get("end", {}).get("sum_received", {}).get("bits_per_second", 0) / 1e6
    per = [round(i["sum"]["bits_per_second"] / 1e6) for i in out.get("intervals", [])]
    return round(total), per


def verified(direction, size, node="a", port=PORT):
    return outcome(client(node, direction, SERVER, port, size), timeout=180)


def topology(kind, bins):
    env = dict(os.environ, **{f"BIN_{n.upper()}": b for n, b in bins.items()})
    subprocess.run([f"{HERE}/topo.sh", "up", kind], env=env, check=True)
    sh(ns("s", f"sh -c 'python3 -I {HERE}/peer.py serve {SERVER} {PORT} >/dev/null 2>&1 &'"))
    sh(ns("s", "iperf3 -s -D"))
    time.sleep(1)


def stall_server():
    return subprocess.Popen(ns("s", f"python3 -I {HERE}/peer.py serve {SERVER} {STALL_PORT}"), shell=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


# ---------------------------------------------------------------- scenarios

def e1(ctl, label):
    down, per = iperf("-R", "-t", "10")
    idle = [client("a", "idle", SERVER, PORT, 40)]
    time.sleep(3)
    down_idle, per_idle = iperf("-R", "-t", "10")
    up, _ = iperf("-P", "32", "-t", "10")
    idle.append(client("a", "idle", SERVER, PORT, 40))
    time.sleep(3)
    up_idle, _ = iperf("-P", "32", "-t", "10")
    stop(idle)
    worst = min(per_idle[3:]) if len(per_idle) > 3 else 0
    result("E1 download beside 1 idle connection", down_idle >= 0.9 * down and worst >= 0.5 * down,
           f"{down_idle} Mbit/s (alone {down}); per second {per_idle}")
    result("E1 32 uploads beside 2 idle connections", up_idle >= 0.9 * up, f"{up_idle} Mbit/s (alone {up})")


def stalled(ctl, label, kind, sender, receiver, n=8):
    """Stalls n transfers of kind (get: downloads, put: uploads), measures who
    holds their bytes, and runs a verified transfer beside them."""
    base = verified(kind, 300 * MiB)
    before = ctl.counters()
    rss0 = {x: rss(x) for x in (sender, receiver)}
    srv = None
    if kind == "get":
        procs = [client("a", "get", SERVER, PORT, 1 << 30, "--stall-at", MiB) for _ in range(n)]
    else:
        srv = stall_server()
        time.sleep(0.5)
        procs = [client("a", "put", SERVER, STALL_PORT, 1 << 30, "--server-pause-at", MiB, "--server-pause-s", 100000) for _ in range(n)]
    held = settle(ctl, [(sender, "session_retained_bytes"), (receiver, "mux_buffered_bytes")])
    rss1 = {x: rss(x) for x in (sender, receiver)}
    beside = verified(kind, 300 * MiB)
    retained, buffered = held[(sender, "session_retained_bytes")], held[(receiver, "mux_buffered_bytes")]
    what = "downloads" if kind == "get" else "uploads"
    detail = (f"sender {sender} keeps {retained / MiB:.1f} MiB, receiver {receiver} buffers "
              f"{'n/a' if buffered < 0 else f'{buffered / MiB:.1f} MiB'}; RSS +{rss1[sender] - rss0[sender]} MiB at {sender}, "
              f"+{rss1[receiver] - rss0[receiver]} MiB at {receiver}")
    result(f"E{2 if kind == 'get' else 3} {n} stalled {what}: the sender keeps only what is in flight", retained <= 8 * MiB, detail)
    if buffered >= 0:
        result(f"E{2 if kind == 'get' else 3} {n} stalled {what}: the receiver holds one window each",
               n * (WINDOW - 4 * MiB) <= buffered <= n * (WINDOW + MiB), f"{buffered / MiB:.1f} MiB for {n} x {WINDOW // MiB} MiB")
    result(f"E{2 if kind == 'get' else 3} verified {kind} beside {n} stalled {what}",
           beside["ok"] and base["ok"] and beside["mbps"] >= 0.8 * base["mbps"],
           f"{beside} (alone {base.get('mbps')} Mbit/s)")
    stop(procs)
    if srv:
        stop([srv])
    left = settle(ctl, [(sender, "session_retained_bytes"), (receiver, "mux_buffered_bytes")], least=4, most=40)
    result(f"E{2 if kind == 'get' else 3} nothing left once the {what} ended", all(v <= MiB for v in left.values() if v >= 0),
           ", ".join(f"{n}.{k}={v}" for (n, k), v in left.items()))


def link_killed(ctl, label):
    p = client("a", "get", SERVER, PORT, 400 * MiB, "--pause-at", 60 * MiB, "--pause-s", 10)
    time.sleep(4)
    before = ctl.counters().get("b", {})
    sh(ns("a", "ss -K dst 10.253.0.12"), check=False)
    sh(ns("a", "ss -K src 10.253.0.11 sport = :24752"), check=False)
    r = outcome(p)
    after = settle(ctl, [("b", "mux_resent_frames")], least=2, most=10)
    result("E4a Link killed while the receiver holds a backlog: every byte arrives once", r["ok"],
           f"{r}; b resent {after[('b', 'mux_resent_frames')] - before.get('mux_resent_frames', 0)} frames")


def link_down(ctl, label):
    p = client("a", "get", SERVER, PORT, 400 * MiB, "--pause-at", 60 * MiB, "--pause-s", 80)
    time.sleep(5)
    before = ctl.counters()
    # Down and closed: a silent Link is held, so it is killed too, and no
    # new one comes up until the streams failed.
    sh(ns("a", "tc qdisc change dev eth0 root netem delay 50ms rate 1gbit limit 100000 loss 100%"))
    sh(ns("a", "ss -K dst 10.253.0.12"), check=False)
    sh(ns("a", "ss -K src 10.253.0.11 sport = :24752"), check=False)
    time.sleep(42)
    sh(ns("a", "tc qdisc change dev eth0 root netem delay 50ms rate 1gbit limit 100000"))
    r = outcome(p, timeout=300)
    failures, resent = moved(ctl, before)
    result("E4b Link down 42 s while the receiver holds a backlog: the session moves, every byte arrives once", r["ok"] and failures > 0,
           f"{r}; {failures} chain failures and rebuilds")
    if resent is not None:
        result("E4b the sender sent again only what was in flight, not the receiver's backlog", resent <= 4 * MiB,
               f"b resent {resent / MiB:.2f} MiB (the receiver held ~{WINDOW // MiB} MiB)")
    else:
        info("E4b resent bytes", "this build does not count them")


def relay_stalled(ctl, label, n=8):
    rss0 = rss("c")
    procs = [client("a", "get", SERVER, PORT, 1 << 30, "--stall-at", MiB) for _ in range(n)]
    held = settle(ctl, [("c", "mux_buffered_bytes"), ("b", "session_retained_bytes"), ("a", "mux_buffered_bytes")])
    rss1 = rss("c")
    beside = verified("get", 200 * MiB)
    relay = held[("c", "mux_buffered_bytes")]
    detail = (f"relay c buffers {'n/a' if relay < 0 else f'{relay / MiB:.1f} MiB'}, RSS +{rss1 - rss0} MiB; "
              f"b keeps {held[('b', 'session_retained_bytes')] / MiB:.1f} MiB; a buffers {held[('a', 'mux_buffered_bytes')] / MiB:.1f} MiB")
    result(f"E5a {n} stalled downloads through a relay: the relay holds only what is in flight", 0 <= relay <= 2 * MiB, detail)
    result("E5a verified download beside them through the relay", beside["ok"], str(beside))
    stop(procs)


def moved(ctl, before):
    """Chains the session moved off since before, as either end saw it (a
    failure, or a rebuild at the ingress), and the bytes b sent again."""
    keys = [("a", "session_hop_failures"), ("b", "session_hop_failures"), ("a", "session_rebuilds"), ("b", "session_resent_bytes")]
    after = settle(ctl, keys, least=4, most=20)
    delta = {k: after[k] - before.get(k[0], {}).get(k[1], 0) for k in keys}
    changes = delta[keys[0]] + delta[keys[1]] + delta[keys[2]]
    return changes, delta[keys[3]] if after[keys[3]] >= 0 else None


def relay_killed(ctl, label, bins):
    t0 = ctl.counters()
    p = client("a", "get", SERVER, PORT, 400 * MiB, "--pause-at", 60 * MiB, "--pause-s", 20)
    time.sleep(5)
    before = ctl.counters()
    # The relay that carries the session now is the one killed.
    grew = {r: before.get(r, {}).get("relay_forwarded_bytes", 0) - t0.get(r, {}).get("relay_forwarded_bytes", 0) for r in "cd"}
    victim = max(grew, key=grew.get)
    info("E5b", f"killing relay {victim}, which carried {grew[victim] / MiB:.0f} MiB of the session")
    sh(f"for p in $(ip netns pids e2e-{victim}); do grep -q agent /proc/$p/cmdline && kill -9 $p; done", check=False)
    r = outcome(p, timeout=300)
    failures, resent = moved(ctl, before)
    result("E5b relay killed while the receiver holds a backlog: the session moves, every byte arrives once", r["ok"] and failures > 0,
           f"{r}; {failures} chain failures and rebuilds")
    if resent is not None:
        result("E5b the sender sent again only what was in flight, not the receiver's backlog", resent <= 4 * MiB,
               f"b resent {resent / MiB:.2f} MiB")
    subprocess.run([f"{HERE}/topo.sh", "restart", victim, bins[victim]], check=True)


def route_changed(ctl, label):
    t0 = ctl.counters()
    p = client("a", "get", SERVER, PORT, 400 * MiB, "--pause-at", 60 * MiB, "--pause-s", 15)
    time.sleep(5)
    before = ctl.counters()
    # The relay that carries the session now; the route moves to the other.
    grew = {r: before.get(r, {}).get("relay_forwarded_bytes", 0) - t0.get(r, {}).get("relay_forwarded_bytes", 0) for r in "cd"}
    old = max(grew, key=grew.get)
    new = "d" if old == "c" else "c"
    state = ctl.get("/api/v1/state")
    net = state["networks"][0]
    names = {n["id"]: n["name"] for n in net["nodes"]}
    for e in net["edges"]:
        e["weight"] = 9 if old in {names[e["a"]], names[e["b"]]} else 1
    ctl.put(f"/api/v1/networks/{net['id']}", net)
    r = outcome(p, timeout=300)
    changes, resent = moved(ctl, before)
    after = ctl.counters()
    carried = after.get(new, {}).get("relay_forwarded_bytes", 0) - before.get(new, {}).get("relay_forwarded_bytes", 0)
    result(f"E5c route moved from relay {old} to {new} while the receiver holds a backlog: the session moves, every byte arrives once",
           r["ok"] and changes > 0 and carried > 0 and grew[old] > 0,
           f"{r}; {old} carried {grew[old] / MiB:.0f} MiB before, {new} {carried / MiB:.0f} MiB after; {changes} chain failures and rebuilds")
    if resent is not None:
        result("E5c the sender sent again only what was in flight, not the receiver's backlog", resent <= 4 * MiB,
               f"b resent {resent / MiB:.2f} MiB")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--peer-bin")
    ap.add_argument("--only", default="E1,E2,E3,E4a,E4b,E5a,E5b,E5c")
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    only = set(a.only.split(","))
    peer = a.peer_bin or a.bin
    try:
        if only & {"E1", "E2", "E3", "E4a", "E4b"}:
            topology("direct", {"a": a.bin, "b": peer})
            ctl = Controller()
            time.sleep(3)
            if "E1" in only:
                e1(ctl, a.label)
            if "E2" in only:
                stalled(ctl, a.label, "get", "b", "a")
            if "E3" in only:
                stalled(ctl, a.label, "put", "a", "b")
            if "E4a" in only:
                link_killed(ctl, a.label)
            if "E4b" in only:
                link_down(ctl, a.label)
            ctl.close()
        if only & {"E5a", "E5b", "E5c"}:
            bins = {"a": a.bin, "b": peer, "c": peer, "d": peer}
            topology("relay", bins)
            ctl = Controller()
            time.sleep(3)
            if "E5a" in only:
                relay_stalled(ctl, a.label)
            # The route change first: after the relay is killed and restarted,
            # its Links may not be back by the next scenario.
            if "E5c" in only:
                route_changed(ctl, a.label)
            if "E5b" in only:
                relay_killed(ctl, a.label, bins)
            ctl.close()
    finally:
        subprocess.run([f"{HERE}/topo.sh", "down"])
    failed = [r for r in RESULTS if r[1] is False]
    print(f"\n{a.label or a.bin}: {sum(1 for r in RESULTS if r[1])} passed, {len(failed)} failed", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
