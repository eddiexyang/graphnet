#!/usr/bin/env python3
"""Linux end-to-end test. Run as root with a new binary and optionally a v0.2.7 binary.

The controller and bridge live in a private network namespace. Each data
plane runs its own production agent with a native TUN. No host routes,
external servers or in-process packet injectors are used.
"""

import argparse
import contextlib
import http.client

import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import uuid
import subprocess as sp
import sys
import tempfile
import time

PORT = 24752
CTL = "10.250.0.1"
NODES = "abc"
V4 = {n: f"10.250.0.{i}" for i, n in enumerate(NODES, 11)}
V6 = {n: f"fd42:250::{i}" for i, n in enumerate(NODES, 11)}
OVER = {n: f"100.96.0.{i}" for i, n in enumerate(NODES, 1)}
NETWORK = "b" * 31 + "1"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*cmd, timeout=6, **kwargs):
    return sp.run(
        cmd, check=True, timeout=timeout, stdout=sp.PIPE, text=True, **kwargs
    ).stdout.strip()


def until(fn, description, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(0.15)
    raise RuntimeError("timeout: " + description)


def stop(proc, sig=signal.SIGTERM):
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def endpoint(mode, addr, size):
    # Real application sockets. Check every byte, including the final byte
    # of a maximum-size datagram. Use an independent full-duplex TCP echo.
    udp = mode.startswith("udp")
    server = mode.endswith("server")
    payload = (bytes(range(251)) * (size // 251 + 1))[:size]
    with socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    ) as sock:
        sock.settimeout(6)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if udp:
            sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER, IP_PMTUDISC_DO
        if server:
            sock.bind((addr, 7000))
            if not udp:
                sock.listen()
            print("ready", flush=True)
            if udp:
                data, peer = sock.recvfrom(65535)
                check(data == payload, "UDP payload corrupt at destination")
                sock.sendto(data, peer)
                return
            stream, _ = sock.accept()
        else:
            sock.connect((addr, 7000))
            if udp:
                sock.send(payload)
                check(sock.recv(65535) == payload, "UDP reply corrupt")
                return
            stream = sock
            stream.sendall(payload)
        with stream:
            stream.settimeout(6)
            got = bytearray()
            while len(got) < size:
                part = stream.recv(min(65536, size - len(got)))
                check(part, "unexpected TCP EOF")
                got.extend(part)
            check(got == payload, "TCP payload corrupt")
            if server:
                stream.sendall(got)


class Lab:
    def __init__(self, directory, stack, bins):
        self.dir, self.stack, self.bins = directory, stack, bins
        self.token = secrets.token_hex(32)
        self.ids = {}
        self.ns = {n: "gn" + secrets.token_hex(5) + n for n in NODES}
        self.created = False

    def inside(self, n, *args):
        return ["ip", "netns", "exec", self.ns[n], *args]

    def spawn(self, name, cmd, **env):
        with open(self.dir / (name + ".log"), "wb") as log:
            proc = sp.Popen(cmd, stdout=log, stderr=log, env={**os.environ, **env})
        self.stack.callback(stop, proc)
        return proc

    def setup(self):
        run("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "br0", "type", "bridge")
        run("ip", "addr", "add", CTL + "/24", "dev", "br0")
        run("ip", "link", "set", "br0", "up")
        for n in NODES:
            ns = self.ns[n]
            run("ip", "netns", "add", ns)
            self.stack.callback(run, "ip", "netns", "del", ns)
            run(
                "ip",
                "link",
                "add",
                "v" + n,
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                ns,
            )
            # Namespace deletion can outlive the mount. Remove the veth
            # explicitly before the next binary combination reuses its name.
            self.stack.callback(run, "ip", "link", "del", "v" + n)
            run("ip", "link", "set", "v" + n, "master", "br0", "mtu", "1500", "up")
            run("ip", "-n", ns, "link", "set", "lo", "up")
            run("ip", "-n", ns, "link", "set", "eth0", "mtu", "1500", "up")
            run("ip", "-n", ns, "addr", "add", V4[n] + "/24", "dev", "eth0")
            run(
                "ip",
                "-n",
                ns,
                "-6",
                "addr",
                "add",
                V6[n] + "/64",
                "dev",
                "eth0",
                "nodad",
            )
            run(
                *self.inside(
                    n, "ethtool", "-K", "eth0", "tso", "off", "gso", "off", "gro", "off"
                )
            )
        for n, peer in (("a", "c"), ("c", "a")):
            for family in (V4, V6):
                run("ip", "-n", self.ns[n], "route", "add", "blackhole", family[peer])
        self.spawn(
            "controller",
            [
                self.bins["ctl"],
                "server",
                "--data-dir",
                self.dir / "ctl",
                "--listen",
                CTL + ":8443",
                "--tls-hosts",
                CTL,
            ],
            GRAPHNET_ADMIN_PASSWORD=secrets.token_hex(24),
            GRAPHNET_API_TOKEN=self.token,
        )
        ca = self.dir / "ctl" / "ca.pem"
        until(ca.is_file, "controller CA")
        self.tls = ssl.create_default_context(cafile=str(ca))
        for n in NODES:
            binary = self.bins[n]
            key = run(binary, "agent", "genkey")
            pub = run(
                binary, "agent", "key", env={**os.environ, "GRAPHNET_PRIVATE_KEY": key}
            )
            state = self.api("agents", "POST", {"name": n, "public_key": pub})
            aid = next(a["id"] for a in state["agents"] if a["name"] == n)
            self.ids[n] = aid
            manual = [
                {
                    "id": secrets.token_hex(16),
                    "transport": t,
                    "source": "manual",
                    "url": f"{t}://{V4[n]}:{PORT}" + ("/gn" if t == "ws" else ""),
                }
                for t in ("ws", "tcp", "udp")
            ]
            manual += [
                {
                    "id": secrets.token_hex(16),
                    "transport": "udp",
                    "source": "manual",
                    "url": f"udp://[{V6[n]}]:{PORT}",
                }
            ]
            self.api("agents/" + aid, "PATCH", {"manual_endpoints": manual})
            self.spawn(
                n,
                self.inside(
                    n,
                    binary,
                    "agent",
                    "run",
                    "--server",
                    "https://" + CTL + ":8443",
                    "--ca",
                    ca,
                    "--data-dir",
                    self.dir / n,
                ),
                GRAPHNET_PRIVATE_KEY=key,
            )
        until(
            lambda: sum(t["connected"] for t in self.api("telemetry")) == 3,
            "agent enrollment",
        )

    def api(self, path, method="GET", body=None):
        for _ in range(20):
            headers = {
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
            }
            if body is not None:
                headers["If-Match"] = '"%d"' % self.api("state")["revision"]
            with contextlib.closing(
                http.client.HTTPSConnection(CTL, 8443, context=self.tls, timeout=4)
            ) as c:
                c.request(
                    method,
                    "/api/v1/" + path,
                    json.dumps(body) if body is not None else None,
                    headers,
                )
                r = c.getresponse()
                raw = r.read()
            if r.status in (409, 412) and b"configuration changed" in raw:
                continue
            check(r.status < 300, f"{path}: {r.status} {raw[:160]}")
            return json.loads(raw) if raw else None
        raise RuntimeError("revision conflict")

    def configure(
        self, transport, mtu, proxy, punch=False, ipv6=False, network=NETWORK
    ):
        net = {
            "id": network,
            "name": "wire" + network[-1],
            "cidr": "100.96.0.0/24",
            "mtu": mtu,
            "tcp_proxy": proxy,
            "key_exchange": "x25519-mlkem768",
            "cipher": "aes-128-gcm",
        }
        ids = {n: uuid.uuid5(uuid.UUID(network), n).hex for n in NODES}
        net["nodes"] = [
            {"id": ids[n], "name": n, "agent_id": self.ids[n], "address": OVER[n]}
            for n in NODES
        ]
        net["edges"] = [
            {
                "id": uuid.uuid5(uuid.UUID(network), pair).hex,
                "a": ids[pair[0]],
                "b": ids[pair[1]],
                "weight": 1,
                "enabled": True,
                "transports": [transport],
                "methods": {
                    "ipv4_direct": not (punch or ipv6),
                    "ipv6_direct": ipv6,
                    "hole_punch": punch,
                },
            }
            for pair in ("ab", "bc")
        ]
        if network != NETWORK:
            net["cidr"] = "100.97.0.0/24"
            for node in net["nodes"]:
                node["address"] = node["address"].replace("100.96.", "100.97.")
        update = self.created and network == NETWORK
        state = self.api(
            "networks/" + network if update else "networks",
            "PUT" if update else "POST",
            net,
        )
        self.created = True

        def ready():
            reports = self.api("telemetry")
            if len(reports) != 3 or any(
                t.get("applied_revision", 0) < state["revision"] for t in reports
            ):
                return False
            links = [
                link
                for t in reports
                for link in t.get("links") or []
                if link["network_id"] == network
                and link["active"]
                and link["healthy"]
                and link["transport"] == transport
            ]
            return len({link["edge_id"] for link in links}) == 2 and len(links) == 4

        until(ready, f"{transport} proxy={proxy} punch={punch} mtu={mtu}", 22)
        for n in NODES:
            devs = json.loads(run("ip", "-n", self.ns[n], "-j", "addr"))
            dev = next(
                d
                for d in devs
                if any(
                    a["local"] == net["nodes"][NODES.index(n)]["address"]
                    for a in d["addr_info"]
                )
            )
            check(dev["mtu"] == mtu and dev["ifname"].startswith("gn"), f"{n} TUN MTU")
        dest = net["nodes"][2]["address"]

        def reachable():
            return (
                sp.run(
                    self.inside("a", "ping", "-c", "1", "-W", "1", dest),
                    stdout=sp.DEVNULL,
                    timeout=3,
                ).returncode
                == 0
            )

        until(reachable, "two-hop route to " + dest, 8)

    def echo(self, proto, size, source="a", dest="c", secondary=False):
        addr = OVER[dest]
        if secondary:
            addr = addr.replace("100.96.", "100.97.")
        args = [sys.executable, __file__, "--socket"]
        p = sp.Popen(
            self.inside(dest, *args, proto + "-server", addr, str(size)),
            stdout=sp.PIPE,
            text=True,
        )
        try:
            check(p.stdout.readline().strip() == "ready", "echo server failed")
            run(
                *self.inside(source, *args, proto + "-client", addr, str(size)),
                timeout=10,
            )
            check(p.wait(timeout=8) == 0, "echo server exited with error")
        finally:
            stop(p)

    def throughput(self):
        server = sp.Popen(
            self.inside("c", "iperf3", "-s", "-1", "-B", OVER["c"]), stdout=sp.DEVNULL
        )
        try:
            until(
                lambda: ":5201" in run(*self.inside("c", "ss", "-ltn")),
                "iperf listen",
                3,
            )
            result = json.loads(
                run(
                    *self.inside(
                        "a", "iperf3", "-c", OVER["c"], "-t", "3", "--bidir", "-J"
                    ),
                    timeout=14,
                )
            )
            check(not result.get("error"), str(result.get("error")))
            rates = [
                int(result["end"][k]["bits_per_second"] / 1e6)
                for k in ("sum_received", "sum_received_bidir_reverse")
            ]
            check(server.wait(timeout=5) == 0, "iperf server error")
            check(min(rates) > 0, "no bidirectional traffic")
            print("  iperf3 Mbit/s", *rates, flush=True)
        finally:
            stop(server)

    @contextlib.contextmanager
    def capture(self, transport, payload, compact, proxy=False):
        cap = self.dir / "frames.pcap"
        with open(self.dir / "capture.log", "w") as log:
            p = sp.Popen(
                [
                    "tcpdump",
                    "--immediate-mode",
                    "-B",
                    "16384",
                    "-nn",
                    "-i",
                    "va",
                    "-s",
                    "0",
                    "-U",
                    "-w",
                    cap,
                    "host",
                    V4["b"],
                    "or",
                    "host",
                    V6["b"],
                ],
                stderr=log,
            )
            try:
                until(
                    lambda: "listening on" in (self.dir / "capture.log").read_text(),
                    "capture",
                    4,
                )
                yield
            finally:
                stop(p, signal.SIGINT)
        check(
            "0 packets dropped by kernel"
            in (self.dir / "capture.log").read_text().splitlines(),
            "loss in tcpdump capture",
        )

        def fields(expr, *names):
            return run(
                "tshark",
                "-n",
                "-r",
                cap,
                "-Y",
                expr,
                "-T",
                "fields",
                *(item for name in names for item in ("-e", name)),
                stderr=sp.DEVNULL,
            )

        check(
            not fields(
                "ip.flags.mf==1 || ip.frag_offset>0 || ipv6.nxt==44", "frame.number"
            ),
            "outer IP fragmentation",
        )
        if transport == "udp":
            target = payload + (22 if compact else 27)
            rows = fields("udp.port==24752", "udp.payload")
            data = [bytes.fromhex(r.replace(":", "")) for r in rows.splitlines()]
            print(
                "  UDP payload",
                target,
                "bytes verified by capture"
                if any(len(r) == target for r in data)
                else "missing",
                flush=True,
            )
            check(
                sum(
                    len(r) == target and (r[0] >= 128 if compact else r[0] == 3)
                    for r in data
                )
                >= 2,
                f"expected UDP request and reply of {target}, got {[len(r) for r in data][-25:]}",
            )
        elif transport == "tcp":
            # Reassemble each observed direction independently, allowing a
            # header to span segments and a segment to contain many frames.
            target = payload + (
                (38 if compact else 41) if proxy else (20 if compact else 24)
            )
            rows = fields(
                "tcp.port==24752 && tcp.len>0",
                "tcp.stream",
                "tcp.srcport",
                "tcp.seq",
                "tcp.payload",
            )
            streams = {}
            for row in rows.splitlines():
                flow, port, seq, hexdata = row.split("\t")
                streams.setdefault((flow, port), {})[int(seq)] = bytes.fromhex(
                    hexdata.replace(":", "")
                )
            hits = 0
            for chunks in streams.values():
                raw = b"".join(chunks[k] for k in sorted(chunks))
                pos = 0
                short = False
                while pos < len(raw):
                    if not short and raw[pos : pos + 4] == bytes(4):
                        short = True
                        pos += 4
                        continue
                    if short and raw[pos : pos + 3] != bytes(3):
                        length = 3 + (int.from_bytes(raw[pos : pos + 3], "big") & 16383)
                    else:
                        if short:
                            pos += 3
                        length = 6 + int.from_bytes(raw[pos + 4 : pos + 6], "big")
                    check(pos + length <= len(raw), "incomplete frame")
                    if short == compact and length == target:
                        hits += 1
                    pos += length
            print("  TCP frame", target, "bytes, captures", hits, flush=True)
            check(
                hits >= 2,
                f"expected TCP request and reply frames of {target} bytes, found {hits}",
            )
        cap.unlink()

    def exercise(self, compact, full):
        for transport, mtu, proxy, ipv6 in [
            ("udp", 1430 if compact else 1425, False, True),
            ("tcp", 9000, False, False),
        ]:
            print(transport, mtu, "compact" if compact else "legacy", flush=True)
            with self.capture(transport, mtu, compact):
                self.configure(transport, mtu, proxy, ipv6=ipv6)
                self.echo("udp", mtu - 28)
            self.echo("tcp", 1 << 20)
            self.echo("tcp", 1 << 20, "c", "a")
            if full:
                self.throughput()
        for proxy in (False, True):
            for mtu in (1440, 9000, 1440):
                print("TCP transition", mtu, "proxy", proxy, flush=True)
                if proxy and mtu == 9000:
                    with self.capture("tcp", 1000, compact, proxy=True):
                        self.configure("tcp", mtu, proxy)
                        self.echo("tcp", 1000)
                else:
                    self.configure("tcp", mtu, proxy)
                self.echo("udp", mtu - 28)
                self.echo("tcp", 1 << 20)
                if full and mtu == 9000:
                    self.throughput()
        for transport, punch in (("ws", False), ("tcp", True)):
            for proxy in (False, True):
                print(transport, "proxy", proxy, "punch", punch, flush=True)
                self.configure(transport, 9000, proxy, punch=punch)
                self.echo("udp", 8972)
                self.echo("tcp", 1 << 20)
        for t in self.api("telemetry"):
            check(t["counters"]["mtu_dropped"] == 0, "MTU drops")
            if t["agent_id"] == self.ids["b"]:
                counts = t["counters"]
                check(
                    counts["relay_copied_bytes"] + counts["relay_forwarded_bytes"] > 0,
                    "TCP proxy did not relay streams",
                )

        if full:
            # Require both networks to be alive concurrently on the same
            # punched connections. Check the primary again after removing
            # the second network.
            print("TCP punch reuse across networks", flush=True)
            other = NETWORK[:-1] + "2"
            self.configure("tcp", 9000, True, punch=True, network=other)
            self.echo("tcp", 1 << 20)
            self.echo("tcp", 1 << 20, secondary=True)
            for n in NODES:
                sockets = run(
                    *self.inside(
                        n,
                        "ss",
                        "-Htn",
                        "state",
                        "established",
                        "sport = :24752 and dport = :24752",
                    )
                )
                check(
                    len(sockets.splitlines()) == (2 if n == "b" else 1),
                    "unexpected TCP punch socket count",
                )
            self.api("networks/" + other, "DELETE", {})
            self.echo("tcp", 1 << 20)


def main():
    if sys.argv[1] == "--socket":
        endpoint(sys.argv[2], sys.argv[3], int(sys.argv[4]))
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("new", type=Path)
    parser.add_argument("--old", type=Path)
    parser.add_argument(
        "--profile", choices=["new", "old-new-old", "new-old-new", "old"]
    )
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        os.execvp(
            "unshare",
            ["unshare", "--net", sys.executable, __file__, "--isolated", *sys.argv[1:]],
        )
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    binaries = {"new": args.new.resolve(), "old": args.old and args.old.resolve()}
    profiles = ["new"] + (["old-new-old", "new-old-new", "old"] if args.old else [])
    if args.profile:
        check(args.profile in profiles, "--old is required for this profile")
        profiles = [args.profile]
    for profile in profiles:
        print("A-B-C:", profile, flush=True)
        versions = profile.split("-") if "-" in profile else [profile] * 3
        bins = {n: binaries[v] for n, v in zip(NODES, versions)}
        bins["ctl"] = binaries["new"]
        with (
            tempfile.TemporaryDirectory(prefix="gn-wire-", dir=Path.home()) as d,
            contextlib.ExitStack() as stack,
        ):
            lab = Lab(Path(d), stack, bins)
            try:
                lab.setup()
                lab.exercise(profile == "new", profile == "new")
            except Exception:
                if hasattr(lab, "tls"):
                    for t in lab.api("telemetry"):
                        print(
                            t["applied_revision"],
                            [
                                (link["network_id"][-1], link["active"], link["remote"])
                                for link in t.get("links") or []
                            ],
                            {
                                k: v
                                for k, v in t.get("counters", {}).items()
                                if k.startswith("handshake") and v
                            },
                            flush=True,
                        )
                for ns in lab.ns.values():
                    sp.run(["ip", "-n", ns, "route"], timeout=3)
                for name in ("controller", "a", "b", "c", "capture"):
                    path = lab.dir / (name + ".log")
                    if path.exists():
                        print(
                            name,
                            *[s[:200] for s in path.read_text().splitlines()[-5:]],
                            sep="\n",
                            file=sys.stderr,
                        )
                raise
        run("ip", "link", "del", "br0")
        print("PASS", profile, flush=True)


if __name__ == "__main__":
    main()
