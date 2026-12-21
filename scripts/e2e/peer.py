#!/usr/bin/env python3
"""Both ends of the verified transfers scripts/e2e/run.py makes.

  peer.py serve HOST PORT
  peer.py get  HOST PORT BYTES [--pause-at N --pause-s S | --stall-at N]
  peer.py put  HOST PORT BYTES [--server-pause-at N --server-pause-s S]
  peer.py idle HOST PORT SECS

Bytes are a deterministic stream: block i (1 MiB) is
random.Random(seed*2**32+i).randbytes(1 MiB). The receiver regenerates each
block and compares, so it reports the first byte that differs. A client that
pauses stops reading at an offset for a while; --stall-at stops for good, and
the client reports what it read when it is told to stop (SIGTERM).
get and put print one JSON line.
"""
import json
import os
import random
import signal
import socket
import struct
import sys
import threading
import time

BLOCK = 1 << 20
HEADER = struct.Struct("!4sc3xQQQQ")  # magic, mode, seed, length, pause_at, pause_ms
FOREVER = 1 << 62


def block(seed, i):
    return random.Random(seed * (1 << 32) + i).randbytes(BLOCK)


class Stream:
    """The deterministic stream, read or checked in any slice sizes."""

    def __init__(self, seed):
        self.seed, self.index, self.cur, self.pos = seed, -1, b"", 0

    def take(self, n):
        out = []
        while n > 0:
            if self.pos == len(self.cur):
                self.index += 1
                self.cur, self.pos = block(self.seed, self.index), 0
            k = min(n, len(self.cur) - self.pos)
            out.append(self.cur[self.pos:self.pos + k])
            self.pos += k
            n -= k
        return b"".join(out)


class Checker:
    def __init__(self, seed):
        self.stream, self.offset, self.first_bad = Stream(seed), 0, -1

    def feed(self, data):
        want = self.stream.take(len(data))
        if self.first_bad < 0 and want != data:
            for j, (x, y) in enumerate(zip(want, data)):
                if x != y:
                    self.first_bad = self.offset + j
                    break
        self.offset += len(data)


def send_stream(sock, seed, length):
    s, sent = Stream(seed), 0
    while sent < length:
        chunk = s.take(min(256 << 10, length - sent))
        sock.sendall(chunk)
        sent += len(chunk)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError("closed after %d of %d bytes" % (len(buf), n))
        buf += part
    return buf


def pause_until(offset, pause_at, pause_s):
    if pause_at is not None and offset >= pause_at:
        time.sleep(pause_s)
        return None
    return pause_at


def handle(conn):
    with conn:
        try:
            magic, mode, seed, length, pause_at, pause_ms = HEADER.unpack(recv_exact(conn, HEADER.size))
            if magic != b"E2E1":
                return
            if mode == b"G":
                send_stream(conn, seed, length)
                conn.shutdown(socket.SHUT_WR)
                while conn.recv(65536):
                    pass
            elif mode == b"P":
                check, got, at = Checker(seed), 0, pause_at
                while got < length:
                    if at is not None and got >= at:
                        time.sleep(pause_ms / 1000)
                        at = None
                    want = length - got
                    if at is not None:
                        want = min(want, at - got)
                    data = conn.recv(min(want, 256 << 10))
                    if not data:
                        break
                    check.feed(data)
                    got += len(data)
                conn.sendall(struct.pack("!QQ", got, check.first_bad & ((1 << 64) - 1)))
            elif mode == b"I":
                conn.sendall(recv_exact(conn, 64))
                while conn.recv(65536):
                    pass
        except (OSError, EOFError):
            pass


def serve(host, port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(512)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def opt(args, name, default=None, kind=int):
    if name in args:
        return kind(args[args.index(name) + 1])
    return default


def get(host, port, length, args):
    pause_at, pause_s = opt(args, "--pause-at"), opt(args, "--pause-s", 0, float)
    stall_at = opt(args, "--stall-at")
    if stall_at is not None:
        pause_at, pause_s = stall_at, FOREVER
    seed = random.getrandbits(48)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    sock = socket.create_connection((host, port), timeout=600)
    sock.sendall(HEADER.pack(b"E2E1", b"G", seed, length, 0, 0))
    check, got, t0, err = Checker(seed), 0, time.time(), ""
    try:
        while got < length:
            if pause_at is not None and got >= pause_at:
                end = time.time() + pause_s
                while time.time() < end and not stop.is_set():
                    time.sleep(0.05)
                pause_at = None
                if stop.is_set():
                    break
            want = length - got if pause_at is None else min(length - got, pause_at - got)
            data = sock.recv(min(want, 256 << 10))
            if not data:
                err = "closed early"
                break
            check.feed(data)
            got += len(data)
        if got == length and sock.recv(1):
            err = "bytes past the end"
    except OSError as e:
        err = str(e)
    dt = time.time() - t0
    print(json.dumps({"ok": got == length and check.first_bad < 0 and not err, "bytes": got, "first_bad": check.first_bad,
                      "err": err, "secs": round(dt, 2), "mbps": round(got * 8 / dt / 1e6, 1)}), flush=True)


def put(host, port, length, args):
    pause_at = opt(args, "--server-pause-at", FOREVER)
    pause_ms = int(opt(args, "--server-pause-s", 0, float) * 1000)
    seed = random.getrandbits(48)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    sock = socket.create_connection((host, port), timeout=600)
    sock.sendall(HEADER.pack(b"E2E1", b"P", seed, length, pause_at, pause_ms))
    t0, err, got, bad = time.time(), "", 0, -1
    try:
        s, sent = Stream(seed), 0
        while sent < length and not stop.is_set():
            chunk = s.take(min(256 << 10, length - sent))
            sock.sendall(chunk)
            sent += len(chunk)
        if not stop.is_set():
            sock.shutdown(socket.SHUT_WR)
            got, bad = struct.unpack("!QQ", recv_exact(sock, 16))
            bad = -1 if bad == (1 << 64) - 1 else bad
    except (OSError, EOFError) as e:
        err = str(e)
    dt = time.time() - t0
    print(json.dumps({"ok": got == length and bad < 0 and not err, "bytes": got, "first_bad": bad, "err": err,
                      "secs": round(dt, 2), "mbps": round(got * 8 / dt / 1e6, 1)}), flush=True)


def idle(host, port, secs):
    sock = socket.create_connection((host, port), timeout=30)
    sock.sendall(HEADER.pack(b"E2E1", b"I", 0, 0, 0, 0) + b"x" * 64)
    recv_exact(sock, 64)
    print("idle", flush=True)
    time.sleep(secs)
    sock.close()


def main():
    cmd, host, port, rest = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
    if cmd == "serve":
        serve(host, port)
    elif cmd == "get":
        get(host, port, int(rest[0]), rest[1:])
    elif cmd == "put":
        put(host, port, int(rest[0]), rest[1:])
    elif cmd == "idle":
        idle(host, port, float(rest[0]))


if __name__ == "__main__":
    main()
