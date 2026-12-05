#!/usr/bin/env python3
"""Load for comparing Agent builds over the overlay.

serve ADDR PORT                 echo server; a connection that starts with
                                b"STALL" is accepted and never read
churn ADDR PORT N SIZE          N connections in turn, each echoing SIZE bytes
burst ADDR PORT N SIZE SECONDS  N concurrent echo connections of SIZE bytes,
                                which must all finish within SECONDS
stall ADDR PORT SECONDS         send into a connection whose reader stopped
                                and print the bytes accepted before blocking
"""
import socket, sys, threading, time, os


def serve(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(1024)
    held = []

    def echo(c):
        try:
            first = c.recv(65536)
            if first.startswith(b"STALL"):
                held.append(c)  # never read again
                return
            while first:
                c.sendall(first)
                first = c.recv(65536)
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finally:
            if c not in held:
                c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=echo, args=(c,), daemon=True).start()


def echo_once(addr, port, size):
    payload = os.urandom(size)
    c = socket.create_connection((addr, port), timeout=30)
    got = bytearray()

    def reader():
        while True:
            b = c.recv(65536)
            if not b:
                return
            got.extend(b)

    r = threading.Thread(target=reader)
    r.start()
    c.sendall(payload)
    c.shutdown(socket.SHUT_WR)
    r.join(30)
    c.close()
    return bytes(got) == payload


def churn(addr, port, n, size):
    bad, first = 0, ""
    slow = 0
    for i in range(n):
        start = time.time()
        try:
            ok = echo_once(addr, port, size)
        except OSError as e:
            ok, first = False, first or repr(e)
        took = time.time() - start
        if took > 1 or not ok:
            slow += 1
            print(f"  connection {i}: ok={ok} took_s={took:.1f}", file=sys.stderr, flush=True)
        bad += 0 if ok else 1
    print(f"churn n={n} failed={bad} slow={slow} {first}".rstrip())
    return bad == 0


def burst(addr, port, n, size, seconds):
    results = []
    lock = threading.Lock()

    errors = []

    def one():
        try:
            ok = echo_once(addr, port, size)
            if not ok:
                errors.append("echo differed")
        except OSError as e:
            ok = False
            errors.append(repr(e))
        with lock:
            results.append(ok)

    start = time.time()
    threads = [threading.Thread(target=one, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, seconds - (time.time() - start)))
    elapsed = time.time() - start
    done = sum(results)
    print(f"burst n={n} done={done} elapsed_s={elapsed:.2f} {errors[0] if errors else ''}".rstrip())
    return done == n


def stall(addr, port, seconds):
    c = socket.create_connection((addr, port), timeout=10)
    c.sendall(b"STALL")
    c.setblocking(False)
    chunk = b"x" * 65536
    sent, last = 5, time.time()
    while time.time() - last < seconds:
        try:
            sent += c.send(chunk)
            last = time.time()
        except BlockingIOError:
            time.sleep(0.01)
    print(f"stall accepted_bytes={sent}")
    sys.stdout.flush()
    time.sleep(3600)


if __name__ == "__main__":
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "serve":
        serve(args[0], int(args[1]))
    elif mode == "churn":
        sys.exit(0 if churn(args[0], int(args[1]), int(args[2]), int(args[3])) else 1)
    elif mode == "burst":
        sys.exit(0 if burst(args[0], int(args[1]), int(args[2]), int(args[3]), float(args[4])) else 1)
    elif mode == "stall":
        stall(args[0], int(args[1]), float(args[2]))
