#!/usr/bin/env python3
"""Concurrent HTTPS burst through the egress proxy, run inside a sandbox netns."""
import argparse
import json
import socket
import ssl
import threading
import time


def one(host, ip, ca, out, idx):
    t0 = time.time()
    try:
        raw = socket.create_connection((ip, 443), timeout=5)
        raw.settimeout(5)
        ctx = ssl.create_default_context(cafile=ca)
        tls = ctx.wrap_socket(raw, server_hostname=host)
        tls.sendall(f"GET /burst/{idx} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = tls.recv(4096)
        tls.close()
        ok = b" 200 " in data[:40]
        out[idx] = (ok, (time.time() - t0) * 1000)
    except Exception:
        out[idx] = (False, (time.time() - t0) * 1000)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="allowed.lab.test")
    p.add_argument("--ip", default="198.51.100.10")
    p.add_argument("--ca", default="/opt/egress/repo/certs/ca.pem")
    p.add_argument("--n", type=int, default=300)
    p.add_argument("--threads", type=int, default=10)
    a = p.parse_args()
    out = [None] * a.n
    lock = threading.Lock()
    idx = [0]

    def worker():
        while True:
            with lock:
                i = idx[0]
                idx[0] += 1
            if i >= a.n:
                return
            one(a.host, a.ip, a.ca, out, i)

    t0 = time.time()
    ts = [threading.Thread(target=worker) for _ in range(a.threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    wall = time.time() - t0
    okc = sum(1 for o in out if o and o[0])
    lat = sorted(o[1] for o in out if o)
    print(json.dumps({
        "n": a.n, "ok": okc, "fail": a.n - okc, "wall_s": round(wall, 3),
        "rps": round(a.n / wall, 1),
        "p50_ms": round(lat[len(lat) // 2], 2) if lat else None,
        "p99_ms": round(lat[int(len(lat) * 0.99)], 2) if lat else None,
    }))


if __name__ == "__main__":
    main()
