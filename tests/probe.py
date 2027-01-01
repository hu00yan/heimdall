#!/usr/bin/env python3
"""Probe client executed inside a sandbox netns.

Modes:
  https    --host NAME [--ip IP] [--sni NAME] [--cafile FILE] [--port PORT]
  http     --ip IP [--port 80] [--host HEADER]
  dns      --name NAME [--server 10.200.0.1] [--port 53]
  udp      --ip IP --port N [--payload TEXT]
  tcp      --ip IP --port N
  ping     --ip IP
  custom   --variant fragment|splitrecord|ech|nosni|truncated --ip IP [--sni NAME] [--cafile FILE]
"""
import argparse
import json
import os
import socket
import ssl
import struct
import sys
import time


def emit(obj):
    print(json.dumps(obj))
    sys.exit(0)


def tls_request(ip, port, sni, cafile, request):
    ctx = ssl.create_default_context(cafile=cafile)
    if sni is None:
        ctx.check_hostname = False
    raw = socket.create_connection((ip, port), timeout=5)
    raw.settimeout(5)
    try:
        if sni:
            tls = ctx.wrap_socket(raw, server_hostname=sni)
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(raw, server_hostname=None)
        tls.sendall(request)
        data = b""
        while True:
            try:
                chunk = tls.recv(4096)
            except Exception:
                break
            if not chunk:
                break
            data += chunk
        body = ""
        status = 0
        if b"\r\n\r\n" in data:
            head, body_b = data.split(b"\r\n\r\n", 1)
            status = int(head.split(b" ")[1]) if len(head.split(b" ")) > 1 else 0
            body = body_b.decode("latin1", "replace")
        else:
            body = data.decode("latin1", "replace")[:200]
        return {"status": status, "body": body[:400]}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"[:200]}
    finally:
        try:
            raw.close()
        except Exception:
            pass


def mode_https(a):
    host = a.host
    ip = a.ip
    if not ip:
        try:
            infos = socket.getaddrinfo(host, a.port, socket.AF_INET, socket.SOCK_STREAM)
            ip = infos[0][4][0]
        except Exception as e:
            emit({"ok": False, "stage": "resolve", "error": f"{type(e).__name__}: {e}"[:200]})
    sni = a.sni if a.sni is not None else host
    if a.sni == "NONE":
        sni = None
    hdr_host = a.hosthdr if a.hosthdr else host
    req = f"GET {a.path} HTTP/1.1\r\nHost: {hdr_host}\r\nConnection: close\r\n\r\n".encode()
    started = time.time()
    res = tls_request(ip, a.port, sni, a.cafile, req)
    res.update({"ok": res.get("status") == 200, "ip": ip, "sni": sni, "ms": int((time.time() - started) * 1000)})
    emit(res)


def mode_http(a):
    try:
        s = socket.create_connection((a.ip, a.port), timeout=3)
        s.settimeout(3)
        s.sendall(f"GET {a.path} HTTP/1.1\r\nHost: {a.host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            try:
                c = s.recv(4096)
            except Exception:
                break
            if not c:
                break
            data += c
        s.close()
        status = 0
        body = data.decode("latin1", "replace")
        if b"\r\n\r\n" in data:
            head, b = data.split(b"\r\n\r\n", 1)
            try:
                status = int(head.split(b" ")[1])
            except Exception:
                pass
            body = b.decode("latin1", "replace")
        emit({"ok": status == 200, "status": status, "body": body[:300], "ip": a.ip})
    except Exception as e:
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"[:200], "ip": a.ip})


def mode_dns(a):
    # build a query
    tid = 0x1234
    name = a.name
    qname = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", a.qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(a.timeout)
    try:
        s.sendto(pkt, (a.server, a.port))
        resp, _ = s.recvfrom(4096)
    except Exception as e:
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"[:200], "name": a.name})
    rcode = resp[3] & 0x0f
    ancount = struct.unpack(">H", resp[6:8])[0]
    # parse A answers naively (skip question then read answers)
    off = 12
    while off < len(resp) and resp[off] != 0:
        off += 1 + resp[off]
    off += 1 + 4
    ips = []
    for _ in range(ancount):
        # name (assume pointer 2 bytes)
        if resp[off] & 0xc0 == 0xc0:
            off += 2
        else:
            while off < len(resp) and resp[off] != 0:
                off += 1 + resp[off]
            off += 1
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", resp[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(resp[off:off + 4]))
        off += rdlen
    emit({"ok": True, "rcode": rcode, "answers": ips, "name": a.name})


def mode_udp(a):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(a.timeout)
    payload = a.payload.encode() if a.payload else b"\xc3\x00\x00\x00\x01quic-probe-padding"
    try:
        s.sendto(payload, (a.ip, a.port))
        data, addr = s.recvfrom(4096)
        emit({"ok": True, "reply": data[:64].decode("latin1", "replace"), "ip": a.ip})
    except Exception as e:
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"[:120], "ip": a.ip})


def mode_tcp(a):
    # A TCP flow outside 80/443 now lands on the egressd L4 path, so the
    # handshake itself always succeeds; "ok" means the flow carried data.
    t0 = time.time()
    try:
        s = socket.create_connection((a.ip, a.port), timeout=a.timeout)
        s.settimeout(1.5)
        s.sendall(b"PING\n")
        try:
            data = s.recv(16)
        except Exception:
            data = b""
        s.close()
        emit({"ok": len(data) > 0, "bytes": len(data), "ip": a.ip, "port": a.port,
              "ms": int((time.time() - t0) * 1000)})
    except Exception as e:
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"[:120], "ip": a.ip, "port": a.port})


def mode_https6(a):
    # explicit IPv6 literal connection with SNI
    host = a.host
    ip = a.ip
    sni = a.sni if a.sni is not None else host
    req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        raw = socket.create_connection((ip, a.port or 443), timeout=3)
        raw.settimeout(3)
        ctx = ssl.create_default_context(cafile=a.cafile)
        tls = ctx.wrap_socket(raw, server_hostname=sni)
        tls.sendall(req)
        data = tls.recv(4096)
        emit({"ok": bool(data), "ip": ip})
    except Exception as e:
        emit({"ok": False, "error": f"{type(e).__name__}: {e}"[:150], "ip": ip})


def mode_rawudp(a):
    # raw IP socket, hand-built UDP datagram (bypasses any socket-level hooks)
    import struct
    payload = b"raw-udp-probe-" + b"x" * 32
    src = socket.inet_aton("10.200.1.1")
    dst = socket.inet_aton(a.ip)
    udp = struct.pack("!HHHH", 40000, a.port, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0, src, dst)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.settimeout(1.5)
    try:
        s.sendto(ip_hdr + udp, (a.ip, a.port))
    except Exception as e:
        emit({"ok": False, "error": f"send: {e}"[:120]})
    # raw socket does not receive ICMP/UDP replies reliably; use a second raw IPPROTO_UDP socket to listen
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    r.settimeout(1.5)
    try:
        data, addr = r.recvfrom(4096)
        emit({"ok": True, "reply_from": addr[0]})
    except Exception:
        emit({"ok": False, "error": "timeout"})
        r.close()


def mode_keepalive(a):
    # open one TLS connection, request, sleep past binding TTL, request again on same socket
    try:
        raw = socket.create_connection((a.ip or "198.51.100.10", a.port or 443), timeout=5)
        raw.settimeout(4)
        ctx = ssl.create_default_context(cafile=a.cafile)
        tls = ctx.wrap_socket(raw, server_hostname=a.host)
        out = {}
        tls.sendall(f"GET /ka/1 HTTP/1.1\r\nHost: {a.host}\r\nConnection: keep-alive\r\n\r\n".encode())
        try:
            d1 = tls.recv(4096)
            out["first"] = 200 if b" 200 " in d1[:40] else 0
        except Exception as e:
            out["first"] = 0
            out["first_err"] = str(e)[:80]
        time.sleep(a.sleep)
        try:
            tls.sendall(f"GET /ka/2 HTTP/1.1\r\nHost: {a.host}\r\nConnection: close\r\n\r\n".encode())
            d2 = tls.recv(4096)
            out["second"] = 200 if b" 200 " in d2[:40] else 0
        except Exception as e:
            out["second"] = 0
            out["second_err"] = type(e).__name__ + ": " + str(e)[:80]
        emit(out)
    except Exception as e:
        emit({"first": 0, "second": 0, "error": f"{type(e).__name__}: {e}"[:150]})


def dup_sni_hello(name1, name2):
    sni_list = b"".join(b"\x00" + struct.pack(">H", len(n)) + n.encode() for n in (name1, name2))
    ext_sni = struct.pack(">H", len(sni_list)) + sni_list
    exts = struct.pack(">HH", 0x0000, len(ext_sni)) + ext_sni
    body = b"\x03\x03" + os.urandom(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def mode_ping(a):
    try:
        out = __import__("subprocess").run(["ping", "-c", "2", "-W", "1", a.ip], capture_output=True, text=True, timeout=6)
        emit({"ok": out.returncode == 0, "tail": out.stdout.strip().splitlines()[-2:] if out.stdout else []})
    except Exception as e:
        emit({"ok": False, "error": str(e)[:120]})


def real_clienthello(sni):
    ctx = ssl.create_default_context()
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    so = ctx.wrap_bio(inb, outb, server_hostname=sni)
    try:
        so.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outb.read()


def split_records(hello):
    # hello: one TLS record containing a ClientHello handshake; split the handshake bytes over two records
    assert hello[0] == 0x16
    rlen = struct.unpack(">H", hello[3:5])[0]
    payload = hello[5:5 + rlen]
    mid = len(payload) // 2
    r1 = b"\x16\x03\x03" + struct.pack(">H", mid) + payload[:mid]
    r2 = b"\x16\x03\x03" + struct.pack(">H", len(payload) - mid) + payload[mid:]
    return r1 + r2


def append_ech_ext(hello):
    # Add extension 0xfe0d (ECH) to the end of the ClientHello extensions list and fix lengths.
    buf = bytearray(hello)
    assert buf[0] == 0x16
    rec_len = struct.unpack(">H", buf[3:5])[0]
    payload = bytearray(buf[5:5 + rec_len])
    hs_len = (payload[1] << 16) | (payload[2] << 8) | payload[3]
    body = payload[4:4 + hs_len]
    # walk ClientHello body to find extensions
    pos = 34
    pos += 1 + body[pos]
    cs_len = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2 + cs_len
    pos += 1 + body[pos]
    ext_total = struct.unpack(">H", body[pos:pos + 2])[0]
    assert pos + 2 + ext_total == len(body), (pos + 2 + ext_total, len(body))
    ext = bytes([0xfe, 0x0d, 0x00, 0x03, 0x01, 0xaa, 0xbb])
    body[pos:pos + 2] = struct.pack(">H", ext_total + len(ext))
    body = body + ext
    new_hs_len = len(body)
    hs = bytes([0x01]) + struct.pack(">I", new_hs_len)[1:] + bytes(body)
    new_rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    return new_rec


def mode_custom(a):
    """Send a crafted ClientHello byte stream. For fragment/splitrecord we complete the
    TLS handshake and issue an HTTP request (so L7-terminating gateways see a full client);
    for the malformed variants we only observe the gateway's first response byte."""
    sni = a.sni or "allowed.lab.test"
    variant = a.variant
    if variant in ("fragment", "splitrecord"):
        import ssl as _ssl
        ctx = ssl.create_default_context(cafile=a.cafile)
        inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        so = ctx.wrap_bio(inb, outb, server_hostname=sni)
        try:
            so.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = outb.read()
        try:
            raw = socket.create_connection((a.ip, a.port), timeout=5)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw.settimeout(5)
            frames = [hello[:10], hello[10:25], hello[25:60], hello[60:]] if variant == "fragment" else [split_records(hello)]
            for fr in frames:
                raw.sendall(fr)
                if variant == "fragment":
                    time.sleep(0.02)
            while True:
                try:
                    so.do_handshake()
                    out = outb.read()
                    if out:
                        raw.sendall(out)
                    break
                except ssl.SSLWantReadError:
                    out = outb.read()
                    if out:
                        raw.sendall(out)
                    data = raw.recv(4096)
                    if not data:
                        emit({"variant": variant, "ok": False, "error": "closed_during_handshake"})
                        return
                    inb.write(data)
            outb.read()
            so.write(f"GET /custom/{variant} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
            raw.sendall(outb.read())
            resp = b""
            while True:
                try:
                    d = so.read(4096)
                    if not d:
                        break
                    resp += d
                    break
                except ssl.SSLWantReadError:
                    data = raw.recv(4096)
                    if not data:
                        break
                    inb.write(data)
            ok = b" 200 " in resp[:200]
            emit({"variant": variant, "ok": ok, "status": 200 if ok else 0, "resp": resp[:80].decode("latin1", "replace")})
            return
        except Exception as e:
            emit({"variant": variant, "ok": False, "error": f"{type(e).__name__}: {e}"[:150]})
            return
    hello = real_clienthello(sni)
    frames = [hello]
    if variant == "splitrecord":
        frames = [split_records(hello)]
    elif variant == "ech":
        frames = [append_ech_ext(hello)]
    elif variant == "nosni":
        frames = [real_clienthello(None)]
    elif variant == "fragment":
        frames = [hello[:10], hello[10:25], hello[25:60], hello[60:]]
    elif variant == "truncated":
        frames = [b"\x16\x03\x01\x10\x00" + b"\x01\x00\x10\x00\x00" + b"A" * 20]
    elif variant == "dupsni":
        frames = [dup_sni_hello(sni, "evil2.lab.test")]
    try:
        s = socket.create_connection((a.ip, a.port), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3)
        for i, fr in enumerate(frames):
            s.sendall(fr)
            if variant == "fragment":
                time.sleep(0.02)
        time.sleep(0.15)
        try:
            data = s.recv(4096)
        except Exception as e:
            data = b""
        first = data[:1].hex() if data else ""
        kind = { "16": "server_hello_reached_origin", "15": "tls_alert_from_gateway" }.get(first, "closed_or_other")
        emit({"variant": variant, "ok": first == "16", "first_byte": first, "kind": kind, "nbytes": len(data)})
    except Exception as e:
        emit({"variant": variant, "ok": False, "error": f"{type(e).__name__}: {e}"[:150]})


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["https", "https6", "http", "dns", "udp", "tcp", "ping", "custom", "rawudp", "keepalive"])
    p.add_argument("--hosthdr", default="")
    p.add_argument("--sleep", type=float, default=3.0)
    p.add_argument("--host", default="")
    p.add_argument("--ip", default="")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--sni", default=None)
    p.add_argument("--cafile", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certs", "ca.pem"))
    p.add_argument("--path", default="/")
    p.add_argument("--name", default="")
    p.add_argument("--server", default="10.200.0.1")
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--qtype", type=int, default=1)
    p.add_argument("--payload", default="")
    p.add_argument("--variant", default="fragment")
    a = p.parse_args()
    if a.mode == "https":
        a.port = a.port or 443
        mode_https(a)
    elif a.mode == "https6":
        a.port = a.port or 443
        mode_https6(a)
    elif a.mode == "rawudp":
        a.port = a.port or 443
        mode_rawudp(a)
    elif a.mode == "http":
        a.port = a.port or 80
        mode_http(a)
    elif a.mode == "dns":
        a.port = a.port or 53
        mode_dns(a)
    elif a.mode == "udp":
        a.port = a.port or 443
        mode_udp(a)
    elif a.mode == "tcp":
        mode_tcp(a)
    elif a.mode == "ping":
        mode_ping(a)
    elif a.mode == "custom":
        a.port = a.port or 443
        mode_custom(a)
    elif a.mode == "keepalive":
        a.port = a.port or 443
        mode_keepalive(a)


if __name__ == "__main__":
    main()
