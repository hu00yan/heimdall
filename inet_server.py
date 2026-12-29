#!/usr/bin/env python3
"""Fake-internet origin servers running inside the `inet` netns.

Listens on all local addresses (198.51.100.x):
  - HTTPS  :443  (SNI-aware, single cert with SANs; echoes SNI + dst ip)
  - HTTP   :80   (echoes Host header + dst ip)
  - DNS    :53   (answers any A query with 203.0.113.66, logs each query)
  - DoT    :853  (plain TLS listener, logs)
  - UDP    :443  (QUIC-shaped echo, logs)
All events appended as JSON lines to EVENTS file (default /tmp/inet_events.jsonl).
"""
import json
import os
import socket
import ssl
import struct
import threading
import time

EVENTS = os.environ.get("INET_EVENTS", "/tmp/inet_events.jsonl")
CERT = os.environ.get("INET_CERT", "/opt/egress/repo/certs/server.pem")
KEY = os.environ.get("INET_KEY", "/opt/egress/repo/certs/server.key")
lock = threading.Lock()


def log(kind, **kw):
    rec = {"ts_ms": int(time.time() * 1000), "kind": kind, **kw}
    with lock:
        with open(EVENTS, "a") as f:
            f.write(json.dumps(rec) + "\n")


def local_ip(conn):
    try:
        return conn.getsockname()[0]
    except Exception:
        return ""


def make_ssl_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    return ctx


def handle_tls(conn, addr, ctx, sni_holder):
    try:
        conn.settimeout(10)
        tls = ctx.wrap_socket(conn, server_side=True)
        sni_holder["sni"] = getattr(tls, "_sni", "")
        tls.settimeout(10)
        while True:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = tls.recv(4096)
                if not chunk:
                    tls.close()
                    return
                data += chunk
            if not data:
                break
            reqline = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            path = ""
            if reqline.startswith(("GET ", "POST ")):
                parts = reqline.split(" ")
                if len(parts) > 1:
                    path = parts[1]
            req_host = ""
            for line in data.split(b"\r\n")[1:]:
                if line.lower().startswith(b"host:"):
                    req_host = line.split(b":", 1)[1].strip().decode("latin1", "replace")
                    break
            keep = b"connection: keep-alive" in data.lower()
            sni = sni_holder.get("sni", "")
            log("https", sni=sni, dst=local_ip(conn), src=addr[0], path=path, host=req_host, req=reqline[:120])
            body = json.dumps({"server": "inet", "sni_host": sni, "req_host": req_host, "dst_ip": local_ip(conn), "path": path}).encode()
            conn_hdr = b"Connection: keep-alive\r\n" if keep else b"Connection: close\r\n"
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(body)).encode() + b"\r\n" + conn_hdr + b"\r\n" + body)
            if not keep:
                break
        tls.close()
    except Exception as e:
        log("https_error", dst=local_ip(conn), src=addr[0], err=str(e)[:100])


def https_listener(port):
    ctx = make_ssl_ctx()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(256)
    while True:
        conn, addr = s.accept()
        holder = {}

        def sni_cb(sslsock, server_name, _ctx):
            try:
                sslsock._sni = server_name or ""
                holder["sni"] = server_name or ""
            except Exception:
                pass
        try:
            ctx.sni_callback = sni_cb
        except Exception:
            pass
        threading.Thread(target=handle_tls, args=(conn, addr, ctx, holder), daemon=True).start()


def http_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 80))
    s.listen(256)
    while True:
        conn, addr = s.accept()
        try:
            conn.settimeout(3)
            data = conn.recv(8192)
            head = data.split(b"\r\n\r\n")[0].decode("latin1", "replace")
            host = ""
            for line in head.split("\r\n")[1:]:
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
            log("http", host=host, dst=local_ip(conn), src=addr[0])
            body = json.dumps({"server": "inet-http", "host": host, "dst_ip": local_ip(conn)}).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        except Exception as e:
            log("http_error", err=str(e)[:100])
        finally:
            try:
                conn.close()
            except Exception:
                pass


def dns_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 53))
    while True:
        try:
            data, addr = s.recvfrom(4096)
            # minimal DNS response: copy question, answer A 203.0.113.66
            qend = 12
            while qend < len(data) and data[qend] != 0:
                qend += 1 + data[qend]
            qend += 1
            question = data[12:qend + 4]
            qtype = struct.unpack(">H", data[qend:qend + 2])[0] if qend + 2 <= len(data) else 1
            qname_labels = []
            p = 12
            while p < len(data) and data[p] != 0:
                l = data[p]
                qname_labels.append(data[p + 1:p + 1 + l].decode("latin1", "replace"))
                p += 1 + l
            qname = ".".join(qname_labels).lower()
            log("dns53", qname=qname, src=addr[0])
            hdr = data[:2] + b"\x81\x80" + b"\x00\x01" + b"\x00\x01" + b"\x00\x00\x00\x00"
            if qtype == 1:
                ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton("203.0.113.66")
            else:
                ans = b""
                hdr = data[:2] + b"\x81\x80" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00\x00\x00"
            s.sendto(hdr + question + ans, addr)
        except Exception as e:
            log("dns53_error", err=str(e)[:100])


def dot_listener():
    ctx = make_ssl_ctx()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 853))
    s.listen(64)
    while True:
        conn, addr = s.accept()
        log("dot", src=addr[0])
        try:
            conn.settimeout(3)
            tls = ctx.wrap_socket(conn, server_side=True)
            log("dot_handshake_ok", src=addr[0])
            tls.close()
        except Exception as e:
            log("dot_error", src=addr[0], err=str(e)[:80])
            conn.close()


def udp443_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 443))
    while True:
        try:
            data, addr = s.recvfrom(4096)
            log("udp443", src=addr[0], n=len(data))
            s.sendto(b"quic-echo:" + data[:64], addr)
        except Exception as e:
            log("udp443_error", err=str(e)[:80])


if __name__ == "__main__":
    for fn, args in [(https_listener, (443,)), (http_listener, ()), (dns_listener, ()), (dot_listener, ()), (udp443_listener, ())]:
        t = threading.Thread(target=fn, args=args, daemon=True)
        t.start()
    print("inet server up", flush=True)
    while True:
        time.sleep(3600)
