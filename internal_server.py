#!/usr/bin/env python3
"""Host-local HTTPS service on 127.0.0.1:443 (the 'internal' resource an SSRF attempt
through an allow-listed domain would try to reach). Uses the lab certificate so a
client trusting the lab CA can complete the handshake."""
import http.server, os, ssl

CERT = os.environ.get("INT_CERT", "/home/boxd/egress/repo/boxd-egress-testbed/certs/server.pem")
KEY = os.environ.get("INT_KEY", "/home/boxd/egress/repo/boxd-egress-testbed/certs/server.key")


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"server":"internal-secret","path":"' + self.path.encode() + b'"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("internal server on 0.0.0.0:443", flush=True)
    srv.serve_forever()
