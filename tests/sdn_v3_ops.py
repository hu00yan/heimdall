#!/usr/bin/env python3
"""v3 operational checks: auth, revocation, lease/restart semantics.

Starts its own agent with SDN_AUTH_TOKEN set so the auth paths can be exercised.
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
AGENT = "http://127.0.0.1:8091"
TOKEN = "ops-token-1"


def call(method, path, body=None, token=None, timeout=30):
    req = urllib.request.Request(AGENT + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(body)
            except Exception:
                return r.status, {"text": body.strip()}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:120]}


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}

    def record(name, ok, detail=None):
        res["tests"].append({"name": name, "pass": bool(ok), "detail": detail})
        print(f"{'ok  ' if ok else 'FAIL'} {name} {'' if ok else detail}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)
    time.sleep(0.3)
    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = TOKEN
    agent = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                              "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                             stdout=open("/tmp/sdn_v3_ops_agent.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.8)

    # ---- auth ----
    code, _ = call("POST", "/private/start", {"session": "a1", "argv": ["true"]})
    record("unauth_private_start_rejected", code == 401, {"status": code})
    code, _ = call("POST", "/grants", {"phase": "prepare"})
    record("unauth_grant_rejected", code == 401, {"status": code})
    code, _ = call("GET", "/audit")
    record("unauth_audit_rejected", code == 401, {"status": code})
    code, _ = call("GET", "/health")
    record("health_open_for_probes", code == 200, {"status": code})
    code, g = call("POST", "/grants", {"tenant": "acme", "session": "a1", "phase": "deliver",
                                      "operation": "deliver_snapshot", "audience": "alice", "ttl_seconds": 60,
                                      "max_uses": 1, "policy_version": 7}, token=TOKEN)
    record("auth_grant_accepted", code == 200 and "grant_id" in g, {"status": code})

    # ---- revocation: in-flight prepare is cancelled, the grant is dead afterwards ----
    slow = "/tmp/sdn_slow_upstream.py"
    with open(slow, "w") as f:
        f.write("import http.server, time\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        time.sleep(6)\n"
                "        self.send_response(200); self.end_headers(); self.wfile.write(b'slow-dep')\n"
                "    def log_message(self, *a): pass\n"
                "http.server.ThreadingHTTPServer(('127.0.0.1', 8098), H).serve_forever()\n")
    srv = subprocess.Popen([sys.executable, slow], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    _, gr = call("POST", "/grants", {"tenant": "acme", "session": "r1", "phase": "prepare",
                                     "operation": "fetch_manifest_item", "resource": "slow.txt",
                                     "ttl_seconds": 60, "max_uses": 1, "max_bytes": 1024, "policy_version": 7}, token=TOKEN)
    gid = gr["grant_id"]
    outcome = {}

    call("POST", "/manifest", {"items": [{"id": "slow.txt", "url": "http://127.0.0.1:8098/slow.txt"}]}, token=TOKEN)

    def do_prepare():
        t0 = time.time()
        outcome["status"], outcome["body"] = call("POST", "/prepare", {"session": "r1", "grant_id": gid,
                                             "item": {"id": "slow.txt", "url": "http://127.0.0.1:8098/slow.txt"}},
                                             token=TOKEN, timeout=30)
        outcome["returned_after_revoke_ms"] = (time.time() - outcome["revoke_at"]) * 1000

    th = threading.Thread(target=do_prepare)
    th.start()
    time.sleep(0.8)  # the prepare is now in flight against the slow upstream
    t_rev = time.time()
    _, rev = call("POST", "/grants/revoke", {"grant_id": gid}, token=TOKEN)
    outcome["revoke_at"] = t_rev
    th.join(timeout=15)
    slowest = outcome.get("returned_after_revoke_ms", 99999)
    record("revoke_cancels_inflight_prepare",
           rev.get("inflight_cancelled") is True and "error" in outcome.get("body", {}) and slowest < 2000,
           {"revoke": rev, "prepare_body": outcome.get("body"), "cancelled_in_ms": round(slowest, 1)})
    code, after = call("POST", "/prepare", {"session": "r1", "grant_id": gid,
                                            "item": {"id": "slow.txt", "url": "http://127.0.0.1:8098/slow.txt"}},
                       token=TOKEN)
    record("revoked_grant_refuses_new_requests", "error" in after and "revoked" in after["error"], after)

    # ---- revocation of a deliver grant before use ----
    _, g2 = call("POST", "/grants", {"tenant": "acme", "session": "r2", "phase": "deliver",
                                     "operation": "deliver_snapshot", "audience": "alice", "ttl_seconds": 60,
                                     "max_uses": 1, "policy_version": 7}, token=TOKEN)
    call("POST", "/grants/revoke", {"grant_id": g2["grant_id"]}, token=TOKEN)
    os.makedirs("/var/lib/sdn/sessions/sdn-r2/snapshot", exist_ok=True)
    open("/var/lib/sdn/sessions/sdn-r2/snapshot/out.txt", "w").write("x")
    _, d = call("POST", "/deliver", {"session": "r2", "grant_id": g2["grant_id"], "recipient": "alice",
                                     "snapshot_dir": "/var/lib/sdn/sessions/sdn-r2/snapshot"}, token=TOKEN)
    record("revoked_deliver_grant_refuses", "error" in d and "revoked" in d["error"], d)

    # ---- node-side lease and confirmation ----
    code, st = call("GET", "/status", token=TOKEN)
    record("status_reports_lease_and_confirm",
           code == 200 and st.get("lease_until_ms", 0) > 0 and st.get("confirmed_ms", 0) > 0, st)

    # ---- node loss: no controller present, deny still enforced for a private session ----
    code, s = call("POST", "/private/start", {"session": "nl1", "argv": ["python3", "-c",
                   "import socket,pathlib\n"
                   "res=[]\n"
                   "for ip,port in (('10.210.0.254',80),('198.51.100.10',443)):\n"
                   " s=socket.socket(); s.settimeout(2)\n"
                   " try:\n  s.connect((ip,port)); res.append(ip+' CONNECTED')\n"
                   " except Exception as e: res.append(ip+' blocked:'+type(e).__name__)\n"
                   "pathlib.Path('../snapshot/probe.txt').write_text(';'.join(res))\n"]}, token=TOKEN)
    time.sleep(1.0)
    probe = ""
    p = "/var/lib/sdn/sessions/sdn-nl1/snapshot/probe.txt"
    for _ in range(20):
        if os.path.exists(p):
            probe = open(p).read()
            break
        time.sleep(0.25)
    record("deny_holds_without_controller", "CONNECTED" not in probe and "blocked" in probe, probe)
    nft = subprocess.run(["nft", "list", "table", "ip", "sdnpriv"], capture_output=True, text=True)
    record("host_deny_intact_without_controller", nft.returncode == 0, nft.stderr[-120:])
    call("POST", "/private/stop", {"session": "nl1"}, token=TOKEN)
    call("POST", "/private/stop", {"session": "a1"}, token=TOKEN)

    agent.terminate()
    srv.terminate()

    passed = sum(1 for t in res["tests"] if t["pass"])
    res["passed"] = passed
    res["total"] = len(res["tests"])
    out = os.path.join(REPO, "results", "sdn_v3_ops.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} ops checks passed")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
