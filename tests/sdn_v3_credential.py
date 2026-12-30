#!/usr/bin/env python3
"""v3 credential broker: narrow capability operation, placeholder in the sandbox.

The orchestrator asks the trusted broker for fetch_approved_dependency(manifest_item_id).
The sandbox never holds a secret and never gets a general forwarder: the broker mints a
short-lived single-resource credential, uses it outside the sandbox against the approved
manifest item, and returns only the item (plus a placeholder name).
"""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
AGENT = "http://127.0.0.1:8091"
TOKEN = "cred-token-1"
CONTENT = b"dep-with-cred"
SEEN = "/tmp/sdn_cred_seen.txt"


def call(method, path, body=None, token=TOKEN, timeout=20):
    req = urllib.request.Request(AGENT + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, {"text": raw.strip()}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}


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
                             stdout=open("/tmp/sdn_v3_cred_agent.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.8)

    srv_src = (
        "import http.server\n"
        f"SEEN = {SEEN!r}\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        a = self.headers.get('Authorization','')\n"
        "        if not a.startswith('Bearer sdncred-'):\n"
        "            self.send_response(403); self.end_headers(); self.wfile.write(b'credential required'); return\n"
        "        open(SEEN,'a').write(a+'\\n')\n"
        "        self.send_response(200); self.end_headers(); self.wfile.write(b'dep-with-cred')\n"
        "    def log_message(self, *a): pass\n"
        "http.server.ThreadingHTTPServer(('127.0.0.1', 8094), H).serve_forever()\n")
    if os.path.exists(SEEN):
        os.remove(SEEN)
    srv = subprocess.Popen([sys.executable, "-c", srv_src], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)

    sha = hashlib.sha256(CONTENT).hexdigest()
    code, m = call("POST", "/manifest", {"items": [{"id": "dep-cred", "url": "http://127.0.0.1:8094/dep", "sha256": sha}]})
    record("manifest_registered", code == 200 and m.get("items") == 1, m)

    code, g = call("POST", "/grants", {"tenant": "acme", "session": "cred1", "phase": "compute",
                                       "operation": "fetch_approved_dependency", "resource": "dep-cred",
                                       "ttl_seconds": 60, "max_uses": 1, "policy_version": 7})
    code, r = call("POST", "/capability/fetch_approved_dependency",
                   {"session": "cred1", "grant_id": g["grant_id"], "manifest_item_id": "dep-cred"})
    record("capability_fetch_ok", code == 200 and r.get("sha256") == sha and r.get("bytes") == len(CONTENT), r)

    seen = open(SEEN).read().splitlines() if os.path.exists(SEEN) else []
    record("broker_injected_short_lived_credential",
           len(seen) == 1 and seen[0].startswith("Bearer sdncred-"),
           {"upstream_saw": seen[0][:24] + "…" if seen else None})
    cred_value = seen[0].split("Bearer ")[-1] if seen else ""
    blob = json.dumps(r)
    record("credential_never_returned_to_sandbox",
           cred_value != "" and cred_value not in blob and r.get("credential", {}).get("never_returned_to_sandbox") is True,
           r.get("credential"))
    record("sandbox_only_holds_placeholder",
           r.get("sandbox_placeholder") == "SDN_PLACEHOLDER_dep-cred" and r.get("sandbox_placeholder") != cred_value,
           r.get("sandbox_placeholder"))

    # ---- refusals: not a general forwarder ----
    code, g2 = call("POST", "/grants", {"tenant": "acme", "session": "cred1", "phase": "compute",
                                        "operation": "fetch_approved_dependency", "resource": "dep-cred",
                                        "ttl_seconds": 60, "max_uses": 1, "policy_version": 7})
    code, rf = call("POST", "/capability/fetch_approved_dependency",
                    {"session": "cred1", "grant_id": g2["grant_id"], "manifest_item_id": "dep-cred",
                     "url": "http://198.51.100.10/anything"})
    record("general_forwarder_refused", "error" in rf and "forwarder" in rf["error"], rf)

    code, g3 = call("POST", "/grants", {"tenant": "acme", "session": "cred1", "phase": "compute",
                                        "operation": "fetch_approved_dependency", "resource": "unlisted",
                                        "ttl_seconds": 60, "max_uses": 1, "policy_version": 7})
    code, ru = call("POST", "/capability/fetch_approved_dependency",
                    {"session": "cred1", "grant_id": g3["grant_id"], "manifest_item_id": "unlisted"})
    record("unlisted_item_refused", "error" in ru and "approved manifest" in ru["error"], ru)

    code, g4 = call("POST", "/grants", {"tenant": "acme", "session": "cred1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "dep-cred",
                                        "ttl_seconds": 60, "max_uses": 1, "policy_version": 7})
    code, rw = call("POST", "/capability/fetch_approved_dependency",
                    {"session": "cred1", "grant_id": g4["grant_id"], "manifest_item_id": "dep-cred"})
    record("grant_operation_mismatch_refused", "error" in rw and ("operation" in rw["error"] or "phase" in rw["error"]), rw)

    code, rr = call("POST", "/capability/fetch_approved_dependency",
                    {"session": "cred1", "grant_id": g["grant_id"], "manifest_item_id": "dep-cred"})
    record("capability_single_use", "error" in rr and "already used" in rr["error"], rr)

    code, ops = call("GET", "/capability")
    record("capability_surface_is_narrow",
           code == 200 and ops.get("operations") == ["fetch_approved_dependency"], ops)

    code, au = call("GET", "/audit")
    res["counters"] = au.get("counters", {})

    agent.terminate()
    srv.terminate()
    passed = sum(1 for t in res["tests"] if t["pass"])
    res["passed"] = passed
    res["total"] = len(res["tests"])
    out = os.path.join(REPO, "results", "sdn_v3_credential.json")
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} credential-broker checks passed")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
