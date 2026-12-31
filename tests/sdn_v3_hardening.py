#!/usr/bin/env python3
"""Hardening checks: scoped tokens, audit export + hash chain, audit persistence.

Runs against a local agent started with SDN_AUTH_TOKEN (admin) and
SDN_AUTH_READ_TOKEN (read-only). Writes results/sdn_v3_hardening.json.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
AGENT = "http://127.0.0.1:8091"
ADMIN = "hard-token-1"
READ = "hard-read-1"
STATE = "/var/lib/sdn"
AUDIT = os.path.join(STATE, "audit.jsonl")


def call(method, path, body=None, token=ADMIN, timeout=20, base=AGENT):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(raw), dict(r.headers)
            except Exception:
                return r.status, {"text": raw}, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}, dict(e.headers)


def start_agent():
    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = ADMIN
    env["SDN_AUTH_READ_TOKEN"] = READ
    return subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                             "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                            stdout=open("/tmp/sdn_v3_hardening_agent.log", "a"), stderr=subprocess.STDOUT)


def wait_agent():
    for _ in range(50):
        try:
            with urllib.request.urlopen(AGENT + "/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(group, name, expected, observed, passed, evidence=""):
        res["cases"].append({"group": group, "name": name, "expected": expected, "observed": observed,
                             "pass": bool(passed), "evidence": str(evidence)[:400]})
        print(f"{'ok  ' if passed else 'FAIL'} [{group}] {name}: {observed}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)
    time.sleep(0.3)
    os.makedirs(STATE, exist_ok=True)
    if os.path.exists(AUDIT):
        os.remove(AUDIT)
    agent = start_agent()
    record("agent", "agent_healthy", True, wait_agent(), True)

    # ---------------- scoped tokens ----------------
    code, _, _ = call("GET", "/health", token=None)
    record("auth", "health_open_without_token", 200, code, code == 200)

    code, _, _ = call("GET", "/status", token=None)
    record("auth", "status_without_token_401", 401, code, code == 401)
    code, _, _ = call("GET", "/status", token="wrong-token")
    record("auth", "status_wrong_token_401", 401, code, code == 401)
    code, _, _ = call("GET", "/status", token=READ)
    record("auth", "read_token_can_get_status", 200, code, code == 200)
    code, _, _ = call("GET", "/audit", token=READ)
    record("auth", "read_token_can_get_audit", 200, code, code == 200)
    code, _, _ = call("GET", "/audit/export", token=READ)
    record("auth", "read_token_can_export_audit", 200, code, code == 200)
    code, _, _ = call("POST", "/grants", {"tenant": "acme", "session": "h1", "phase": "prepare",
                                          "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                          "max_uses": 1}, token=READ)
    record("auth", "read_token_cannot_create_grant", 401, code, code == 401)
    code, _, _ = call("POST", "/private/start", {"session": "hx", "argv": ["true"]}, token=READ)
    record("auth", "read_token_cannot_start_private", 401, code, code == 401)
    code, _, _ = call("GET", "/grants", token=READ)
    record("auth", "read_token_can_list_grants", 200, code, code == 200)

    # ---------------- audit export + chain ----------------
    up = "/tmp/sdn_hardening_up"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "a.txt"), "wb").write(b"audit-item")
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "8098", "--bind", "127.0.0.1", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    call("POST", "/manifest", {"items": [{"id": "a.txt", "url": "http://127.0.0.1:8098/a.txt"}]}, token=ADMIN)
    code, g, _ = call("POST", "/grants", {"tenant": "acme", "session": "h1", "phase": "prepare",
                                          "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                          "max_uses": 1, "policy_version": 3})
    code, r, _ = call("POST", "/prepare", {"session": "h1", "grant_id": g["grant_id"],
                                           "item": {"id": "a.txt", "url": "http://127.0.0.1:8098/a.txt"}})
    code, r2, _ = call("POST", "/prepare", {"session": "h1", "grant_id": g["grant_id"],
                                            "item": {"id": "a.txt", "url": "http://127.0.0.1:8098/a.txt"}})
    os.makedirs(os.path.join(STATE, "sessions", "sdn-h1", "snapshot"), exist_ok=True)
    open(os.path.join(STATE, "sessions", "sdn-h1", "snapshot", "out.txt"), "w").write("x")
    code, gd, _ = call("POST", "/grants", {"tenant": "acme", "session": "h1", "phase": "deliver",
                                           "operation": "deliver_snapshot", "audience": "alice", "ttl_seconds": 60,
                                           "max_uses": 1})
    code, dl, _ = call("POST", "/deliver", {"session": "h1", "grant_id": gd["grant_id"], "recipient": "alice",
                                            "snapshot_dir": os.path.join(STATE, "sessions", "sdn-h1", "snapshot")})

    code, _, hdrs = call("GET", "/audit/export", token=READ)
    body = urllib.request.urlopen(urllib.request.Request(AGENT + "/audit/export", headers={"Authorization": "Bearer " + READ})).read()
    lines = [l for l in body.decode().splitlines() if l.strip()]
    recs = [json.loads(l) for l in lines]
    record("audit", "export_has_records", ">0", len(recs), len(recs) > 0, [r.get("kind") + ":" + r.get("outcome") for r in recs])
    digest_ok = hashlib.sha256(body).hexdigest() == hdrs.get("X-Audit-Sha256")
    count_ok = str(len(recs)) == hdrs.get("X-Audit-Count")
    record("audit", "export_digest_and_count_headers", True, {"digest": digest_ok, "count": count_ok}, digest_ok and count_ok)

    # verify the hash chain: hash = sha256(prev_hash + "|" + json(record without hash))
    def go_json(r):
        order = ["seq", "ts_ms", "session", "kind", "grant_id", "operation", "resource", "recipient",
                 "bytes", "outcome", "reason", "sha256", "policy_version", "hash"]
        opt = {"grant_id", "resource", "recipient", "reason", "sha256", "hash"}
        parts = []
        for k in order:
            v = r.get(k)
            if k in opt and not v:
                continue
            if k in ("seq", "ts_ms", "bytes", "policy_version"):
                parts.append('"%s":%d' % (k, v or 0))
            else:
                parts.append('"%s":%s' % (k, json.dumps(v if v is not None else "")))
        return "{" + ",".join(parts) + "}"

    prev = ""
    chain_ok = True
    bad = None
    for r in recs:
        got = r.get("hash")
        cp = dict(r)
        cp["hash"] = ""
        want = hashlib.sha256((prev + "|" + go_json(cp)).encode()).hexdigest()
        if got != want:
            chain_ok = False
            bad = {"seq": r.get("seq"), "want": want, "got": got, "json": go_json(cp)}
            break
        prev = got
    record("audit", "hash_chain_verifies", True, chain_ok, chain_ok, bad or {"records": len(recs)})

    # since filter
    mid = sorted(r["ts_ms"] for r in recs)[len(recs) // 2]
    code, _, _ = call("GET", f"/audit/export?since={mid}", token=READ)
    since_body = urllib.request.urlopen(urllib.request.Request(AGENT + f"/audit/export?since={mid}",
                                                               headers={"Authorization": "Bearer " + READ})).read()
    since_recs = [json.loads(l) for l in since_body.decode().splitlines() if l.strip()]
    record("audit", "since_filter", True, {"returned": len(since_recs), "of": len(recs)},
           len(since_recs) < len(recs) and all(r["ts_ms"] >= mid for r in since_recs))

    # ---------------- persistence across restart ----------------
    agent.terminate()
    agent.wait(timeout=10)
    time.sleep(0.3)
    agent = start_agent()
    wait_agent()
    body2 = urllib.request.urlopen(urllib.request.Request(AGENT + "/audit/export",
                                                          headers={"Authorization": "Bearer " + READ})).read()
    recs2 = [json.loads(l) for l in body2.decode().splitlines() if l.strip()]
    record("audit", "audit_survives_agent_restart", len(recs), len(recs2), len(recs2) == len(recs) and len(recs) > 0)
    prev = ""
    ok2 = True
    for r in recs2:
        cp = dict(r)
        cp["hash"] = ""
        if r.get("hash") != hashlib.sha256((prev + "|" + go_json(cp)).encode()).hexdigest():
            ok2 = False
            break
        prev = r["hash"]
    record("audit", "hash_chain_survives_restart", True, ok2, ok2)

    # ---------------- request body cap ----------------
    big = b'{"session":"' + b"a" * (9 << 20) + b'"}'
    req = urllib.request.Request(AGENT + "/private/start", data=big, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + ADMIN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    record("limits", "oversize_body_rejected", "413 or 400", code, code in (400, 413), code)

    agent.terminate()
    srv.terminate()
    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"] = passed
    res["total"] = len(res["cases"])
    with open(os.path.join(REPO, "results", "sdn_v3_hardening.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} hardening cases matched expectation")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
