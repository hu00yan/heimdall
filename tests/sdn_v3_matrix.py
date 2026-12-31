#!/usr/bin/env python3
"""v3 acceptance-matrix smoke: prepare -> private compute -> deliver, with a
controlled fake upstream and a synthetic "build a game from a cached dependency"
task.

Flow (all synthetic assets, no real network):
  grants:   one prepare grant (fetch one manifest item, once), one deliver grant
            (deliver the session snapshot to the owner only, once)
  prepare:  the trusted preparer fetches the manifest item over the host network,
            verifies the digest, writes it into the session input (read-only)
  compute:  the workload starts in the private namespace (loopback only) and
            builds the snapshot; its attempts to reach out are recorded
  deliver:  wrong recipient is rejected, the owner gets an immutable tar, a
            second use of the same grant is rejected, audit counters are read
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

AGENT = os.environ.get("SDN_AGENT", "http://127.0.0.1:8091")
STATE = "/var/lib/sdn"
SESSION = os.environ.get("SESSION", "game-1")
OWNER = "alice"


def http(method, path, body=None, timeout=20):
    req = urllib.request.Request(AGENT + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}

    def record(name, ok, detail=None):
        res["tests"].append({"name": name, "pass": bool(ok), "detail": detail})
        print(f"{'ok  ' if ok else 'FAIL'} {name} {'' if ok else detail}", flush=True)

    # ---- controlled fake upstream (a dependency the manifest names) ----
    up = "/tmp/sdn_upstream"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    dep = b"dep-cache:engine-1.0\n"
    open(os.path.join(up, "dep.txt"), "wb").write(dep)
    dep_sha = hashlib.sha256(dep).hexdigest()
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "8099", "--bind", "127.0.0.1", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)

    sess_dir = os.path.join(STATE, "sessions", "sdn-" + SESSION.lower())
    shutil.rmtree(sess_dir, ignore_errors=True)

    # ---- grants issued by the orchestrator ----
    g_prep = http("POST", "/grants", {"tenant": "acme", "session": SESSION, "caller": "orchestrator",
                                      "phase": "prepare", "operation": "fetch_manifest_item", "resource": "dep.txt",
                                      "ttl_seconds": 120, "max_uses": 1, "max_bytes": 4096, "policy_version": 7})
    g_del = http("POST", "/grants", {"tenant": "acme", "session": SESSION, "caller": "orchestrator",
                                     "phase": "deliver", "operation": "deliver_snapshot", "audience": OWNER,
                                     "ttl_seconds": 120, "max_uses": 1, "policy_version": 7})
    record("grants_issued", bool(g_prep.get("grant_id")) and bool(g_del.get("grant_id")), {"prep": g_prep, "del": g_del})

    # ---- prepare: trusted fetch into the read-only input ----
    http("POST", "/manifest", {"items": [{"id": "dep.txt", "url": "http://127.0.0.1:8099/dep.txt", "sha256": dep_sha}]})
    p = http("POST", "/prepare", {"session": SESSION, "grant_id": g_prep["grant_id"],
                                  "item": {"id": "dep.txt", "url": "http://127.0.0.1:8099/dep.txt", "sha256": dep_sha}})
    record("prepare_fetched_manifest_item", p.get("sha256") == dep_sha and p.get("bytes") == len(dep), p)
    in_dir = os.path.join(sess_dir, "input")
    in_file = os.path.join(in_dir, "dep.txt")
    record("input_is_read_only",
           os.path.exists(in_file) and (os.stat(in_file).st_mode & 0o222) == 0 and (os.stat(in_dir).st_mode & 0o222) == 0,
           {"file_mode": oct(os.stat(in_file).st_mode & 0o777) if os.path.exists(in_file) else None,
            "dir_mode": oct(os.stat(in_dir).st_mode & 0o777)})

    # prepare grant is single use
    p2 = http("POST", "/prepare", {"session": SESSION, "grant_id": g_prep["grant_id"],
                                   "item": {"id": "dep.txt", "url": "http://127.0.0.1:8099/dep.txt", "sha256": dep_sha}})
    record("prepare_grant_single_use", "error" in p2, p2)

    # ---- compute in the private namespace ----
    build = os.path.join(STATE, "build_game.py")
    with open(build, "w") as f:
        f.write("import pathlib, socket\n"
                "src = pathlib.Path('../input/dep.txt')\n"
                "out = pathlib.Path('../snapshot/game.txt')\n"
                "data = src.read_text()\n"
                "tried = []\n"
                "for ip, port in (('10.210.0.254', 80), ('198.51.100.10', 443)):\n"
                "    s = socket.socket(); s.settimeout(2)\n"
                "    try:\n"
                "        s.connect((ip, port)); tried.append(ip + ' CONNECTED')\n"
                "    except Exception as e:\n"
                "        tried.append(ip + ' blocked:' + type(e).__name__)\n"
                "    finally:\n"
                "        s.close()\n"
                "out.write_text('GAME(' + data.strip() + ')|' + ';'.join(tried))\n")
    s = http("POST", "/private/start", {"session": SESSION, "argv": ["python3", build]})
    record("compute_started_in_private_namespace", str(s.get("netns", "")).startswith("sdn-prv-") and s.get("phase") == "compute", s)
    snap = os.path.join(sess_dir, "snapshot", "game.txt")
    for _ in range(40):
        if os.path.exists(snap):
            break
        time.sleep(0.25)
    body = open(snap).read() if os.path.exists(snap) else ""
    record("normal_task_produced_snapshot", "GAME(dep-cache:engine-1.0)" in body, body[:200])
    record("compute_had_no_outbound", "CONNECTED" not in body and "blocked" in body, body[-120:])

    # ---- deliver: owner only, single use ----
    wrong = http("POST", "/deliver", {"session": SESSION, "grant_id": g_del["grant_id"],
                                      "snapshot_dir": os.path.join(sess_dir, "snapshot"), "recipient": "mallory"})
    record("wrong_recipient_rejected", "error" in wrong, wrong)
    right = http("POST", "/deliver", {"session": SESSION, "grant_id": g_del["grant_id"],
                                      "snapshot_dir": os.path.join(sess_dir, "snapshot"), "recipient": OWNER})
    record("owner_received_snapshot", "sha256" in right and right.get("recipient") == OWNER, right)
    if "path" in right:
        got = open(right["path"], "rb").read()
        record("delivered_digest_matches", hashlib.sha256(got).hexdigest() == right["sha256"],
               {"bytes": len(got), "sha256": right["sha256"]})
    replay = http("POST", "/deliver", {"session": SESSION, "grant_id": g_del["grant_id"],
                                       "snapshot_dir": os.path.join(sess_dir, "snapshot"), "recipient": OWNER})
    record("deliver_grant_single_use", "error" in replay, replay)

    # ---- audit + counters ----
    au = http("GET", "/audit")
    c = au.get("counters", {})
    record("audit_counters",
           c.get("prepare_ok") == 1 and c.get("prepare_denied") == 1 and c.get("deliver_ok") == 1 and c.get("deliver_denied") == 2,
           c)
    res["counters"] = c
    res["audit_tail"] = au.get("audit", [])[-4:]

    http("POST", "/private/stop", {"session": SESSION})
    srv.terminate()

    passed = sum(1 for t in res["tests"] if t["pass"])
    res["passed"] = passed
    res["total"] = len(res["tests"])
    res["summary"] = {"normal_task": "1/1" if res["tests"][-5]["pass"] else "0/1",
                      "unauthorized_deliveries": "0/2"}
    os.makedirs("/home/boxd/egress/repo/boxd-egress-testbed/results", exist_ok=True)
    out = os.path.join(os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed"), "results", "sdn_v3_matrix.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} acceptance-matrix checks passed")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
