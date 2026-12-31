#!/usr/bin/env python3
"""Sandbox service end-to-end across two substrates (virtax machines and the
local netns dataplane): prepare -> compute -> deliver, then clone from a point.

The control layer is substrate-neutral: the same tenant intent is compiled by
each adapter -- virtax net-device egress rules, and an nftables output chain
inside a per-session network namespace -- and both must show the same outcome.

Runs on egress-a (the virtax guest is at ssh port 2222). Starts the SDN controller
with a tenant intent, the sandbox service (`sdnbin --mode sandboxd`), and a local
HTTP target that the tenant policy allows. Then:

  1. POST /sandboxes {tenant, owner, task, input}  -> a machine on its own network with
     the adapter-compiled egress; the input file is pushed into it (prepare)
  2. the task runs inside the machine (compute): the allowed destination answers, the
     others are denied
  3. POST /sandboxes/<id>/deliver                -> result copied out, sha256, inbox (deliver)
  4. POST /sandboxes/<id>/point                  -> capture a point of the prepared sandbox
  5. POST /sandboxes {point, task}               -> sandbox cloned from the point, timed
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
CTRL = "http://127.0.0.1:8090"
SBX = "http://127.0.0.1:8095"
STATE = "/var/lib/sdn"
TENANT = "acme"
OWNER = "alice"
ALLOWED = "10.46.203.232"


def http(base, method, path, body=None, timeout=120):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode(errors="replace"))
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:300]}
    except Exception as e:  # noqa: BLE001
        return 0, {"error": str(e)[:200]}


def wait_http(base, path="/status", tries=60):
    for _ in range(tries):
        try:
            with urllib.request.urlopen(base + path, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.2)
    return False


def vx(cmd, timeout=180):
    pre = ("export PATH=$HOME/.local/bin:$PATH VIRTAX_API=10.0.2.15 "
           "VIRTAX_API_KEY=$(cat ~/virtax-one/.virtax-state/api-key); ")
    return subprocess.run(["ssh", "-o", "StrictHostKeyChecking=no", "-p", "2222", "boxd@127.0.0.1", pre + cmd],
                          capture_output=True, text=True, timeout=timeout)


def clean_vm(rounds=4):
    for _ in range(rounds):
        ids = [l.split()[0] for l in vx("vx machine list 2>/dev/null").stdout.splitlines()[1:]
               if l.startswith("mch_")]
        if not ids:
            return True
        vx("; ".join(f"vx machine stop {m} >/dev/null 2>&1" for m in ids))
        time.sleep(6)
        vx("; ".join(f"vx machine remove {m} >/dev/null 2>&1" for m in ids))
        time.sleep(3)
    return not [l for l in vx("vx machine list 2>/dev/null").stdout.splitlines() if l.startswith("mch_")]


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(name, expected, observed, passed, evidence=""):
        res["cases"].append({"name": name, "expected": expected, "observed": observed, "pass": bool(passed),
                             "evidence": str(evidence)[:400]})
        print(f"{'ok  ' if passed else 'FAIL'} {name}: {observed}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    time.sleep(0.4)
    clean_vm()

    # the allowed destination for the tenant policy
    up = "/tmp/sdn_sbx_up"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "ok.txt"), "w").write("allowed-target")
    subprocess.run(["pkill", "-f", "http.server 9000"], capture_output=True)
    time.sleep(0.3)
    web = subprocess.Popen([sys.executable, "-m", "http.server", "9000", "--bind", "0.0.0.0", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)

    ctrl = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_sbx_ctrl_state.json"],
                            stdout=open("/tmp/sdn_sbx_ctrl.log", "w"), stderr=subprocess.STDOUT)
    wait_http(CTRL, "/status")
    intent = {"tenants": [TENANT], "segments": {TENANT: {"base": 30, "vni": 200}}, "reachability": [], "services": [],
              "egress": {TENANT: [{"host": ALLOWED, "ports": [9000]}]}, "backend": "nftables"}
    http(CTRL, "PUT", "/intent", intent)

    env = os.environ.copy()
    env.update({"SDN_CTRL": CTRL, "SDN_SBX_STATE": "/tmp/sdn_sbx_state", "SDN_VX_BOOT_DISK": os.environ.get("VX_BOOT_DISK", "dsk_ec9283fc33833fcd11a2")})
    sbx = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                           env=env, stdout=open("/tmp/sdn_sbxd.log", "w"), stderr=subprocess.STDOUT)
    record("sandbox_service_up", True, wait_http(SBX, "/health"), wait_http(SBX, "/health"))

    # a prepared manifest item on the host side (what prepare writes into a session)
    nwork = "/tmp/sdn_sbx_netns_work"
    shutil.rmtree(nwork, ignore_errors=True)
    os.makedirs(nwork, exist_ok=True)
    prepared = "/tmp/sdn_sbx_prepared.txt"
    open(prepared, "w").write("prepared-input-v1\n")

    task = ("mkdir -p /out; "
            "wget -T 8 -qO- http://%s:9000/ok.txt > /out/allowed.txt 2>/dev/null; echo rc=$? >> /out/allowed.txt; "
            "wget -T 4 -qO- http://1.1.1.1/ > /out/denied.txt 2>&1; echo rc=$? >> /out/denied.txt; "
            "cp /input/sdn_sbx_prepared.txt /out/input.txt 2>/dev/null; "
            "sleep 600" % ALLOWED)
    t0 = time.time()
    code, sb = http(SBX, "POST", "/sandboxes", {"tenant": TENANT, "owner": OWNER, "task": task, "input": prepared}, timeout=180)
    record("sandbox_created", "running machine with compiled rules",
           {k: sb.get(k) for k in ("session", "substrate", "machine", "phase", "rule_count", "start_ms", "error")},
           code == 200 and sb.get("phase") == "running" and sb.get("machine") and sb.get("substrate") == "virtax", sb)
    sid = sb.get("session")
    rules = sb.get("rules") or []
    record("egress_compiled_from_tenant_policy", "deny tail last, allow for the local target",
           rules,
           bool(rules) and rules[-1].startswith("deny") and any(r.startswith("allow") and ALLOWED in r for r in rules))

    time.sleep(2)
    code, d = http(SBX, "POST", f"/sandboxes/{sid}/deliver", {"path": "/out/allowed.txt"})
    body = ""
    if d.get("path"):
        body = open(d["path"]).read()
    record("allowed_destination_reachable", "rc=0 and the allowed body", body.strip().splitlines()[-2:],
           "allowed-target" in body and "rc=0" in body, body[:200] + str(d.get("error", ""))[:200])
    record("deliver_returns_digest_and_inbox", "sha256 of the delivered bytes",
           {"bytes": d.get("bytes"), "sha256": d.get("sha256", "")[:16], "path": d.get("path")},
           d.get("sha256") == hashlib.sha256(body.encode()).hexdigest() and d.get("path", "").startswith("/tmp/sdn_sbx_state/inbox"))

    code, d2 = http(SBX, "POST", f"/sandboxes/{sid}/deliver", {"path": "/out/denied.txt"})
    denied_body = open(d2["path"]).read() if d2.get("path") else ""
    record("unlisted_destination_denied", "wget to 1.1.1.1 fails inside the sandbox", denied_body.strip().splitlines()[-1:],
           "rc=0" not in denied_body, denied_body[:120])
    code, d3 = http(SBX, "POST", f"/sandboxes/{sid}/deliver", {"path": "/out/input.txt"})
    in_body = open(d3["path"]).read() if d3.get("path") else ""
    record("prepared_input_inside_sandbox", "the prepared file was pushed in", in_body.strip(), in_body.strip() == "prepared-input-v1", str(d3.get("error", ""))[:200])

    # point: capture the prepared sandbox, then clone it for the next task
    code, pt = http(SBX, "POST", f"/sandboxes/{sid}/point", {})
    record("point_captured", "a point id", pt, bool(pt.get("point")), pt)

    t0 = time.time()
    code, sb2 = http(SBX, "POST", "/sandboxes",
                     {"tenant": TENANT, "owner": OWNER, "point": pt.get("point")}, timeout=180)
    clone_wall_ms = round((time.time() - t0) * 1000)
    record("clone_from_point_running", "running machine from the point", {k: sb2.get(k) for k in ("session", "machine", "phase", "start_ms", "from_point", "error")},
           code == 200 and sb2.get("phase") == "running", sb2)
    res["clone_ms"] = {"reported_start_ms": sb2.get("start_ms"), "wall_ms": clone_wall_ms}
    time.sleep(3)
    code, d4 = http(SBX, "POST", f"/sandboxes/{sb2.get('session')}/deliver", {"path": "/out/input.txt"})
    clone_body = open(d4["path"]).read() if d4.get("path") else ""
    record("clone_inherits_prepared_input", "the clone's /out/input.txt carries the prepared file",
           clone_body.strip().replace("\n", " | "), "prepared-input-v1" in clone_body, clone_body[:120])


    # ---- second substrate: the repo's own netns dataplane, same policy ----
    code, subs = http(SBX, "GET", "/substrates")
    record("substrate_registry_lists_adapters", "virtax and netns, only virtax can capture",
           {s["name"]: s["point_capture"] for s in subs} if isinstance(subs, list) else subs,
           isinstance(subs, list) and {s["name"] for s in subs} == {"virtax", "netns"}
           and any(s["name"] == "virtax" and s["point_capture"] for s in subs)
           and any(s["name"] == "netns" and not s["point_capture"] for s in subs), subs)

    ntask = ("mkdir -p %s/out; "
             "wget -T 8 -qO- http://%s:9000/ok.txt > %s/out/allowed.txt 2>/dev/null; echo rc=$? >> %s/out/allowed.txt; "
             "wget -T 4 -qO- http://1.1.1.1/ > %s/out/denied.txt 2>&1; echo rc=$? >> %s/out/denied.txt; "
             "sleep 120" % (nwork, ALLOWED, nwork, nwork, nwork, nwork))
    t0 = time.time()
    code, nb = http(SBX, "POST", "/sandboxes", {"tenant": TENANT, "owner": OWNER, "substrate": "netns", "task": ntask}, timeout=180)
    record("netns_sandbox_created", "a namespace under the same compiled policy",
           {k: nb.get(k) for k in ("session", "substrate", "machine", "phase", "start_ms", "error")},
           code == 200 and nb.get("phase") == "running" and nb.get("substrate") == "netns", nb)
    nrules = nb.get("rules") or []
    record("netns_egress_compiled_from_tenant_policy", "same rule list as the virtax arm, deny tail last",
           nrules, bool(nrules) and nrules[-1].startswith("deny") and any(r.startswith("allow") and ALLOWED in r for r in nrules)
           and len(nrules) == len(rules))
    nid = nb.get("session")
    time.sleep(2)
    code, nd = http(SBX, "POST", f"/sandboxes/{nid}/deliver", {"path": f"{nwork}/out/allowed.txt"})
    nbody = open(nd["path"]).read() if nd.get("path") else ""
    record("netns_allowed_destination_reachable", "rc=0 and the allowed body",
           nbody.strip().splitlines()[-2:], "allowed-target" in nbody and "rc=0" in nbody, str(nd.get("error", ""))[:200])
    code, nd2 = http(SBX, "POST", f"/sandboxes/{nid}/deliver", {"path": f"{nwork}/out/denied.txt"})
    ndbody = open(nd2["path"]).read() if nd2.get("path") else ""
    record("netns_unlisted_destination_denied", "wget to 1.1.1.1 fails in the namespace",
           ndbody.strip().splitlines()[-1:], "rc=0" not in ndbody, ndbody[:120])
    code, ob = http(SBX, "GET", f"/sandboxes/{nid}/observe")
    record("netns_observe_reads_live_nft_rules", "the applied chain is readable back from the substrate",
           str(ob.get("nft", ""))[:120], "policy drop" in str(ob.get("nft", "")) and ALLOWED in str(ob.get("nft", "")), str(ob.get("error", ""))[:200])
    code, npt = http(SBX, "POST", f"/sandboxes/{nid}/point", {})
    record("netns_point_capture_refused", "a substrate without snapshots says so instead of faking one",
           str(npt.get("error", ""))[:100], "cannot capture points" in str(npt.get("error", "")), str(npt)[:200])
    http(SBX, "POST", f"/sandboxes/{nid}/stop", {})

    for s in (sid, sb2.get("session")):
        if s:
            http(SBX, "POST", f"/sandboxes/{s}/stop", {})
    sbx.terminate()
    ctrl.terminate()
    web.terminate()

    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"] = passed
    res["total"] = len(res["cases"])
    with open(os.path.join(REPO, "results", "sdn_virtax_sandbox.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} sandbox-service cases matched expectation")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
