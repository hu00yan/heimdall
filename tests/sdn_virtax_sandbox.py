#!/usr/bin/env python3
"""Sandbox service end-to-end across two substrates (virtax machines and the
local netns dataplane): prepare -> compute -> deliver, then clone from a point.

The control layer is substrate-neutral: the same tenant intent is compiled by
each adapter -- virtax net-device egress rules, and an nftables output chain
inside a per-session network namespace -- and both must show the same outcome.

Every wait is on the workload's own completion marker, never on a sleep, so a
task that has not finished can never read as "denied".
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

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/heimdall")
CTRL = "http://127.0.0.1:8090"
SBX = "http://127.0.0.1:8095"
TENANT = "acme"
TOKEN = os.environ.get("SDN_SBX_TOKEN", "sbx-test-token")
OWNER = "alice"
ALLOWED = "10.46.203.232"


def http(base, method, path, body=None, timeout=120):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN} if body is not None
                                 else {"Authorization": "Bearer " + TOKEN})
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


def deliver(sbx, sid, path, tries=160, wait_for_bytes=True):
    """Deliver a file out of a sandbox, polling until it exists and is non-empty.

    Returns (ok, body, last_response). ok is False only when the file never
    appeared; an empty file is reported as empty rather than as a pass.
    """
    last = {}
    body = ""
    for _ in range(tries):
        code, d = http(sbx, "POST", f"/sandboxes/{sid}/deliver", {"path": path})
        last = d
        if d.get("path"):
            try:
                body = open(d["path"]).read()
            except OSError:
                body = ""
            if not wait_for_bytes or body:
                return True, body, d
        time.sleep(0.25)
    return False, body, last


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
    shutil.rmtree("/tmp/sdn_sbx_state", ignore_errors=True)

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
    env.update({"SDN_CTRL": CTRL, "SDN_SBX_STATE": "/tmp/sdn_sbx_state", "SDN_AUTH_TOKEN": TOKEN,
                "SDN_VX_BOOT_DISK": os.environ.get("VX_BOOT_DISK", "dsk_ec9283fc33833fcd11a2")})
    sbx = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                           env=env, stdout=open("/tmp/sdn_sbxd.log", "w"), stderr=subprocess.STDOUT)
    record("sandbox_service_up", True, wait_http(SBX, "/health"), wait_http(SBX, "/health"))

    prepared = "/tmp/sdn_sbx_prepared.txt"
    open(prepared, "w").write("prepared-input-v1\n")

    # ---------------- virtax substrate ----------------
    task = ("mkdir -p /out; "
            "wget -t 3 -T 8 -qO- http://%s:9000/ok.txt > /out/allowed.txt 2>/dev/null; echo rc=$? >> /out/allowed.txt; "
            "wget -t 1 -T 4 -qO- http://1.1.1.1/ > /out/denied.txt 2>&1; echo rc=$? >> /out/denied.txt; "
            "cp /input/sdn_sbx_prepared.txt /out/input.txt 2>/dev/null; "
            "echo done > /out/done; sleep 600" % ALLOWED)
    t0 = time.time()
    code, sb = http(SBX, "POST", "/sandboxes", {"tenant": TENANT, "owner": OWNER, "task": task, "input": prepared}, timeout=180)
    res["virtax_cold_ms"] = round((time.time() - t0) * 1000)
    record("sandbox_created", "running machine with compiled rules",
           {k: sb.get(k) for k in ("session", "substrate", "machine", "phase", "rule_count", "start_ms", "error")},
           code == 200 and sb.get("phase") == "running" and sb.get("machine") and sb.get("substrate") == "virtax", sb)
    sid = sb.get("session")
    rules = sb.get("rules") or []
    record("egress_compiled_from_tenant_policy", "deny tail last, allow for the local target",
           rules,
           bool(rules) and rules[-1].startswith("deny") and any(r.startswith("allow") and ALLOWED in r for r in rules))

    ok, done, d0 = deliver(SBX, sid, "/out/done")
    record("virtax_task_completed_marker", "the task reached its completion marker", done.strip(), ok and done.strip() == "done", d0)

    ok, body, d = deliver(SBX, sid, "/out/allowed.txt")
    record("allowed_destination_reachable", "deliver succeeds, rc=0 and the allowed body", body.strip().splitlines()[-2:],
           ok and "allowed-target" in body and "rc=0" in body, str(d.get("error", ""))[:200])
    record("deliver_returns_digest_and_inbox", "sha256 of the delivered bytes",
           {"bytes": d.get("bytes"), "sha256": d.get("sha256", "")[:16], "path": d.get("path")},
           ok and d.get("sha256") == hashlib.sha256(body.encode()).hexdigest()
           and d.get("path", "").startswith("/tmp/sdn_sbx_state/inbox"))

    ok, denied_body, d2 = deliver(SBX, sid, "/out/denied.txt")
    record("unlisted_destination_denied", "wget to 1.1.1.1 fails inside the sandbox (rc=4, not empty)",
           denied_body.strip().splitlines()[-1:],
           ok and denied_body.strip() != "" and "rc=0" not in denied_body, denied_body[:120])

    ok, in_body, d3 = deliver(SBX, sid, "/out/input.txt")
    record("prepared_input_inside_sandbox", "the prepared file was pushed in", in_body.strip(),
           ok and in_body.strip() == "prepared-input-v1", str(d3.get("error", ""))[:200])

    # race case: the task reads its input on its very first instruction
    quick = "mkdir -p /out; cat /input/sdn_sbx_prepared.txt > /out/imm.txt; echo done > /out/done; sleep 120"
    code, qb = http(SBX, "POST", "/sandboxes", {"tenant": TENANT, "owner": OWNER, "task": quick, "input": prepared}, timeout=180)
    qid = qb.get("session")
    ok, qdone, _ = deliver(SBX, qid, "/out/done")
    ok2, qbody, _ = deliver(SBX, qid, "/out/imm.txt")
    record("input_present_before_task_starts", "a task that reads /input immediately sees the prepared file",
           qbody.strip(), ok and ok2 and qbody.strip() == "prepared-input-v1", str(qb.get("error", ""))[:200])

    # point: capture the prepared sandbox, then clone it for the next task
    t0 = time.time()
    code, pt = http(SBX, "POST", f"/sandboxes/{sid}/point", {"name": "prepared"})
    res["point_capture_ms"] = round((time.time() - t0) * 1000)
    record("point_captured", "a point id", pt, bool(pt.get("point")), pt)

    t0 = time.time()
    code, sb2 = http(SBX, "POST", "/sandboxes", {"tenant": TENANT, "owner": OWNER, "point": pt.get("point")}, timeout=180)
    res["clone_ms"] = {"reported_start_ms": sb2.get("start_ms"), "wall_ms": round((time.time() - t0) * 1000)}
    record("clone_from_point_running", "running machine from the point",
           {k: sb2.get(k) for k in ("session", "substrate", "machine", "phase", "start_ms", "from_point", "error")},
           code == 200 and sb2.get("phase") == "running", sb2)
    ok, clone_body, d4 = deliver(SBX, sb2.get("session"), "/out/input.txt")
    record("clone_inherits_prepared_input", "the clone's /out/input.txt carries the prepared file",
           clone_body.strip().replace("\n", " | "), ok and "prepared-input-v1" in clone_body, clone_body[:120])

    # ---------------- second substrate: the repo's own netns dataplane ----------------
    code, subs = http(SBX, "GET", "/substrates")
    record("substrate_registry_lists_adapters", "virtax and netns, only virtax can capture",
           {s["name"]: s["point_capture"] for s in subs} if isinstance(subs, list) else subs,
           isinstance(subs, list) and {s["name"] for s in subs} == {"virtax", "netns"}
           and any(s["name"] == "virtax" and s["point_capture"] for s in subs)
           and any(s["name"] == "netns" and not s["point_capture"] for s in subs), subs)

    def netns_sandbox(tag):
        # the work dir is the substrate's; the task writes into it
        boot = ("d=$(pwd); mkdir -p $d/out; "
                "wget -t 3 -T 8 -qO- http://%s:9000/ok.txt > $d/out/allowed.txt 2>/dev/null; echo rc=$? >> $d/out/allowed.txt; "
                "wget -t 1 -T 4 -qO- http://1.1.1.1/ > $d/out/denied.txt 2>&1; echo rc=$? >> $d/out/denied.txt; "
                "cat $SDN_INPUT > $d/out/input.txt 2>/dev/null; echo done > $d/out/done; sleep 120" % ALLOWED)
        t0 = time.time()
        code, nb = http(SBX, "POST", "/sandboxes",
                        {"tenant": TENANT, "owner": OWNER, "substrate": "netns", "task": boot, "input": prepared}, timeout=180)
        nb["_wall_ms"] = round((time.time() - t0) * 1000)
        nb["_tag"] = tag
        return code, nb

    t0 = time.time()
    code1, n1 = netns_sandbox("a")
    res["netns_start_ms"] = round((time.time() - t0) * 1000)
    record("netns_sandbox_created", "a namespace under the same compiled policy",
           {k: n1.get(k) for k in ("session", "substrate", "machine", "phase", "start_ms", "error")},
           code1 == 200 and n1.get("phase") == "running" and n1.get("substrate") == "netns", n1)
    nrules = n1.get("rules") or []
    record("netns_egress_compiled_from_tenant_policy", "same rule list as the virtax arm, deny tail last",
           nrules, bool(nrules) and nrules[-1].startswith("deny") and any(r.startswith("allow") and ALLOWED in r for r in nrules)
           and len(nrules) == len(rules))

    # a second namespace at the same time: per-session names, no shared table
    code2, n2 = netns_sandbox("b")
    record("netns_second_sandbox_coexists", "a second namespace with its own NAT table and veth",
           {k: n2.get(k) for k in ("session", "machine", "phase", "start_ms", "error")},
           code2 == 200 and n2.get("phase") == "running" and n2.get("session") != n1.get("session")
           and (n2.get("placement") or {}).get("extra", {}).get("nat")
           != (n1.get("placement") or {}).get("extra", {}).get("nat"), n2)

    both_ok = []
    for nb in (n1, n2):
        nid = nb.get("session")
        work = ((nb.get("placement") or {}).get("extra") or {}).get("work", "")
        ok, ndone, _ = deliver(SBX, nid, work + "/out/done")
        ok1, nbody, _ = deliver(SBX, nid, work + "/out/allowed.txt")
        ok2, ndbody, _ = deliver(SBX, nid, work + "/out/denied.txt")
        ok3, nin, _ = deliver(SBX, nid, work + "/out/input.txt")
        both_ok.append({"session": nid, "subnet": ((nb.get("placement") or {}).get("extra") or {}).get("subnet"),
                        "done": ok and ndone.strip() == "done",
                        "allowed": ok1 and "allowed-target" in nbody and "rc=0" in nbody,
                        "denied": ok2 and ndbody.strip() != "" and "rc=0" not in ndbody,
                        "input": ok3 and nin.strip() == "prepared-input-v1"})
    record("netns_both_sandboxes_hold_the_boundary", "both namespaces: allowed up, unlisted down, input in",
           both_ok, all(x["done"] and x["allowed"] and x["denied"] and x["input"] for x in both_ok), both_ok)

    code, ob = http(SBX, "GET", f"/sandboxes/{n1.get('session')}/observe")
    record("netns_observe_reads_live_nft_rules", "the applied chain is readable back from the substrate",
           str(ob.get("nft", ""))[:120], "policy drop" in str(ob.get("nft", "")) and ALLOWED in str(ob.get("nft", "")), str(ob.get("error", ""))[:200])

    # stopping one namespace must not disturb the other
    http(SBX, "POST", f"/sandboxes/{n1.get('session')}/stop", {})
    n2id = n2.get("session")
    w2 = ((n2.get("placement") or {}).get("extra") or {}).get("work", "")
    code, ob2 = http(SBX, "GET", f"/sandboxes/{n2id}/observe")
    ok, again, _ = deliver(SBX, n2id, w2 + "/out/allowed.txt")
    record("netns_stop_one_leaves_the_other", "after stopping one namespace the other still runs and holds its rules",
           {"observe_ok": "policy drop" in str(ob2.get("nft", "")), "alive": ob2.get("task_alive"), "redeliver_ok": ok},
           "policy drop" in str(ob2.get("nft", "")) and ob2.get("task_alive") is True and ok, str(ob2.get("error", ""))[:200])

    code, npt = http(SBX, "POST", f"/sandboxes/{n2id}/point", {})
    record("netns_point_capture_refused", "a substrate without snapshots says so instead of faking one",
           str(npt.get("error", ""))[:100], "cannot capture points" in str(npt.get("error", "")), str(npt)[:200])
    http(SBX, "POST", f"/sandboxes/{n2id}/stop", {})

    for s in (sid, sb2.get("session"), qid):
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
