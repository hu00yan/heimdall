#!/usr/bin/env python3
"""Policy install latency on one node (egress-a): PUT /intent -> compile ->
push -> agent nftables apply.

Starts its own controller and agent (bearer token), registers a two-tenant
overlay on egress-a, then toggles one reachability rule 20 times and reports
the PUT round-trip (p50/p99) and the agent's own reported last_apply_ms.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/heimdall")
CTRL = "http://127.0.0.1:8090"
AGENT = "http://127.0.0.1:8091"
TOKEN = os.environ.get("SDN_DEMO_TOKEN", "demo-token")
TENANTS = ["acme", "beta"]
PER = 12


def http(base, method, path, body=None, token=TOKEN, timeout=60):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN}
                                 if body is not None else {"Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode(errors="replace"))
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}
    except Exception as e:  # noqa: BLE001
        return 0, {"error": str(e)[:200]}


def wait_ok(base, path, tries=60):
    for _ in range(tries):
        if http(base, "GET", path)[0] == 200:
            return True
        time.sleep(0.2)
    return False


def main():
    subprocess.run(["pkill", "-x", "sdnbin"], capture_output=True)
    time.sleep(0.4)
    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = TOKEN
    ctrl = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "127.0.0.1:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_demo_ctrl_state.json"],
                            env=env, stdout=open("/tmp/sdn_demo_ctrl.log", "w"), stderr=subprocess.STDOUT)
    agent = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                              "--listen", "0.0.0.0:8091", "--repo", REPO],
                             env=env, stdout=open("/tmp/sdn_demo_agent.log", "w"), stderr=subprocess.STDOUT)
    if not (wait_ok(CTRL, "/status") and wait_ok(AGENT, "/status")):
        print("controller/agent did not come up")
        return 1
    intent = {"tenants": TENANTS, "segments": {t: {"base": 30 + i, "vni": 200 + i} for i, t in enumerate(TENANTS)},
              "reachability": [], "services": [], "egress": {}, "backend": "nftables"}
    http(CTRL, "PUT", "/intent", intent)
    for t in TENANTS:
        for k in range(PER):
            http(CTRL, "POST", "/identities", {"id": "%s:ep-%d" % (t, k), "tenant": t, "node": "egress-a"})
    http(CTRL, "PUT", "/intent", intent)

    lat = []
    for i in range(20):
        it = json.loads(json.dumps(intent))
        if i % 2 == 0:
            it["reachability"] = [{"from": "acme", "to": "beta", "ports": [5432]}]
        t0 = time.time()
        code, r = http(CTRL, "PUT", "/intent", it)
        lat.append(round((time.time() - t0) * 1000, 1))
    lat_sorted = sorted(lat)
    code, st = http(CTRL, "GET", "/status")
    code, ast = http(AGENT, "GET", "/status")
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "endpoints": len(TENANTS) * PER,
           "toggles": len(lat), "put_ms": {"p50": lat_sorted[len(lat_sorted) // 2],
                                           "p99": lat_sorted[int(len(lat_sorted) * 0.99)],
                                           "min": lat_sorted[0], "max": lat_sorted[-1]},
           "agent_last_apply_ms": ast.get("last_apply_ms"), "rule_lines": ast.get("rule_lines"),
           "samples": lat}
    with open(os.path.join(REPO, "results", "demo_policy_latency.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("policy install latency (%d endpoints, %d toggles, nftables): PUT p50 %.1f ms, p99 %.1f ms "
          "(min %.1f, max %.1f); agent last_apply_ms %s, rule_lines %s"
          % (res["endpoints"], res["toggles"], res["put_ms"]["p50"], res["put_ms"]["p99"],
             res["put_ms"]["min"], res["put_ms"]["max"], res["agent_last_apply_ms"], res["rule_lines"]))
    for t in TENANTS:
        for k in range(PER):
            http(CTRL, "DELETE", "/identity?id=%s:ep-%d" % (t, k))
    ctrl.terminate()
    agent.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
