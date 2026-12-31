#!/usr/bin/env python3
"""Scale + isolation sweep for the SDN control plane.

Registers N tenants x M endpoints spread over both nodes, applies tenant isolation
intent, and measures:
  - bulk endpoint provisioning time (deferred registrations then one push),
  - per-node endpoint count / nft rule-line count after install,
  - policy-change install latency while the fabric holds hundreds of endpoints,
  - isolation sampling: same-tenant cross-node pings must pass, cross-tenant must fail.

Writes results/sdn_scale.json.
"""
import json
import os
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
CTRL = os.environ.get("SDN_CTRL", "http://127.0.0.1:8090")
RESULTS = f"{REPO}/results/sdn_scale.json"
NODES = ["egress-a", "egress-b"]
TENANTS = int(os.environ.get("SCALE_TENANTS", "4"))
PER_TENANT = int(os.environ.get("SCALE_ENDPOINTS", "60"))
SAMPLES = int(os.environ.get("SCALE_SAMPLES", "20"))


def http(method, path, body=None, timeout=120):
    req = urllib.request.Request(CTRL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:200]}


NODE_ADDR = {"egress-a": "10.46.203.232", "egress-b": "10.35.55.243"}


def nsrun(node, netns, argv):
    req = urllib.request.Request(f"http://{NODE_ADDR[node]}:8091/nsrun",
                                 data=json.dumps({"netns": netns, "argv": argv}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def ping_ok(node, netns, ip):
    # the endpoint lives in a netns on its own node, so probe through that node's agent;
    # the first packet can also wait on the neighbour entry (bridge + wireguard path)
    for _ in range(3):
        r = nsrun(node, netns, ["ping", "-c", "1", "-W", "1", ip])
        if "1 received" in r.get("out", ""):
            return True
    return False


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "tenants": TENANTS, "endpoints_per_tenant": PER_TENANT}
    tenants = [f"t{i}" for i in range(TENANTS)]
    segments = {t: {"base": 30 + i, "vni": 200 + i} for i, t in enumerate(tenants)}
    intent = {"tenants": tenants, "segments": segments, "reachability": [], "services": [],
              "egress": {t: [] for t in tenants}, "backend": os.environ.get("SDN_BACKEND", "nftables")}
    r = http("PUT", "/intent", intent)
    res["intent_apply_ms"] = r.get("install_ms")

    # register all endpoints with deferred pushes, then one install
    t0 = time.time()
    ips = {}
    node_of = {}
    for ti, t in enumerate(tenants):
        for k in range(PER_TENANT):
            idn = f"{t}:ep-{k}"
            node = NODES[(ti + k) % 2]
            r = http("POST", "/identities", {"id": idn, "tenant": t, "node": node, "defer": True}, timeout=30)
            ips[idn] = r["identity"]["ip"]
            node_of[idn] = node
    reg_ms = (time.time() - t0) * 1000
    t0 = time.time()
    push = http("PUT", "/intent", intent, timeout=300)
    install_ms = (time.time() - t0) * 1000
    res["register_all_ms"] = round(reg_ms, 1)
    res["push_all_install_ms"] = round(install_ms, 1)
    res["push_all_reported_ms"] = push.get("install_ms")
    res["endpoints_total"] = len(ips)

    st = http("GET", "/status")
    res["nodes"] = {n: {"endpoints": s.get("endpoints"), "rule_lines": s.get("rule_lines"),
                        "last_apply_ms": s.get("last_apply_ms")} for n, s in st.get("nodes", {}).items()}

    # isolation sampling
    random.seed(7)
    same_ok = same_total = cross_denied = cross_total = 0
    same_fail = []
    for _ in range(SAMPLES):
        t = random.choice(tenants)
        src = f"{t}:ep-{random.randrange(PER_TENANT)}"
        dst_same = f"{t}:ep-{random.randrange(PER_TENANT)}"
        while dst_same == src:
            dst_same = f"{t}:ep-{random.randrange(PER_TENANT)}"
        other = random.choice([x for x in tenants if x != t])
        dst_other = f"{other}:ep-{random.randrange(PER_TENANT)}"
        same_total += 1
        if ping_ok(node_of[src], "sdn-" + src.replace(":", "-"), ips[dst_same]):
            same_ok += 1
        else:
            same_fail.append({"src": src, "src_node": node_of[src], "dst": dst_same, "dst_node": node_of[dst_same], "ip": ips[dst_same]})
        cross_total += 1
        cross_denied += not ping_ok(node_of[src], "sdn-" + src.replace(":", "-"), ips[dst_other])
    res["same_tenant_ping_ok"] = f"{same_ok}/{same_total}"
    res["same_tenant_failures"] = same_fail[:10]
    res["cross_tenant_blocked"] = f"{cross_denied}/{cross_total}"

    # policy-change install latency at scale: toggle one reachability rule 20x
    lat = []
    for i in range(20):
        it = json.loads(json.dumps(intent))
        if i % 2 == 0:
            it["reachability"] = [{"from": "t0", "to": "t1", "ports": [5432]}]
        t0 = time.time()
        rr = http("PUT", "/intent", it, timeout=120)
        lat.append((time.time() - t0) * 1000)
        if "error" in rr:
            res["policy_change_error"] = rr
            break
    lat.sort()
    res["policy_change_ms"] = {"p50": round(lat[len(lat) // 2], 1), "p99": round(lat[int(len(lat) * 0.99)], 1),
                               "min": round(lat[0], 1), "max": round(lat[-1], 1), "samples": len(lat)}
    res["policy_change_latency_ms"] = [round(x, 1) for x in lat]

    st = http("GET", "/status")
    res["nodes_after"] = {n: {"endpoints": s.get("endpoints"), "rule_lines": s.get("rule_lines"),
                              "last_apply_ms": s.get("last_apply_ms")} for n, s in st.get("nodes", {}).items()}

    cs = http("GET", "/status")
    res["ctrl_after"] = {"last_install_ms": cs.get("last_install_ms"), "last_compile_ms": cs.get("last_compile_ms"),
                         "last_payload_bytes": cs.get("last_payload_bytes")}

    # eBPF backend telemetry: map entry counts and memlock per node
    stats = {}
    for name, url in (("egress-a", "http://127.0.0.1:8091/stats"), ("egress-b", "http://10.35.55.243:8091/stats")):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                stats[name] = json.loads(r.read())
        except Exception as e:  # noqa: BLE001
            stats[name] = {"error": str(e)}
    res["agent_stats"] = stats

    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
