#!/usr/bin/env python3
"""Multi-node Kubernetes egress test: run on the k3s server node (as root).

Deploys k8s/apps.yaml, configures per-pod egress policy from pod labels, then
execs probes from curl pods on both nodes: pod->service (CoreDNS), cross-node
pod->pod, allowed external HTTPS (DNS+SNI binding), and blocked bypasses.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
NODES = os.environ.get("EGRESS_NODES", "127.0.0.1:8080,10.35.55.243:8080").split(",")
RESULTS = f"{ROOT}/results/k8s_egress.json"


def sh(*cmd, timeout=60):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def kube_json(*args):
    rc, out, err = sh("kubectl", *args, "-o", "json")
    if rc != 0:
        raise RuntimeError(err[:300])
    return json.loads(out)


def wait_pods(ns="egress", want=4, timeout=180):
    t0 = time.time()
    while time.time() - t0 < timeout:
        d = kube_json("get", "pods", "-n", ns)
        pods = d["items"]
        ready = [p for p in pods if all(c.get("ready") for c in (p.get("status", {}).get("containerStatuses") or []))]
        if len(ready) >= want and all(p["status"].get("podIP") for p in ready):
            return ready
        time.sleep(2)
    raise RuntimeError(f"pods not ready: {[(p['metadata']['name'], p['status'].get('phase')) for p in d['items']]}")


def post_policy(addr, policy):
    req = urllib.request.Request(f"http://{addr}/policy", method="POST",
                                 data=json.dumps(policy).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status


def exec_curl(pod, url, extra=None, timeout=30):
    cmd = ["kubectl", "exec", "-n", "egress", pod, "--", "curl", "-s", "-m", "10", "-o", "/dev/null",
           "-w", "%{http_code}", url]
    if extra:
        cmd = cmd[:len(cmd) - 1] + extra + [cmd[-1]]
    rc, out, err = sh(*cmd, timeout=timeout)
    return {"rc": rc, "http_code": out.strip(), "err": err.strip()[:160]}


def main():
    rc, out, err = sh("kubectl", "apply", "-f", f"{ROOT}/k8s/apps.yaml")
    if rc != 0:
        print("apply failed", out, err)
        sys.exit(1)
    pods = wait_pods()
    web = [p for p in pods if p["metadata"]["labels"].get("app") == "web"]
    curlp = [p for p in pods if p["metadata"]["labels"].get("app") == "curl-internet"]
    svc = kube_json("get", "svc", "web", "-n", "egress")

    policy = {"default": [], "sandboxes": {}}
    for p in curlp:
        if p["metadata"]["labels"].get("egress-profile") == "internet-example":
            policy["sandboxes"][p["status"]["podIP"]] = [{"host": "example.com", "ports": [443]}]
    for addr in NODES:
        # retry: peer API may take a moment if the daemon just started
        for i in range(10):
            try:
                post_policy(addr, policy)
                break
            except Exception as e:
                time.sleep(0.5)
        else:
            print("failed to push policy to", addr)

    results = []
    for cp in curlp:
        cpod = cp["metadata"]["name"]
        cnode = cp["spec"]["nodeName"]
        other = [w for w in web if w["spec"]["nodeName"] != cnode]
        same = [w for w in web if w["spec"]["nodeName"] == cnode]
        tests = [
            ("pod_to_service_dns", "http://web.egress.svc.cluster.local/", True),
            ("pod_to_service_clusterip", f"http://{svc['spec']['clusterIP']}/", True),
            ("pod_to_pod_same_node", f"http://{same[0]['status']['podIP']}/", True),
            ("pod_to_pod_cross_node", f"http://{other[0]['status']['podIP']}/", True),
            ("egress_allowed_example_https", "https://example.com/", True),
            ("egress_denied_unlisted_neverssl", "https://neverssl.com/", False),
            ("egress_denied_ip_no_sni", "https://1.1.1.1/", False),
            ("egress_denied_http_port80", "http://example.com/", False),
        ]
        for name, url, expect_ok in tests:
            r = exec_curl(cpod, url)
            ok = (r["http_code"] == "200") if expect_ok else (r["http_code"] != "200" or r["rc"] != 0)
            results.append({"pod": cpod, "node": cnode, "pod_ip": cp["status"]["podIP"],
                            "test": name, "url": url, "expect_ok": expect_ok,
                            "http_code": r["http_code"], "rc": r["rc"], "pass": ok,
                            "err": r["err"]})

    egress_decs = {}
    for addr in NODES:
        try:
            with urllib.request.urlopen(f"http://{addr}/decisions", timeout=5) as r:
                egress_decs[addr] = json.loads(r.read())
        except Exception as e:
            egress_decs[addr] = [{"error": str(e)}]

    passed = sum(1 for r in results if r["pass"])
    summary = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cluster_nodes": [x["metadata"]["name"] for x in kube_json("get", "nodes")["items"]],
        "pods": [{"name": p["metadata"]["name"], "node": p["spec"]["nodeName"],
                  "ip": p["status"]["podIP"], "labels": p["metadata"]["labels"]} for p in pods],
        "policy": policy,
        "results": results,
        "passed": passed,
        "total": len(results),
    }
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w") as f:
        json.dump(summary, f, indent=2)
    for r in results:
        print(f"{r['node']:9s} {r['test']:32s} pass={r['pass']!s:5s} http={r['http_code']}")
    print(f"\n{passed}/{len(results)} kubernetes egress cases passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
