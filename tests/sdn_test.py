#!/usr/bin/env python3
"""SDN control-plane + virtual-network functional and dynamic-behaviour suite.

Run as root on egress-a with the SDN controller (port 8090) and agents on both nodes
(port 8091) already started, the lab `inet` namespace (fabric.sh up) and the WireGuard
overlay (wg0) up. Exercises:
  identity -> location directory, intent compilation, east-west segmentation,
  tenant service VIP, egress via the existing egressd proxy, policy-change install
  latency, endpoint relocation across nodes, controller restart / stale-state repair.
"""
import json
import os
import random
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
CTRL = os.environ.get("SDN_CTRL", "http://127.0.0.1:8090")
PROBE = f"{REPO}/tests/probe.py"
CA = f"{REPO}/certs/ca.pem"
RESULTS = f"{REPO}/results/sdn_suite.json"
STATE = "/var/lib/sdn/state.json"
NODES_SPEC = "egress-a=10.46.203.232=10.210,egress-b=10.35.55.243=10.211"


def http(method, path, body=None, timeout=30):
    req = urllib.request.Request(CTRL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:200]}


def sh(argv, timeout=20):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return p


def in_ns(netns, argv, timeout=20):
    return sh(["ip", "netns", "exec", netns] + argv, timeout=timeout)


def probe_ns(netns, *args, timeout=25):
    p = in_ns(netns, ["python3", PROBE] + [str(a) for a in args], timeout=timeout)
    lines = p.stdout.strip().splitlines()
    return json.loads(lines[-1]) if lines else {"error": p.stderr[-200:]}


def ping_ok(src_ns, ip, timeout=3):
    p = in_ns(src_ns, ["ping", "-c", "1", "-W", "2", ip], timeout=timeout)
    return p.returncode == 0


def tcp_class(src_ns, ip, port, timeout=1.0):
    """returns 'refused' (packet reached dest), 'timeout' (dropped), or 'open'"""
    src = f"import socket\ntry:\n s=socket.create_connection(({ip!r},{port}),timeout={timeout}); print('open'); s.close()\nexcept ConnectionRefusedError: print('refused')\nexcept Exception as e: print('timeout')"
    p = in_ns(src_ns, ["python3", "-c", src], timeout=8)
    return p.stdout.strip() or ("STDERR:" + p.stderr.strip()[-120:]) or p.stderr[-100:]


def tcp_read(src_ns, ip, port, timeout=3):
    src = f"import socket\ntry:\n s=socket.create_connection(({ip!r},{port}),timeout={timeout}); print(s.recv(32).decode())\nexcept Exception as e: print('ERR:'+type(e).__name__)"
    p = in_ns(src_ns, ["python3", "-c", src], timeout=8)
    return p.stdout.strip() or ("STDERR:" + p.stderr.strip()[-120:])


NODE_ADDR = {"egress-a": "10.46.203.232", "egress-b": "10.35.55.243"}


def nsrun(node, netns, argv, detach=False):
    req = urllib.request.Request(f"http://{NODE_ADDR[node]}:8091/nsrun",
                                 data=json.dumps({"netns": netns, "argv": argv, "detach": detach}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def wait_ctrl(timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = http("GET", "/status", timeout=2)
            if "version" in s:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}

    def record(name, ok, detail=None):
        res["tests"].append({"name": name, "pass": bool(ok), "detail": detail})
        print(f"{'ok  ' if ok else 'FAIL'} {name} {'' if ok else detail}", flush=True)

    # ---------- intent + identities ----------
    intent = {
        "backend": os.environ.get("SDN_BACKEND", "nftables"),
        "tenants": ["acme", "beta", "shared"],
        "segments": {"acme": {"base": 10, "vni": 101}, "beta": {"base": 11, "vni": 102}, "shared": {"base": 12, "vni": 103}},
        "reachability": [{"from": "acme", "to": "shared", "ports": [5432]}],
        "services": [{"name": "db", "tenant": "shared", "vip": "10.210.99.10", "port": 5432, "backends": ["shared:db-1"], "target_port": 5432}],
        "egress": {"acme": [{"host": "allowed.lab.test", "ports": [443]}], "beta": [], "shared": []},
    }
    r = http("PUT", "/intent", intent)
    record("intent_apply", "version" in r, r)

    ids = [
        ("acme:web-1", "acme", "egress-a"),
        ("acme:web-2", "acme", "egress-b"),
        ("acme:web-3", "acme", "egress-a"),
        ("beta:app-1", "beta", "egress-a"),
        ("beta:app-2", "beta", "egress-b"),
        ("shared:db-1", "shared", "egress-b"),
    ]
    ips = {}
    for idn, tenant, node in ids:
        r = http("POST", "/identities", {"id": idn, "tenant": tenant, "node": node})
        ips[idn] = r.get("identity", {}).get("ip")
    record("identities_registered", all(ips.values()), ips)

    # directory lookups
    loc = http("GET", "/identity?id=acme:web-2")
    record("directory_lookup", loc.get("node") == "egress-b" and loc.get("ip") == ips["acme:web-2"], loc)

    # start a TCP server in the DB backend netns
    dbns = loc_db = http("GET", "/identity?id=shared:db-1")["netns"]
    dbloc = http("GET", "/identity?id=shared:db-1")
    srvc = ("import socket\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "s.bind(('0.0.0.0',5432));s.listen(32)\nwhile True:\n c,a=s.accept();c.sendall(b'DBOK');c.close()")
    started = nsrun(dbloc["node"], dbns, ["python3", "-c", srvc], detach=True)
    time.sleep(0.5)
    print("db backend started on", dbloc["node"], started, flush=True)

    # ---------- east-west segmentation ----------
    record("same_tenant_cross_node_allow", ping_ok("sdn-acme-web-1", ips["acme:web-2"]), ips["acme:web-2"])
    record("same_tenant_same_node_allow", ping_ok("sdn-acme-web-1", ips["acme:web-3"]), ips["acme:web-3"])
    record("cross_tenant_deny_acme_to_beta", not ping_ok("sdn-acme-web-1", ips["beta:app-2"]), {"dst": ips["beta:app-2"]})
    record("cross_tenant_deny_beta_to_acme", not ping_ok("sdn-beta-app-1", ips["acme:web-2"]), {"dst": ips["acme:web-2"]})
    record("cross_tenant_deny_beta_to_shared", tcp_class("sdn-beta-app-1", ips["shared:db-1"], 5432) == "timeout",
           tcp_class("sdn-beta-app-1", ips["shared:db-1"], 5432))

    # ---------- per-link partition: drop the WireGuard transport, overlay splits ----------
    sh(["iptables", "-I", "OUTPUT", "-p", "udp", "--dport", "51820", "-j", "DROP"])
    sh(["iptables", "-I", "INPUT", "-p", "udp", "--sport", "51820", "-j", "DROP"])
    time.sleep(0.3)
    cross_part = ping_ok("sdn-acme-web-1", ips["acme:web-2"])
    local_part = ping_ok("sdn-acme-web-1", ips["acme:web-3"])
    iso_part = not ping_ok("sdn-acme-web-1", ips["beta:app-1"])
    sh(["iptables", "-D", "OUTPUT", "-p", "udp", "--dport", "51820", "-j", "DROP"])
    sh(["iptables", "-D", "INPUT", "-p", "udp", "--sport", "51820", "-j", "DROP"])
    time.sleep(0.5)
    cross_back = ping_ok("sdn-acme-web-1", ips["acme:web-2"])
    record("link_partition_isolates_overlay",
           (not cross_part) and local_part and iso_part and cross_back,
           {"cross_node_before": cross_part, "same_node_during": local_part, "isolation_during": iso_part,
            "cross_node_after": cross_back})

    # ---------- declarative reachability + service VIP ----------
    rr = tcp_read("sdn-acme-web-1", ips["shared:db-1"], 5432)
    record("reachability_allow_acme_to_shared_5432", rr == "DBOK", rr)
    record("reachability_deny_other_port", tcp_class("sdn-acme-web-1", ips["shared:db-1"], 5433) == "timeout")
    svc_read = tcp_read("sdn-acme-web-1", "10.210.99.10", 5432)
    record("service_vip_dnat_to_cross_node_backend", svc_read == "DBOK", svc_read)

    # ---------- egress service hop (reuses egressd) ----------
    a = probe_ns("sdn-acme-web-1", "https", "--host", "allowed.lab.test", "--cafile", CA)
    record("egress_allowed_https_via_egressd", a.get("status") == 200, a)
    e = probe_ns("sdn-acme-web-1", "https", "--host", "evil.lab.test", "--ip", "198.51.100.11", "--cafile", CA)
    record("egress_denied_unlisted", e.get("status") != 200, e)
    n = probe_ns("sdn-acme-web-1", "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--sni", "NONE", "--cafile", CA)
    record("egress_denied_no_sni", n.get("status") != 200, n)
    b1 = probe_ns("sdn-beta-app-1", "https", "--host", "allowed.lab.test", "--cafile", CA)
    record("egress_denied_for_tenant_without_allowlist", b1.get("status") != 200, b1)

    # ---------- dataplane overhead probe (same working set, both backends) ----------
    pings = in_ns("sdn-acme-web-1", ["ping", "-c", "50", "-i", "0.05", "-W", "1", ips["acme:web-2"]], timeout=30)
    rtt = None
    rtt_min = None
    rtt_max = None
    for ln in pings.stdout.splitlines():
        if "rtt min/avg/max" in ln or "round-trip" in ln:
            try:
                parts = ln.split("=")[1].strip().split("/")
                rtt_min, rtt, rtt_max = float(parts[0]), float(parts[1]), float(parts[2])
            except Exception:
                pass
    tp = in_ns("sdn-acme-web-1", ["python3", "-c",
                                   "import socket,time\nt=[]\nfor i in range(30):\n s=time.time()\n c=socket.create_connection(('" + ips["shared:db-1"] + "',5432),timeout=3)\n c.recv(32)\n c.close()\n t.append((time.time()-s)*1000)\nt.sort()\nprint(round(t[len(t)//2],2), round(sum(t)/len(t),2))"], timeout=30)
    res["overhead"] = {"ping_rtt_avg_ms": rtt, "ping_rtt_min_ms": rtt_min, "ping_rtt_max_ms": rtt_max,
                       "ping_count": 50, "tcp_median_ms": tp.stdout.strip()}

    # ---------- policy change -> install latency ----------
    latencies = []
    toggle_ok = True
    for i in range(20):
        if i % 2 == 0:
            it = json.loads(json.dumps(intent))
            it["reachability"].append({"from": "acme", "to": "beta", "ports": [80]})
            want_open = True
        else:
            it = json.loads(json.dumps(intent))
            want_open = False
        t0 = time.time()
        rr = http("PUT", "/intent", it)
        ms = (time.time() - t0) * 1000
        latencies.append(ms)
        got = tcp_class("sdn-acme-web-1", ips["beta:app-2"], 80, timeout=1.5)
        is_open = got in ("refused", "open")
        if is_open != want_open:
            toggle_ok = False
    latencies.sort()
    record("policy_change_install_latency", toggle_ok and len(latencies) == 20,
           {"p50_ms": round(latencies[len(latencies) // 2], 1), "p99_ms": round(latencies[int(len(latencies) * 0.99)], 1),
            "min_ms": round(latencies[0], 1), "max_ms": round(latencies[-1], 1), "effect_matches_every_time": toggle_ok})
    res["policy_change_latency_ms"] = latencies

    # ---------- endpoint relocation across nodes ----------
    old_ip = ips["acme:web-2"]
    t0 = time.time()
    rel = http("POST", "/relocate", {"id": "acme:web-2", "to_node": "egress-a"})
    rel_ms = (time.time() - t0) * 1000
    new_ip = rel.get("new", {}).get("ip")
    time.sleep(0.2)
    loc2 = http("GET", "/identity?id=acme:web-2")
    same_tenant_after = ping_ok("sdn-acme-web-1", new_ip) if new_ip else False
    old_gone = not ping_ok("sdn-acme-web-1", old_ip, timeout=4)
    # old node's endpoint must be gone: agent status endpoint count on egress-b should drop
    st_b = json.loads(urllib.request.urlopen("http://10.35.55.243:8091/status", timeout=5).read())
    old_netns_on_b = in_ns("sdn-acme-web-1", ["ip", "link", "show", "veth"])
    rel_detail = {"relocate_api_ms": round(rel_ms, 1), "install_ms": rel.get("install_ms"), "old_ip": old_ip, "new_ip": new_ip,
                  "directory_node": loc2.get("node"), "connectivity_after": same_tenant_after, "old_ip_dead": old_gone,
                  "b_endpoints_after": st_b.get("endpoints")}
    record("relocation_preserves_connectivity_and_withdraws_old",
           loc2.get("node") == "egress-a" and same_tenant_after and old_gone and st_b.get("endpoints") == 2, rel_detail)
    record("service_still_works_after_relocation", tcp_read("sdn-acme-web-1", "10.210.99.10", 5432) == "DBOK")

    # ---------- controller restart + stale-state handling ----------
    st_before = http("GET", "/status")
    sh(["pkill", "-f", "sdnbin --mode controller"])
    time.sleep(0.3)
    subprocess.Popen([f"{REPO}/sdn/sdnbin", "--mode", "controller", "--listen", "0.0.0.0:8090",
                      "--node", NODES_SPEC, "--state", STATE],
                     stdout=open("/var/log/sdn-controller.log", "a"), stderr=subprocess.STDOUT)
    up = wait_ctrl(10)
    time.sleep(0.3)
    ids_after = http("GET", "/identities")
    st_after = http("GET", "/status")
    record("controller_restart_restores_directory_and_reconciles",
           up and len(ids_after) == len(ids) and st_after.get("version") == st_before.get("version")
           and all(n.get("version", -1) == st_before.get("version") for n in st_after.get("nodes", {}).values()),
           {"up": up, "ids": len(ids_after), "st_before": st_before, "st_after": st_after})

    # stale state: remove the dataplane table by hand on node a, restart controller, expect reconcile
    sh(["nft", "delete", "table", "ip", "sdn"])
    time.sleep(0.1)
    drift = sh(["nft", "list", "table", "ip", "sdn"]).returncode != 0
    sh(["pkill", "-f", "sdnbin --mode controller"])
    time.sleep(0.2)
    subprocess.Popen([f"{REPO}/sdn/sdnbin", "--mode", "controller", "--listen", "0.0.0.0:8090",
                      "--node", NODES_SPEC, "--state", STATE],
                     stdout=open("/var/log/sdn-controller.log", "a"), stderr=subprocess.STDOUT)
    wait_ctrl(10)
    time.sleep(0.5)
    restored = sh(["nft", "list", "table", "ip", "sdn"]).returncode == 0
    iso_ok = not ping_ok("sdn-acme-web-1", ips["beta:app-2"])
    same_ok = ping_ok("sdn-acme-web-1", new_ip)
    record("stale_state_reconciled_on_restart", drift and restored and iso_ok and same_ok,
           {"drift_detected": drift, "restored": restored, "isolation_ok": iso_ok, "same_tenant_ok": same_ok})

    stats = {}
    for name, url in (("egress-a", "http://127.0.0.1:8091/stats"), ("egress-b", "http://10.35.55.243:8091/stats")):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                stats[name] = json.loads(r.read())
        except Exception as e:  # noqa: BLE001
            stats[name] = {"error": str(e)}
    res["agent_stats"] = stats

    nsrun(dbloc["node"], dbns, ["pkill", "-f", "DBOK"])
    passed = sum(1 for t in res["tests"] if t["pass"])
    res["passed"] = passed
    res["total"] = len(res["tests"])
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    json.dump(res, open(RESULTS, "w"), indent=2)
    print(f"\n{passed}/{res['total']} SDN suite checks passed")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
