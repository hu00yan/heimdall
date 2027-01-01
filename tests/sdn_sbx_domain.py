#!/usr/bin/env python3
"""Domain/SNI allows enforced on the netns substrate, and non-HTTP allowlist ports.

A tenant intent whose egress rule names a *domain* (`allowed.lab.test:9000`,
plus `allowed.lab.test:9001` not listed) is run through the sandbox service on
the netns substrate:

  - the sandbox resolves the allowed name (its own egressd answers DNS),
  - TCP to the allowed host:port passes (L4 decision, DNS-bound),
  - TCP to the same host on an unlisted port is refused and the decision says
    `port_not_allowlisted`,
  - an unlisted name does not resolve (NXDOMAIN, `not_allowlisted`),
  - every one of those has a recorded egressd decision — no silent timeouts.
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
SBX = "http://127.0.0.1:8095"
TENANT = "acme"
TOKEN = os.environ.get("SDN_SBX_TOKEN", "sbx-test-token")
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


PROBE = r'''
import json, os, pathlib, socket
out = {}
def try_tcp(host, port):
    try:
        s = socket.create_connection((host, port), timeout=6)
        s.sendall(b"GET /ok.txt HTTP/1.0\r\nHost: allowed.lab.test\r\n\r\n")
        data = s.recv(200); s.close()
        return "ok:" + data.decode(errors="replace").splitlines()[0][:20]
    except Exception as e:
        return "fail:" + type(e).__name__
out["allowed_domain_port"] = try_tcp("allowed.lab.test", 9000)
out["same_host_unlisted_port"] = try_tcp("allowed.lab.test", 9001)
out["unlisted_domain"] = try_tcp("deny.lab.test", 9000)
pathlib.Path("out/probe.json").write_text(json.dumps(out))
'''


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(name, expected, observed, passed, evidence=""):
        res["cases"].append({"name": name, "expected": expected, "observed": observed, "pass": bool(passed),
                             "evidence": str(evidence)[:300]})
        print(f"{'ok  ' if passed else 'FAIL'} {name}: {observed}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    subprocess.run(["pkill", "-f", "egressd --config /tmp/sdn_dom"], capture_output=True)
    time.sleep(0.4)

    up = "/tmp/sdn_dom_up"
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "ok.txt"), "w").write("allowed-domain-target")
    subprocess.run(["pkill", "-f", "http.server 9000"], capture_output=True)
    time.sleep(0.3)
    web = subprocess.Popen([sys.executable, "-m", "http.server", "9000", "--bind", "0.0.0.0", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)

    ctrl = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_dom_ctrl_state.json"],
                            stdout=open("/tmp/sdn_dom_ctrl.log", "w"), stderr=subprocess.STDOUT)
    wait_http(CTRL, "/status")
    # a domain rule: the host is named, not an IP literal
    intent = {"tenants": [TENANT], "segments": {TENANT: {"base": 30, "vni": 200}}, "reachability": [], "services": [],
              "egress": {TENANT: [{"host": "allowed.lab.test", "ports": [9000]}]}, "backend": "nftables"}
    http(CTRL, "PUT", "/intent", intent)

    env = os.environ.copy()
    env.update({"SDN_CTRL": CTRL, "SDN_SBX_STATE": "/tmp/sdn_dom_state", "SDN_AUTH_TOKEN": TOKEN,
                "SDN_EGRESSD_BIN": os.environ.get("SDN_EGRESSD_BIN", os.path.join(REPO, "egressd")),
                "SDN_SBX_ZONE": json.dumps({"allowed.lab.test": [ALLOWED], "deny.lab.test": [ALLOWED]})})
    sbx = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                           env=env, stdout=open("/tmp/sdn_dom_sbxd.log", "w"), stderr=subprocess.STDOUT)
    record("sandbox_service_up", True, wait_http(SBX, "/health"), wait_http(SBX, "/health"))

    task = ("mkdir -p out && cat > out/probe.py <<'PY'\n" + PROBE + "\nPY\n"
            "python3 out/probe.py 2>out/probe.err; echo done > out/done; sleep 60")
    code, sb = http(SBX, "POST", "/sandboxes",
                    {"tenant": TENANT, "owner": "alice", "substrate": "netns", "task": task}, timeout=180)
    record("domain_sandbox_created", "a netns sandbox behind its own egressd",
           {k: sb.get(k) for k in ("session", "substrate", "phase", "start_ms", "error")},
           code == 200 and sb.get("phase") == "running", sb)
    sid = sb.get("session")
    l7_api = ((sb.get("placement") or {}).get("extra") or {}).get("l7_api", "")
    work = ((sb.get("placement") or {}).get("extra") or {}).get("work", "")
    record("l7_decision_path_wired", "the sandbox has an egressd with an API", l7_api, bool(l7_api), sb.get("rules"))

    probe = {}
    deadline = time.time() + 40
    while time.time() < deadline:
        code, d = http(SBX, "POST", f"/sandboxes/{sid}/deliver", {"path": work + "/out/probe.json"})
        if d.get("path"):
            try:
                probe = json.loads(open(d["path"]).read())
                if probe:
                    break
            except Exception:  # noqa: BLE001
                pass
        time.sleep(0.5)

    record("allowed_domain_reachable", "TCP to the allowlisted domain:port passes",
           probe.get("allowed_domain_port"), str(probe.get("allowed_domain_port", "")).startswith("ok"),
           open(work + "/out/probe.err").read()[-200:] if os.path.exists(work + "/out/probe.err") else "")
    record("unlisted_port_on_allowed_domain_refused", "same host, unlisted port is refused",
           probe.get("same_host_unlisted_port"), str(probe.get("same_host_unlisted_port", "")).startswith("fail"),
           probe.get("same_host_unlisted_port"))
    record("unlisted_domain_refused", "a name that is not allowlisted does not resolve",
           probe.get("unlisted_domain"), str(probe.get("unlisted_domain", "")).startswith("fail"),
           probe.get("unlisted_domain"))

    time.sleep(0.6)
    decisions, dns_decisions = [], []
    if l7_api:
        try:
            decisions = json.loads(urllib.request.urlopen(l7_api + "/decisions", timeout=5).read())
            dns_decisions = json.loads(urllib.request.urlopen(l7_api + "/dns_decisions", timeout=5).read())
        except Exception as e:  # noqa: BLE001
            record("egressd_decisions_readable", "decisions endpoint answers", str(e), False)

    allow_l4 = [d for d in decisions if d.get("verdict") == "allow" and d.get("reason") == "dns+port_binding"]
    deny_port = [d for d in decisions if d.get("verdict") == "deny" and d.get("reason") == "port_not_allowlisted"]
    deny_name = [d for d in dns_decisions if d.get("verdict") == "deny" and d.get("reason") == "not_allowlisted"]
    record("l4_allow_decision_recorded", "an allow decision with reason dns+port_binding",
           [d.get("reason") for d in decisions], bool(allow_l4), decisions[-3:])
    record("unlisted_port_decision_recorded", "a deny decision with reason port_not_allowlisted",
           [d.get("reason") for d in decisions], bool(deny_port), deny_port[:2])
    record("unlisted_name_dns_decision_recorded", "a DNS deny with reason not_allowlisted",
           [d.get("reason") for d in dns_decisions], bool(deny_name), dns_decisions[-2:])

    http(SBX, "POST", f"/sandboxes/{sid}/stop", {})
    sbx.terminate()
    ctrl.terminate()
    web.terminate()

    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"], res["total"] = passed, len(res["cases"])
    with open(os.path.join(REPO, "results", "sdn_sbx_domain.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} domain-allowlist cases matched expectation")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
