#!/usr/bin/env python3
"""Live two-layer test: SDN controller -> virtax adapter -> a booted virtax machine.

Run on egress-a. The controller (compiled SDN intent) exposes GET /virtax/policy
which runs the Go adapter (CompileVirtax) and returns the virtax Rule list. This
script pushes those rules onto a real virtax machine (single-node cluster inside
the KVM guest at ssh port 2222) with `vx machine create --egress`, then verifies
inside the machine that an allowed destination is reachable and everything else
is not.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
CTRL = "http://127.0.0.1:8090"
VM_SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-p", "2222", "boxd@127.0.0.1"]
VM_PRE = "export PATH=$HOME/.local/bin:$PATH VIRTAX_API=10.0.2.15 VIRTAX_API_KEY=$(cat ~/virtax-one/.virtax-state/api-key); "
BOOT_DISK = os.environ.get("VX_BOOT_DISK", "dsk_ec9283fc33833fcd11a2")


def http(method, path, body=None, timeout=60):
    req = urllib.request.Request(CTRL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def vm(cmd, timeout=120):
    p = subprocess.run(VM_SSH + [VM_PRE + cmd], capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def rule_word(r):
    parts = [r["action"], r["to"]]
    if r.get("protocol"):
        parts.append(r["protocol"])
    ports = []
    for p in r.get("ports") or []:
        ports.append(str(p["first"]) if p["first"] == p["last"] else "%d-%d" % (p["first"], p["last"]))
    if ports:
        parts.append(",".join(ports))
    return " ".join(parts)


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(name, expected, observed, passed, evidence=""):
        res["cases"].append({"name": name, "expected": expected, "observed": observed, "pass": bool(passed),
                             "evidence": str(evidence)[:400]})
        print(f"{'ok  ' if passed else 'FAIL'} {name}: {observed}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    time.sleep(0.4)
    ctrl = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_virtax_live_state.json"],
                            stdout=open("/tmp/sdn_virtax_live_ctrl.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(50):
        try:
            http("GET", "/status", timeout=2)
            break
        except Exception:
            time.sleep(0.2)

    # a local HTTP server is the allowed destination: it is under our control
    up = "/tmp/sdn_virtax_up"
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "ok.txt"), "w").write("sdn-ok")
    subprocess.run(["pkill", "-f", "http.server 9000"], capture_output=True)
    time.sleep(0.3)
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "9000", "--bind", "0.0.0.0", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    intent = {"tenants": ["acme"], "segments": {"acme": {"base": 30, "vni": 200}}, "reachability": [], "services": [],
              "egress": {"acme": [{"host": "10.46.203.232", "ports": [9000]}, {"host": "allowed.lab.test", "ports": [443]}]},
              "backend": "nftables"}
    http("PUT", "/intent", intent)
    pol = http("GET", "/virtax/policy?tenant=acme")
    rules = pol.get("egress", {}).get("rules") or []
    record("adapter_emits_rule_list", "rules with a deny tail", rule_word(rules[-1]) if rules else "none",
           bool(rules) and rules[-1]["action"] == "deny" and rules[-1]["to"] == "0.0.0.0/0", rules)
    record("adapter_separates_domains", "allowed.lab.test in domains, not in rules",
           [d["host"] for d in pol.get("egress", {}).get("domains", [])],
           any(d["host"] == "allowed.lab.test" for d in pol.get("egress", {}).get("domains", []))
           and not any("lab.test" in r["to"] for r in rules))

    # boot a machine with those rules
    name = "sdn-live-%d" % int(time.time())
    egress_args = " ".join('--egress "eth0=%s"' % rule_word(r) for r in rules)
    remote = ("NET=$(vx network create --name %s --json | python3 -c 'import sys,json;print(json.load(sys.stdin)[\"id\"])'); "
              "vx machine create %s --name %s --net eth0=$NET %s --wait --json -- sh -c 'sleep 900' > /tmp/m.json 2>&1; "
              "python3 -c 'import json;s=open(\"/tmp/m.json\").read();print(json.loads(s[s.index(\"{\"):])[\"id\"])'") % (name, BOOT_DISK, name, egress_args)
    rc, out = vm(remote, timeout=180)
    mid = out.strip().splitlines()[-1].strip() if out.strip() else ""
    record("machine_booted_with_adapter_rules", "a running machine id", mid, mid.startswith("mch_"), out[-300:])

    rc, shown = vm(f"vx machine get {mid} 2>&1 | grep -E 'out:|Phase' | head -3")
    record("virtax_shows_compiled_egress", "out: allow 10.46.203.232/32 tcp 9000 ... deny 0.0.0.0/0", shown,
           "deny 0.0.0.0/0" in shown and "allow 10.46.203.232/32" in shown, shown)

    def probe(cmd, wait=20):
        rc, o = vm(f"vx machine exec {mid} -- sh -c \"{cmd}\" 2>&1 | tail -2", timeout=wait + 20)
        return o

    o = probe("wget -T 8 -qO- http://10.46.203.232:9000/ok.txt 2>&1; echo rc=\\$?")
    record("allowed_destination_reachable", "wget returns sdn-ok (port 9000 allowed)", o.splitlines()[-1] if o else "",
           "sdn-ok" in o and "rc=0" in o, o[-200:])
    o = probe("wget -T 5 -O /dev/null http://10.46.203.232:9001/ 2>&1; echo rc=\\$?")
    record("same_ip_other_port_denied", "wget fails (tail deny)", o.splitlines()[-1] if o else "", "rc=" in o and "rc=0" not in o, o[-200:])
    o = probe("wget -T 5 -O /dev/null http://1.1.1.1/ 2>&1; echo rc=\\$?")
    record("unlisted_destination_denied", "wget fails (tail deny)", o.splitlines()[-1] if o else "", "rc=" in o and "rc=0" not in o, o[-200:])
    o = probe("ping -c 1 -W 3 10.46.203.232 2>&1 | tail -1; echo rc=\\$?")
    record("icmp_denied", "ping fails (rule allows tcp 9000 only)", o.splitlines()[-1] if o else "", "rc=" in o and ("0 packets received" in o or "100% packet loss" in o or "timed out" in o), o[-200:])

    vm(f"vx machine stop {mid} >/dev/null 2>&1; sleep 6; vx machine remove {mid} >/dev/null 2>&1 || true", timeout=120)
    ctrl.terminate()
    srv.terminate()

    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"] = passed
    res["total"] = len(res["cases"])
    res["machine"] = mid
    with open(os.path.join(REPO, "results", "sdn_virtax_live.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} live virtax cases matched expectation")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
