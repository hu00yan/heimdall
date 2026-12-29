#!/usr/bin/env python3
"""Scale sweep: hundreds of netns sandboxes on one 8 vCPU host, policy with 10k rules,
enforcement correctness at scale, throughput, memory and policy-change latency.

Run as root on the sandbox host:
  sudo python3 tests/scale_sweep.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

REPO = os.environ.get("REPO", "/opt/egress/repo")
API = "http://127.0.0.1:8080"
LOGDIR = "/tmp/egressd-scale"
INET_EVENTS = f"{LOGDIR}/inet_events.jsonl"
PROBE = f"{REPO}/tests/probe.py"
BURST = f"{REPO}/tests/burst.py"
CA = f"{REPO}/certs/ca.pem"
N_LIST = [int(x) for x in os.environ.get("SCALE_N", "50,100,200,400").split(",")]
TEN_K = os.environ.get("SCALE_10K", "1") == "1"

os.makedirs(LOGDIR, exist_ok=True)


def sh(cmd, timeout=300, check=True):
    t0 = time.time()
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        print("CMD FAILED:", cmd, p.stdout[-500:], p.stderr[-500:])
    return p, time.time() - t0


def probe(sb, *args, timeout=20):
    p = subprocess.run(["ip", "netns", "exec", f"sb-{sb}", "python3", PROBE] + [str(a) for a in args],
                       capture_output=True, text=True, timeout=timeout)
    lines = p.stdout.strip().splitlines()
    return json.loads(lines[-1]) if lines else {"error": p.stderr[-200:]}


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=body)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def rss_kb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except Exception:
        return None


def build_policy(n10k):
    rules = [
        {"host": "allowed.lab.test", "ports": [80, 443]},
        {"host": "shared.lab.test", "ports": [443]},
        {"host": "rebind.lab.test", "ports": [443]},
    ]
    for i in range(n10k):
        rules.append({"host": f"svc{i:05d}.example.test", "ports": [443]})
    return {"default": rules, "sandboxes": {}}


def stop_all():
    sh("pkill -x egressd", check=False)
    sh("pkill -f inet_server.py", check=False)
    time.sleep(0.2)
    sh(["bash", f"{REPO}/scripts/fabric.sh", "down"], check=False)


def run_one(N, n10k):
    res = {"N": N, "rules": n10k + 3}
    stop_all()
    t0 = time.time()
    p, dur = sh(["bash", f"{REPO}/scripts/fabric.sh", "up", str(N)])
    res["fabric_up_s"] = round(dur, 2)
    # inet + daemon
    env = dict(os.environ)
    env.update({"INET_CERT": f"{REPO}/certs/server.pem", "INET_KEY": f"{REPO}/certs/server.key", "INET_EVENTS": INET_EVENTS})
    open(INET_EVENTS, "w").close()
    inet = subprocess.Popen(["ip", "netns", "exec", "inet", "python3", f"{REPO}/inet_server.py"],
                            stdout=open(f"{LOGDIR}/inet.log", "w"), stderr=subprocess.STDOUT, env=env)
    ed = subprocess.Popen([f"{REPO}/egressd", "--config", f"{REPO}/configs/egressd.json"],
                          stdout=open(f"{LOGDIR}/egressd.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            api("GET", "/status")
            break
        except Exception:
            time.sleep(0.05)
    time.sleep(0.3)
    res["rss_start_kb"] = rss_kb(ed.pid)
    # 10k rule policy
    pol = build_policy(n10k)
    t0 = time.time()
    api("POST", "/policy", json.dumps(pol).encode())
    res["policy_10k_apply_ms"] = round((time.time() - t0) * 1000, 1)
    res["rss_after_10k_kb"] = rss_kb(ed.pid)
    # correctness at scale: sample sandboxes spread over the range
    sample = sorted(set([1] + [max(1, int(N * k / 8)) for k in range(1, 8)] + [N]))
    allow_ok = deny_ok = 0
    samples = []
    for sb in sample:
        # probe via the daemon from this sandbox; DNS binding must happen per sandbox
        a = probe(sb, "https", "--host", "allowed.lab.test", "--cafile", CA)
        d = probe(sb, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--sni", "NONE", "--cafile", CA)
        ok_a = a.get("status") == 200
        ok_d = d.get("error") is not None
        allow_ok += ok_a
        deny_ok += ok_d
        samples.append({"sb": sb, "allow": ok_a, "deny": ok_d})
    res["allowed_pass"] = f"{allow_ok}/{len(sample)}"
    res["deny_pass"] = f"{deny_ok}/{len(sample)}"
    res["samples"] = samples
    # policy change-to-effect latency: remove allowed rule, then re-add while probing
    pol_off = json.loads(json.dumps(pol))
    pol_off["default"] = [r for r in pol_off["default"] if r["host"] != "allowed.lab.test"]
    api("POST", "/policy", json.dumps(pol_off).encode())
    probe(1, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--sni", "NONE", "--cafile", CA)  # noop
    t0 = time.time()
    api("POST", "/policy", json.dumps(pol).encode())
    err = None
    ok = False
    for _ in range(30):
        r = probe(1, "https", "--host", "allowed.lab.test", "--cafile", CA)
        if r.get("status") == 200:
            ok = True
            break
        err = r
    res["policy_effect_ms_coarse"] = round((time.time() - t0) * 1000, 1)
    res["policy_effect_ok"] = ok
    # throughput burst through proxy from sb-1
    p = subprocess.run(["ip", "netns", "exec", "sb-1", "python3", BURST, "--host", "allowed.lab.test",
                        "--ip", "198.51.100.10", "--ca", CA, "--n", "300", "--threads", "10"],
                       capture_output=True, text=True, timeout=180)
    try:
        res["burst_proxy"] = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        res["burst_proxy"] = {"error": p.stdout[-200:] + p.stderr[-200:]}
    # control: nftables L3-only allowlist on a separate bridge would need a different fabric;
    # instead measure host->inet direct burst baseline for latency reference
    t0 = time.time()
    lat = []
    for i in range(100):
        t1 = time.time()
        s = __import__("socket").create_connection(("198.51.100.10", 443), timeout=3)
        s.close()
        lat.append((time.time() - t1) * 1000)
    lat.sort()
    res["direct_tcp_connect_p50_ms"] = round(lat[len(lat) // 2], 2)
    res["direct_tcp_connect_p99_ms"] = round(lat[int(len(lat) * 0.99)], 2)
    res["egress_decisions"] = len(json.loads(api("GET", "/decisions")))
    res["dns_decisions"] = len(json.loads(api("GET", "/dns_decisions")))
    stop_all()
    return res


def main():
    out = []
    for N in N_LIST:
        print(f"== scale N={N}", flush=True)
        r = run_one(N, 10000 if TEN_K else 0)
        out.append(r)
        print(json.dumps(r)[:500], flush=True)
    path = f"{REPO}/results/scale_sweep.json"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": out}, f, indent=2)
    print("wrote", path)


if __name__ == "__main__":
    main()
