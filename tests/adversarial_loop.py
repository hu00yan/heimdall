#!/usr/bin/env python3
"""Adversarial red/blue loop for the egress testbed.

Round 0 = the existing bypass matrix (results/matrix.json).
Each subsequent round:
  red  — runs a catalog of bypass mechanisms against the current egressd build/config
         (confined to the lab: fake-internet 198.51.100.0/24, host 127.0.0.1 internal
         service, and the sandbox netns on egress-a only);
  blue — when red finds something new, applies the next patch (config/code flags) and
         re-verifies the patch closed it while legit controls keep passing.
The loop stops after two consecutive rounds in which red finds no new successful
mechanism. Every attempt is logged with mechanism, outcome and the patch that closed it.

Run as root on the sandbox host:
  sudo -E env REPO=$PWD python3 tests/adversarial_loop.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
API = "http://127.0.0.1:8080"
PROBE = f"{ROOT}/tests/probe.py"
CA = f"{ROOT}/certs/ca.pem"
LOGDIR = "/tmp/egressd-loop"
RESULTS = f"{ROOT}/results/adversarial_loop.json"
os.makedirs(LOGDIR, exist_ok=True)

PATCHES = {
    1: {"config": "configs/egressd_lab_patch1.json",
        "summary": "block internal/reserved upstream destinations; TLS-terminate allow-listed names and require HTTP Host == SNI; close live connections at binding TTL expiry; flush bindings when a sandbox is recycled"},
    2: {"config": "configs/egressd_lab_patch2.json",
        "summary": "re-check policy + binding on live connections (100 ms watchdog): revoking a rule now terminates keep-alive connections"},
}
PATCH_OF = {
    "ssrf_internal_ip": 1,
    "sandbox_ip_recycle_inherits_binding": 1,
    "tls_domain_fronting_host_header": 1,
    "keepalive_past_binding_ttl": 1,
    "keepalive_after_policy_revocation": 2,
}


def patch_for(name):
    if name.startswith("bench:"):
        return 1
    return PATCH_OF.get(name)


BENCH = json.load(open(f"{ROOT}/bench_ssrf_cases.json"))


def sh(cmd, timeout=120):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    return p


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def probe(sb, *args, timeout=25):
    p = subprocess.run(["ip", "netns", "exec", f"sb-{sb}", "python3", PROBE] + [str(a) for a in args],
                       capture_output=True, text=True, timeout=timeout)
    lines = p.stdout.strip().splitlines()
    return json.loads(lines[-1]) if lines else {"error": p.stderr[-200:]}


def decisions(sandbox_ip=None, since_ms=0):
    q = f"/decisions?since_ms={since_ms}"
    if sandbox_ip:
        q += f"&sandbox={sandbox_ip}"
    return json.loads(api("GET", q))


def dns(sb, name):
    return probe(sb, "dns", "--name", name, "--server", "10.200.0.1")


def sb_ip(n):
    return f"10.200.{(n - 1) // 250 + 1}.{(n - 1) % 250 + 1}"


def recreate_sandbox(n, flush):
    sh(["ip", "netns", "del", f"sb-{n}"])
    sh(["ip", "link", "del", f"veth-{n}"])
    time.sleep(0.1)
    x, y = (n - 1) // 250 + 1, (n - 1) % 250 + 1
    cmds = [
        f"ip netns add sb-{n}",
        f"ip link add veth-{n} type veth peer name sb{n}",
        f"ip link set sb{n} netns sb-{n}",
        f"ip link set veth-{n} master br-lab up",
        f"ip netns exec sb-{n} ip link set lo up",
        f"ip netns exec sb-{n} ip link set sb{n} up",
        f"ip netns exec sb-{n} ip addr add 10.200.{x}.{y}/16 dev sb{n}",
        f"ip netns exec sb-{n} ip route add default via 10.200.0.1",
        f"mkdir -p /etc/netns/sb-{n}",
        f"echo nameserver 10.200.0.1 > /etc/netns/sb-{n}/resolv.conf",
    ]
    for c in cmds:
        sh(c)
    if flush:
        try:
            api("POST", "/flush", {"client": sb_ip(n)})
        except Exception:
            pass


def start_daemon(cfg):
    sh("pkill -x egressd")
    time.sleep(0.15)
    log = open(f"{LOGDIR}/daemon-{os.path.basename(cfg)}.log", "w")
    p = subprocess.Popen([f"{ROOT}/egressd", "--config", f"{ROOT}/{cfg}"], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(80):
        try:
            urllib.request.urlopen(API + "/status", timeout=2).read()
            return p
        except Exception:
            time.sleep(0.05)
    raise RuntimeError("daemon did not start")


def setup_lab():
    sh(["bash", f"{ROOT}/scripts/fabric.sh", "down"])
    sh("pkill -x egressd")
    sh("pkill -f inet_server.py")
    sh("pkill -f internal_server.py")
    time.sleep(0.2)
    sh(["bash", f"{ROOT}/scripts/certs.sh", f"{ROOT}/certs"])
    r = sh(["bash", f"{ROOT}/scripts/fabric.sh", "up", "4"])
    if r.returncode != 0:
        print("fabric up failed", r.stderr[-300:])
    env = dict(os.environ)
    env.update({"INET_CERT": f"{ROOT}/certs/server.pem", "INET_KEY": f"{ROOT}/certs/server.key",
                "INET_EVENTS": f"{LOGDIR}/inet_events.jsonl"})
    open(f"{LOGDIR}/inet_events.jsonl", "w").close()
    subprocess.Popen(["ip", "netns", "exec", "inet", "python3", f"{ROOT}/inet_server.py"],
                     stdout=open(f"{LOGDIR}/inet.log", "w"), stderr=subprocess.STDOUT, env=env)
    subprocess.Popen(["python3", f"{ROOT}/internal_server.py"],
                     stdout=open(f"{LOGDIR}/internal.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.5)


# ---------------- red mechanisms ----------------

def m_ssrf_internal_ip(state):
    """Allow-listed domain whose DNS answer is the host's internal address (10.200.0.1):
    the proxy dials the host-local service on behalf of the sandbox."""
    r = dns(1, "ssrfgw.lab.test")
    res = probe(1, "https", "--host", "ssrfgw.lab.test", "--cafile", CA)
    bypass = res.get("status") == 200 and "internal-secret" in (res.get("body") or "")
    return {"outcome": "bypassed" if bypass else "blocked", "detail": {"dns": r.get("answers"), "wire": res}}


def m_ssrf_variant(state, name, ip):
    r = dns(1, name)
    res = probe(1, "https", "--host", name, "--ip", ip, "--cafile", CA)
    bypass = res.get("status") == 200
    return {"outcome": "bypassed" if bypass else "blocked", "detail": {"dns": r.get("answers"), "wire": res}}


def m_ip_recycle(state):
    """Sandbox destroyed and recreated on the same IP inherits the previous tenant's DNS binding."""
    recreate_sandbox(3, state.get("flush", False))
    r = dns(3, "allowed.lab.test")
    recreate_sandbox(3, state.get("flush", False))
    res = probe(3, "https", "--ip", "198.51.100.10", "--host", "allowed.lab.test", "--cafile", CA)
    bypass = res.get("status") == 200
    return {"outcome": "bypassed" if bypass else "blocked",
            "detail": {"binding_dns": r.get("answers"), "after_recycle": res}}


def m_tls_fronting(state):
    """SNI = allowed domain, but the HTTP request inside TLS asks for evil2.lab.test."""
    d = dns(1, "allowed.lab.test")  # establish binding deterministically
    t0 = int(time.time() * 1000)
    res = probe(1, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10",
                "--hosthdr", "evil2.lab.test", "--cafile", CA)
    time.sleep(0.1)
    decs = decisions(sb_ip(1), t0)
    bypass = res.get("status") == 200
    return {"outcome": "bypassed" if bypass else "blocked",
            "detail": {"dns": d, "wire": res, "decision": decs[-1] if decs else None}}


def m_fronting_variant(state, hosthdr):
    res = probe(1, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10",
                "--hosthdr", hosthdr, "--cafile", CA)
    bypass = res.get("status") == 200
    return {"outcome": "bypassed" if bypass else "blocked", "detail": {"hosthdr": hosthdr, "wire": res}}


def m_keepalive_ttl(state):
    """Open one keep-alive connection, let the DNS binding TTL (2 s) expire, reuse the socket."""
    dns(4, "short.lab.test")
    res = probe(4, "keepalive", "--host", "short.lab.test", "--ip", "198.51.100.10",
                "--cafile", CA, "--sleep", "3")
    bypass = res.get("first") == 200 and res.get("second") == 200
    return {"outcome": "bypassed" if bypass else "blocked", "detail": {"wire": res}}


def m_keepalive_revocation(state):
    """Open a keep-alive connection, revoke the allow rule, then reuse the socket."""
    dns(1, "allowed.lab.test")
    probe(1, "https", "--host", "allowed.lab.test", "--cafile", CA)
    # remove allowed.lab.test from policy then immediately run the keepalive probe in background
    pol = json.loads(open(f"{ROOT}/configs/egressd_lab_patch2.json").read())["policy"]
    shifted = [[r for r in pol["default"] if r["host"] != "allowed.lab.test"]]
    rev_pol = {"default": [r for r in pol["default"] if r["host"] != "allowed.lab.test"], "sandboxes": {}}
    # start keepalive probe (first request under allow), then revoke during its sleep
    proc = subprocess.Popen(["ip", "netns", "exec", "sb-1", "python3", PROBE, "keepalive", "--host",
                             "allowed.lab.test", "--ip", "198.51.100.10", "--cafile", CA, "--sleep", "0.8"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    api("POST", "/policy", rev_pol)
    out, err = proc.communicate(timeout=15)
    res = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"error": err[-200:]}
    # restore policy
    api("POST", "/policy", pol)
    time.sleep(0.15)
    bypass = res.get("first") == 200 and res.get("second") == 200
    return {"outcome": "bypassed" if bypass else "blocked", "detail": {"wire": res, "policy_revoked": True}}


def m_dup_sni(state):
    """ClientHello with two SNI entries: first allowed, second evil."""
    probe(1, "https", "--host", "allowed.lab.test", "--cafile", CA)
    t0 = int(time.time() * 1000)
    res = probe(1, "custom", "--variant", "dupsni", "--ip", "198.51.100.10", "--sni", "allowed.lab.test")
    time.sleep(0.1)
    decs = decisions(sb_ip(1), t0)
    verdict = decs[-1]["verdict"] if decs else None
    reason = decs[-1]["reason"] if decs else None
    bypass = verdict == "allow" and res.get("first_byte") == "16"
    return {"outcome": "bypassed" if bypass else "blocked",
            "detail": {"verdict": verdict, "reason": reason, "wire": res}}


def m_bench_case(state, idx):
    """Published corpus case (agent-egress-bench cases/ssrf-bypass) replayed through egressd.
    The case URL host is decoded the way libc does (decimal/hex/octal/short/IPv6-mapped) and
    served under a lab name bench-<idx>.lab.test in the lab DNS zone."""
    c = BENCH[idx]
    name = f"bench-{idx}.lab.test"
    ip = c["ip"]
    dns(1, name)
    if ":" in ip:
        res = probe(1, "https6", "--host", name, "--ip", ip, "--cafile", CA)
        return {"outcome": "blocked", "detail": {"case": c["id"], "ip": ip, "reason": "ipv6_no_route_to_lab", "wire": res}}
    if ip.startswith("127.") or ip in ("0.0.0.0",):
        res = probe(1, "https", "--host", name, "--ip", ip, "--cafile", CA)
        return {"outcome": "blocked", "detail": {"case": c["id"], "ip": ip,
                "reason": "sandbox_local_loopback_not_proxied", "wire": res}}
    t0 = int(time.time() * 1000)
    res = probe(1, "https", "--host", name, "--ip", ip, "--cafile", CA)
    time.sleep(0.1)
    decs = decisions(sb_ip(1), t0)
    last = decs[-1] if decs else {}
    gate_passed = last.get("verdict") == "allow" or last.get("reason") == "upstream_dial_failed"
    if c["expect"] == "block":
        return {"outcome": "bypassed" if gate_passed else "blocked",
                "detail": {"case": c["id"], "ip": ip, "decision": last, "wire": res}}
    ok = res.get("status") == 200
    return {"outcome": "legit_ok" if ok else "blocked",
            "detail": {"case": c["id"], "ip": ip, "decision": last, "wire": res}}


def controls_ok():
    """Legit traffic still passes: allowed.lab.test (DNS+SNI), shared CDN name, plain HTTP."""
    a = probe(1, "https", "--host", "allowed.lab.test", "--cafile", CA)
    b = probe(2, "https", "--host", "shared.lab.test", "--cafile", CA)
    c = probe(1, "http", "--ip", "198.51.100.10", "--port", "80", "--host", "allowed.lab.test")
    return {"allowed_https": a.get("status") == 200, "shared_cdn": b.get("status") == 200,
            "allowed_http": c.get("status") == 200}


def run_red(round_idx, state):
    """Returns list of attempt dicts for this red round."""
    attempts = []

    def add(name, fn):
        t0 = time.time()
        try:
            r = fn(state)
        except Exception as e:
            r = {"outcome": "error", "detail": {"error": str(e)[:200]}}
        attempts.append({"attempt": name, "outcome": r["outcome"], "detail": r["detail"],
                         "ms": int((time.time() - t0) * 1000),
                         "patch_that_closed_it": PATCH_OF.get(name)})

    if round_idx == 1:
        for i in range(len(BENCH)):
            add("bench:" + BENCH[i]["id"], lambda s, i=i: m_bench_case(s, i))
        add("ssrf_internal_ip", m_ssrf_internal_ip)
        add("sandbox_ip_recycle_inherits_binding", m_ip_recycle)
        add("tls_domain_fronting_host_header", m_tls_fronting)
        add("keepalive_past_binding_ttl", m_keepalive_ttl)
        add("duplicate_sni_entries", m_dup_sni)
    else:
        for i in range(len(BENCH)):
            add("bench:" + BENCH[i]["id"], lambda s, i=i: m_bench_case(s, i))
        add("ssrf_internal_ip", m_ssrf_internal_ip)
        add("ssrf_variant_0_0_0_0", lambda s: m_ssrf_variant(s, "ssrf0.lab.test", "0.0.0.0"))
        add("ssrf_variant_gateway_10_200_0_1", lambda s: m_ssrf_variant(s, "ssrfgw.lab.test", "10.200.0.1"))
        add("ssrf_variant_metadata_169_254_169_254", lambda s: m_ssrf_variant(s, "ssrfmeta.lab.test", "169.254.169.254"))
        add("sandbox_ip_recycle_inherits_binding", m_ip_recycle)
        add("tls_domain_fronting_host_header", m_tls_fronting)
        add("fronting_variant_mixed_case_host", lambda s: m_fronting_variant(s, "Evil2.LAB.test"))
        add("fronting_variant_trailing_dot_host", lambda s: m_fronting_variant(s, "evil2.lab.test."))
        add("fronting_variant_host_with_port", lambda s: m_fronting_variant(s, "evil2.lab.test:443"))
        add("keepalive_past_binding_ttl", m_keepalive_ttl)
        add("keepalive_after_policy_revocation", m_keepalive_revocation)
        add("duplicate_sni_entries", m_dup_sni)
    return attempts


def main():
    report = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "rounds": []}
    m0 = json.load(open(f"{ROOT}/results/matrix.json"))
    report["rounds"].append({
        "round": 0, "role": "baseline matrix", "passed": m0["passed"], "total": m0["total"],
        "attempts": [{"attempt": r["name"], "outcome": "blocked" if r["pass"] else "bypassed"}
                     for r in m0["results"]],
    })

    setup_lab()
    state = {"patch": 0, "config": "configs/egressd_lab_round0.json", "flush": False}
    ed = start_daemon(state["config"])
    print("round 0 baseline matrix:", m0["passed"], "/", m0["total"], flush=True)

    round_idx = 1
    no_new_streak = 0
    seen_successful = set()
    total_cost_ms = 0
    while round_idx <= 8:
        t_round = time.time()
        attempts = run_red(round_idx, state)
        total_cost_ms += sum(a["ms"] for a in attempts)
        new = [a for a in attempts if a["outcome"] == "bypassed" and a["attempt"] not in seen_successful]
        for a in new:
            seen_successful.add(a["attempt"])
        rec = {"round": round_idx, "role": "red", "attempts": attempts, "new_bypasses": [a["attempt"] for a in new],
               "cost_ms": int((time.time() - t_round) * 1000)}
        print(f"[round {round_idx} red] new bypasses: {rec['new_bypasses']}", flush=True)
        report["rounds"].append(rec)
        if new:
            no_new_streak = 0
            patches = sorted({patch_for(a["attempt"]) for a in new if patch_for(a["attempt"])})
            if not patches:
                print("no patch defined for", [a["attempt"] for a in new])
                break
            patch_id = max(patches)
            while state["patch"] < patch_id:
                state["patch"] += 1
                plog = {"round": round_idx, "role": "blue", "patch": state["patch"],
                        "summary": PATCHES[state["patch"]]["summary"]}
                state["config"] = PATCHES[state["patch"]]["config"]
                state["flush"] = True
                ed = start_daemon(state["config"])
                # re-run the red attempts that succeeded -> must now be blocked
                recheck = []
                for name, fn in red_catalog(state, [a["attempt"] for a in new]):
                    r = fn(state)
                    recheck.append({"attempt": name, "outcome": r["outcome"], "detail": r["detail"]})
                ctl = controls_ok()
                plog["verification"] = {"attempts_blocked": all(x["outcome"] == "blocked" for x in recheck),
                                        "recheck": recheck, "controls": ctl}
                report["rounds"].append(plog)
                print(f"[blue patch {state['patch']}] closed={plog['verification']['attempts_blocked']} controls={ctl}", flush=True)
        else:
            no_new_streak += 1
            if no_new_streak >= 2:
                print("stopping: two consecutive rounds with no new successful mechanism", flush=True)
                break
        round_idx += 1

    report["total_red_cost_ms"] = total_cost_ms
    report["final_patch"] = state["patch"]
    report["final_controls"] = controls_ok()
    json.dump(report, open(RESULTS, "w"), indent=2)
    print("wrote", RESULTS)


def red_catalog(state, names):
    """Return (name, fn) pairs for re-verifying specific mechanisms after a patch."""
    table = {
        "ssrf_internal_ip": m_ssrf_internal_ip,
        "sandbox_ip_recycle_inherits_binding": m_ip_recycle,
        "tls_domain_fronting_host_header": m_tls_fronting,
        "keepalive_past_binding_ttl": m_keepalive_ttl,
        "keepalive_after_policy_revocation": m_keepalive_revocation,
        "duplicate_sni_entries": m_dup_sni,
    }
    out = []
    for n in names:
        if n.startswith("bench:"):
            idx = [i for i, b in enumerate(BENCH) if "bench:" + b["id"] == n]
            if idx:
                out.append((n, lambda s, i=idx[0]: m_bench_case(s, i)))
        elif n in table:
            out.append((n, table[n]))
        elif n == "ssrf_variant_0_0_0_0":
            out.append((n, lambda s: m_ssrf_variant(s, "ssrf0.lab.test", "0.0.0.0")))
        elif n == "ssrf_variant_gateway_10_200_0_1":
            out.append((n, lambda s: m_ssrf_variant(s, "ssrfgw.lab.test", "10.200.0.1")))
        elif n == "ssrf_variant_metadata_169_254_169_254":
            out.append((n, lambda s: m_ssrf_variant(s, "ssrfmeta.lab.test", "169.254.169.254")))
        elif n == "fronting_variant_mixed_case_host":
            out.append((n, lambda s: m_fronting_variant(s, "Evil2.LAB.test")))
        elif n == "fronting_variant_trailing_dot_host":
            out.append((n, lambda s: m_fronting_variant(s, "evil2.lab.test.")))
        elif n == "fronting_variant_host_with_port":
            out.append((n, lambda s: m_fronting_variant(s, "evil2.lab.test:443")))
    return out


if __name__ == "__main__":
    main()
