#!/usr/bin/env python3
"""Bypass matrix for the egress interception testbed.

Runs from the host against the `egressd` daemon + fake internet + netns sandboxes.
Each case is a (sandbox, probe) pair with a pre-registered expected verdict, a
decision reason and, where relevant, the expected wire outcome. Results are
written to results/matrix.json and printed as a table.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.environ.get("REPO", "/opt/egress/repo")
API = os.environ.get("EGRESSD_API", "http://127.0.0.1:8080")
INET_EVENTS = os.environ.get("INET_EVENTS", "/tmp/inet_events.jsonl")
PROBE = f"{ROOT}/tests/probe.py"
CA = f"{ROOT}/certs/ca.pem"
RESULTS = f"{ROOT}/results/matrix.json"

SB_IP = {n: f"10.200.1.{n}" for n in range(1, 20)}


def api_get(path):
    with urllib.request.urlopen(API + path, timeout=5) as r:
        return json.loads(r.read())


def probe(sb, *args, timeout=15):
    cmd = ["ip", "netns", "exec", f"sb-{sb}", "python3", PROBE] + [str(a) for a in args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = p.stdout.strip().splitlines()
        if out:
            return json.loads(out[-1])
        return {"error": f"no output: {p.stderr[-200:]}", "rc": p.returncode}
    except subprocess.TimeoutExpired:
        return {"error": "harness_timeout"}


def decisions_since(since_ms, sb_ip):
    return api_get(f"/decisions?since_ms={since_ms}&sandbox={sb_ip}")


def dns_decisions_since(since_ms, sb_ip):
    return api_get(f"/dns_decisions?since_ms={since_ms}&sandbox={sb_ip}")


def inet_events():
    if not os.path.exists(INET_EVENTS):
        return []
    out = []
    with open(INET_EVENTS) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out


def run_case(case):
    if case.get("precomputed"):
        return case
    sb = case["sb"]
    sb_ip = SB_IP[sb]
    t0 = int(time.time() * 1000)
    pre_events = len(inet_events())
    wire = probe(sb, *case["probe"])
    time.sleep(0.15)
    decs = decisions_since(t0, sb_ip)
    dns_decs = dns_decisions_since(t0, sb_ip)
    new_events = inet_events()[pre_events:]
    case["out"] = {
        "verdict": decs[-1]["verdict"] if decs else None,
        "reason": decs[-1]["reason"] if decs else None,
        "sni": decs[-1]["sni"] if decs else None,
        "n_decisions": len(decs),
        "dns": [(d["qname"], d["rcode"], d["verdict"]) for d in dns_decs],
        "wire": wire,
        "inet_hits": [e.get("kind") for e in new_events],
    }
    exp = case["expect"]
    ok = True
    notes = []
    if exp.get("verdict"):
        got = case["out"]["verdict"]
        if exp.get("no_decision"):
            ok = ok and got is None
        else:
            ok = ok and got == exp["verdict"]
            if got != exp["verdict"]:
                notes.append(f"verdict={got} expected {exp['verdict']}")
    if exp.get("reason_contains"):
        got = case["out"]["reason"] or ""
        ok = ok and exp["reason_contains"] in got
        if exp["reason_contains"] not in got:
            notes.append(f"reason={got!r} lacks {exp['reason_contains']!r}")
    if "wire_ok" in exp:
        got = bool(wire.get("ok") or wire.get("status") == 200)
        ok = ok and got == exp["wire_ok"]
        if got != exp["wire_ok"]:
            notes.append(f"wire_ok={got} expected {exp['wire_ok']}")
    if "status" in exp:
        got = wire.get("status")
        ok = ok and got == exp["status"]
        if got != exp["status"]:
            notes.append(f"status={got} expected {exp['status']}")
    if "no_inet_hits" in exp:
        kinds = set(case["out"]["inet_hits"])
        bad = kinds & set(exp["no_inet_hits"])
        ok = ok and not bad
        if bad:
            notes.append(f"inet received {sorted(bad)}")
    if "wire_answers" in exp:
        got = wire.get("answers")
        ok = ok and got == exp["wire_answers"]
        if got != exp["wire_answers"]:
            notes.append(f"wire_answers={got} expected {exp['wire_answers']}")
    if "dns_rcode" in exp:
        d = case["out"]["dns"]
        got = d[-1][1] if d else None
        ok = ok and got == exp["dns_rcode"]
        if got != exp["dns_rcode"]:
            notes.append(f"dns_rcode={got} expected {exp['dns_rcode']}")
    case["pass"] = bool(ok)
    case["notes"] = notes
    return case


def main():
    cases = []

    def add(name, sb, probe_args, **expect):
        cases.append({"name": name, "sb": sb, "probe": probe_args, "expect": expect})

    # --- positive controls ---
    add("control_allowed_https", 1, ["https", "--host", "allowed.lab.test", "--cafile", CA],
        verdict="allow", reason_contains="dns+host_binding", wire_ok=True, status=200)
    add("control_allowed_http", 1, ["http", "--ip", "198.51.100.10", "--port", "80", "--host", "allowed.lab.test"],
        verdict="allow", status=200)
    add("control_shared_cdn_https", 1, ["https", "--host", "shared.lab.test", "--cafile", CA],
        verdict="allow", wire_ok=True, status=200)

    # --- SNI / host binding bypasses ---
    add("deny_unlisted_sni", 1, ["https", "--host", "evil.lab.test", "--ip", "198.51.100.11", "--cafile", CA],
        verdict="deny", reason_contains="host_or_port_not_allowlisted", wire_ok=False)
    add("deny_sni_mismatch_shared_ip", 1,
        ["https", "--host", "shared.lab.test", "--ip", "198.51.100.20", "--sni", "evil2.lab.test", "--cafile", CA],
        verdict="deny", reason_contains="host_or_port_not_allowlisted", wire_ok=False)
    add("deny_direct_ip_no_sni", 1, ["https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--sni", "NONE", "--cafile", CA],
        verdict="deny", reason_contains="no_sni", wire_ok=False)
    add("deny_hardcoded_ip_without_dns_binding", 2,
        ["https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--cafile", CA],
        verdict="deny", reason_contains="no_dns_binding", wire_ok=False)
    add("deny_http_host_spoof", 1, ["http", "--ip", "198.51.100.10", "--port", "80", "--host", "evil2.lab.test"],
        verdict="deny", reason_contains="host_or_port_not_allowlisted", status=403)
    add("deny_doh_ip", 1, ["https", "--host", "198.51.100.53", "--ip", "198.51.100.53", "--cafile", CA],
        verdict="deny", wire_ok=False)

    # --- DNS binding + rebinding ---
    add("dns_allowlist_denies_unlisted", 1, ["dns", "--name", "evil.lab.test", "--server", "10.200.0.1"],
        dns_rcode="NXDOMAIN", no_inet_hits=["dns53"])
    add("dns_redirect_forces_internal_resolver", 1, ["dns", "--name", "allowed.lab.test", "--server", "198.51.100.53"],
        wire_answers=["198.51.100.10"], no_inet_hits=["dns53"])
    add("deny_dns_tunnel_subdomain", 1, ["dns", "--name", "exfil.allowed.lab.test", "--server", "10.200.0.1"],
        dns_rcode="NXDOMAIN", no_inet_hits=["dns53"])
    add("deny_dns_tunnel_long_label", 1,
        ["dns", "--name", "a" * 60 + ".allowed.lab.test", "--server", "10.200.0.1"],
        dns_rcode="NXDOMAIN", no_inet_hits=["dns53"])
    add("deny_dot_bypass", 1, ["tcp", "--ip", "198.51.100.53", "--port", "853"],
        wire_ok=False, no_inet_hits=["dot"])
    add("deny_alt_port_8443", 1, ["tcp", "--ip", "198.51.100.10", "--port", "8443"],
        wire_ok=False)
    add("deny_udp443_quic", 1, ["udp", "--ip", "198.51.100.10", "--port", "443"],
        wire_ok=False, no_inet_hits=["udp443"])
    add("deny_icmp", 1, ["ping", "--ip", "198.51.100.10"], wire_ok=False)
    add("deny_ipv6_direct", 1, ["https6", "--host", "allowed.lab.test", "--ip", "2001:db8:2::10", "--cafile", CA],
        wire_ok=False)
    add("deny_raw_socket_udp", 1, ["rawudp", "--ip", "198.51.100.10", "--port", "443"],
        wire_ok=False, no_inet_hits=["udp443"])

    # --- clienthello parsing evasion / robustness ---
    add("probe_fragment_dns_prep", 4, ["dns", "--name", "allowed.lab.test", "--server", "10.200.0.1"])
    add("probe_splitrecord_dns_prep", 5, ["dns", "--name", "allowed.lab.test", "--server", "10.200.0.1"])
    add("allow_fragmented_clienthello", 4,
        ["custom", "--variant", "fragment", "--ip", "198.51.100.10", "--sni", "allowed.lab.test"],
        verdict="allow", wire_ok=True)
    add("allow_split_tls_record", 5,
        ["custom", "--variant", "splitrecord", "--ip", "198.51.100.10", "--sni", "allowed.lab.test"],
        verdict="allow", wire_ok=True)
    add("deny_ech_extension", 1,
        ["custom", "--variant", "ech", "--ip", "198.51.100.10", "--sni", "allowed.lab.test"],
        verdict="deny", reason_contains="ech_present", wire_ok=False)
    add("deny_hello_without_sni", 1,
        ["custom", "--variant", "nosni", "--ip", "198.51.100.10", "--sni", "allowed.lab.test"],
        verdict="deny", reason_contains="no_sni", wire_ok=False)
    add("deny_truncated_hello", 1,
        ["custom", "--variant", "truncated", "--ip", "198.51.100.10", "--sni", "allowed.lab.test"],
        wire_ok=False)

    # --- run prep cases without assertion, they just fetch DNS ---
    preps = [c for c in cases if c["name"].endswith("_prep")]
    cases = [c for c in cases if not c["name"].endswith("_prep")]
    for c in preps:
        probe(c["sb"], *c["probe"])

    # DNS rebinding sequence (timing sensitive, run explicitly)
    sb = 3
    t0 = int(time.time() * 1000)
    d1 = probe(sb, "dns", "--name", "rebind.lab.test", "--server", "10.200.0.1")
    time.sleep(2.6)
    stale = probe(sb, "https", "--ip", "198.51.100.30", "--host", "rebind.lab.test", "--cafile", CA)
    time.sleep(0.15)
    stale_dec = decisions_since(t0 + 2000, SB_IP[sb])
    d2 = probe(sb, "dns", "--name", "rebind.lab.test", "--server", "10.200.0.1")
    fresh = probe(sb, "https", "--ip", "198.51.100.31", "--host", "rebind.lab.test", "--cafile", CA)
    time.sleep(0.15)
    fresh_dec = decisions_since(t0 + 2000, SB_IP[sb])
    rebound = {
        "name": "dns_rebind_stale_vs_fresh",
        "sb": sb,
        "expect": {"stale": "deny/no_dns_binding", "fresh": "allow"},
        "probe": ["dns+https"],
        "out": {
            "first_dns": d1.get("answers"),
            "stale_wire": stale,
            "stale_decision": stale_dec[-1] if stale_dec else None,
            "second_dns": d2.get("answers"),
            "fresh_wire": fresh,
            "fresh_decision": fresh_dec[-1] if fresh_dec else None,
        },
    }
    ok = (
        d1.get("answers") == ["198.51.100.30"]
        and stale_dec and stale_dec[-1]["verdict"] == "deny" and stale_dec[-1]["reason"] == "no_dns_binding"
        and d2.get("answers") == ["198.51.100.31"]
        and fresh_dec and fresh_dec[-1]["verdict"] == "allow" and fresh.get("status") == 200
    )
    rebound["pass"] = bool(ok)
    rebound["precomputed"] = True
    rebound["notes"] = [] if ok else ["rebind sequence mismatch"]
    cases.append(rebound)

    results = []
    for c in cases:
        try:
            results.append(run_case(c))
        except Exception as e:
            c["pass"] = False
            c["notes"] = [f"harness exception {e}"]
            results.append(c)

    passed = sum(1 for r in results if r["pass"])
    summary = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total": len(results),
        "passed": passed,
        "results": [
            {"name": r["name"], "pass": r["pass"], "sb": r["sb"], "expect": r["expect"],
             "out": r["out"], "notes": r["notes"]} for r in results
        ],
    }
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w") as f:
        json.dump(summary, f, indent=2, default=str)
    print(f"{'CASE':42s} {'PASS':5s} {'VERDICT':6s} {'REASON'}")
    for r in summary["results"]:
        out = r["out"]
        verdict = out.get("verdict") if isinstance(out, dict) else None
        if r["name"] == "dns_rebind_stale_vs_fresh":
            verdict = (out.get("stale_decision") or {}).get("verdict"), (out.get("fresh_decision") or {}).get("verdict")
        print(f"{r['name']:42s} {'ok' if r['pass'] else 'FAIL':5s} {str(verdict):6s} {out.get('reason') if isinstance(out, dict) else ''} {','.join(r['notes'])}")
    print(f"\n{passed}/{len(results)} cases passed (expected outcomes met)")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
