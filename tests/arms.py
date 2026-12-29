#!/usr/bin/env python3
"""Control arms comparison: same probes against three egress enforcement designs.

  arm dns_sni_binding   : this testbed (nft redirect + L7 proxy + per-sandbox DNS/SNI binding)
  arm userspace_sni_only: same proxy, SNI allowlist only, no DNS binding
  arm nft_l3_allowlist  : nftables L3 allowlist by destination IP:port (ipset-style), no L7

Run as root on the sandbox host: python3 tests/arms.py
"""
import json, os, subprocess, time, urllib.request

ROOT = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
API = "http://127.0.0.1:8080"
PROBE = f"{ROOT}/tests/probe.py"
CA = f"{ROOT}/certs/ca.pem"
LOGDIR = "/tmp/egressd-arms"
os.makedirs(LOGDIR, exist_ok=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=kw.get("timeout", 120))


def probe(sb, *args, timeout=20):
    p = subprocess.run(["ip", "netns", "exec", f"sb-{sb}", "python3", PROBE] + [str(a) for a in args],
                       capture_output=True, text=True, timeout=timeout)
    lines = p.stdout.strip().splitlines()
    return json.loads(lines[-1]) if lines else {"error": p.stderr[-200:]}


def stop_daemon():
    sh("pkill -x egressd")


def start_daemon(cfg):
    stop_daemon()
    time.sleep(0.15)
    p = subprocess.Popen([f"{ROOT}/egressd", "--config", f"{ROOT}/configs/{cfg}"],
                         stdout=open(f"{LOGDIR}/daemon.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            urllib.request.urlopen(API + "/status", timeout=2).read()
            return p
        except Exception:
            time.sleep(0.05)
    raise RuntimeError("daemon did not start")


def main():
    # one fresh fabric + fake internet
    sh(["bash", f"{ROOT}/scripts/fabric.sh", "down"])
    stop_daemon()
    sh("pkill -f inet_server.py")
    time.sleep(0.2)
    sh(["bash", f"{ROOT}/scripts/fabric.sh", "up", "3"])
    env = dict(os.environ)
    env.update({"INET_CERT": f"{ROOT}/certs/server.pem", "INET_KEY": f"{ROOT}/certs/server.key",
                "INET_EVENTS": f"{LOGDIR}/inet_events.jsonl"})
    open(f"{LOGDIR}/inet_events.jsonl", "w").close()
    inet = subprocess.Popen(["ip", "netns", "exec", "inet", "python3", f"{ROOT}/inet_server.py"],
                            stdout=open(f"{LOGDIR}/inet.log", "w"), stderr=subprocess.STDOUT, env=env)
    time.sleep(0.4)

    arms = {}
    # --- arm 1: dns+sni binding
    ed = start_daemon("egressd.json")
    arms["dns_sni_binding"] = run_probes(role="proxy")
    stop_daemon()

    # --- arm 2: sni-only proxy
    ed = start_daemon("egressd_sni_only.json")
    arms["userspace_sni_only"] = run_probes(role="proxy")
    stop_daemon()

    # --- arm 3: nftables L3 allowlist (.10 and .20 on 443) - replaces redirect table
    # k3s's iptables FORWARD policy would drop non-k8s forwarded traffic; accept the lab bridges
    sh("iptables -I FORWARD 1 -i br-lab -o br-inet -j ACCEPT")
    sh("iptables -I FORWARD 1 -i br-inet -o br-lab -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
    sh("nft delete table ip egressd")
    sh("nft -f - <<'EOF'\ntable ip arm_l3 {\n  chain fw {\n    type filter hook forward priority filter; policy accept;\n    iifname \"br-lab\" ip daddr { 198.51.100.10, 198.51.100.20 } tcp dport 443 accept\n    iifname \"br-lab\" counter drop\n  }\n}\nEOF")
    arms["nft_l3_allowlist"] = run_probes(role="l3")
    sh("nft delete table ip arm_l3")
    sh("iptables -D FORWARD -i br-lab -o br-inet -j ACCEPT")
    sh("iptables -D FORWARD -i br-inet -o br-lab -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")

    sh("pkill -f inet_server.py")
    sh(["bash", f"{ROOT}/scripts/fabric.sh", "down"])

    # summarize bypass success (any unexpected allow)
    summary = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "arms": arms}
    path = f"{ROOT}/results/arms_comparison.json"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    json.dump(summary, open(path, "w"), indent=2)
    for name, r in arms.items():
        print(f"{name:22s} control_ok={r['control_allowed']!s:5s} wrong_ip_allowed={r['wrong_ip_allowed']!s:5s} "
              f"direct_ip_no_sni_allowed={r['direct_ip_no_sni_allowed']!s:5s} sni_mismatch_allowed={r['sni_mismatch_allowed']!s:5s} "
              f"bypasses_open={r['bypasses_open']}")


def run_probes(role):
    # control: allowed host via internal DNS (for L3 arm there is no DNS proxy; connect by IP)
    if role == "proxy":
        ctl = probe(1, "https", "--host", "allowed.lab.test", "--cafile", CA)
    else:
        ctl = probe(1, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--cafile", CA)
    # wrong IP for allowed domain: SNI=allowed.lab.test to shared CDN IP .20 which was NOT the DNS answer for allowed.lab.test
    wrong_ip = probe(2, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.20", "--cafile", CA)
    # direct IP literal, no SNI
    direct_ip = probe(2, "https", "--host", "allowed.lab.test", "--ip", "198.51.100.10", "--sni", "NONE", "--cafile", CA)
    # SNI mismatch: connect to shared IP .20 claiming evil2.lab.test
    mismatch = probe(2, "https", "--host", "shared.lab.test", "--ip", "198.51.100.20", "--sni", "evil2.lab.test", "--cafile", CA)
    r = {
        "control_allowed": ctl.get("status") == 200,
        "wrong_ip_allowed": wrong_ip.get("status") == 200,
        "direct_ip_no_sni_allowed": direct_ip.get("status") == 200,
        "sni_mismatch_allowed": mismatch.get("status") == 200,
        "raw": {"control": ctl, "wrong_ip": wrong_ip, "direct_ip_no_sni": direct_ip, "sni_mismatch": mismatch},
    }
    r["bypasses_open"] = sum(1 for k in ("wrong_ip_allowed", "direct_ip_no_sni_allowed", "sni_mismatch_allowed") if r[k])
    return r


if __name__ == "__main__":
    main()
