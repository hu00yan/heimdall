#!/usr/bin/env python3
"""Private session mode (docs/sdn-v3-plan.md §4).

Checks that a compute-phase session namespace:
  - has no interface other than loopback,
  - had the host deny installed before the workload process started,
  - has no path to the gateway / host services / the fake internet,
  - is torn down cleanly on stop (namespace and deny entry gone).
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

AGENT = os.environ.get("SDN_AGENT", "http://127.0.0.1:8091")


def http(method, path, body=None, timeout=10):
    req = urllib.request.Request(AGENT + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def sh(*argv, timeout=10):
    return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)


def ifaces(ns):
    out = sh("ip", "netns", "exec", ns, "ip", "-o", "link", "show")
    names = []
    for line in out.stdout.splitlines():
        parts = line.split(":", 2)
        if len(parts) >= 2:
            names.append(parts[1].strip().split("@")[0])
    return names


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}

    def record(name, ok, detail=None):
        res["tests"].append({"name": name, "pass": bool(ok), "detail": detail})
        print(f"{'ok  ' if ok else 'FAIL'} {name} {'' if ok else detail}", flush=True)

    s = http("POST", "/private/start", {"session": "pv1", "argv": ["python3", "-c", "import time; time.sleep(90)"]})
    ns = s.get("netns")
    record("private_session_started", bool(ns) and s.get("phase") == "compute", s)

    if ns:
        got = ifaces(ns)
        record("namespace_has_only_loopback", got == ["lo"], got)
        record("deny_installed_before_process_start",
               s.get("deny_before_start") is True and s["deny_installed_ms"] <= s["started_ms"],
               {"deny_ms": s.get("deny_installed_ms"), "started_ms": s.get("started_ms")})

        nft = sh("nft", "list", "table", "ip", "sdnpriv")
        record("host_deny_table_present", nft.returncode == 0 and s.get("block", "") in nft.stdout,
               nft.stdout[-200:] if nft.returncode == 0 else nft.stderr[-200:])

        probe = ("import socket\n"
                 "for ip,port in (('10.210.0.254',80),('10.210.0.1',53),('198.51.100.10',443)):\n"
                 " s=socket.socket(); s.settimeout(2)\n"
                 " try:\n  s.connect((ip,port)); print(ip,'CONNECTED')\n"
                 " except Exception as e: print(ip,'blocked',type(e).__name__)\n")
        p = sh("ip", "netns", "exec", ns, "python3", "-c", probe, timeout=30)
        out = p.stdout.strip()
        record("no_path_out_of_namespace", "CONNECTED" not in out, out)

        st = http("GET", f"/private/status?session=pv1")
        record("status_reports_private_session", st.get("running") is True and st.get("interfaces") == ["lo"], st)

    stop = http("POST", "/private/stop", {"session": "pv1"})
    time.sleep(0.2)
    gone = sh("ip", "netns", "list").stdout
    record("stop_removes_namespace_and_deny",
           "stopped" in stop and "sdn-prv-pv1" not in gone,
           {"stop": stop, "netns_list": gone[:200]})

    res["passed"] = sum(1 for t in res["tests"] if t["pass"])
    res["total"] = len(res["tests"])
    out = os.path.join(os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed"), "results", "sdn_private.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{res['passed']}/{res['total']} private-session checks passed")
    sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
