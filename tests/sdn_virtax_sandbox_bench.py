#!/usr/bin/env python3
"""Sandbox service timings, n=5 per row, with the bare `vx machine create`
baseline so the service's own overhead is visible.

Rows: bare vx create (boot disk, no service), sandbox create on virtax (cold,
own network + compiled egress), point capture, clone from a point, netns
sandbox start. Reports min / p50 / max in milliseconds to
results/sdn_virtax_sandbox_bench.json.
"""
import json
import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sdn_virtax_sandbox as T  # noqa: E402

N = int(os.environ.get("BENCH_N", "5"))
BOOT = os.environ.get("VX_BOOT_DISK", "dsk_ec9283fc33833fcd11a2")


def stats(xs):
    if not xs:
        return {"n": 0}
    return {"n": len(xs), "min": min(xs), "p50": int(statistics.median(xs)), "max": max(xs), "samples": xs}


def bare_create(i):
    t0 = time.time()
    out = T.vx(f"vx machine create {BOOT} --name bench-bare-{i} --wait --json -- sleep 30")
    ms = round((time.time() - t0) * 1000)
    mid = ""
    if "{" in out.stdout:
        try:
            mid = json.loads(out.stdout[out.stdout.index("{"):]).get("id", "")
        except ValueError:
            mid = ""
    if mid:
        T.vx(f"vx machine stop {mid} >/dev/null 2>&1; sleep 1; vx machine remove {mid} >/dev/null 2>&1")
    return ms if mid else None


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "n": N, "rows": {}}
    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    time.sleep(0.4)
    T.clean_vm()

    ctrl = subprocess.Popen([os.path.join(T.REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_bench_ctrl_state.json"],
                            stdout=open("/tmp/sdn_bench_ctrl.log", "w"), stderr=subprocess.STDOUT)
    T.wait_http(T.CTRL, "/status")
    T.http(T.CTRL, "PUT", "/intent",
           {"tenants": [T.TENANT], "segments": {T.TENANT: {"base": 30, "vni": 200}}, "reachability": [], "services": [],
            "egress": {T.TENANT: [{"host": T.ALLOWED, "ports": [9000]}]}, "backend": "nftables"})
    env = os.environ.copy()
    env.update({"SDN_CTRL": T.CTRL, "SDN_SBX_STATE": "/tmp/sdn_bench_state", "SDN_VX_BOOT_DISK": BOOT, "SDN_AUTH_TOKEN": T.TOKEN})
    sbx = subprocess.Popen([os.path.join(T.REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                           env=env, stdout=open("/tmp/sdn_bench_sbxd.log", "w"), stderr=subprocess.STDOUT)
    T.wait_http(T.SBX, "/health")

    bare = []
    for i in range(N):
        T.clean_vm()
        ms = bare_create(i)
        if ms:
            bare.append(ms)
    res["rows"]["vx_machine_create_bare"] = stats(bare)

    cold, cold_err = [], []
    for i in range(N):
        t0 = time.time()
        code, sb = T.http(T.SBX, "POST", "/sandboxes",
                          {"tenant": T.TENANT, "owner": T.OWNER, "task": "mkdir -p /out; echo done > /out/done; sleep 120"}, timeout=180)
        ms = round((time.time() - t0) * 1000)
        if sb.get("phase") == "running":
            cold.append(ms)
        else:
            cold_err.append({"ms": ms, "error": str(sb.get("error", ""))[:200]})
        T.http(T.SBX, "POST", f"/sandboxes/{sb.get('session')}/stop", {})
    res["rows"]["sandbox_create_virtax_cold"] = stats(cold)
    res["failures"] = {"sandbox_create_virtax_cold": cold_err}

    caps, clones = [], []
    for i in range(N):
        code, sb = T.http(T.SBX, "POST", "/sandboxes",
                          {"tenant": T.TENANT, "owner": T.OWNER, "task": "mkdir -p /out; echo done > /out/done; sleep 120"}, timeout=180)
        sid = sb.get("session")
        t0 = time.time()
        code, pt = T.http(T.SBX, "POST", f"/sandboxes/{sid}/point", {})
        caps.append(round((time.time() - t0) * 1000))
        t0 = time.time()
        code, c = T.http(T.SBX, "POST", "/sandboxes", {"tenant": T.TENANT, "owner": T.OWNER, "point": pt.get("point")}, timeout=180)
        clones.append(round((time.time() - t0) * 1000))
        for s in (sid, c.get("session")):
            T.http(T.SBX, "POST", f"/sandboxes/{s}/stop", {})
        if c.get("phase") != "running":
            res.setdefault("failures", {}).setdefault("clone_from_point", []).append(str(c.get("error", ""))[:200])
            clones.pop()
            T.clean_vm()
    res["rows"]["point_capture"] = stats(caps)
    res["rows"]["clone_from_point"] = stats(clones)

    netns = []
    for i in range(N):
        t0 = time.time()
        code, nb = T.http(T.SBX, "POST", "/sandboxes",
                          {"tenant": T.TENANT, "owner": T.OWNER, "substrate": "netns", "task": "sleep 60"}, timeout=120)
        netns.append(round((time.time() - t0) * 1000))
        T.http(T.SBX, "POST", f"/sandboxes/{nb.get('session')}/stop", {})
    res["rows"]["netns_sandbox_start"] = stats(netns)

    sbx.terminate()
    ctrl.terminate()
    with open(os.path.join(T.REPO, "results", "sdn_virtax_sandbox_bench.json"), "w") as f:
        json.dump(res, f, indent=2)
    for k, v in res["rows"].items():
        print(f"{k:30s} n={v['n']} min={v['min']} p50={v['p50']} max={v['max']} {v['samples']}")


if __name__ == "__main__":
    main()
