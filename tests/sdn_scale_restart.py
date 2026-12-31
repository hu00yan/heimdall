#!/usr/bin/env python3
"""Scale + controller restart mid-apply.

1. Build a fabric larger than the 240-endpoint sweep (default 6 tenants x 60 = 360
   endpoints across the two nodes), measure bulk install and sample isolation.
2. Repeatedly SIGKILL the controller while an intent apply is in flight, restart it
   from the state file, and check that the directory, the monotonic version and the
   agent convergence all survive; after the loop, isolation must still hold.

Writes results/sdn_scale_restart.json. The egress-b agent must already be running
(scripts/sdn_b_session.sh), egress-a's agent is started by scripts/sdn_scale_restart.sh.
"""
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
CTRL = os.environ.get("SDN_CTRL", "http://127.0.0.1:8090")
RESULTS = f"{REPO}/results/sdn_scale_restart.json"
STATE = "/var/lib/sdn/state.json"
NODES = ["egress-a", "egress-b"]
NODES_FLAG = "egress-a=10.46.203.232=10.210,egress-b=10.35.55.243=10.211"
TENANTS = int(os.environ.get("SCALE_TENANTS", "6"))
PER_TENANT = int(os.environ.get("SCALE_ENDPOINTS", "60"))
ROUNDS = int(os.environ.get("KILL_ROUNDS", "12"))
SAMPLES = int(os.environ.get("SCALE_SAMPLES", "12"))
NODE_ADDR = {"egress-a": "10.46.203.232", "egress-b": "10.35.55.243"}


def http(method, path, body=None, timeout=120, base=CTRL):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()[:200]}


def nsrun(node, netns, argv):
    req = urllib.request.Request(f"http://{NODE_ADDR[node]}:8091/nsrun",
                                 data=json.dumps({"netns": netns, "argv": argv}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def ping_ok(node, netns, ip):
    for _ in range(3):
        r = nsrun(node, netns, ["ping", "-c", "1", "-W", "1", ip])
        if "1 received" in r.get("out", ""):
            return True
    return False


def agent_status(node):
    try:
        with urllib.request.urlopen(f"http://{NODE_ADDR[node]}:8091/status", timeout=4) as r:
            return json.loads(r.read())
    except Exception:  # noqa: BLE001
        return {}


def start_ctrl():
    return subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller",
                             "--listen", "0.0.0.0:8090", "--node", NODES_FLAG, "--state", STATE],
                            stdout=open("/tmp/sdn_scale_restart_ctrl.log", "a"), stderr=subprocess.STDOUT)


def wait_ctrl(timeout_s=15):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        try:
            with urllib.request.urlopen(CTRL + "/status", timeout=2) as r:
                if r.status == 200:
                    return (time.time() - t0) * 1000
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.1)
    return None


def wait_converge(timeout_s=30):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        c = http("GET", "/status")
        v = c.get("version")
        if v and all(agent_status(n).get("version") == v for n in NODES):
            return (time.time() - t0) * 1000, v
        time.sleep(0.15)
    return None, None


def isolation(tenants, per_tenant, ips, node_of, n):
    random.seed(11)
    same_ok = cross_denied = 0
    for _ in range(n):
        t = random.choice(tenants)
        src = f"{t}:ep-{random.randrange(per_tenant)}"
        dst_same = f"{t}:ep-{random.randrange(per_tenant)}"
        while dst_same == src:
            dst_same = f"{t}:ep-{random.randrange(per_tenant)}"
        other = random.choice([x for x in tenants if x != t])
        dst_other = f"{other}:ep-{random.randrange(per_tenant)}"
        if ping_ok(node_of[src], "sdn-" + src.replace(":", "-"), ips[dst_same]):
            same_ok += 1
        if not ping_ok(node_of[src], "sdn-" + src.replace(":", "-"), ips[dst_other]):
            cross_denied += 1
    return f"{same_ok}/{n}", f"{cross_denied}/{n}"


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "tenants": TENANTS, "endpoints_per_tenant": PER_TENANT, "rounds": ROUNDS}
    tenants = [f"t{i}" for i in range(TENANTS)]
    segments = {t: {"base": 30 + i, "vni": 200 + i} for i, t in enumerate(tenants)}
    intent = {"tenants": tenants, "segments": segments, "reachability": [], "services": [],
              "egress": {t: [] for t in tenants}, "backend": os.environ.get("SDN_BACKEND", "nftables")}

    subprocess.run(["pkill", "-9", "-f", "sdnbin --mode controller"], capture_output=True)
    time.sleep(0.3)
    if os.path.exists(STATE):
        os.remove(STATE)
    ctrl = start_ctrl()
    res["ctrl_start_ms"] = wait_ctrl()
    r = http("PUT", "/intent", intent)
    res["intent_apply_ms"] = r.get("install_ms")

    t0 = time.time()
    ips, node_of = {}, {}
    for ti, t in enumerate(tenants):
        for k in range(PER_TENANT):
            idn = f"{t}:ep-{k}"
            node = NODES[(ti + k) % 2]
            r = http("POST", "/identities", {"id": idn, "tenant": t, "node": node, "defer": True}, timeout=30)
            ips[idn] = r["identity"]["ip"]
            node_of[idn] = node
    res["register_all_ms"] = round((time.time() - t0) * 1000, 1)
    t0 = time.time()
    push = http("PUT", "/intent", intent, timeout=300)
    res["push_all_install_ms"] = round((time.time() - t0) * 1000, 1)
    res["push_all_reported_ms"] = push.get("install_ms")
    res["endpoints_total"] = len(ips)

    same1, cross1 = isolation(tenants, PER_TENANT, ips, node_of, SAMPLES)
    res["isolation_before"] = {"same_tenant": same1, "cross_tenant_blocked": cross1}

    # ---- kill the controller mid-apply, repeatedly ----
    rounds = []
    for i in range(ROUNDS):
        it = json.loads(json.dumps(intent))
        if i % 2 == 0:
            it["reachability"] = [{"from": "t0", "to": "t1", "ports": [5432]}]
        out = {}

        def do_put():
            t = time.time()
            out["r"] = http("PUT", "/intent", it, timeout=60)
            out["ms"] = round((time.time() - t) * 1000, 1)

        before_conf = {n: agent_status(n).get("confirmed_ms", 0) for n in NODES}
        th = threading.Thread(target=do_put, daemon=True)
        t0 = time.time()
        th.start()
        time.sleep(random.uniform(0.01, 0.08))
        ctrl.send_signal(signal.SIGKILL)
        ctrl.wait(timeout=10)
        out["killed_after_ms"] = round((time.time() - t0) * 1000, 1)
        th.join(timeout=20)
        out["put_rc"] = "error" if "error" in out.get("r", {}) else ("ok" if out.get("r") else "no_response")
        out["put_ms"] = out.get("ms")

        # the state file must still be valid JSON with the full directory
        try:
            st = json.load(open(STATE))
            out["identities_after_kill"] = len(st.get("identities") or {})
            out["state_valid"] = out["identities_after_kill"] == len(ips)
        except Exception as e:  # noqa: BLE001
            out["state_valid"] = False
            out["state_error"] = str(e)[:120]
            out["identities_after_kill"] = None

        ctrl = start_ctrl()
        out["restart_up_ms"] = wait_ctrl()
        conv_ms, v = wait_converge()
        out["converge_ms"] = conv_ms
        out["version"] = v
        # the restarted controller must re-push: both agents report a fresh confirmed_ms
        t0 = time.time()
        repushed = False
        while time.time() - t0 < 20:
            if all(agent_status(n).get("confirmed_ms", 0) > before_conf[n] for n in NODES):
                repushed = True
                break
            time.sleep(0.15)
        out["repush_ms"] = round((time.time() - t0) * 1000, 1) if repushed else None
        out["repushed"] = repushed
        rounds.append(out)
        print(json.dumps(out), flush=True)
        if not out.get("state_valid"):
            break

    res["kill_rounds"] = rounds
    res["restarts"] = len(rounds)
    res["state_intact_every_round"] = all(r.get("state_valid") for r in rounds)
    res["converged_every_round"] = all(r.get("converge_ms") is not None for r in rounds)
    res["repushed_every_round"] = all(r.get("repushed") for r in rounds)

    # a normal policy change after all the restarts must still land on both nodes
    fin = json.loads(json.dumps(intent))
    fin["reachability"] = [{"from": "t0", "to": "t1", "ports": [5432]}]
    t0 = time.time()
    fr = http("PUT", "/intent", fin, timeout=120)
    res["post_restart_apply_ms"] = round((time.time() - t0) * 1000, 1)
    res["post_restart_apply_version"] = fr.get("version")
    conv2, v2 = wait_converge()
    res["post_restart_converge_ms"] = conv2
    res["post_restart_ok"] = fr.get("version") is not None and conv2 is not None

    # after the kill loop: the fabric must still enforce tenant isolation
    same2, cross2 = isolation(tenants, PER_TENANT, ips, node_of, SAMPLES)
    res["isolation_after"] = {"same_tenant": same2, "cross_tenant_blocked": cross2}

    c = http("GET", "/identities")
    res["identities_after"] = len(c) if isinstance(c, dict) else None

    ctrl.terminate()
    with open(RESULTS, "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps({k: res[k] for k in ("endpoints_total", "push_all_install_ms", "isolation_before",
                                          "state_intact_every_round", "converged_every_round",
                                          "repushed_every_round", "post_restart_ok", "isolation_after")}, indent=2))
    ok = (res["state_intact_every_round"] and res["converged_every_round"] and res["repushed_every_round"]
          and res["post_restart_ok"]
          and same2 == f"{SAMPLES}/{SAMPLES}" and cross2 == f"{SAMPLES}/{SAMPLES}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
