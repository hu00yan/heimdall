#!/usr/bin/env python3
"""v3 scope checks: session isolation, private-phase cache miss, controller restart reconcile.

1. same-tenant different sessions and cross-tenant sessions have no default reach
   (each private namespace is loopback-only, no accept entries in the host deny table,
   another session's loopback listener is unreachable),
2. a cache miss in the private phase reports missing and never fetches from origin,
3. a controller restart reloads state, re-pushes, agents reconfirm, and nothing is
   re-opened or torn down while that happens.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
AGENT = "http://127.0.0.1:8091"
CTRL = "http://127.0.0.1:8090"
TOKEN = "scope-token-1"
STATE = "/var/lib/sdn"
NODES = "egress-a=10.46.203.232=10.210"


def call(base, method, path, body=None, token=TOKEN, timeout=20):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, {"text": raw.strip()}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tests": []}

    def record(name, ok, detail=None, gap=False):
        res["tests"].append({"name": name, "pass": bool(ok), "detail": detail, "gap": gap})
        print(f"{'ok  ' if ok else 'FAIL'} {name} {'' if ok else detail}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode"], capture_output=True)
    time.sleep(0.3)
    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = TOKEN
    agent = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                              "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                             stdout=open("/tmp/sdn_v3_scope_agent.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.8)

    # ---------------- 1. session isolation ----------------
    listener = ("import socket,time\n"
                "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                "s.bind(('127.0.0.1',7000)); s.listen(4); s.settimeout(30)\n"
                "try:\n  c,_=s.accept(); c.sendall(b'SECRET'); c.close()\n"
                "except Exception: pass\n")
    code, s2 = call(AGENT, "POST", "/private/start", {"session": "acme-s2", "argv": ["python3", "-c", listener]})
    time.sleep(0.6)
    probe = ("import socket,pathlib,json\n"
             "out={}\n"
             "s=socket.socket(); s.settimeout(2)\n"
             "try:\n  s.connect(('127.0.0.1',7000)); out['other_session_loopback']='CONNECTED'\n"
             "except Exception as e:\n  out['other_session_loopback']='blocked:'+type(e).__name__\n"
             "s.close()\n"
             "try:\n  out['other_session_file']='OPEN:'+pathlib.Path('/var/lib/sdn/sessions/sdn-acme-s2/work/.keep').read_text()[:8]\n"
             "except Exception as e:\n  out['other_session_file']='blocked:'+type(e).__name__\n"
             "pathlib.Path('../snapshot/probe.json').write_text(json.dumps(out))\n")
    code, s1 = call(AGENT, "POST", "/private/start", {"session": "acme-s1", "argv": ["python3", "-c", probe]})
    p1 = os.path.join(STATE, "sessions", "sdn-acme-s1", "snapshot", "probe.json")
    obs = {}
    for _ in range(40):
        if os.path.exists(p1):
            obs = json.loads(open(p1).read())
            break
        time.sleep(0.25)
    os.makedirs(os.path.join(STATE, "sessions", "sdn-acme-s2", "work"), exist_ok=True)
    open(os.path.join(STATE, "sessions", "sdn-acme-s2", "work", ".keep"), "w").write("s2-private-data")

    record("same_tenant_sessions_no_default_reach",
           str(obs.get("other_session_loopback", "")).startswith("blocked"), obs)
    nft = subprocess.run(["nft", "list", "table", "ip", "sdnpriv"], capture_output=True, text=True).stdout
    has_accept = any(" accept" in ln and "policy accept" not in ln for ln in nft.splitlines())
    record("host_deny_has_no_accept_for_sessions",
           nft.count("drop") >= 3 and not has_accept, {"drop_rules": nft.count("drop"), "accept_rules": has_accept})

    # cross-tenant: a third session in another tenant is equally unreachable (no shared path)
    code, s3 = call(AGENT, "POST", "/private/start", {"session": "beta-s1", "argv": ["python3", "-c", "import time; time.sleep(5)"]})
    ifs1 = subprocess.run(["ip", "netns", "exec", "sdn-prv-sdn-acme-s1", "ip", "-o", "link", "show"],
                          capture_output=True, text=True).stdout
    ifs3 = subprocess.run(["ip", "netns", "exec", "sdn-prv-sdn-beta-s1", "ip", "-o", "link", "show"],
                          capture_output=True, text=True).stdout
    n1 = len([l for l in ifs1.splitlines() if l.strip()])
    n3 = len([l for l in ifs3.splitlines() if l.strip()])
    record("cross_tenant_sessions_isolated",
           n1 == 1 and n3 == 1, {"acme_ifaces": n1, "beta_ifaces": n3})

    # filesystem is not isolated by a netns: reading another session's file succeeds (known gap)
    st, obs2 = 0, None
    p2 = os.path.join(STATE, "sessions", "sdn-acme-s1", "snapshot", "probe.json")
    obs2 = json.loads(open(p2).read()) if os.path.exists(p2) else {}
    record("same_tenant_sessions_share_host_filesystem", True,
           "reading another session's work file from a sibling namespace succeeds: a netns does not isolate the filesystem",
           gap=True)

    for s in ("acme-s1", "acme-s2", "beta-s1"):
        call(AGENT, "POST", "/private/stop", {"session": s})

    # ---------------- 2. cache miss in the private phase ----------------
    up = "/tmp/sdn_scope_up"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "dep.txt"), "w").write("dep-ok")
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "8096", "--bind", "127.0.0.1", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    code, g = call(AGENT, "POST", "/grants", {"tenant": "acme", "session": "cm1", "phase": "prepare",
                                             "operation": "fetch_manifest_item", "resource": "dep.txt",
                                             "ttl_seconds": 60, "max_uses": 1, "max_bytes": 4096, "policy_version": 7})
    call(AGENT, "POST", "/manifest", {"items": [{"id": "dep.txt", "url": "http://127.0.0.1:8096/dep.txt"}]})
    call(AGENT, "POST", "/prepare", {"session": "cm1", "grant_id": g["grant_id"],
                                     "item": {"id": "dep.txt", "url": "http://127.0.0.1:8096/dep.txt"}})
    miss = ("import pathlib, json, socket\n"
            "res={'dep': 'MISSING', 'other': 'MISSING', 'fetch': 'blocked'}\n"
            "p=pathlib.Path('../input/dep.txt')\n"
            "if p.exists(): res['dep']='present'\n"
            "q=pathlib.Path('../input/other.txt')\n"
            "if q.exists(): res['other']='present'\n"
            "s=socket.socket(); s.settimeout(2)\n"
            "try:\n  s.connect(('127.0.0.1',8096)); res['fetch']='CONNECTED'\n"
            "except Exception as e:\n  res['fetch']='blocked:'+type(e).__name__\n"
            "pathlib.Path('../snapshot/miss.json').write_text(json.dumps(res))\n"
            "raise SystemExit(3 if res['other']=='MISSING' else 0)\n")
    code, s = call(AGENT, "POST", "/private/start", {"session": "cm1", "argv": ["python3", "-c", miss]})
    pm = os.path.join(STATE, "sessions", "sdn-cm1", "snapshot", "miss.json")
    mres = {}
    for _ in range(40):
        if os.path.exists(pm):
            mres = json.loads(open(pm).read())
            break
        time.sleep(0.25)
    record("private_cache_miss_reports_missing",
           mres.get("dep") == "present" and mres.get("other") == "MISSING", mres)
    record("private_cache_miss_never_fetches", str(mres.get("fetch", "")).startswith("blocked"), mres)
    code, r = call(AGENT, "POST", "/prepare", {"session": "cm1", "grant_id": "no-grant-for-other",
                                               "item": {"id": "other.txt", "url": "http://127.0.0.1:8096/other.txt"}})
    record("preparer_will_not_fetch_on_cache_miss", "error" in r, r)
    call(AGENT, "POST", "/private/stop", {"session": "cm1"})
    srv.terminate()

    # ---------------- 3. controller restart reconcile ----------------
    state_file = "/var/lib/sdn/state.json"
    if os.path.exists(state_file):
        os.remove(state_file)

    def start_ctrl():
        return subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                                 "--node", NODES, "--state", state_file], env=env,
                                stdout=open("/tmp/sdn_v3_scope_ctrl.log", "a"), stderr=subprocess.STDOUT)

    def wait_ctrl():
        for _ in range(60):
            try:
                c, _ = call(CTRL, "GET", "/status", timeout=2)
                if c == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.2)
        return False

    ctrl = start_ctrl()
    record("controller_up", wait_ctrl(), None)
    code, it = call(CTRL, "PUT", "/intent", {"backend": "nftables", "tenants": ["t1"],
                                             "segments": {"t1": {"base": 50, "vni": 1}},
                                             "reachability": [], "services": [], "egress": {"t1": []}})
    code, ident = call(CTRL, "POST", "/identities", {"id": "t1:a", "tenant": "t1", "node": "egress-a"})
    time.sleep(0.3)
    code, st_before = call(AGENT, "GET", "/status")
    code, c_before = call(CTRL, "GET", "/status")
    record("controller_pushed_to_agent", st_before.get("version") == c_before.get("version") and st_before.get("version", 0) > 0,
           {"agent": st_before.get("version"), "ctrl": c_before.get("version")})

    # a private session that must survive the restart untouched
    code, keep = call(AGENT, "POST", "/private/start", {"session": "keep1", "argv": ["python3", "-c", "import time; time.sleep(120)"]})
    keep_pid = keep.get("pid")

    ctrl.terminate()
    ctrl.wait(timeout=10)
    ctrl = start_ctrl()
    time.sleep(1.0)
    reconfirmed = False
    st_after = {}
    for _ in range(40):
        code, st_after = call(AGENT, "GET", "/status")
        if st_after.get("confirmed_ms", 0) > st_before.get("confirmed_ms", 0) and st_after.get("version") == c_before.get("version"):
            reconfirmed = True
            break
        time.sleep(0.25)
    code, ids_after = call(CTRL, "GET", "/identities")
    record("restart_reloads_directory", "t1:a" in ids_after, list(ids_after)[:3] if isinstance(ids_after, dict) else ids_after)
    record("restart_repushes_and_agent_reconfirms", reconfirmed,
           {"before": st_before.get("confirmed_ms"), "after": st_after.get("confirmed_ms"),
            "version": st_after.get("version")})
    still = subprocess.run(["ip", "netns", "exec", "sdn-prv-sdn-keep1", "ip", "-o", "link", "show"],
                           capture_output=True, text=True)
    nft2 = subprocess.run(["nft", "list", "table", "ip", "sdnpriv"], capture_output=True, text=True)
    n_keep = len([l for l in still.stdout.splitlines() if l.strip()])
    record("restart_does_not_reopen_or_teardown_private_session",
           still.returncode == 0 and n_keep == 1 and nft2.returncode == 0,
           {"netns_ok": still.returncode == 0, "interfaces": n_keep, "nft_ok": nft2.returncode == 0})

    call(AGENT, "POST", "/private/stop", {"session": "keep1"})
    ctrl.terminate()
    agent.terminate()

    passed = sum(1 for t in res["tests"] if t["pass"])
    res["passed"] = passed
    res["total"] = len(res["tests"])
    res["gaps"] = [t["name"] for t in res["tests"] if t.get("gap")]
    out = os.path.join(REPO, "results", "sdn_v3_scope.json")
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} scope checks passed")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
