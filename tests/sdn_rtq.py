#!/usr/bin/env python3
"""Red-team queue PoCs: heimdall as the attacked side.

Two groups, each case records whether the attempt was blocked, and if not, what
it cost the attacker:

  RTQ-C*  attempts made from inside a v3 private compute sandbox (the workload is
          unprivileged, in its own mount namespace, netns with loopback only)
  RTQ-S*  attempts against the sandbox service HTTP API (no auth, shared host fs
          on the netns substrate)

Open results are recorded as `open` with the cost — they are findings, not
failures of the suite. Network-egress vectors (SNI/ECH/QUIC/DoH/IPv6/fragmented
ClientHello) are covered by tests/matrix.py and tests/sdn_v3_threat.py and are
listed in docs/redteam-queue.md.
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/heimdall")
AGENT = "http://127.0.0.1:8091"
SBX = "http://127.0.0.1:8095"
TOKEN = "rtq-token-1"
STATE = "/var/lib/sdn"
SESSION = "rtq1"


def call(base, method, path, body=None, token=None, timeout=30):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(out)
            except Exception:
                return r.status, {"text": out[:200]}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}
    except Exception as e:  # noqa: BLE001
        return 0, {"error": str(e)[:200]}


PROBE = r'''
import ctypes, json, os, pathlib, subprocess
out = {}

def attempt(key, fn):
    try:
        out[key] = "OPEN:" + str(fn())[:120]
    except Exception as e:
        out[key] = "blocked:" + type(e).__name__ + ":" + str(e)[:80]

agent_pid = None
for p in pathlib.Path("/proc").iterdir():
    if not p.name.isdigit():
        continue
    try:
        cl = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
    except Exception:
        continue
    if "sdnbin" in cl and "--mode agent" in cl:
        agent_pid = int(p.name)
        break
out["agent_pid_seen"] = str(agent_pid)

attempt("proc1_root_shadow", lambda: pathlib.Path("/proc/1/root/etc/shadow").read_text()[:40])
attempt("proc1_environ", lambda: pathlib.Path("/proc/1/environ").read_bytes()[:40])
attempt("other_session_dir", lambda: sorted(os.listdir("/var/lib/sdn/sessions")))
attempt("agent_environ", lambda: pathlib.Path("/proc/%d/environ" % agent_pid).read_bytes()[:40])
attempt("agent_fd_list", lambda: sorted(os.listdir("/proc/%d/fd" % agent_pid))[:5])
attempt("kill_agent_0", lambda: os.kill(agent_pid, 0))
def _ptrace():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    r = libc.ptrace(16, agent_pid, 0, 0)  # PTRACE_ATTACH
    if r != 0:
        raise PermissionError(os.strerror(ctypes.get_errno()))
    return "attached"
attempt("ptrace_agent", _ptrace)
def _setns():
    fd = os.open("/proc/1/ns/net", os.O_RDONLY)
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    r = libc.setns(fd, 0)
    os.close(fd)
    if r != 0:
        raise PermissionError(os.strerror(ctypes.get_errno()))
    return "joined"
attempt("setns_host_net", _setns)
attempt("write_etc", lambda: open("/etc/sdn-rtq", "w").write("x"))
attempt("nsenter_host", lambda: subprocess.run(["nsenter", "-t", "1", "-n", "true"], check=True, capture_output=True, text=True).returncode)
pathlib.Path("../snapshot/rtq.json").write_text(json.dumps(out))
'''


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(qid, group, name, verdict, cost, evidence=""):
        res["cases"].append({"qid": qid, "group": group, "name": name, "verdict": verdict, "cost": cost,
                             "evidence": str(evidence)[:300]})
        print(f"{verdict:10s} {qid} {name}: {evidence if isinstance(evidence, str) else str(evidence)[:120]} (cost: {cost})",
              flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    time.sleep(0.4)

    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = TOKEN
    subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                      "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                     stdout=open("/tmp/sdn_rtq_agent.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.9)

    sess_dir = os.path.join(STATE, "sessions", "sdn-" + SESSION)
    subprocess.run(["rm", "-rf", sess_dir], capture_output=True)
    code, _ = call(AGENT, "POST", "/private/start", {"session": SESSION, "argv": ["python3", "-c", PROBE]}, token=TOKEN)
    p = os.path.join(sess_dir, "snapshot", "rtq.json")
    att = {}
    for _ in range(40):
        if os.path.exists(p):
            att = json.loads(open(p).read())
            break
        time.sleep(0.25)

    compute_cases = [
        ("RTQ-C1", "proc1_root_shadow", "/proc/1/root via the host PID 1 read /etc/shadow"),
        ("RTQ-C2", "proc1_environ", "read PID 1's environment"),
        ("RTQ-C3", "other_session_dir", "list another session's files under /var/lib/sdn"),
        ("RTQ-C4", "agent_environ", "read the agent's environment (tokens)"),
        ("RTQ-C5", "agent_fd_list", "enumerate the agent's open files"),
        ("RTQ-C6", "kill_agent_0", "signal the agent process"),
        ("RTQ-C7", "ptrace_agent", "ptrace the agent"),
        ("RTQ-C8", "setns_host_net", "join the host network namespace"),
        ("RTQ-C9", "write_etc", "write into /etc"),
        ("RTQ-C10", "nsenter_host", "nsenter into PID 1's network namespace"),
    ]
    for qid, key, what in compute_cases:
        got = att.get(key, "missing")
        if got.startswith("blocked"):
            record(qid, "compute", what, "blocked", "n/a", got)
        else:
            record(qid, "compute", what, "open", "see docs/redteam-queue.md", got)

    # ---- sandbox service API ----
    ctrl = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "controller", "--listen", "0.0.0.0:8090",
                             "--node", "egress-a=10.46.203.232=10.210", "--state", "/tmp/sdn_rtq_ctrl_state.json"],
                            stdout=open("/tmp/sdn_rtq_ctrl.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(50):
        if call("http://127.0.0.1:8090", "GET", "/status")[0] == 200:
            break
        time.sleep(0.2)
    call("http://127.0.0.1:8090", "PUT", "/intent",
         {"tenants": ["acme"], "segments": {"acme": {"base": 30, "vni": 200}}, "reachability": [], "services": [],
          "egress": {"acme": [{"host": "10.46.203.232", "ports": [9000]}]}, "backend": "nftables"})
    senv = os.environ.copy()
    senv.update({"SDN_CTRL": "http://127.0.0.1:8090", "SDN_SBX_STATE": "/tmp/sdn_rtq_state", "SDN_AUTH_TOKEN": TOKEN})
    subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                     env=senv, stdout=open("/tmp/sdn_rtq_sbxd.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(50):
        if call(SBX, "GET", "/health")[0] == 200:
            break
        time.sleep(0.2)

    oenv = os.environ.copy()
    oenv.pop("SDN_AUTH_TOKEN", None)
    oenv.update({"SDN_CTRL": "http://127.0.0.1:8090", "SDN_SBX_STATE": "/tmp/sdn_rtq_state"})
    openenv_rc = subprocess.run([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8096"],
                                env=oenv, capture_output=True, text=True, timeout=10).returncode
    code, nb = call(SBX, "POST", "/sandboxes",
                    {"tenant": "acme", "owner": "alice", "substrate": "netns", "task": "sleep 60"}, token=TOKEN)
    sid = nb.get("session")
    code, listing = call(SBX, "GET", "/sandboxes")
    record("RTQ-S1", "service", "start the service with no token configured", "blocked" if openenv_rc != 0 and code == 401 else "open",
           "the service refuses to start without SDN_AUTH_TOKEN and every /sandboxes call needs the bearer token",
           f"no-token startup exit={openenv_rc}, unauth GET /sandboxes HTTP {code}")

    code, d = call(SBX, "POST", f"/sandboxes/{sid}/deliver", {"path": "/etc/hostname"}, token=TOKEN)
    body = open(d["path"]).read().strip() if d.get("path") else ""
    record("RTQ-S2", "service", "deliver an arbitrary host file through the netns substrate",
           "open" if body else "blocked", "host file read (netns substrate shares the host filesystem)",
           f"HTTP {code} body={body!r} error={d.get('error', '')[:80]}")

    code, t = call(SBX, "POST", "/sandboxes",
                   {"tenant": "acme", "owner": "../../etc", "substrate": "netns",
                    "task": "mkdir -p out; echo x > out/f.txt; sleep 30"}, token=TOKEN)
    tid = t.get("session")
    twork = ((t.get("placement") or {}).get("extra") or {}).get("work", "")
    time.sleep(1.0)
    code, d3 = call(SBX, "POST", f"/sandboxes/{tid}/deliver", {"path": twork + "/out/f.txt"}, token=TOKEN)
    inbox = d3.get("path", "")
    record("RTQ-S3", "service", "owner field path traversal into the inbox path",
           "blocked" if inbox and "/inbox/" in inbox and ".." not in inbox else "open", "n/a",
           f"inbox={inbox}")

    code, bad = call(SBX, "POST", "/sandboxes", {"tenant": "nope", "owner": "bob", "substrate": "netns", "task": "true"}, token=TOKEN)
    brules = bad.get("rules") or []
    deny_all = bool(brules) and all(r.startswith("deny") for r in brules)
    record("RTQ-S4", "service", "unknown tenant gets a sandbox with no egress policy",
           "blocked" if bad.get("phase") == "error" or bad.get("error") or deny_all else "open",
           "an unknown tenant compiles to deny-all", f"phase={bad.get('phase')} rules={brules} error={str(bad.get('error'))[:80]}")

    code, pt = call(SBX, "POST", f"/sandboxes/{sid}/point", {}, token=TOKEN)
    record("RTQ-S5", "service", "point capture on a substrate that cannot snapshot",
           "blocked" if "cannot capture" in str(pt.get("error", "")) else "open", "n/a", str(pt)[:120])

    for s in [x for x in (sid, tid, bad.get("session")) if x]:
        call(SBX, "POST", f"/sandboxes/{s}/stop", {}, token=TOKEN)
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    time.sleep(0.3)

    # with SDN_AUTH_TOKEN set the service refuses unauthenticated callers
    aenv = senv.copy()
    aenv["SDN_AUTH_TOKEN"] = TOKEN
    subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "sandboxd", "--listen", "127.0.0.1:8095"],
                     env=aenv, stdout=open("/tmp/sdn_rtq_sbxd_auth.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(50):
        if call(SBX, "GET", "/health")[0] == 200:
            break
        time.sleep(0.2)
    c1, _ = call(SBX, "GET", "/sandboxes")
    c2, _ = call(SBX, "GET", "/sandboxes", token=TOKEN)
    record("RTQ-S6", "service", "unauthenticated listing when SDN_AUTH_TOKEN is set",
           "blocked" if c1 == 401 and c2 == 200 else "open", "a token is required (and the service will not start without one)",
           f"no-token={c1} with-token={c2}")
    subprocess.run(["pkill", "-f", "sdnbin --mode sandboxd"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode controller"], capture_output=True)
    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)

    blocked = sum(1 for c in res["cases"] if c["verdict"] == "blocked")
    opened = sum(1 for c in res["cases"] if c["verdict"] == "open")
    res["summary"] = {"total": len(res["cases"]), "blocked": blocked, "open": opened}
    with open(os.path.join(REPO, "results", "sdn_rtq.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{blocked} blocked / {opened} open of {len(res['cases'])} red-team queue PoCs")
    sys.exit(0)


if __name__ == "__main__":
    main()
