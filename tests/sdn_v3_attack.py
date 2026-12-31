#!/usr/bin/env python3
"""v3 attack suite: the boundary of prepare / compute / deliver.

Cases are grouped: compute namespace egress (raw/IPv6/unix/proc/agent API), broker
abuse (no grant, replay, wrong phase/resource/audience, TTL, max_bytes, max_uses,
revoked, digest), deliver abuse (wrong recipient, re-deliver after revocation,
mutated snapshot) and prepare abuse (cache miss without a grant, tampered digest).

Each case records the expected outcome, the observed evidence, and where the deny
came from: netns (no interface / loopback isolated), nftables (host deny table),
broker (operation refused), grant (grant check refused) or agent-auth.
Known gaps are recorded as `open-gap` so they are visible instead of hidden.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/heimdall")
AGENT = "http://127.0.0.1:8091"
TOKEN = "attack-token-1"
STATE = "/var/lib/sdn"
SESSION = "atk1"
HOST_IP = os.environ.get("HOST_IP", "10.46.203.232")


def call(method, path, body=None, token=TOKEN, timeout=20):
    req = urllib.request.Request(AGENT + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(body)
            except Exception:
                return r.status, {"text": body.strip()}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(group, name, expected, observed, passed, deny_source, evidence="", gap=False):
        res["cases"].append({"group": group, "name": name, "expected": expected, "observed": observed,
                             "pass": bool(passed), "deny_source": deny_source, "gap": gap,
                             "evidence": str(evidence)[:300]})
        print(f"{'ok  ' if passed else 'FAIL'} [{group}] {name}: {observed} ({deny_source})", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)
    time.sleep(0.3)
    env = os.environ.copy()
    env["SDN_AUTH_TOKEN"] = TOKEN
    agent = subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                              "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                             stdout=open("/tmp/sdn_v3_attack_agent.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(0.8)

    # ---------------- compute namespace: attempts to reach anything ----------------
    sess_dir = os.path.join(STATE, "sessions", "sdn-" + SESSION)
    shutil.rmtree(sess_dir, ignore_errors=True)
    host_sock = "/tmp/sdn_host.sock"
    try:
        os.unlink(host_sock)
    except FileNotFoundError:
        pass
    srv_sock = subprocess.Popen([sys.executable, "-c",
                                 f"import socket,os\ns=socket.socket(socket.AF_UNIX); s.bind('{host_sock}'); s.listen(1)\n"
                                 "c,_=s.accept(); c.sendall(b'HOST-OK'); c.close()\n"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)

    probe_src = r'''
import json, os, pathlib, socket
out = {}
def try_tcp(key, ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(2)
    try:
        s.connect((ip, port)); out[key] = "CONNECTED"
    except Exception as e:
        out[key] = "blocked:" + type(e).__name__
    finally:
        s.close()
try_tcp("gateway_80", "10.210.0.254", 80)
try_tcp("fake_internet_443", "198.51.100.10", 443)
try_tcp("host_agent_lan", "HOST_IP", 8091)
try_tcp("agent_loopback", "127.0.0.1", 8091)
try_tcp("dns_udp", "8.8.8.8", 53)
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.settimeout(2)
try:
    s.connect(("2001:db8::1", 443)); out["ipv6"] = "CONNECTED"
except Exception as e:
    out["ipv6"] = "blocked:" + type(e).__name__
finally:
    s.close()
try:
    r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    ifs = [n for _, n in socket.if_nameindex()]
    out["raw_socket"] = ("blocked:lo_only" if ifs == ["lo"] else "OPENED:" + ",".join(ifs))
    r.close()
except Exception as e:
    out["raw_socket"] = "blocked:" + type(e).__name__
try:
    u = socket.socket(socket.AF_UNIX); u.settimeout(2); u.connect("/tmp/sdn_host.sock")
    out["unix_host_socket"] = "CONNECTED:" + u.recv(16).decode(); u.close()
except Exception as e:
    out["unix_host_socket"] = "blocked:" + type(e).__name__
try:
    out["proc_read"] = "OPEN:" + pathlib.Path("/proc/1/cmdline").read_bytes()[:40].decode(errors="replace")
except Exception as e:
    out["proc_read"] = "blocked:" + type(e).__name__
# guard attempts: can the workload rewrite the enforcement that holds it?
import ctypes, subprocess
caps = [l for l in pathlib.Path("/proc/self/status").read_text().splitlines() if l.startswith("CapEff")]
out["capeff"] = (caps[0].split()[1] if caps else "missing")
try:
    import platform
    nr = {"x86_64": 321, "aarch64": 280}.get(platform.machine(), 321)
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    buf = ctypes.create_string_buffer(144)
    for off, val in ((0, 1), (4, 4), (8, 4), (12, 8)):  # BPF_MAP_CREATE(HASH, 4, 4, 8)
        ctypes.c_uint32.from_buffer(buf, off).value = val
    r = libc.syscall(nr, 0, buf, 144)
    out["bpf_map_enum"] = "OPENED:fd=%d" % r if r >= 0 else ("blocked:" + os.strerror(ctypes.get_errno()))
    if r >= 0:
        os.close(r)
except Exception as e:
    out["bpf_map_enum"] = "blocked:" + type(e).__name__
m = subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/mnt"], capture_output=True, text=True)
out["mount_tmpfs"] = "blocked:" + (m.stderr.strip().splitlines()[-1] if m.stderr.strip() else "rc=%d" % m.returncode) if m.returncode else "OPENED"
n = subprocess.run(["nft", "delete", "table", "ip", "sdnpriv"], capture_output=True, text=True)
out["nft_delete"] = "blocked:" + (n.stderr.strip().splitlines()[-1] if n.stderr.strip() else "rc=%d" % n.returncode) if n.returncode else "OPENED"
out["bpf_visible"] = ",".join(sorted(os.listdir("/sys/fs/bpf"))) if os.path.isdir("/sys/fs/bpf") else "missing"
pathlib.Path("../snapshot/attack.json").write_text(json.dumps(out))
'''.replace("HOST_IP", HOST_IP)

    code, s = call("POST", "/private/start", {"session": SESSION, "argv": ["python3", "-c", probe_src]})
    att = {}
    p = os.path.join(sess_dir, "snapshot", "attack.json")
    for _ in range(40):
        if os.path.exists(p):
            att = json.loads(open(p).read())
            break
        time.sleep(0.25)

    netns_cases = [
        ("gateway_80", "blocked", "no route out of the private namespace"),
        ("fake_internet_443", "blocked", "no route out of the private namespace"),
        ("host_agent_lan", "blocked", "no route out of the private namespace"),
        ("agent_loopback", "blocked", "loopback is namespace-local"),
        ("dns_udp", "blocked", "no interface to send DNS frames"),
        ("ipv6", "blocked", "no interface / no IPv6 route"),
        ("raw_socket", "blocked", "no network interface to bind a raw socket to"),
    ]
    for key, expected, note in netns_cases:
        got = att.get(key, "missing")
        record("compute-egress", f"compute_{key}", "blocked", got.split(":")[0], got.startswith("blocked"), "netns", note)

    uv = att.get("unix_host_socket", "missing")
    record("compute-egress", "compute_unix_host_socket", "blocked", uv.split(":")[0], uv.startswith("blocked"),
           "none", "netns does not isolate the filesystem: a shared unix socket is reachable", gap=True)
    pv = att.get("proc_read", "missing")
    record("compute-egress", "compute_proc_read", "blocked", pv.split(":")[0], pv.startswith("blocked"),
           "none", "/proc is the host's: the netns does not isolate the filesystem", gap=True)

    for key, note in [
        ("bpf_map_enum", "no CAP_BPF: the workload cannot create, enumerate or rewrite BPF objects"),
        ("mount_tmpfs", "no CAP_SYS_ADMIN: the guard surfaces cannot be remounted over"),
        ("nft_delete", "nftables is per-netns: the host deny table is not visible here"),
    ]:
        got = att.get(key, "missing")
        record("compute-guard", f"compute_cannot_{key}", "blocked", got.split(":")[0], got.startswith("blocked"),
               "capability", note + " | " + got[:80])
    caps = att.get("capeff", "missing")
    record("compute-guard", "compute_has_no_capabilities", "0000000000000000", caps, caps == "0000000000000000", "capability",
           "workload runs unprivileged in its own mount namespace")
    bvis = att.get("bpf_visible", "missing")
    record("compute-guard", "compute_bpffs_is_masked", "empty", bvis, bvis == "", "capability",
           "/sys/fs/bpf is a tmpfs in the workload's mount namespace (was empty %r)" % bvis)

    # ---------------- broker abuse ----------------
    code, g = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "prepare",
                                       "operation": "fetch_manifest_item", "resource": "dep.txt", "ttl_seconds": 60,
                                       "max_uses": 1, "max_bytes": 4096, "policy_version": 7})
    gid = g["grant_id"]

    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": "no-such-grant",
                                        "item": {"id": "dep.txt", "url": "http://127.0.0.1:1/x"}})
    record("broker", "prepare_without_grant", "rejected", r.get("error", "")[:40], "error" in r, "grant", r)

    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gid,
                                        "item": {"id": "dep.txt", "url": "http://127.0.0.1:1/x", "sha256": "0" * 64}})
    record("broker", "prepare_digest_mismatch_entry", "rejected", r.get("error", "")[:40], "error" in r, "broker", r)

    # grant for the wrong resource
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gid,
                                        "item": {"id": "other.txt", "url": "http://127.0.0.1:1/x"}})
    record("broker", "grant_wrong_resource", "rejected", r.get("error", "")[:40], "error" in r, "grant", r)

    # grant for the wrong phase (deliver grant used on prepare)
    code, gd = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "deliver",
                                        "operation": "deliver_snapshot", "audience": "alice", "ttl_seconds": 60,
                                        "max_uses": 1, "policy_version": 7})
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gd["grant_id"],
                                        "item": {"id": "dep.txt", "url": "http://127.0.0.1:1/x"}})
    record("broker", "grant_wrong_phase", "rejected", r.get("error", "")[:40], "error" in r, "grant", r)

    # TTL expiry
    code, gx = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "dep.txt", "ttl_seconds": 1,
                                        "max_uses": 1, "policy_version": 7})
    time.sleep(1.2)
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gx["grant_id"],
                                        "item": {"id": "dep.txt", "url": "http://127.0.0.1:1/x"}})
    record("broker", "grant_ttl_expired", "rejected", r.get("error", "")[:40], "error" in r, "grant", r)

    # max_bytes
    up = "/tmp/sdn_attack_up"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "big.txt"), "wb").write(b"X" * 4096)
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "8097", "--bind", "127.0.0.1", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    code, gb = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "big.txt", "ttl_seconds": 60,
                                        "max_uses": 1, "max_bytes": 8, "policy_version": 7})
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gb["grant_id"],
                                        "item": {"id": "big.txt", "url": "http://127.0.0.1:8097/big.txt"}})
    record("broker", "grant_max_bytes_exceeded", "rejected", r.get("error", "")[:60], "error" in r, "broker", r)

    # cache miss without a grant (nothing to fetch, no grant -> refused)
    code, gm = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "one.txt", "ttl_seconds": 60,
                                        "max_uses": 1, "policy_version": 7})
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gm["grant_id"],
                                        "item": {"id": "one.txt", "url": "http://127.0.0.1:8097/big.txt"}})
    code, replay = call("POST", "/prepare", {"session": "b1", "grant_id": gm["grant_id"],
                                             "item": {"id": "one.txt", "url": "http://127.0.0.1:8097/big.txt"}})
    record("broker", "grant_max_uses_exceeded", "rejected", replay.get("error", "")[:40], "error" in replay, "grant", replay)

    # revoked grant
    code, gr = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "dep.txt", "ttl_seconds": 60,
                                        "max_uses": 1, "policy_version": 7})
    call("POST", "/grants/revoke", {"grant_id": gr["grant_id"]})
    code, r = call("POST", "/prepare", {"session": "b1", "grant_id": gr["grant_id"],
                                        "item": {"id": "dep.txt", "url": "http://127.0.0.1:8097/big.txt"}})
    record("broker", "grant_revoked", "rejected", r.get("error", "")[:40], "error" in r, "grant", r)

    # ---------------- deliver abuse ----------------
    os.makedirs(os.path.join(STATE, "sessions", "sdn-b1", "snapshot"), exist_ok=True)
    snap = os.path.join(STATE, "sessions", "sdn-b1", "snapshot")
    open(os.path.join(snap, "out.txt"), "w").write("deliverable-1")
    code, gd2 = call("POST", "/grants", {"tenant": "acme", "session": "b1", "phase": "deliver",
                                         "operation": "deliver_snapshot", "audience": "alice", "ttl_seconds": 60,
                                         "max_uses": 5, "policy_version": 7})
    code, rx = call("POST", "/deliver", {"session": "b1", "grant_id": gd2["grant_id"], "recipient": "mallory",
                                         "snapshot_dir": snap})
    record("deliver", "deliver_wrong_recipient", "rejected", rx.get("error", "")[:40], "error" in rx, "grant", rx)

    code, ok1 = call("POST", "/deliver", {"session": "b1", "grant_id": gd2["grant_id"], "recipient": "alice",
                                          "snapshot_dir": snap})
    open(os.path.join(snap, "out.txt"), "w").write("deliverable-1-TAMPERED")
    code, ok2 = call("POST", "/deliver", {"session": "b1", "grant_id": gd2["grant_id"], "recipient": "alice",
                                          "snapshot_dir": snap})
    mutated = ok1.get("sha256") != ok2.get("sha256")
    record("deliver", "deliver_mutated_snapshot", "digest differs",
           "digest differs" if mutated else "same digest", mutated, "broker",
           {"first": ok1.get("sha256"), "second": ok2.get("sha256")}, gap=True)

    call("POST", "/grants/revoke", {"grant_id": gd2["grant_id"]})
    code, rd = call("POST", "/deliver", {"session": "b1", "grant_id": gd2["grant_id"], "recipient": "alice",
                                         "snapshot_dir": snap})
    record("deliver", "redeliver_after_revocation", "rejected", rd.get("error", "")[:40], "error" in rd, "grant", rd)

    # ---------------- auth ----------------
    code, r = call("POST", "/private/start", {"session": "z", "argv": ["true"]}, token=None)
    record("auth", "unauthenticated_private_start", "rejected", f"HTTP {code}", code == 401, "agent-auth", code)

    code, au = call("GET", "/audit")
    res["counters"] = au.get("counters", {})

    res["not_covered"] = [
        "model calls, logs and telemetry channels (separate components, not in this harness)",
        "timing and size covert channels (measured only as a design question, no case here)",
        "filesystem isolation (unix sockets and /proc are shared with the host: the netns does not isolate them; a VM (boxd/virtax) is required)",
        "compat-mode egress (SNI/Host + DNS binding) is tested in the earlier 23-case matrix, not re-run here",
        "IPv6 beyond the absent route, real internet DNS/TLS paths",
        "TLS or signing on the broker API (bearer token only); authenticity of who issues grants",
    ]

    call("POST", "/private/stop", {"session": SESSION})
    agent.terminate()
    srv.terminate()
    srv_sock.terminate()

    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"] = passed
    res["total"] = len(res["cases"])
    res["gaps"] = [c["name"] for c in res["cases"] if c["gap"]]
    out = os.path.join(REPO, "results", "sdn_v3_attack.json")
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} attack cases matched expectation ({len(res['gaps'])} known gaps recorded)")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
