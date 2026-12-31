#!/usr/bin/env python3
"""Auth hardening: TLS on the control API, per-tenant tokens, token rotation.

Starts a local agent with a lab CA (scripts/sdn_tls.sh), an admin token, a read
token and tenant tokens, then checks:
  - plain HTTP is refused, HTTPS verifies against the CA, an unknown CA fails
  - read token: GET observability only
  - tenant token: grants/prepare/deliver for its own tenant only, everything else 403
  - rotation: the previous token keeps working during the grace window, then stops
Writes results/sdn_v3_auth.json.
"""
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.environ.get("REPO", "/home/boxd/egress/repo/boxd-egress-testbed")
CA = os.path.join(REPO, "certs", "sdn-ca.pem")
STATE = "/var/lib/sdn"
ADMIN_NEW, ADMIN_OLD = "admin-new-1", "admin-old-1"
READ = "read-1"
TOK_ACME, TOK_BETA = "acme-tok-1", "beta-tok-1"


def call(method, path, body=None, token=None, scheme="https", timeout=20):
    ctx = ssl.create_default_context(cafile=CA) if scheme == "https" else None
    req = urllib.request.Request(f"{scheme}://127.0.0.1:8091{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"} if body is not None else {})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read().decode(errors="replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, {"text": raw}
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}
    except Exception as e:  # noqa: BLE001
        return 0, {"error": type(e).__name__ + ": " + str(e)[:120]}


def start_agent(env_extra):
    env = os.environ.copy()
    env.update(env_extra)
    return subprocess.Popen([os.path.join(REPO, "sdn", "sdnbin"), "--mode", "agent", "--node", "egress-a",
                             "--listen", "0.0.0.0:8091", "--repo", REPO], env=env,
                            stdout=open("/tmp/sdn_v3_auth_agent.log", "a"), stderr=subprocess.STDOUT)


def wait_up(scheme="https", token=None, tries=100):
    t0 = time.time()
    last = None
    for _ in range(tries):
        code, body = call("GET", "/health", scheme=scheme, timeout=2)
        last = (code, body)
        if code == 200:
            return True, round((time.time() - t0) * 1000), last
        time.sleep(0.2)
    return False, round((time.time() - t0) * 1000), last


def main():
    res = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": []}

    def record(group, name, expected, observed, passed, evidence=""):
        res["cases"].append({"group": group, "name": name, "expected": expected, "observed": observed,
                             "pass": bool(passed), "evidence": str(evidence)[:300]})
        print(f"{'ok  ' if passed else 'FAIL'} [{group}] {name}: {observed}", flush=True)

    subprocess.run(["pkill", "-f", "sdnbin --mode agent"], capture_output=True)
    time.sleep(0.3)
    subprocess.run(["bash", os.path.join(REPO, "scripts", "sdn_tls.sh"), os.path.join(REPO, "certs")], capture_output=True)
    tls = {"SDN_TLS_CERT": os.path.join(REPO, "certs", "sdn-server.pem"), "SDN_TLS_KEY": os.path.join(REPO, "certs", "sdn-server.key")}
    base = dict(tls)
    base.update({"SDN_AUTH_TOKEN": ADMIN_NEW, "SDN_AUTH_TOKEN_PREV": ADMIN_OLD, "SDN_AUTH_READ_TOKEN": READ,
                 "SDN_TENANT_TOKENS": f"acme={TOK_ACME},beta={TOK_BETA}"})
    agent = start_agent(base)
    up, upms, uplast = wait_up("https")
    record("tls", "agent_up_on_https", True, {"ok": up, "ms": upms, "last": uplast}, up, uplast)

    code, r = call("GET", "/health", scheme="http")
    record("tls", "plain_http_refused", "400 or refused", code, code in (0, 400), r)
    code, r = call("GET", "/status", token=ADMIN_NEW, scheme="https")
    record("tls", "https_with_ca_verifies", 200, code, code == 200)
    try:
        urllib.request.urlopen(urllib.request.Request("https://127.0.0.1:8091/health"), timeout=3)
        untrusted = 200
    except Exception as e:  # noqa: BLE001
        untrusted = type(e).__name__
    record("tls", "unknown_ca_rejected", "SSL error", untrusted, untrusted not in (200, 0), untrusted)

    # ---------------- tokens ----------------
    code, _ = call("GET", "/status", token=ADMIN_NEW)
    record("tokens", "admin_token_full_access", 200, code, code == 200)
    code, _ = call("GET", "/status", token=ADMIN_OLD)
    record("tokens", "previous_admin_token_accepted_in_grace", 200, code, code == 200)
    code, _ = call("POST", "/grants", {"tenant": "acme", "session": "s1", "phase": "prepare"}, token=READ)
    record("tokens", "read_token_cannot_create_grant", 401, code, code == 401)

    code, g = call("POST", "/grants", {"tenant": "acme", "session": "s1", "phase": "prepare",
                                       "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                       "max_uses": 1}, token=TOK_ACME)
    acme_gid = g.get("grant_id")
    record("tokens", "tenant_token_creates_own_grant", "grant with tenant acme", g.get("tenant"),
           code == 200 and g.get("tenant") == "acme", g)
    code, r = call("POST", "/grants", {"tenant": "beta", "session": "s1", "phase": "prepare",
                                       "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                       "max_uses": 1}, token=TOK_ACME)
    record("tokens", "tenant_token_cannot_create_other_tenant_grant", 403, code, code == 403, r)
    code, r = call("GET", "/audit", token=TOK_ACME)
    record("tokens", "tenant_token_cannot_read_audit", 403, code, code == 403, r)
    code, r = call("POST", "/private/start", {"session": "x", "argv": ["true"]}, token=TOK_ACME)
    record("tokens", "tenant_token_cannot_start_private_session", 403, code, code == 403, r)

    # beta cannot touch acme's grant
    code, gb = call("POST", "/grants", {"tenant": "beta", "session": "b1", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                        "max_uses": 1}, token=TOK_BETA)
    beta_gid = gb.get("grant_id")
    code, r = call("POST", "/prepare", {"session": "s1", "grant_id": acme_gid,
                                        "item": {"id": "a.txt", "url": "http://127.0.0.1:1/x"}}, token=TOK_BETA)
    record("tokens", "other_tenant_cannot_prepare_with_grant", 403, code, code == 403, r)
    code, r = call("POST", "/grants/revoke", {"grant_id": acme_gid}, token=TOK_BETA)
    record("tokens", "other_tenant_cannot_revoke_grant", 403, code, code == 403, r)
    code, r = call("GET", "/grants", token=TOK_BETA)
    only_beta = isinstance(r, dict) and all(v.get("tenant") == "beta" for v in r.values())
    record("tokens", "tenant_list_shows_only_own_grants", "only beta", sorted(r.keys()) if isinstance(r, dict) else r,
           code == 200 and only_beta and beta_gid in r, r)

    # own-tenant prepare works
    up = "/tmp/sdn_auth_up"
    shutil.rmtree(up, ignore_errors=True)
    os.makedirs(up, exist_ok=True)
    open(os.path.join(up, "a.txt"), "w").write("auth-item")
    srv = subprocess.Popen([sys.executable, "-m", "http.server", "8098", "--bind", "127.0.0.1", "--directory", up],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    call("POST", "/manifest", {"items": [{"id": "a.txt", "url": "http://127.0.0.1:8098/a.txt"}]}, token=ADMIN_NEW)
    code, g2 = call("POST", "/grants", {"tenant": "acme", "session": "s2", "phase": "prepare",
                                        "operation": "fetch_manifest_item", "resource": "a.txt", "ttl_seconds": 60,
                                        "max_uses": 1}, token=TOK_ACME)
    code, r = call("POST", "/prepare", {"session": "s2", "grant_id": g2.get("grant_id"),
                                        "item": {"id": "a.txt", "url": "http://127.0.0.1:8098/a.txt"}}, token=TOK_ACME)
    record("tokens", "tenant_token_prepares_own_item", "ok", "ok" if "path" in r else r.get("error"),
           "path" in r, r)

    # ---------------- rotation ----------------
    agent.terminate()
    agent.wait(timeout=10)
    time.sleep(0.3)
    agent = start_agent({k: v for k, v in base.items() if k != "SDN_AUTH_TOKEN_PREV"})
    wait_up("https")
    code, _ = call("GET", "/status", token=ADMIN_OLD)
    record("rotation", "old_token_refused_after_grace", 401, code, code == 401)
    code, _ = call("GET", "/status", token=ADMIN_NEW)
    record("rotation", "new_token_still_works", 200, code, code == 200)

    agent.terminate()
    srv.terminate()
    passed = sum(1 for c in res["cases"] if c["pass"])
    res["passed"] = passed
    res["total"] = len(res["cases"])
    with open(os.path.join(REPO, "results", "sdn_v3_auth.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(f"\n{passed}/{res['total']} auth cases matched expectation")
    sys.exit(0 if passed == res["total"] else 1)


if __name__ == "__main__":
    main()
