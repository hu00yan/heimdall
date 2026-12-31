# Hardening — scoped auth, audit export, fuzzing (2026-12-31)

Results in `results/sdn_v3_hardening.json` (17/17) plus the two Go fuzz targets in
`sdn/fuzz_test.go`.

## Auth: from one bearer token to scoped tokens

`SDN_AUTH_TOKEN` stays the full-access token (the controller uses it to push to agents).
`SDN_AUTH_READ_TOKEN` is new and read-only: GET on `/status`, `/stats`, `/identities`,
`/grants`, `/audit`, `/audit/export`, `/private/status`. Anything else with the read token
returns 401. `/health` stays open. With neither variable set the API is open (development mode,
what the earlier harnesses use).

- Token comparison is `crypto/subtle.ConstantTimeCompare` (was `!=`).
- Request bodies are capped at 8 MiB (`http.MaxBytesReader`); a 9 MiB body is rejected.
- The HTTP servers set `ReadHeaderTimeout: 5s` (slowloris).
- Verified (`tests/sdn_v3_hardening.py`): read token can GET status/audit/export/grants but
  cannot create a grant or start a private session (401); wrong and missing tokens get 401.

## TLS, per-tenant tokens, token rotation (2026-12-31, `tests/sdn_v3_auth.py` 17/17)

- **TLS**: `SDN_TLS_CERT` + `SDN_TLS_KEY` make the agent and controller serve HTTPS
  (`scripts/sdn_tls.sh` makes a lab CA and a server cert with SANs for 127.0.0.1, egress-a,
  egress-b, localhost). A plain HTTP request to the TLS port is answered with 400, an HTTPS client
  with the CA verifies, and a client without the CA is rejected. The controller reaches worker
  agents over HTTPS with `SDN_TLS_CA` (trusts the CA) whenever its own `SDN_TLS_CERT` is set.
- **Per-tenant tokens**: `SDN_TENANT_TOKENS="acme=tok1,beta=tok2"`. A tenant token may only call
  `/grants`, `/grants/revoke`, `/prepare`, `/deliver`; those are scoped to its own tenant: it
  cannot create a grant for another tenant (403), cannot prepare, deliver or revoke another
  tenant's grant (403), sees only its own grants in the list, and gets 403 on `/audit`,
  `/private/start` and every control-plane path.
- **Rotation**: `SDN_AUTH_TOKEN_PREV`, `SDN_AUTH_READ_TOKEN_PREV`, `SDN_TENANT_TOKENS_PREV` are
  accepted alongside the current values during a grace window (both tokens work), then dropped:
  after a restart without `_PREV` the old token is 401 and the new one still works.
- Verified by `tests/sdn_v3_auth.py`: 17/17; `tests/sdn_v3_hardening.py` 17/17 and the two-node
  suite 21/21 still pass after the change.

Still open: authenticating *who* may issue grants (the orchestrator is trusted).

## Audit: hash chain, append-only file, export

- Every `AuditRecord` now carries `seq` and `hash` where
  `hash = sha256(prev_hash + "|" + json(record without hash))` — a hash chain over the whole
  trail.
- Each record is appended to `/var/lib/sdn/audit.jsonl` (mode 0600) and reloaded when the
  broker starts, so the trail and the chain survive an agent restart.
- `GET /audit/export[?since=<ms>]` streams the trail as NDJSON with `X-Audit-Count` and
  `X-Audit-Sha256` (digest of the body) headers; `since` filters by `ts_ms`.
- Verified: 3 records (prepare ok, prepare replay rejected, deliver ok) export with matching
  count and digest; the chain recomputes in Python for every record; `since` returns a strict
  suffix; after restarting the agent the export still has all records and the chain verifies.

## Fuzzing the policy compiler and the grant parser

Go native fuzz targets in `sdn/fuzz_test.go` (run with `go test -fuzz`):

- `FuzzCompileAndRender` — arbitrary JSON as an `Intent`: compile a `NodeState` for a node
  (nftables and eBPF backend) and render the nft script. The oracle is a regexp allow-list of
  the rule shapes the agent can emit, plus balanced braces, so any input string that smuggles a
  second statement or a newline into the script fails the target. **1,162,695 execs in 12 s, no
  failures.**
- `FuzzGrantConsume` — arbitrary JSON as a `Grant` plus arbitrary phase/operation/resource/
  session/audience: `consume` must never allow a mismatched phase, operation, resource,
  session, audience or a use past `max_uses`. **480,741 execs in 12 s, no failures.**

Defect fixed in the compiler (the second fuzz seed is the reproducer): `Intent.Services[].VIP`
was interpolated verbatim into the nft dnat rule (`ip daddr %s … dnat to …`), so a VIP string
containing a newline injected arbitrary nft statements into `table ip sdn`. `compile()` now
requires `net.ParseIP(VIP)`, a service port in 1..65535, a valid backend IP and target port, and
a segment base in 1..254; reachability ports outside 1..65535 are dropped.
