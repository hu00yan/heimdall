# Red team — broker boundary (2026-12-31)

Rule (Tenghu): when the SDN has nothing left to add, run a red team; when it finds something,
stop, harden, then restart the red team.

`tests/sdn_v3_redteam.py` is the probe: each case is an attack a caller inside the trust boundary
might try, and a case that "succeeds" is a finding. Results in `results/sdn_v3_redteam.json`.

## Round 1 — 2/6 exploited (both in `/deliver`)

| attack | outcome |
|---|---|
| `deliver_arbitrary_host_dir` — deliver `/etc` as the session snapshot | **exploited**: `snapshot_dir` came straight from the request, so any host directory could be tarred and handed to the recipient |
| `deliver_other_session_snapshot` — deliver another session's snapshot directory | **exploited**: same vector, cross-session |
| prepare SSRF to the agent API / cloud metadata / `file://` | blocked (agent needs a token, metadata unreachable, scheme refused) |
| dev-mode `/nsrun` without a token | blocked (the case expects open mode to be a non-issue when a token is configured) |

Fix (`sdn/broker.go`): `deliver()` now requires `snapshot_dir` to be exactly
`<state>/sessions/<sanitize(session)>/snapshot`, refuses anything else with an audit reason, and
only then tars it.

## Round 2 — 1/7 exploited (`/prepare` SSRF)

| attack | outcome |
|---|---|
| `prepare_ssrf_local_service` — prepare fetches an unauthenticated local HTTP service | **exploited**: `/prepare` took `item.url` from the request; the grant only bounds the item id |
| deliver cases from round 1 | blocked (fixed) |
| metadata / agent API / file scheme | blocked |

Fix (`sdn/broker.go`): **the approved manifest is the only source of truth for a prepare**. The
item id is looked up in the manifest; the caller's URL and digest are ignored and a digest from
the manifest is enforced. An id not in the manifest is refused (`item "x" is not in the approved
manifest`). Tests now register their items with `POST /manifest` before preparing.

## Round 3 — 0/7

All seven attacks blocked, no findings:
`deliver_arbitrary_host_dir`, `deliver_other_session_snapshot`, `prepare_ssrf_local_service`,
`prepare_ssrf_agent_api`, `prepare_ssrf_metadata`, `prepare_file_scheme`, `open_mode_nsrun_root`.

## Regression after the fixes

`tests/sdn_v3_matrix.py` 12/12, `sdn_v3_scope.py` 12/12, `sdn_v3_ops.py` 11/11,
`sdn_v3_auth.py` 17/17, `sdn_v3_hardening.py` 17/17, `sdn_v3_credential.py` 10/10,
`sdn_private_test.py` 7/7, `sdn_v3_attack.py` 25/26 (3 recorded fs/broker gaps; the compute-guard cases were added 2027-01-01).

## Still standing (not fixed, accepted)

- The orchestrator is trusted: whoever can call `POST /grants` can mint any grant. Per-tenant
  tokens scope that to a tenant, admin can do everything.
- `open_mode_nsrun_root`: with no token configured (development mode) the agent API, including
  `/nsrun`, is open. Production must set tokens.
- The netns boundary does not isolate the filesystem (`/proc`, shared unix sockets) — the known gap
  that the VM boundary closes.
