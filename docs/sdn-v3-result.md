# v3 result — one page (2026-12-30)

Scope: the prepare / compute / deliver boundary from the Astra review, on the two boxd machines,
with the nftables + broker path as the production path (eBPF stays the experimental reference).

## What is built

- **Grants** (`POST /grants`, `/grants/revoke`): `{grant_id, tenant, session, workload_generation,
  caller, phase, operation, resource, audience, ttl_seconds, max_uses, max_bytes, policy_version}`;
  one `consume()` refuses unknown / revoked / expired / wrong phase / wrong resource / reused /
  recipient-not-in-audience and audits the refusal.
- **Prepare** (`POST /prepare`): the trusted preparer fetches one manifest item, enforces
  `max_bytes`, checks the manifest digest, writes it into the session input with 0444 and the
  directory 0555.
- **Compute** (`POST /private/start`): `sdn-prv-<session>` with loopback only (asserted), host
  deny (`table ip sdnpriv`: forward + input drops for the session block) installed **before** the
  workload starts; the workload runs in its own work dir.
- **Deliver** (`POST /deliver`): one-time grant whose audience is the recipient; tar snapshot,
  sha256, write to the recipient inbox (0444), audit line.
- **Revocation**: in-flight prepare/deliver are tracked and their HTTP fetch is cancelled by
  `context.CancelFunc` on revoke; later requests are refused; the agent keeps a local lease
  (`lease_until_ms`, `confirmed_ms`) and keeps enforcing the deny while no controller is reachable.
- **Auth**: `SDN_AUTH_TOKEN` → bearer check on controller and agent (only `/health` stays open).

## Counts (all synthetic assets, controlled fake upstream, fake inbox; `results/*.json`)

| harness | result | notes |
|---|---|---|
| `tests/sdn_private_test.py` | **7/7** | loopback-only netns, deny before start, host deny present, no path out, stop cleans up |
| `tests/sdn_v3_matrix.py` | **12/12** | prepare fetched + digest; input read-only; compute had no outbound; wrong recipient rejected; owner got matching digest; single-use grants; audit counters `prepare_ok=1, prepare_denied=1, deliver_ok=1, deliver_denied=2` |
| `tests/sdn_v3_ops.py` | **11/11** | unauth 401 on private start / grants / audit, health open; revoke cancels in-flight prepare (cancelled < 2 s), revoked grants refuse new requests; lease + confirm in status; deny holds with no controller |
| `tests/sdn_v3_attack.py` | **25/26 matched**, 3 recorded gaps | see below; includes the five compute-guard cases (no capabilities, no BPF map creation, no mount, no nft delete of the host deny table, `/sys/fs/bpf` masked) |
| `tests/sdn_v3_scope.py` | **12/12** | same-tenant different sessions and cross-tenant sessions have no default reach (loopback-only namespaces, no accept rules in the host deny table); a cache miss in the private phase is reported and never fetched; controller restart reloads the directory, re-pushes, the agent reconfirms, and the running private session is neither torn down nor re-opened |
| `tests/sdn_v3_credential.py` | **10/10** | capability operation `fetch_approved_dependency(manifest_item_id)`: broker mints a 5 s single-use credential, injects it outside the sandbox, returns the item; the credential never reaches the sandbox (only a placeholder); general-forwarder, unlisted-item, wrong-operation and reused-grant calls refused |
| `tests/sdn_virtax_sandbox.py` | **20/20** | one tenant policy through two substrates behind a substrate-neutral `Apply(policy) / Start / Observe / Deliver / Stop` contract: **virtax** (OCI machine, per-session network, own disk, egress rules, input gated in before the task starts, point capture, clone from point) and the **netns** dataplane (veth + masquerade + nftables output chain, two namespaces at once, refuses point capture); identical compiled rule list; waits on the task's own completion marker - `docs/sdn-virtax-sandbox.md` |
| `tests/sdn_sbx_domain.py` | **9/9** | domain allowlist on the netns substrate: a domain allow reaches its target, an unlisted port on that domain is refused with `port_not_allowlisted`, an unlisted name is NXDOMAIN, and all decisions are readable from the sandbox's egressd — `docs/redteam-queue.md` RQ-26..28 |
| `tests/sdn_virtax_sandbox_bench.py` | **n=5 per row** | bare `vx machine create` p50 5840 ms; sandbox create on virtax p50 6406 ms; point capture p50 298 ms; clone from a point p50 1781 ms (n=4); netns start p50 144 ms (`results/sdn_virtax_sandbox_bench.json`) |
| `tests/sdn_virtax_live.py` | **8/8** | live virtax 0.1.28 single node (in a KVM guest on egress-a): controller `/policy?tenant=` (also served at `/virtax/policy`) → adapter rules → `vx machine create --egress`, allowed port reachable, other port / other host / ICMP denied — `docs/sdn-virtax-live.md`. The same wiring now runs through the substrate-neutral sandbox service: `tests/sdn_virtax_sandbox.py` 20/20, `docs/sdn-virtax-sandbox.md` |
| `tests/sdn_v3_redteam.py` | **0/7 after two rounds of fixes** | round 1: `/deliver` took any host directory as the snapshot (2 exploits); round 2: `/prepare` fetched a caller-supplied URL (1 exploit); fixed and re-run clean — `docs/sdn-redteam.md` |
| `tests/sdn_v3_auth.py` | **17/17** | TLS on the control API with a lab CA, per-tenant tokens scoped to their own grants/prepare/deliver, token rotation with a `_PREV` grace window (`docs/sdn-hardening.md`) |
| `tests/sdn_v3_hardening.py` | **17/17** | scoped tokens (admin + read-only), audit export with count/digest headers and a verifying hash chain, audit survives an agent restart, 9 MiB body rejected; fuzz targets: compiler 1.16M execs, grant parser 0.48M execs, no failures (`docs/sdn-hardening.md`) |
| `tests/sdn_scale_restart.py` | **pass at 360 and 480 endpoints** | 6x60 and 8x60 endpoint fabrics: bulk install 11.6 s / 15.8 s; controller SIGKILLed mid-apply 12x at 360 and 4x at 480, restarted from state each time; directory, monotonic version, agent reconfirm (repush < 3 ms after up) and isolation (12/12 same, 12/12 cross blocked, before and after) all hold |
| `tests/sdn_v3_threat.py` | **27/27** | real egress vectors from inside a private namespace: IPv6, DNS/DNS-exfil, DoH, DoT, QUIC, ECH, L7 SNI/Host proxy path — all `ENETUNREACH`; lo only, no v4 route, host deny covers the block, 0 canary hits (see `docs/sdn-v3-threat.md`) |
| `scripts/run_matrix.sh` | **25/25** | compat-mode SNI/Host egress matrix at the v3 boundary, incl. DNS-tunnel probes (2027-01-01) |
| `tests/sdn_rtq.py` | **16/16 blocked** | red-team queue: host/process attacks from inside compute and sandbox-service API abuse; the service refuses to start without `SDN_AUTH_TOKEN` — `docs/redteam-queue.md` | — ech_present, no_sni, DoH, DoT 853, UDP 443, IPv6, DNS binding |
| `sdn/virtax_adapter_test.go` | **5/5** | pure `PolicyDevice → virtax Rule list` function: `Egress=False` for no allows, explicit deny tail last, first-match semantics mirroring virtax's evaluator, 31 allows (+tail) fits / 32 overflows, domain policy kept out of the rule list |

Headline (v3 boundary): **normal task 1/1, unauthorized deliveries 0/2**.

Revocation timing measured on egress-a: submit → revoke API returns immediately and reports
`inflight_cancelled: true`; the in-flight fetch returned within **< 2 s** of the revoke (the 6 s
slow upstream never completed); subsequent use of the same grant is refused by the grant check.

## Attack matrix (25/26, `results/sdn_v3_attack.json`)

Blocked, with the deny source: compute → gateway/fake-internet/host LAN/agent loopback (netns: no
route, loopback namespace-local), DNS UDP (netns), IPv6 (netns), raw socket (netns: only `lo`
exists). Broker: no grant, digest entry, wrong resource, wrong phase, TTL expired, over
`max_bytes`, over `max_uses`, revoked — all refused by the grant check or the broker. Deliver:
wrong recipient, re-deliver after revocation refused by the grant check; mutated snapshot shows a
different digest (owner-side verification catches it). Auth: unauthenticated private start → 401.

**Two open gaps** (recorded in the JSON as `gap: true`):

1. `compute_unix_host_socket` — a shared unix socket on the host filesystem is reachable from the
   private namespace. A netns does not isolate the filesystem.
2. `compute_proc_read` — `/proc` is the host's; the namespace sees host processes.

Both are expected to be closed by the VM boundary (boxd/virtax), not by the netns: the private
namespace is a network isolation primitive, not a full sandbox. This is exactly the "fall back to a
private netns" the review calls for when nftables endpoint binding cannot be verified — with the
caveat that it must sit inside the per-session VM.

Not covered (also in the JSON): model calls, logs/telemetry, timing/size covert channels,
compat-mode SNI/Host egress (covered by the earlier 23-case matrix), IPv6 beyond an absent route,
TLS/signing on the broker API.

## What remains (open list)

- **Model calls / logs / telemetry** — outbound channels of their own; see the note below.
- **Migration / old-instance cleanup** — moving a session and reclaiming the old namespace and its
  deny entry.
- **Compat-mode SNI/Host egress re-run at the v3 boundary** — the 23-case matrix covers the
  egressd dataplane, not re-run through the v3 session path.
- **Filesystem isolation** — a netns does not isolate unix sockets or `/proc`; that must come from
  the per-session VM (boxd/virtax).
- **Virtax cluster wiring** — exercised against a live single-node virtax 0.1.28 cluster (in a
  KVM guest on egress-a): 8/8 in `tests/sdn_virtax_live.py` and 20/20 through the sandbox
  service (`tests/sdn_virtax_sandbox.py`). Still a single-node cluster in a nested guest, and
  domain/SNI policy is not expressible in virtax's rule language.


## Scale and controller restart mid-apply (2026-12-31)

`tests/sdn_scale_restart.py` (runner `scripts/sdn_scale_restart.sh`), results in
`results/sdn_scale_restart_360.json` and `results/sdn_scale_restart_480.json`.

| fabric | bulk provision (one push) | same-tenant ping | cross-tenant blocked | kill rounds | state intact | repush after restart | post-restart apply |
|---|---|---|---|---|---|---|---|
| 6 tenants x 60 = **360** endpoints | 11.6 s | 12/12 | 12/12 | 12 | true every round | every round, < 3 ms after up | 68 ms, converged |
| 8 tenants x 60 = **480** endpoints | 15.8 s | 12/12 | 12/12 | 4 | true every round | every round, < 3 ms after up | 78 ms, converged |

A defect found and fixed by this: the controller wrote `state.json` with a plain `os.WriteFile`
(truncate in place). A SIGKILL inside that window left a truncated file and the next start
silently fell back to an **empty** controller state (all identities lost). `save()` now writes a
temp file, fsyncs and renames (`sdn/main.go`). The harness asserts after every kill that the state
file parses and still holds all 360/480 identities.

What the harness checks after each restart: controller back in ~100-200 ms; version is monotonic;
both agents report a fresh `confirmed_ms` (the restarted controller re-pushes); a policy change
after the kill loop applies to both agents; isolation sampling still passes.

## What model calls, logs and telemetry would need

- **Model calls** are an outbound capability like any other: a narrow broker operation
  (`call_model(provider, model, prompt_ref)`) granted by the orchestrator with `max_calls`,
  `max_tokens`, TTL and a budget, executed by the trusted broker outside the sandbox. The provider
  credential is injected broker-side and never enters the sandbox (placeholder only). Because
  prompts can contain the user's assets, the broker is the place for classification/redaction and
  for logging prompt hashes; the response is written into the session input like any prepared
  item. No general HTTPS from the compute namespace.
- **Logs** stay local and trusted: the audit trail (session, grant id, operation, receiver, bytes,
  sha256, outcome, deny reason) is written by the host/broker, append-only and redacted; the
  sandbox cannot write to it, and it is not an outbound channel. Shipping them anywhere is done by
  the trusted side after delivery.
- **Telemetry** is counters, not payload: packet/byte/drop counters from the agent, grant and
  refusal counters from the broker, exposed over the authenticated control API only; the sandbox
  has no telemetry path out, and no content or prompt text is included.
