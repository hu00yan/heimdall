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
| `tests/sdn_v3_attack.py` | **19/21 matched**, 3 known gaps | see below |

Headline (v3 boundary): **normal task 1/1, unauthorized deliveries 0/2**.

Revocation timing measured on egress-a: submit → revoke API returns immediately and reports
`inflight_cancelled: true`; the in-flight fetch returned within **< 2 s** of the revoke (the 6 s
slow upstream never completed); subsequent use of the same grant is refused by the grant check.

## Attack matrix (19/21, `results/sdn_v3_attack.json`)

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
