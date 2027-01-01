# Submission text + 3-minute demo script

## Submission blurb (final, 175 words)

An agent sandbox that can reach the internet can also leak what it was given. heimdall ships two separate answers. First, a boundary: a trusted prepare fetches one manifest item under a grant (digest checked, read-only input); compute runs in a namespace with loopback only, where the host deny is installed before the workload starts; a separate trusted deliver hands an immutable, digest-checked snapshot to the owner under a one-time grant. Revocation, per-tenant tokens, hash-chained audit and an attack suite back it up (red team: three exploits found, then 0/7). Second, a substrate-neutral sandbox service: POST /sandboxes {tenant, owner, task} compiles the tenant's policy into whatever the substrate enforces, behind one Apply(policy)/Start/Observe/Deliver/Stop contract. Two adapters ship - virtax machines and the repo's own netns dataplane - and the same policy compiles to the identical rule list on both. Measured on two boxd machines: 20/20 sandbox cases, 27/27 threat vectors blocked, 25/25 bypass matrix, red team 0/7; clone from a point 1.78 s against a 5.84 s bare machine create. Gaps are stated in the pitch.

## 3-minute demo script

See [`docs/demo-script.md`](docs/demo-script.md) (storyboard + Chinese narration, <= 3:00).

## What we do not claim

We do not claim heimdall cannot be bypassed. Known open surfaces, with costs, are listed in
[`docs/redteam-queue.md`](docs/redteam-queue.md): a tunnel inside an allowlisted host (policy is
host+port level; payload is not inspected), payload obfuscation inside an allowed flow, a timing
side channel that can reveal allowlist membership (not measured), and a netns sandbox sharing the
host filesystem (`/proc` readable; the machine boundary is the virtax adapter). Everything else
in the queue was run as a PoC: 25/25 on the L7 bypass matrix, 27/27 threat vectors from inside
private compute, 16/16 on the host/API red-team queue — the sandbox service refuses to start
without `SDN_AUTH_TOKEN` and checks the bearer token on every `/sandboxes` call.

## Longer submission text (earlier draft, for reference)

Repo: https://github.com/hu00yan/heimdall (default branch `main`).

## Submission text (two paragraphs)

We build the network half of an agent sandbox: the part that lets an untrusted agent do its work
without handing the user's assets to anyone who should not have them. Instead of one more packet
filter, the repo splits the job into **prepare / compute / deliver** — a trusted preparer fetches
the manifest's inputs into a read-only directory under an explicit grant, the compute phase runs
in a namespace with loopback only (no outbound path at all, host deny installed before the
workload starts), and a separate trusted deliverer returns an immutable, digest-checked snapshot
to the owner only, under a one-time grant. Everything else is the machinery behind that boundary:
grants as first-class objects that refuse unknown, revoked, expired, wrong-phase,
wrong-resource, reused and wrong-audience requests (and cancel in-flight work on revoke), an
audit trail with counters, a bearer-authenticated control plane, a domain-level egress policy
that binds SNI/Host to the DNS answers a sandbox got, and two swappable dataplanes (nftables as
the production path, a tc/eBPF backend as an experimental reference). We also wrote the attack
suite against that boundary and report what it found, including the gaps.

Measured on the two boxd machines, with synthetic assets, a controlled fake upstream and a fake
inbox: **normal task 1/1 completes; unauthorized deliveries 0/2** (wrong recipient refused, one-time
grant refused on replay); a revoked in-flight fetch is cancelled in under 2 s; the private
namespace reaches nothing (gateway, fake internet, host agent, loopback of a sibling session,
DNS, IPv6 and raw sockets all blocked); the compatibility-mode egress matrix (IP literal, unlisted
SNI, Host spoofing, DoH/DoT, QUIC, ECH, no-SNI) is 25/25; the functional SDN suite is 21/21 on both
dataplanes. Two honest gaps: a network namespace does not isolate the filesystem (a shared unix
socket and host `/proc` are reachable from the private namespace — they must sit inside the
per-session VM), and model calls, logs and telemetry are designed (narrow broker capability,
local trusted audit, counters only) but not built or attacked here. The design note and the full
one-page result are in the repo (`docs/sdn-three-layers.md`, `docs/sdn-v3-result.md`).

## 3-minute demo script (earlier draft)

The current script and storyboard live in [`docs/demo-script.md`](docs/demo-script.md); the notes
below still apply.

## Notes for the recording

- Keep to the numbers in `docs/sdn-v3-result.md`; do not claim "no leakage" — say "unauthorized
  deliveries 0/2 in the controlled negative cases".
- Do not show anything that is not in the repo (no local paths other than the egress-a checkout).
- If a harness flakes (boxd exec sessions die), it is fine to say "re-run" once and continue; the
  results JSON in `results/` backs every number.

---

## Going public — done

The repository is **public**: https://github.com/hu00yan/heimdall. It was renamed from
boxd-egress-testbed and flipped public on 2026-12-31; the scan, the checks and the two remaining
buttons are in [`docs/publish-checklist.md`](docs/publish-checklist.md). After publishing, the
tracked `__pycache__/*.pyc` files were removed and `__pycache__/` added to `.gitignore`.

**LICENSE**: MIT at the repo root (added 2027-01-01); the vendored corpus keeps its own
Apache-2.0 attribution in `bench/CORPUS_SOURCE.txt`.

## Submission checklist — state at `main` (2027-01-01)

From the virtax.dev/hackathon page and its submit form:

- [x] **Public repository** — https://github.com/hu00yan/heimdall, default branch `main`. README
      has **What it does**, **What was built during the hackathon**, **What is new vs virtax's
      own networking**, Prerequisites and Run it, and LICENSE (MIT).
- [x] **Built during the hackathon, on virtax** — 59 commits from `8ca0107` on (29 Dec – 1 Jan);
      the virtax adapter runs against a live single-node cluster (`tests/sdn_virtax_live.py` 8/8,
      `tests/sdn_virtax_sandbox.py` 20/20).
- [ ] **Video, 3 minutes or less** — one command (`sudo bash scripts/demo.sh`) + minute-by-minute
      script in [`docs/demo-script.md`](docs/demo-script.md) (Tenghu records).
- [ ] **Hand in** — https://virtax.dev/hackathon/submit with the repo URL + video (open until 2 Jan
      23:59 CET = 3 Jan 06:59 Beijing time; the last submission counts).
- [ ] **Team registration + Discord** — every member in `#virtax-hackathon` on the boxd Discord,
      star the repository.
- [x] **LICENSE** — MIT at the repo root (2027-01-01).

Numbers the submission text may quote (all from `results/*.json`):

| harness | result |
|---|---|
| `tests/sdn_v3_attack.py` | 25/26 matched, 3 recorded gaps (compute guard cases included) |
| `tests/sdn_private_test.py` | 7/7 |
| `tests/sdn_v3_matrix.py` | 12/12 |
| `tests/sdn_v3_scope.py` | 12/12 |
| `tests/sdn_v3_ops.py` | 11/11 |
| `tests/sdn_v3_credential.py` | 10/10 |
| `tests/sdn_v3_threat.py` | 27/27 |
| `tests/sdn_v3_auth.py` / `tests/sdn_v3_hardening.py` | 17/17 / 17/17 |
| `tests/sdn_v3_redteam.py` | 0/7 after two fix rounds |
| `scripts/run_matrix.sh` (SNI/Host bypass matrix, incl. DNS-tunnel probes) | 25/25 |
| `tests/sdn_rtq.py` (red-team queue: compute host attacks + sandbox-service API) | 16/16 blocked |
| `scripts/demo.sh` (one command: latency, netns allow/deny, isolation, capability drop) | all ok; 24-endpoint toggle PUT p50 48.4 ms (`results/demo_policy_latency.json`) |
| `tests/sdn_virtax_live.py` | 8/8 |
| `tests/sdn_virtax_sandbox.py` | 20/20 (virtax + netns) |
| `tests/sdn_virtax_sandbox_bench.py` | n=5: bare create 5840 ms p50, sandbox create 6406, point 298, clone 1781 (n=4), netns 144 |

## Live virtax cluster on egress-a — installed and measured

A single-node virtax 0.1.28 cluster runs inside a QEMU Ubuntu 25.10 guest on egress-a (kernel
6.17.0-40-generic), reached as `ssh -p 2222 boxd@127.0.0.1`; the busybox boot disk is
`dsk_ec9283fc33833fcd11a2` (override with `VX_BOOT_DISK`). Details in
[`docs/sdn-virtax-live.md`](docs/sdn-virtax-live.md).

- `tests/sdn_virtax_live.py` — **8/8**: controller policy → adapter rules → `vx machine create
  --egress`; allowed port reachable, other port / other host / ICMP denied.
- `tests/sdn_virtax_sandbox.py` — **20/20**: the sandbox service on the live cluster, side by side
  with the netns substrate (identical compiled rule list, point capture, clone from a point).
- `tests/sdn_virtax_sandbox_bench.py` — n=5 timings (`results/sdn_virtax_sandbox_bench.json`).

The host's own kernel on egress-a has no `/boot/config-*` headers, so `virtax-install` runs inside
the guest rather than directly on egress-a.
