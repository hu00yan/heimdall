# Submission text + 3-minute demo script

Repo: https://github.com/hu00yan/boxd-egress-testbed (main, `d6109c6` at time of writing).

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
SNI, Host spoofing, DoH/DoT, QUIC, ECH, no-SNI) is 23/23; the functional SDN suite is 21/21 on both
dataplanes. Two honest gaps: a network namespace does not isolate the filesystem (a shared unix
socket and host `/proc` are reachable from the private namespace — they must sit inside the
per-session VM), and model calls, logs and telemetry are designed (narrow broker capability,
local trusted audit, counters only) but not built or attacked here. The design note and the full
one-page result are in the repo (`docs/sdn-three-layers.md`, `docs/sdn-v3-result.md`).

## 3-minute demo script (screen: one terminal on egress-a, plus a browser on the repo)

Prep (before the clock starts): the repo checked out on egress-a, `sdnbin` built
(`cd sdn && GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o sdnbin .`), the agent running
(`sudo bash scripts/sdn_start.sh agent egress-a`), one `nft list table ip sdnpriv` already run once
so the table exists.

**0:00–0:20 — What this is.** "An agent sandbox leaks its assets over the network. We split the
job: trusted prepare, network-less compute, trusted deliver. Grants, audit, a deny that is a
missing interface rather than a rule."

**0:20–0:50 — Private compute has no way out.**
```
sudo -E env REPO=$PWD python3 tests/sdn_private_test.py
```
Point at the lines: `namespace_has_only_loopback`, `deny_installed_before_process_start`,
`no_path_out_of_namespace` → 7/7. One sentence: "the deny exists before the process does, and
there is no interface to leak through."

**0:50–1:40 — Prepare → compute → deliver, with grants.**
```
sudo -E env REPO=$PWD python3 tests/sdn_v3_matrix.py
```
Narrate: the trusted preparer fetched exactly one manifest item under a grant (digest checked,
input read-only); the compute built its snapshot and had no outbound; a wrong recipient was
refused; the owner got a tar whose digest matches; the same grant cannot be used twice; the
audit counters read `prepare_ok=1, prepare_denied=1, deliver_ok=1, deliver_denied=2`. Land on:
"normal task 1/1, unauthorized deliveries 0/2."

**1:40–2:05 — Revocation and auth.**
```
sudo -E env REPO=$PWD python3 tests/sdn_v3_ops.py
```
Point at: unauthenticated changes 401; a 6-second in-flight fetch is cancelled **< 2 s** after
`/grants/revoke`; the agent keeps the deny with no controller reachable. 11/11.

**2:05–2:35 — The attack suite.**
```
sudo -E env REPO=$PWD python3 tests/sdn_v3_attack.py
```
Scroll the case list: compute → gateway / fake internet / host / sibling loopback / DNS / IPv6 /
raw socket blocked; broker and deliver abuse refused with the deny source on each line. Say the
two gaps out loud — unix socket and `/proc` are shared by a netns, so those need the VM boundary.
19/21 matched, 2 known gaps.

**2:35–2:50 — The credential broker.**
```
sudo -E env REPO=$PWD python3 tests/sdn_v3_credential.py
```
One sentence: the sandbox never holds a secret — the broker injects a 5-second single-use
credential outside it and refuses to be a general forwarder. 10/10.

**2:50–3:00 — Numbers and repo.** Show `docs/sdn-v3-result.md` table: egress matrix 23/23, SDN
suite 21/21 on both dataplanes, policy change p50 66 ms at 6 endpoints; the eBPF reference loses
at 240 endpoints (479 ms) — which is why nftables + broker is the production path.

## Notes for the recording

- Keep to the numbers in `docs/sdn-v3-result.md`; do not claim "no leakage" — say "unauthorized
  deliveries 0/2 in the controlled negative cases".
- Do not show anything that is not in the repo (no local paths other than the egress-a checkout).
- If a harness flakes (boxd exec sessions die), it is fine to say "re-run" once and continue; the
  results JSON in `results/` backs every number.
