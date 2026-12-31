# Submission text + 3-minute demo script

## Submission blurb (final, 175 words)

An agent sandbox that can reach the internet can also leak what it was given. boxd-egress-testbed ships two separate answers. First, a boundary: a trusted prepare fetches one manifest item under a grant (digest checked, read-only input); compute runs in a namespace with loopback only, where the host deny is installed before the workload starts; a separate trusted deliver hands an immutable, digest-checked snapshot to the owner under a one-time grant. Revocation, per-tenant tokens, hash-chained audit and an attack suite back it up (red team: three exploits found, then 0/7). Second, a substrate-neutral sandbox service: POST /sandboxes {tenant, owner, task} compiles the tenant's policy into whatever the substrate enforces, behind one Apply(policy)/Start/Observe/Deliver/Stop contract. Two adapters ship - virtax machines and the repo's own netns dataplane - and the same policy compiles to the identical rule list on both. Measured on two boxd machines: 20/20 sandbox cases, 27/27 threat vectors blocked, 23/23 bypass matrix, red team 0/7; clone from a point 1.97 s against a 6.47 s bare machine create. Gaps are stated in the pitch.

## 3-minute demo script

See [`docs/demo-script.md`](docs/demo-script.md) (storyboard + Chinese narration, <= 3:00).

## Longer submission text (earlier draft, for reference)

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
suite 21/21 on both dataplanes, policy change p50 67 ms at 6 endpoints; the eBPF reference trails
at 240 endpoints (94.9 ms vs 82.5 ms nftables) — which is why nftables + broker is the production path.

## Notes for the recording

- Keep to the numbers in `docs/sdn-v3-result.md`; do not claim "no leakage" — say "unauthorized
  deliveries 0/2 in the controlled negative cases".
- Do not show anything that is not in the repo (no local paths other than the egress-a checkout).
- If a harness flakes (boxd exec sessions die), it is fine to say "re-run" once and continue; the
  results JSON in `results/` backs every number.

---

## Going public: what would be published, and what to scrub first

The repository `hu00yan/boxd-egress-testbed` is private today. Flipping it public (Settings →
General → Danger Zone, or `gh repo edit --visibility public`) publishes **every file in the git
history** (102 tracked files at `e68157c`), not just the current tree.

What becomes public:

| area | files | notes |
|---|---|---|
| code | `sdn/*.go`, `sdn/bpf/sdn_tc.c`, root `*.go` (`egressd`) | no credentials; bearer tokens are test constants |
| tests & harnesses | `tests/*.py` (incl. `sdn_v3_*`), `scripts/*.sh` | contain the two boxd machine IPs and lab CIDRs |
| results | `results/*.json` | lab IPs, digests, counters; no secrets |
| docs | `README.md`, `docs/*.md` | includes `sdn-three-layers.md`, `sdn-v3-result.md`, `submission.md` |
| third-party | `bench/cases/ssrf-bypass/` + `bench/CORPUS_SOURCE.txt` | snapshot of `pipelab-org/agent-egress-bench` (Apache-2.0, pinned commit) — keep the attribution file |

Not tracked (already ignored, will stay out): `certs/`, `egressd-linux`, `*.log`, `run/`.

Scrub before flipping (all small, none are credentials):

1. **Tracked Python bytecode** — remove `__pycache__/*.pyc` (4 files: `__pycache__/inet_server…`,
   `__pycache__/internal_server…`, `tests/__pycache__/adversarial_loop…`, `tests/__pycache__/probe…`)
   and add `__pycache__/` to `.gitignore`.
2. **Machine IPs** — `10.46.203.232` (egress-a, 9 hits) and `10.35.55.243` (egress-b, 10 hits) appear in
   `scripts/` and `tests/`. They are boxd private-mesh addresses of Tenghu's two machines; the repo
   runs out of the box with them. Decide: keep (they are needed to reproduce the two-node setup) or
   replace with a `NODES`/`HOST_IP` variable default.
3. **Fake tokens** — the `*-token-1` string constants in the tests are test values, not secrets; leave.
4. **License** — there is no `LICENSE` file at the root (the vendored corpus keeps its own). Choose
   one before going public (Tenghu's call).
5. Check GitHub repo settings: no Actions/secrets configured, confirm no deploy keys or webhooks
   that reference private infrastructure.

Nothing found in the scan: no private keys, no `.env`, no `ghp_`/`sk-`/`AKIA` strings, no
kubeconfig, no `huyan` paths.

## Submission checklist (from virtax.dev/hackathon and .../hackathon/submit, fetched 2026-12-31)

From the hackathon page and its rules:

- [ ] **Public repository** with a README that says what it does, how to run it, and what is new
      (`README.md` covers it: what it is, the run commands, "What is new vs virtax's own networking").
      Note the rules: entries must be *built during the hackathon and running on virtax*; earlier
      code is allowed if the README says what was made during the hackathon.
- [ ] **Video, 3 minutes or less** — screen recording is fine (script in this file).
- [ ] **Hand in** through https://virtax.dev/hackathon/submit (repo URL + video). "Open until
      2 January at 23:59 CET. You can hand in again until then; the last one counts."
- [ ] **Team registration** — the form is open until 2 January 23:59 CET; every member joins
      `#virtax-hackathon` on the boxd Discord (required); star the repo on GitHub.
- [ ] **Virtax requirement** — the rules say entries must be running on virtax (KVM server,
      kernel 6.17+). Our repo runs on boxd machines with its own dataplanes; the virtax adapter
      is a pure function, the live cluster wiring is scoped below and not yet installed.
- [ ] License chosen for the repo; third-party attribution (`bench/CORPUS_SOURCE.txt`) kept.

## Live virtax cluster wiring on egress-a — scope (do not install until Tenghu says so)

Feasibility: egress-a has `/dev/kvm` and kernel 6.18 (`uname -r` = 6.18.0-boxd6, virtax needs
6.17+), 8 vCPU / 32 GiB. `virtax-install` sets up a cluster over SSH from one file; one server is
enough (docs: "try virtax on one server"). Work:

1. **Install (1–2 h)**: `virtax-install` single-server config, shared storage bucket (S3/GCS) or
   local; get `vx node list` green and one OCI machine booting.
2. **Adapter wiring (2–3 h)**: take `sdn/virtax_adapter.go` output (`CompileVirtax(PolicyDevice)`
   → `Rule[]` + domains) and call the Python SDK (`virtax` on PyPI) to create a network and attach
   each machine's net device with `egress=` the compiled rules; verify the deny tail lands as a
   last `deny 0.0.0.0/0` rule and an unlisted destination is denied.
3. **Demo path (1–2 h)**: run one session from the v3 story on the cluster — prepare a manifest
   item (broker side), start a machine in the network with the compiled rules, show the deny, then
   deliver. Record numbers for the README table.
4. **Risks**: `virtax-install` needs SSH access and shared storage; boxd VMs are themselves VMs
   (nested KVM is exposed but untested with a hypervisor inside); the hackathon rules require the
   entry to run *on virtax* — worth installing only if Tenghu wants the "running on virtax" box
   ticked.
