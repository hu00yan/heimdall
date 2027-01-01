# heimdall — an SDN for agent sandboxes

**New here? The one-page pitch is [`docs/pitch.md`](docs/pitch.md) and the one-page results are
[`docs/sdn-v3-result.md`](docs/sdn-v3-result.md).**

*Heimdall is the Norse guard of the Bifröst bridge — the one who decides what may cross. This is
the guard for what may cross in and out of an agent sandbox.*

## What it does

Network control for a sandbox that runs untrusted agent tools. It exists because a sandbox that
can reach the internet can also leak what it was given: the job is to let the agent do its work
while keeping the user's assets from leaving unapproved.

Two components, deliberately separate:

- **the v3 boundary** — *what may leave a sandbox, and to whom*: trusted prepare, network-less
  compute, trusted deliver, behind grants, audit and revocation;
- **the sandbox service** — *where a sandbox runs, under which compiled policy*: a
  substrate-neutral API (`POST /sandboxes {tenant, owner, task}`) with pluggable adapters (virtax
  machines, the repo's own netns dataplane).

The v3 boundary splits the job in three, and no layer substitutes for another:

| phase | who | what it may do |
|---|---|---|
| **prepare** | trusted | fetch the inputs listed in an approved manifest into a **read-only** input under an explicit grant (digest checked, `max_bytes` enforced) |
| **compute** | untrusted | read the input and work — with **no outbound network at all** (namespace with loopback only) |
| **deliver** | trusted, separate | hand an **immutable snapshot** back to the owner only, under a one-time grant |

Everything else in the repo is the machinery behind that: a control plane (intent → compile →
versioned per-device policy), two dataplanes (nftables — the production path — and a
tc/eBPF reference backend), an L7 egress module (DNS + SNI/Host binding through `egressd`), a
session/identity directory, grants, audit and counters, and the harnesses that attack it.

## What was built during the hackathon (29 Dec 2026 – 1 Jan 2027)

The three commits that came before the hackathon (`1bfb6a6`, `548105f`, `2d9cfcb`) are the egress
interception testbed: DNS + SNI binding, the bypass matrix and the adversarial loop. Everything
from `8ca0107` on — 59 commits on `main` up to `f873b65` — was built during the hackathon:

- the SDN control plane (intent → compile → versioned per-device policy, session/identity
  directory, service VIPs, egress through `egressd`) and the tc/eBPF reference dataplane;
- the **v3 boundary**: grants, `prepare`, `private/start`, `deliver`, revocation with in-flight
  cancel, audit with a hash chain, TLS and per-tenant tokens;
- the **attack suite** and the rest of the harnesses (`tests/sdn_v3_*.py`), the red-team rounds,
  the scale/restart sweeps and the threat-vector run;
- the **virtax adapter** and its live wiring on a single-node cluster (nested KVM guest on
  egress-a): 8/8 live, 20/20 through the sandbox service;
- the **sandbox service** with its substrate contract and two adapters (virtax, netns);
- the **compute guard**: the workload runs unprivileged in its own mount namespace with bpffs and
  debugfs masked (added 1 Jan, after the kube-vm ginit reference — `docs/sdn-ginit-assessment.md`).

## What is new vs virtax's own networking

virtax's `Network` primitive already gives private nets with per-device egress `Rule`s enforced by
host eBPF, plus its own cross-host tunnel and ingress. So we do **not** rebuild that. What this
repo adds on top:

- **The prepare / compute / deliver boundary** — virtax can express "where a connection may go";
  only a boundary like this answers "what may leave": inputs come in through a trusted preparer,
  compute has no path out, results leave only as a checked snapshot to the owner.
- **Grants** as first-class objects (`grant_id, tenant, session, phase, operation, resource,
  audience, ttl_seconds, max_uses, max_bytes, policy_version`) with a single `consume()` that
  refuses unknown / revoked / expired / wrong-phase / wrong-resource / reused / wrong-audience
  requests, cancels in-flight work on revoke and audits every refusal.
- **Explicit deny tail** — virtax's rule model allows what no rule matches; the compiler ends every
  produced rule list with a deny-all, so both substrates have the same default-deny.
- **L7 domain policy** — DNS-answer + SNI/Host binding (no IP literals, no unlisted SNI, no Host
  spoofing, no DoH/DoT/QUIC/ECH; measured 25/25 in the bypass matrix, including DNS-tunnel probes). virtax's rules are L3/L4.
- **The attack suite and the numbers** — an adversarial matrix written against this boundary,
  with the deny source recorded for each case, and the measured revocation path.

See [`docs/sdn-three-layers.md`](docs/sdn-three-layers.md) (architecture + reviewer appendix),
[`docs/sdn-two-layers.md`](docs/sdn-two-layers.md) (control + swappable adapter),
[`docs/sdn-v3-plan.md`](docs/sdn-v3-plan.md) (the v3 boundary) and
[`docs/sdn-v3-result.md`](docs/sdn-v3-result.md) (one-page result).

## Start a sandbox for a task (the sandbox service)

```
POST /sandboxes  {"tenant":"acme","owner":"alice","task":"...","substrate":"virtax"}
```

`sdnbin --mode sandboxd` compiles the tenant's SDN policy into whatever the substrate enforces,
places the workload on it under that policy, pushes the prepared input in read-only *before* the
task starts, and copies results out as a digest-checked inbox file. Substrates are adapters behind
one contract (`Apply(policy) / Start / Observe / Deliver / Stop`, plus optional point capture):
**virtax** (OCI machine on a per-session virtax network, clone from a captured point) and the
repo's own **netns** dataplane (veth + masquerade + nftables chain per session). Adding a cloud or
a VMM is a new adapter, not a new API — see [`docs/sdn-virtax-sandbox.md`](docs/sdn-virtax-sandbox.md)
and the one-page pitch [`docs/pitch.md`](docs/pitch.md).

This service is **not** the v3 boundary and does not replace it: it has no grants, no audit chain
and no one-time delivery, and an allowed destination is reachable through it. The v3 boundary
(agent + broker routes: `/grants`, `/prepare`, `/private/start`, `/deliver`) is the component that
stops egress; the sandbox service is the component that makes a tenant's policy portable across
substrates.

## Prerequisites (what the runs below assume)

Everything runs on the boxd machine **egress-a** (the second machine, `egress-b`, is needed only
by the older two-node pieces).

- the repo at `/home/boxd/egress/repo/heimdall`, a checkout of this repo;
- Go (the builds use `GOTOOLCHAIN=go1.25.0`, which fetches the toolchain on first use), `python3`;
- `nft` and passwordless `sudo` for the user `boxd` (the node agent, the netns dataplane and the
  private namespaces need root; the sandbox-service test itself runs as `boxd` and only the netns
  adapter calls `sudo -n`);
- for the **virtax** substrate only: a single-node virtax cluster reachable at
  `ssh -p 2222 boxd@127.0.0.1` (on egress-a this is a QEMU guest; see
  `docs/sdn-virtax-live.md`) with a busybox boot disk; its id defaults to
  `dsk_ec9283fc33833fcd11a2` and can be overridden with `VX_BOOT_DISK`. Without that cluster, the
  `netns` arm of the sandbox service still runs (`substrate: "netns"`).

## Run it (on egress-a, as root, a couple of commands)

**One command:** `sudo bash scripts/demo.sh` builds both binaries and runs the four headline
measurements end to end in about 20 seconds (policy install latency, egress allow/deny behind the
per-sandbox netns egressd, cross-tenant isolation, capability drop in compute), printing the
numbers the tables below quote. `docs/demo-script.md` walks through it minute by minute.

The same claims as individual harnesses:

```bash
cd /home/boxd/egress/repo/heimdall

# 1. build the node agent and egressd (Go 1.25 toolchain via GOTOOLCHAIN, no cluster needed)
(cd sdn && GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o sdnbin .)
GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o egressd .

# 2. start the agent (bearer auth is on when SDN_AUTH_TOKEN is set; sandboxd requires it)
sudo bash scripts/sdn_start.sh agent egress-a

# 3. the v3 boundary: private session, prepare/compute/deliver, ops, attacks
sudo -E env REPO=$PWD python3 tests/sdn_private_test.py   # 7/7
sudo -E env REPO=$PWD python3 tests/sdn_v3_matrix.py      # 12/12  (starts its own fake upstream + inbox)
sudo -E env REPO=$PWD python3 tests/sdn_v3_ops.py         # 11/11  (starts its own agent with a token)
sudo -E env REPO=$PWD python3 tests/sdn_v3_attack.py      # 25/26 + 3 recorded gaps

# 3b. domain allowlist on the netns substrate, and the red-team queue
sudo -E env REPO=$PWD python3 tests/sdn_sbx_domain.py     # 9/9   (uses ./egressd)
sudo -E env REPO=$PWD python3 tests/sdn_rtq.py            # 16/16 blocked

# 4. the sandbox service, both substrates (starts its own controller + sandboxd; as boxd, not root,
#    because it ssh'es to the virtax guest with boxd's key)
python3 tests/sdn_virtax_sandbox.py         # 20/20
python3 tests/sdn_virtax_sandbox_bench.py   # n=5 timings, incl. the bare vx baseline
```

Each harness writes `results/<name>.json` and prints its own pass/fail lines; `sdn_v3_ops.py` and
`sdn_v3_attack.py` start and stop their own agent, so run them one at a time. The earlier
two-node pieces (overlay, intent compile, both dataplanes) need `egress-b` alive with a held
session: `boxd machine exec egress-b -- 'sudo bash scripts/sdn_b_session.sh 300'`, then
`sudo -E env REPO=$PWD bash scripts/sdn_run_all.sh` (21/21 functional suite) and
`scripts/sdn_backend_compare.sh` (nftables vs eBPF: latency, isolation at 240 endpoints).

The older egress testbed (SNI/DNS-binding bypass matrix, control arms, scale sweep, k8s, the
red/blue adversarial loop) still runs from the same tree: `scripts/run_matrix.sh` (25/25),
`tests/arms.py`, `tests/scale_sweep.py`, `tests/k8s_test.py`, `scripts/run_loop.sh`.

## One-page result (egress-a, synthetic assets, controlled fake upstream, fake inbox)

| harness | result | what it shows |
|---|---|---|
| `tests/sdn_private_test.py` | **7/7** | private namespace has only `lo`; host deny installed before the workload starts; no path to gateway / host / fake internet; stop cleans up |
| `tests/sdn_v3_matrix.py` | **12/12** | prepare fetched one manifest item (digest checked, input read-only); compute had no outbound; wrong recipient rejected; owner received a matching snapshot; single-use grants; audit counters `prepare_ok=1, prepare_denied=1, deliver_ok=1, deliver_denied=2` |
| `tests/sdn_v3_ops.py` | **11/11** | bearer auth (401 on unauth changes, `/health` open); revoke cancels an in-flight prepare in **< 2 s** and refuses later requests; agent reports lease/confirm and keeps the deny with no controller |
| `tests/sdn_v3_attack.py` | **25/26 matched**, 3 recorded gaps | compute → gateway / fake internet / host / agent loopback / DNS / IPv6 / raw socket blocked; the workload runs with **no capabilities** (`CapEff 0`), cannot create BPF objects (`EPERM`), cannot mount, cannot delete the host deny table (`capability`); broker and deliver abuse refused with the deny source recorded (grant / broker / netns) |
| `tests/sdn_v3_scope.py` | **12/12** | same-tenant different sessions and cross-tenant sessions have no default reach; private-phase cache miss is reported, never fetched; controller restart reloads state, re-pushes, the agent reconfirms, the live private session is untouched |
| `tests/sdn_v3_credential.py` | **10/10** | capability `fetch_approved_dependency(manifest_item_id)`: short-lived single-use credential injected by the broker, never returned to the sandbox (placeholder only); forwarder/unlisted/mismatch/reuse refused |
| `scripts/run_matrix.sh` | **25/25** | compat-mode SNI/Host egress matrix at the v3 boundary, incl. DNS-tunnel probes (2027-01-01) |
| `tests/sdn_sbx_domain.py` | **9/9** | domain allowlist enforced on the netns substrate (per-sandbox egressd: DNS binding + Host/SNI, and the DNS-bound allowlisted port for non-HTTP ports), every refusal recorded as a decision |
| `tests/sdn_virtax_sandbox.py` | **20/20** | sandbox service across two substrates behind one contract: identical compiled rule list on virtax and netns, allowed up / unlisted down on both, input in place before the task starts, two netns sandboxes at once, clone from a point inherits the input, netns refuses point capture |
| `tests/sdn_virtax_sandbox_bench.py` | **n=5** | bare `vx machine create` p50 5840 ms; virtax sandbox create p50 6406 ms; point capture 298 ms; clone from point 1781 ms (n=4); netns start 144 ms |
| `sdn/virtax_adapter_test.go` | **5/5** | pure `PolicyDevice → virtax Rule list`: `Egress=False` for empty, explicit deny tail last, first-match semantics, 31 allows + tail fit / 32 overflow, domain policy separate |
| `tests/sdn_test.py` (two nodes) | **21/21** | earlier SDN functional suite on nftables and eBPF (directory, isolation, VIP, egress, relocation, restart, stale state, link partition) |
| `tests/sdn_rtq.py` | **16/16 blocked** | red-team queue: host/process attacks from inside compute (10) and sandbox-service API abuse (6); the service refuses to start without `SDN_AUTH_TOKEN` and every `/sandboxes` call needs the bearer token — `docs/redteam-queue.md` |
| `scripts/demo.sh` | **all sections ok** | one command: policy install latency (24-endpoint toggle), domain-allowlist netns 9/9, scope 12/12, compute-guard 5/5 |

Headline: **normal task 1/1, unauthorized deliveries 0/2.**

## Known gaps and what is not covered

- **A private netns does not isolate the filesystem.** Host `/proc` is still readable from the
  private namespace (recorded as `gap: true` in `results/sdn_v3_attack.json`). The compute
  workload now runs unprivileged in its own mount namespace with `/sys/fs/bpf` and
  `/sys/kernel/debug` masked, so a shared root-owned unix socket is refused too — but the
  filesystem itself is not isolated. Those sit inside the **VM boundary** on boxd/virtax — the
  netns is a network primitive, not a full sandbox, and must run inside the per-session VM.
- Not covered by these harnesses: model calls, logs and telemetry channels; timing/size covert
  channels; IPv6 beyond an absent route; TLS or signing on the sandbox-service API (bearer token
  only); who is allowed to issue grants. The compat-mode SNI/Host egress matrix is the 25-case
  one in `results/matrix.json` (two DNS-tunnel probes were added on 1 Jan).
- The sandbox service (`sandboxd`) refuses to start without `SDN_AUTH_TOKEN` and checks the bearer
  token on every `/sandboxes` call (`/health` stays open); `SDN_SBX_OPEN=1` is the explicit
  development escape hatch. The domain-level policy is enforced on the netns substrate; the
  virtax adapter carries it but leaves enforcement to the egress hop.
- The eBPF backend is an experimental reference, not the production path (it is slower on
  policy-update latency at scale: 94.9 ms p50 at 240 endpoints vs 82.5 ms for nftables in the
  same window — after delta map updates, an interface-index cache and a packed allow blob cut the
  original 479 ms).

## Repo map

| path | what |
|---|---|
| `sdn/main.go` | controller (intent → compile → per-node policy, identity directory, relocation) + node agent (`/apply`, `/status`, `/nsrun`) |
| `sdn/private.go` | private session: loopback-only netns, host deny before start, status/stop |
| `sdn/broker.go` | grants, trusted prepare, trusted deliver, audit and counters, revocation cancels in-flight work |
| `sdn/ebpf_linux.go`, `sdn/bpf/sdn_tc.c` | tc/eBPF reference dataplane (identity from veth ifindex, policy/egress/stats maps) |
| `main.go`, `proxy.go`, `dns.go`, `tlshello.go` | `egressd`: DNS resolver with per-sandbox bindings, transparent SNI/Host proxy |
| `scripts/` | `sdn_start.sh`, `sdn_run_all.sh`, `sdn_scale_all.sh`, `sdn_backend_compare.sh`, `sdn_bpf_build.sh`, `sdn_b_session.sh`, `run_matrix.sh`, `fabric.sh`, `run_loop.sh`, … |
| `tests/` | `sdn_private_test.py`, `sdn_v3_matrix.py`, `sdn_v3_ops.py`, `sdn_v3_attack.py`, `sdn_test.py`, `sdn_scale.py`, `matrix.py`, `arms.py`, `scale_sweep.py`, `k8s_test.py`, `adversarial_loop.py` |
| `docs/` | `pitch.md`, `submission.md`, `demo-script.md`, `redteam-queue.md`, `sdn-v3-plan.md`, `sdn-v3-result.md`, `sdn-v3-threat.md`, `sdn-hardening.md`, `sdn-three-layers.md`, `sdn-two-layers.md`, `sdn.md`, `sdn-ebpf.md`, `results.md`, `adversarial-loop.md` |
| `results/` | measured JSON for every harness above |

## Caveats of the environment

- boxd exec sessions reset netns when they end; the peer node's agent must run inside a held-open
  session (`scripts/sdn_b_session.sh`). `pkill -f "sdnbin --mode ..."` in an inline `boxd machine
  exec` kills its own shell — run it from a script.
- WireGuard (UDP 51820) carries the overlay; boxd blocks VXLAN on UDP 4789. The tunnel is
  configured imperatively (no persistent `wg0.conf`).
- Everything here is virtualised on two boxd machines; the failure-domain caveat stands.
