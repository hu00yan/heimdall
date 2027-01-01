# heimdall — pitch

## Problem

An agent sandbox that can reach the internet can also leak what it was given. A packet filter on
the VM answers "where may a connection go"; it does not answer "what may leave, and to whom", and
it does not make one policy portable across the places a sandbox might run.

## What we built

Two components, deliberately separate:

**1. The v3 boundary** — what may *leave* a sandbox (`sdnbin` agent + broker routes `/grants`,
`/prepare`, `/private/start`, `/deliver`, `/audit`):

- **prepare** (trusted): fetch one manifest item under a grant; digest checked, `max_bytes`
  enforced, input written read-only;
- **compute** (untrusted): a namespace with loopback only — no outbound path at all, host deny
  installed before the workload starts;
- **deliver** (trusted, separate): a one-time grant bound to the recipient; immutable snapshot,
  sha256, inbox, audit; revoke cancels in-flight work;
- grants as first-class objects that refuse unknown / revoked / expired / wrong-phase /
  wrong-resource / reused / wrong-audience requests; bearer + per-tenant tokens, TLS, hash-chained
  audit export;
- the compute workload runs **unprivileged in its own mount namespace** with `/sys/fs/bpf` and
  `/sys/kernel/debug` masked — it cannot create BPF objects, mount, or touch the host deny table
  (five `compute-guard` cases, after the kube-vm ginit reference).

**2. The sandbox service** — where a sandbox *runs*, under one compiled policy (`sdnbin --mode
sandboxd`: `POST /sandboxes {tenant, owner, task, substrate?, point?, input?}`):

- substrate-neutral: the caller never names a VMM or a cloud. The service compiles the tenant's
  SDN intent into one neutral device policy and hands it to a substrate implementing
  `Apply(policy) / Start / Observe / Deliver / Stop`, with `Capture` (snapshot) as an optional
  capability;
- two adapters ship: **virtax** (OCI machine on a per-session virtax network, egress rules,
  point capture + clone) and the repo's own **netns** dataplane (veth + masquerade + nftables
  output chain per session, per-session names so sandboxes coexist);
- the prepared input is in place **before** the task starts (a boot gate on virtax, `$SDN_INPUT` on
  netns), results come out as digest-checked inbox files.

`/substrates` advertises what each adapter can do, and a substrate without snapshots says so
instead of faking a point. This layer is **not** a last exit: an allowed destination is reachable
through it. Stopping egress is component 1's job; component 2 is the one that makes a tenant's
policy portable.

## What is new over virtax's own networking

virtax already gives private networks and per-device egress rules enforced by host eBPF, so we do
not rebuild that. What sits on top:

- the **prepare / compute / deliver boundary** with grants, audit and revocation;
- an **explicit deny tail**: virtax lets what no rule matches leave; our compiler ends every rule
  list with deny-all, so both substrates are default-deny;
- **L7 domain policy** — DNS-answer ↔ SNI/Host binding (no IP literals, no unlisted SNI, no Host
  spoofing, no DoH/DoT/QUIC/ECH);
- **the same policy compiled twice** (virtax rules and nftables) behind one API, with the
  compiled lists compared case by case;
- **the attack suite and the numbers**, gaps included.

## Numbers (measured on the two boxd machines, synthetic assets, logs in `results/`)

Boundary (component 1):

| what | result |
|---|---|
| functional SDN suite, nftables and eBPF | **21/21** both; 240-endpoint toggle 94.9 ms eBPF vs 82.5 ms nftables |
| matrix / ops / scope / credential / private | **12/12 · 11/11 · 12/12 · 10/10 · 7/7** |
| threat vectors from inside a private namespace | **27/27** blocked (IPv6, DNS, DoH, DoT, QUIC, ECH, L7 proxy) |
| bypass matrix (SNI/Host/DNS binding, incl. DNS-tunnel probes) | **25/25** |
| auth + hardening | **17/17 · 17/17** |
| red team after two rounds of fixes | **0/7** exploits |
| red-team queue (host/process + service API) | **16/16** blocked |
| scale + restart | passes at **360 and 480 endpoints**, controller SIGKILLed mid-apply |
| policy install latency, single node (demo, 24 endpoints, nftables) | PUT p50 **48.4 ms**, p99 69.2 ms |

Sandbox service (component 2), `tests/sdn_virtax_sandbox.py` **20/20**, timings n=5 per row
(`results/sdn_virtax_sandbox_bench.json`, ms; re-run 1 Jan after the sandboxd auth change):

| row | min | p50 | max |
|---|---|---|---|
| bare `vx machine create` (baseline, no service) | 5711 | 5840 | 6006 |
| sandbox create on virtax (own network + compiled egress + own disk) | 6157 | 6406 | 16008 |
| point capture | 287 | 298 | 306 |
| clone from a point (n=4) | 1714 | 1781 | 1816 |
| netns sandbox start | 143 | 144 | 183 |

## Gaps, stated honestly

- **Domain/SNI policy** is enforced on the netns substrate (per-sandbox egressd: DNS binding +
  Host/SNI, and the DNS-bound allowlisted port for non-HTTP ports, with a recorded decision).
  The virtax adapter carries domain allows but does not enforce them — virtax's rule language is
  L3/L4, so that stays the egress hop's job there.
- A network namespace does not isolate the filesystem (unix sockets, `/proc` reachable) — that is
  what the virtax machine boundary is for; the netns adapter shares the host filesystem by design.
- Point capture is a virtax capability; the netns adapter refuses it.
- The sandbox service has no grants/audit/one-time delivery — those are component 1's.
- The virtax cluster is a single node in a nested KVM guest.
- Model calls / telemetry are designed as narrow broker capabilities and not built here.

## Run it

```
sudo bash scripts/demo.sh                  # one command: latency, netns allow/deny, isolation, capability drop
```

or step by step:

```
GOTOOLCHAIN=go1.25.0 go build -o egressd . && (cd sdn && GOTOOLCHAIN=go1.25.0 go build -o sdnbin .)
SDN_AUTH_TOKEN=dev sdnbin --mode controller --node egress-a=10.46.203.232=10.210
SDN_AUTH_TOKEN=dev sdnbin --mode sandboxd --listen 127.0.0.1:8095
curl -s -H 'Authorization: Bearer dev' localhost:8095/substrates
curl -s -H 'Authorization: Bearer dev' localhost:8095/sandboxes -d '{"tenant":"acme","owner":"alice","task":"...","substrate":"virtax"}'
python3 tests/sdn_virtax_sandbox.py        # 20/20, both substrates
python3 tests/sdn_virtax_sandbox_bench.py  # n=5 timings with the bare baseline
```

Docs: `docs/sdn-three-layers.md` (architecture), `docs/sdn-virtax-sandbox.md` (the sandbox API and
adapters), `docs/sdn-v3-result.md` (one-page results), `docs/sdn-redteam.md`.

## What we do not claim

Heimdall is not unbypassable, and the repository says which surfaces are open
(`docs/redteam-queue.md`, 60-odd numbered PoCs, run on egress-a):

- **A tunnel inside an allowlisted host** (ssh/websocket over 443, arbitrary payload) is not
  stopped: the policy is host + port level, and we inspect SNI/Host/DNS binding, not payload. The
  cost to an attacker is controlling a host you allowlisted — so the mitigation is policy hygiene,
  not a claim of inspection.
- **Payload obfuscation** inside an allowed flow: same answer.
- **Timing / reset side channels** that leak whether a host is allowlisted: not measured, stated
  as open.
- **The sandbox service needs `SDN_AUTH_TOKEN`**: it refuses to start without one, and every
  `/sandboxes` call must carry the bearer token (401 otherwise; `/health` stays open). It binds
  127.0.0.1 by default; `SDN_SBX_OPEN=1` is the explicit development escape hatch.
- **A netns sandbox shares the host filesystem** (host `/proc` is readable from compute); the
  machine boundary is the virtax adapter.
