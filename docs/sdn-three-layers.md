# SDN design in three layers — one page

> Dated design note (30 Dec). Bearer auth + TLS, grants, the prepare/compute/deliver boundary
> and the sandbox service landed after it: the current architecture and numbers are in
> `README.md`, `docs/pitch.md` and `docs/sdn-v3-result.md`.

What it is: a small SDN on two boxd machines that turns a declarative tenant/segment/policy intent
into per-node enforcement, with an identity directory and two interchangeable dataplanes (nftables
and eBPF/tc). Code: `sdn/main.go`, `sdn/ebpf_linux.go`, `sdn/bpf/sdn_tc.c`; details in
[`sdn.md`](sdn.md) and [`sdn-ebpf.md`](sdn-ebpf.md).

```mermaid
flowchart LR
  O[operator intent] -->|PUT /intent :8090| C[1 controller / intent]
  C -->|POST/GET identities, relocate| D[1 directory / identity]
  C -->|compiled NodeState, HTTP push :8091| P[3 dataplane — nftables]
  C -->|same NodeState| E[3 dataplane — eBPF tc]
  D -. identity → node, IP, netns/veth .-> C
```

## 1. Controller / intent layer

- **Owns**: the intent itself — tenants, segments (`base`/`vni`), reachability rules (`from → to:ports`),
  services (VIP, port, backends, target_port), per-tenant egress allowlists, and the dataplane choice
  (`backend`: `nftables` default, or `ebpf`). One monotonic version, state file
  `/var/lib/sdn/state.json`, and the compile: intent + identities → a `NodeState` per node.
- **Interface**: `PUT /intent` (compile + push, returns `install_ms`), `GET /intent`,
  `POST /identities`, `GET /identities|/identity?id=`, `POST /relocate`, `GET /status`.
- **Guarantees**: every accepted change is compiled and pushed to all nodes before the call returns;
  the controller reconciles on start (restart reloads the directory and re-pushes, repairing node
  drift); compile is the only place policy is derived — dataplanes never read intent.

## 2. Directory / identity layer

- **Owns**: what a workload *is* and *where* it is — `id → {tenant, node, segment, IP, netns, veth}`.
  IP allocation is deterministic per tenant per node (`<node-base>.<tenant-base>.<host>/24`), so a
  segment is routable on both nodes and a move is a controller-side re-allocation.
- **Interface**: registration/lookup/relocation REST calls in §1; the directory is persisted with the
  intent and is the sole input to compile.
- **Guarantees**: identity is decoupled from the IP — the directory is authoritative, relocation
  allocates the new IP, updates the directory, withdraws the old endpoint and repairs reachability in
  one push. The dataplane keys on **identity** (see §3).

## 3. Dataplane layer (two backends, same compiled state)

- **Overlay**: endpoint netns → `br-sdn` (10.210.0.254/16 on egress-a, 10.211.0.254/16 on egress-b) →
  WireGuard `wg0` 10.99.0.1↔10.99.0.2 (AllowedIPs 10.211/16 ↔ 10.210/16; VXLAN/4789 is blocked by boxd).
- **nftables (default)**: `table ip sdn` — `preroute` (service VIP DNAT; DNS → egressd :5353;
  TCP 80/443 → egressd :15000, only for destinations outside the overlay) and `fwdfilter`
  (`ct established/related accept`, per-tenant accept lines, declared reachability port lines, then
  `ip saddr { all tenant subnets } drop`). Rules are per tenant subnet, so rule count is flat in
  endpoints (26 lines/node at 240 endpoints).
- **eBPF**: `tc` classifier (`sched_cls`, TCX ingress on each endpoint's host-side veth). Identity is
  resolved from the **veth ifindex**, never from the packet's source IP: `ident_map` (ifindex →
  identity), `policy_map` ((identity, dst, port), port 0 = any, port | `0x80000000` = reply matched on
  source port), `egress_map` (identity → 80/443 egress mask), per-CPU `stats_map` (pkts/bytes/drops).
  NAT/redirect stay in the nftables `preroute` chain; SNI/Host egress policy stays in egressd.
- **Guarantees (both backends)**: default-deny for everything leaving an endpoint; same-tenant any
  port, declared `from→to:port`, service VIP, and the egress port mask are the only exceptions;
  isolation is per tenant; a policy change is one push (no per-host rule authoring).

## What is proven (measured 2026-12-29; dataplane latency and eBPF re-measured 2026-12-31, results JSON in the repo)

| check | result |
|---|---|
| functional suite (directory, isolation, reachability, VIP DNAT, egress allow/deny, relocation, controller restart, stale-state, link partition) | **21/21** on nftables and **21/21** on eBPF |
| egress bypass matrix with the overlay live | **23/23** |
| policy-change install latency, 6 endpoints (n=20) | **p50 66.8 ms** nftables / **75.7 ms** eBPF |
| policy-change install latency, 240 endpoints (n=20, same window) | **p50 82.5 ms** nftables / **94.9 ms** eBPF (was 479.5 before delta updates, index cache and packed allows) |
| scale: 4 tenants × 60 endpoints | isolation **20/20** same-tenant, **20/20** cross-tenant blocked; bulk install 8.0 s (nft) / 10.6 s (eBPF) |
| eBPF map memory (default sizes) | 120.6 MB memlock reserved (policy_map 92.3 MB) |
| dataplane overhead, 50 pings / 30 TCP connects | ping avg 1.009 ms, TCP median 1.24 ms (nft) / ping avg 1.057 ms, TCP median 1.00 ms (eBPF) |

## Open questions

1. **Uniform policy-change p50**: eBPF is 6.5× slower at 240 endpoints because the map is rebuilt
   per apply and is sized identity × destination (~14k entries/node). Fix: delta map updates or a
   per-identity LPM trie.
2. **Scale beyond 240**: per-endpoint netns/veth is still per endpoint; compile is one goroutine and
   pushes sequentially per node; no batching/parallel compile.
3. **Controller HA**: single controller process, file state, no leader election or fencing — a
   restart is a manual action that re-pushes.
4. **Failure domains**: everything is virtualised on two boxd hosts (and the WireGuard transport is
   configured imperatively, no persistent config); a real multi-site run is untested.
5. **Statelessness in eBPF**: no conntrack lookup; replies are allowed by compiled reverse
   source-port rules, which is slightly more permissive than a stateful firewall for those ports.
6. **Service VIP**: single active backend (first in the list), no ECMP, health checks or L4 LB; the
   DNAT is stateless.
7. **IPv6** is not filtered by either dataplane (overlay is IPv4-only), and SNI-level egress policy
   is still userspace (egressd), not in the kernel.
8. **Trust model**: the controller API has no auth — it assumes a trusted management network.

---

# Appendix — Open questions for reviewers

**Context.** This SDN is the network half of a sandbox for agents that run tools or write code.
Storage is solved; network control is the gap. Whatever the sandbox produces — a game, a dataset, a
file — is the user's asset and must not leave; with or without a secret inside it. This design is
meant to supply **capability + policy configuration**; what the policy should say is left to
whoever configures it. Working first principle: **outbound exfiltration of secrets (and assets) is
the hardest and most important piece.**

**What exists today (for grounding, not as an answer).** Declarative per-tenant reachability and
egress allowlists compiled per node; default-deny in the kernel; an egress path that already binds
SNI/Host to the DNS answers handed to that sandbox (the 23/23 bypass matrix above covers IP
literals, unlisted SNI, Host spoofing, DoH/DoT, QUIC, ECH, no-SNI); two interchangeable dataplanes
(nftables and eBPF/tc) with identity from the veth ifindex; single controller, two virtualised hosts.

1. **Minimal egress when the sandbox holds no secret.** Is the right architecture a credential
   broker / egress proxy that injects auth only for allowed hosts, so the sandbox only ever sees
   placeholder tokens? What does that design require (token format, per-session minting, scope,
   revocation), and where does the broker itself get compromised?

2. **When the sandbox must hold a secret** (it calls an API directly), what attack surface remains —
   DNS exfiltration, SNI/Host swapping, timing and size covert channels, prompt-injection-driven
   POSTs to an *allowed* host, content fingerprinting of known secret/asset material? Which of
   these can kernel L3/L4 enforcement actually close, and which need L7 content inspection?

3. **Where should enforcement live** — in the eBPF `tc` layer, or in a userspace egress proxy with an
   L7 SNI/Host allowlist and a controlled DNS resolver? Give the honest case for each (latency,
   bypass surface, statefulness, debuggability, what each cannot see), and say whether the answer
   differs for "no secret in the sandbox" vs "secret in the sandbox".

4. **Asset protection.** Should the sandbox network treat the *content* of what leaves as policy
   material — per-session data classification, content-hash matching against known assets/secret
   material, bandwidth and rate caps, full audit of what went out to which host? What is realistic
   in v1, and what is theatre?

5. **Scope for v1.** If this is a sandbox network layer rather than a general SDN product, what
   should be cut — the second dataplane, services/VIPs, IPv6, SNI handling, controller HA, API auth
   — and what is the smallest useful thing that still proves the idea?

6. **Where policy and capability live.** Per-session / per-tool grants issued by the orchestrator,
   per-tenant defaults, or operator-authored intent? Who configures them, what is the grant's
   lifetime, and how is revocation expressed in this model?

7. **Cut first, build first, success metric.** What would you remove from the current design first,
   what would you build first, and what is the right way to measure success (a measured bypass
   matrix, policy-change install latency, or something about the asset/secret path)?

8. **Question to the reviewer.** Place yourself in the author's seat: what would you cut, what
   would you build first, and what is the minimum that actually solves asset + secret exfiltration
   for agent sandboxes?
