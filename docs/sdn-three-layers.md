# SDN design in three layers — one page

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

## What is proven (measured 2026-12-29, results JSON in the repo)

| check | result |
|---|---|
| functional suite (directory, isolation, reachability, VIP DNAT, egress allow/deny, relocation, controller restart, stale-state, link partition) | **21/21** on nftables and **21/21** on eBPF |
| egress bypass matrix with the overlay live | **23/23** |
| policy-change install latency, 6 endpoints (n=20) | **p50 67.7 ms** nftables / **66.4 ms** eBPF |
| policy-change install latency, 240 endpoints (n=20) | **p50 74.8 ms** nftables / **479.5 ms** eBPF |
| scale: 4 tenants × 60 endpoints | isolation **20/20** same-tenant, **20/20** cross-tenant blocked; bulk install 8.0 s (nft) / 10.2 s (eBPF) |
| eBPF map memory (default sizes) | 120.6 MB memlock reserved (policy_map 92.3 MB) |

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
