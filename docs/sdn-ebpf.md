# eBPF enforcement backend for the SDN overlay

Second dataplane for the same controller and intent. Selected per policy with `"backend": "ebpf"`
in `PUT /intent` (default is `"nftables"`); both nodes compile the same `NodeState`, only the
enforcement point differs.

## What the eBPF backend does

`sdn/bpf/sdn_tc.c` — a `tc` classifier (`SEC("tc")`, program type `sched_cls`) attached with TCX
(`BPF_LINK_CREATE` + `expected_attach_type = BPF_TCX_INGRESS`) to the **host side of every
endpoint's veth**. It resolves the workload identity from the interface (not from the packet's
source IP) and consults four kernel maps:

| map | key → value | meaning |
|---|---|---|
| `ident_map` | host veth ifindex → identity number | the identity of the workload behind this veth |
| `policy_map` | (identity, dst word, port) → 1 | allowed destinations; port `0` = any port, port with bit 31 set = reply rule matched on the **source** port |
| `egress_map` | identity → bitmask | egress allowlist for the 80/443 proxy path (bit0 :80, bit1 :443); the SNI allowlist itself stays in egressd |
| `stats_map` | identity → {pkts, bytes, drops} (per-CPU) | telemetry counters |

Program flow: ifindex → identity → parse eth/IPv4/TCP/UDP → allow TCP 80/443 when the identity's
egress mask permits it → look up `(id, dst, dport)`, then `(id, dst, 0)`, then the reply rule
`(id, dst, sport | 0x80000000)` → otherwise `TC_ACT_SHOT`, incrementing the drop counter.

The controller compiles the same intent into `ebp_allows` / `ebp_egress` in the `NodeState`
(same-tenant any-port pairs, declared reachability pairs, the reverse-direction rules for replies,
service VIPs and DNS to the node gateway), and the agent reconciles the maps on every apply.

Things that deliberately stay in the nftables table even in eBPF mode: the `preroute` NAT chain
(service VIP DNAT, DNS and 80/443 redirects to egressd). The `fwdfilter` chain — the whole
ACL and the default-deny drop — is *not* written, so every allow/deny decision in the functional
suite is made by the BPF program (verified by the suite itself: cross-tenant pings/TCP time out,
same-tenant and declared reachability pass).

## Measurements

Same functional suite (21 checks, including the per-link partition check) and same scale sweep
(4 tenants x 60 = 240 endpoints) on both backends:
`results/sdn_suite_{nftables,ebpf}.json`, `results/sdn_scale_{nftables,ebpf}.json`.

| metric | nftables | eBPF |
|---|---|---|
| functional suite | **21/21** | **21/21** |
| policy change, 6 endpoints (n=20) | p50 **67.7 ms**, p99 106.7 | p50 **66.4 ms**, p99 81.0 |
| policy change, 240 endpoints (n=20) | p50 **74.8 ms**, p99 96.8 | p50 **479.5 ms**, p99 605.4 |
| bulk provisioning, 240 endpoints, one push | 8.0 s | 10.2 s |
| isolation at 240 endpoints | same-tenant 20/20, cross-tenant blocked 20/20 | same-tenant 20/20, cross-tenant blocked 20/20 |
| policy representation | 26 nft rule lines per node, independent of endpoint count | per-identity x per-destination map entries: 22 entries for 4 local identities at 6 endpoints, ~14k per node at 120 local endpoints |
| kernel memory | not applicable (rules in nftables) | map memlock **120.6 MB** at the default max_entries (policy_map 92.3 MB for 1M entries, stats 17.8 MB, ident 5.2 MB, egress 5.2 MB) |
| dataplane overhead (same-host pair, 30 probes) | ping avg 0.978 ms, TCP median 1.15 ms | ping avg 0.931 ms, TCP median 0.99 ms |
| per-link partition (WG transport dropped) | cross-node fails, same-node + isolation hold, recovers | same |

Reading the numbers:

- At the 6-endpoint working set the two backends are the same within noise on install latency and
  on the data path (the tc classifier costs microseconds; both paths are dominated by the
  controller compile + HTTP push).
- eBPF **loses badly on policy update latency at scale**: 479 ms p50 at 240 endpoints vs 75 ms for
  nftables. The reason is that the map is rebuilt from scratch per apply and its size is
  per-identity x per-destination (same-tenant pairs are enumerated per IP): ~14k entries per node
  at 120 local endpoints. nftables compiles a handful of subnet-level rules regardless of endpoint
  count. Fix path if that matters: delta updates (swap only changed keys) or a per-identity LPM
  trie instead of an exact-match hash.
- eBPF also costs kernel memory up front: the memlock above is the reservation for max_entries
  (1M policy, 64k ident/egress/stats), not the in-use footprint; max_entries can be sized to the
  fabric (a few tens of MB).
- Agent telemetry works: `GET :8091/stats` returns per-identity `{pkts, bytes, drops}` (verified:
  3 pings from one endpoint to another -> both identities report 3 pkts / 294 bytes, 0 drops),
  plus `info` with link count, map entry counts and per-map memlock.

## Caveats (honest limits)

- The eBPF program enforces L3/L4 per identity; **SNI/Host-level egress policy is still enforced in
  egressd** (userspace L7). The kernel map carries the egress allowlist only as the port mask that
  decides whether a flow reaches the proxy.
- No conntrack lookups in the program: replies are allowed by explicit reverse rules
  (source-port match with the `0x80000000` flag) compiled from the intent, which makes the policy
  slightly more permissive than a stateful firewall for those exact port pairs.
- IPv6 traffic is not filtered by the classifier (the overlay is IPv4-only).
- A `tc` classifier is attached per endpoint veth, so endpoint creation/removal is the per-endpoint
  cost; the policy update is a map rewrite, not a rule recompile.
- On boxd's kernel (6.18.0-boxd6) tracing program types (kprobe/tracepoint) are not compiled in
  (no `/sys/kernel/tracing`, no `/sys/kernel/btf`), but `tc`/`sched_cls` loads and attaches fine —
  that is what this backend uses. CO-RE/BTF is not needed because the object is built without
  vmlinux.h.
- `tc` must be attached to the host-side veth: the program therefore sees the packet before the
  nftables `preroute` DNAT, which is why service VIPs are allowed by VIP in the map.

## Rerun

```bash
# egress-b: keep the peer agent's boxd session open
boxd machine exec egress-b -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/sdn_b_session.sh 300'
# egress-a: build the BPF object and the Go binary, then run both backends
cd /home/boxd/egress/repo/boxd-egress-testbed
bash scripts/sdn_bpf_build.sh
(cd sdn && GOFLAGS=-mod=mod go build -o sdnbin .)
sudo -E env REPO=$PWD bash scripts/sdn_backend_compare.sh
```

`scripts/sdn_backend_compare.sh` runs the functional suite and the scale sweep for `nftables` and
`ebpf` and keeps `results/sdn_suite_{nftables,ebpf}.json` and
`results/sdn_scale_{nftables,ebpf}.json`.
