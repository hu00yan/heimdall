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

Functional suite: the same 20 checks pass on both backends (see `results/sdn_suite_<backend>.json`).

| metric | nftables | eBPF |
|---|---|---|
| functional suite | 20/20 | 20/20 |
| policy change latency, 6 endpoints (p50) | see json | see json |
| policy change latency, 240 endpoints (p50) | see json | see json |
| rules | nft rule lines per node | policy map entries per node |
| kernel memory | — | map memlock (reported by agent `/stats`) |
| ping RTT / TCP connect | see json `overhead` | see json `overhead` |

Agent telemetry: `GET :8091/stats` returns the per-identity packet/byte/drop counters and the
map entry counts + memlock per map (for the eBPF backend).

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
