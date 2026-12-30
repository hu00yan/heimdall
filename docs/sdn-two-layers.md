# Two layers: control is ours, the dataplane is a swappable adapter

**Directive.** On boxd/virtax, use their dataplane entirely — we do control only. Everywhere else we
take over the dataplane too. The product is therefore **one control layer** that compiles policy,
and **two adapters** behind it: a `virtax` adapter (their nets + their host eBPF enforce) and a
`standalone` adapter (our overlay + tc/nftables, today's testbed). This is also the hackathon entry:
show control + the virtax adapter on boxd, keep standalone as the fallback for other environments.

```mermaid
flowchart TB
  I[operator / orchestrator: intent<br/>tenants · segments · reachability · services<br/>domain allowlist · secret/asset policy] --> C
  subgraph L1[Layer 1 — control plane (ours, always)]
    C[compile] --> P[versioned policy model<br/>per device + per session]
    P --> D[push · reconcile · drift repair]
  end
  D -->|PolicyDevice[]| A1[virtax adapter]
  D -->|PolicyDevice[]| A2[standalone adapter]
  A1 --> V[virtax Network API:<br/>net device egress Rules + worker tc eBPF<br/>(+ L7 egress hop for domains)]
  A2 --> S[our overlay (WireGuard) +<br/>nftables / tc-eBPF per veth<br/>+ egressd DNS/SNI proxy]
```

## Layer 1 — control plane (ours in every environment)

Owns: the intent (tenants, segments, reachability, services, egress/domain allowlist, secret/asset
policy), the identity directory (`id → {tenant, node, address, netns|device}`), the compile, and the
version/reconcile loop. Output of compile is a substrate-neutral **policy model**:

```
PolicyDevice { device_id, address_block, rules: [ {action: allow|deny, to: CIDR, proto, ports} ],
               domain_allow: [host:ports], dns_policy, l7: { enabled, sni_binding } }
```

Two invariants the compiler guarantees for every substrate:

1. **Explicit deny tail** — every compiled rule list ends with a deny-all rule. Substrates whose
   default is "unmatched allows" (virtax: *what none matches may leave*) get the same effective
   default-deny as substrates that drop by default (ours).
2. **No domain rule is ever approximated to a CIDR without its DNS binding** — a domain is allowed
   only as "the addresses this sandbox resolved for that name", which is what closes IP-literal,
   DNS-rebinding and SNI-mismatch bypasses.

The compile also carries the L7 policy (domain/SNI/Host allowlist, placeholder-token rules later) in
a form each substrate can express: as `Rule`s + an egress proxy on virtax; in-kernel dnspolicy +
egressd SNI proxy on standalone.

## Layer 2 — dataplane adapter (swappable)

An adapter is a small interface: `apply(policyModel) → applied version/counters`,
`observe() → counters|trace`, plus address allocation / membership if the substrate owns it
(virtax owns addressing; standalone does its own IPAM).

| | `virtax` adapter (hackathon, on boxd) | `standalone` adapter (other environments) |
|---|---|---|
| enforcement | virtax Network: worker tc eBPF, per net device | ours: tc-eBPF per veth, or nftables `table ip sdn` |
| addressing / segmentation | virtax nets, per-net address, per-net DNS names | our bridge + tenant /24s |
| cross-host | virtax fabric tunnel | our WireGuard `wg0` |
| policy encoding | ordered `Rule(action, to=AddressBlock, proto, ports)` list per net device (≤32 → the compiler must fold to the cap and always leave room for the deny tail) | nft per-tenant accept lines + default drop; or tc-eBPF maps |
| L7 / domain | egress proxy at the worker/ingress hop, DNS answers pinned to SNI | egressd `:5353`/`:15000` with DNS+SNI binding |
| telemetry | virtax trace reasons / counters | our eBPF counters, `/stats` |
| what we do **not** build | overlay, per-veth tc, IPAM, VIP DNAT | — (we own all of it) |

The adapter only translates. Nothing above it knows whether the substrate is virtax or standalone.

## Hackathon entry — what we show on boxd

**Control layer + the virtax adapter.** Concretely:

- **Demo 1 (bypass matrix on virtax-shaped rules):** take the 23-case egress matrix; show that the
  compiled virtax `Rule` list (CIDR+proto+ports + deny tail) stops what L3/L4 can stop, and that the
  domain/SNI policy at the egress hop stops the rest (IP literal, unlisted SNI, Host spoof, DoH/DoT,
  QUIC, ECH, no-SNI) — the measured 23/23 stays 23/23.
- **Demo 2 (policy change):** one intent edit → compiled → pushed as virtax rules; report the
  install latency and the 240-endpoint scale numbers we already measured on the standalone
  adapter (p50 67.7 ms nftables / 66.4 ms eBPF at 6 endpoints; 74.8 ms / 479.5 ms at 240).
- **Demo 3 (identity → per-device policy):** declare `tenant acme → shared:5432`; show the compiled
  rules for the two net devices and that the third tenant's traffic is denied by the deny tail.

The standalone adapter is the fallback: it is the current testbed (two boxd VMs, netns, nftables or
tc-eBPF, egressd), already green (21/21 functional suite, 23/23 matrix) — that is what we show if a
live virtax cluster is not reachable, and it is the adapter for any non-virtax substrate.

## Build order (first → later)

1. **Freeze the policy model + compiler** (already mostly exists in `sdn/main.go`'s compile):
   add the explicit **deny tail** and the ≤32-rule folding per device, plus `domain_allow`.
2. **virtax adapter emitter** — pure function `PolicyModel → (net, rules[])` in virtax's `Rule`
   shape; unit-test it against the SDK's Rule/Egress semantics (ordered, first-match, 32 cap,
   `bool` everything/nothing). No cluster needed to build or test this.
3. **L7 egress policy module** — the domain/SNI allowlist + DNS-answer binding, exposed both as the
   egress-hop component for the virtax adapter and as today's egressd for standalone.
4. **Wire the adapter to a live virtax cluster** if one is reachable (`/dev/kvm` exists on
   egress-a, `virtax-install` is plausible but a day-plus detour); otherwise report the adapter as
   tested against the Rule semantics only.
5. **Keep the standalone adapter + testbed green** as the fallback and regression harness.

## Cut from v1

Overlay, segment IPAM and VIP/DNAT when running on virtax; the nftables backend except as a
reference implementation; IPv6; controller HA; API auth. Keep: the compiler, the deny tail, the
directory, the L7 domain policy, the bypass matrix and latency harness.
