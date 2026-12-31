# boxd-egress-testbed — pitch

## Problem

An agent sandbox that can reach the internet can also leak what it was given. The usual answer is
one more packet filter bolted to the VM. That answers "where may a connection go" and not "what
may leave, and to whom".

## What we built

A network control plane for agent sandboxes that keeps three questions separate:

1. **Where may a sandbox connect?** Intent → compile → versioned per-device policy, pushed to
   every node; two swappable dataplanes (nftables, tc/eBPF).
2. **What may leave the sandbox, and to whom?** The v3 boundary: **prepare** (trusted, manifest
   item, digest + size cap, read-only input) → **compute** (untrusted, no outbound path at all) →
   **deliver** (trusted, separate; one-time grant; immutable digest-checked snapshot; audits every
   refusal).
3. **Which substrate runs it?** A substrate-neutral sandbox API — `POST /sandboxes {tenant, owner,
   task}` — that compiles the tenant policy into the substrate's own enforcement and places the
   workload on it. Two adapters: a **virtax** cluster (OCI machine, per-session virtax network,
   egress rules, point capture + clone) and the repo's own **netns** dataplane (veth + masquerade +
   nftables output chain per session). Adding a cloud or a VMM is a new adapter, not a new API.

## What is new over virtax's own networking

virtax already gives private networks and per-device egress rules enforced by host eBPF, so we do
not rebuild that. What sits on top:

- the **prepare / compute / deliver boundary** — virtax expresses "where a connection may go";
  only this boundary answers "what may leave";
- **explicit deny tail** — virtax lets what no rule matches leave; our compiler ends every rule
  list with deny-all so both substrates are default-deny;
- **L7 domain policy** — DNS-answer↔SNI/Host binding (no IP literals, no unlisted SNI, no Host
  spoofing, no DoH/DoT/QUIC/ECH);
- **grants, audit, revocation** as first-class objects, with the refusal cases enumerated and
  tested;
- **the attack suite and the numbers**, written against this boundary, gaps included.

## Numbers (all measured on the two boxd machines, synthetic assets, logs in `results/`)

| what | result |
|---|---|
| functional SDN suite, nftables and eBPF | **21/21** on both; 240-endpoint toggle 94.9 ms eBPF vs 82.5 ms nftables |
| v3 boundary: matrix / ops / scope / credential / private | **12/12 · 11/11 · 12/12 · 10/10 · 7/7** |
| threat vectors from inside a private namespace | **27/27** blocked (IPv6, DNS, DoH, DoT, QUIC, ECH, L7 proxy) |
| bypass matrix (SNI/Host/DNS binding) | **23/23** |
| auth + hardening | **17/17 · 17/17** (TLS, per-tenant tokens, rotation, hash-chained audit) |
| red team, after two rounds of fixes | **0/7** exploits |
| live virtax cluster | **8/8** — policy → adapter rules → `vx machine create --egress`, allowed port up, others denied |
| sandbox service across two substrates | **17/17** — cold start 7.9 s, point capture 0.32 s, clone from point 1.1–2.0 s, netns start 0.25 s |
| scale + restart | passes at **360 and 480 endpoints** with the controller SIGKILLed mid-apply |

## Gaps, stated honestly

- A network namespace does not isolate the filesystem: unix sockets and `/proc` stay reachable —
  that is what the machine boundary (the virtax adapter) is for.
- Domain/SNI policy is not expressible on either substrate's rule language; it lives at the egress
  hop.
- Point capture is a virtax capability; the netns adapter refuses it rather than faking one.
- Model calls / telemetry are designed as narrow broker capabilities and not built here.

## Run it

```
cd sdn && GOTOOLCHAIN=go1.25.0 go build -o sdnbin .
sdnbin --mode controller --node egress-a=10.46.203.232=10.210
sdnbin --mode sandboxd --listen 127.0.0.1:8095
curl -s localhost:8095/sandboxes -d '{"tenant":"acme","owner":"alice","task":"...","substrate":"virtax"}'
python3 tests/sdn_virtax_sandbox.py   # 17/17, both substrates
```

Docs: `docs/sdn-three-layers.md` (architecture), `docs/sdn-virtax-sandbox.md` (the product API and
adapters), `docs/sdn-v3-result.md` (one-page results), `docs/sdn-redteam.md` (what broke and how
it was fixed).
