# boxd-egress-testbed

An egress-interception testbed for sandbox networks: enforce **default-deny** domain policy with
**DNS + TLS-SNI binding** and measure the bypass matrix, control arms, scale and a multi-node k3s network.
Runs on two boxd machines (`egress-a` sandbox host, `egress-b` k3s agent / peer).

```
sandbox netns sb-N (10.200.x.y) --veth--> br-lab (host)
   |                                           |
   | UDP/TCP 53  ----------------------------->| nft redirect -> egressd DNS (per-sandbox bindings)
   | TCP 80/443  ----------------------------->| nft redirect -> egressd SNI proxy
   | anything else ---------------------------->| nft forward  -> DROP (default deny)
   |                                           |                |
   +-- inet netns 198.51.100.0/24 (fake internet: TLS/HTTP sites, external DNS/DoT/DoH, UDP 443)
```

Policy decision for an allowed connection: `sni in policy` **and** `dst_ip in DNS answers given to this
sandbox for sni` **and** binding not expired. No SNI, ECH, malformed/truncated ClientHello, IPv6,
raw sockets, alternate ports, DoT/DoH, QUIC/UDP-443, ICMP are all denied.

## Contents

| path | what |
|---|---|
| `main.go`, `proxy.go`, `dns.go`, `tlshello.go`, `config.go` | `egressd`: DNS resolver with per-sandbox bindings, transparent SNI/Host proxy, policy API (`:8080`) |
| `inet_server.py` | fake internet inside the `inet` netns (TLS/HTTP origin, DNS, DoT, UDP 443) |
| `scripts/fabric.sh` | single-host sandbox netns/veth fabric + nft redirect/default-deny |
| `scripts/certs.sh` | lab CA + wildcard cert |
| `scripts/run_matrix.sh` | one-command bypass matrix (`tests/matrix.py`) |
| `tests/scale_sweep.py`, `tests/burst.py` | 50→400 sandboxes, 10k-rule policy, burst throughput |
| `tests/arms.py` | control arms: DNS+SNI binding vs SNI-only proxy vs nftables L3 allowlist |
| `scripts/k8s_egress_setup.sh`, `tests/k8s_test.py`, `k8s/apps.yaml` | multi-node k3s pod egress policy test |
| `scripts/multinode_fabric.sh`, `scripts/vxlan_fabric.sh` | cross-host sandbox fabric scripts |
| `tests/adversarial_loop.py`, `configs/egressd_lab_*.json`, `bench/` | red/blue adversarial loop + published agent-egress-bench ssrf-bypass corpus |
| `sdn/main.go`, `scripts/sdn_start.sh`, `scripts/sdn_run_all.sh`, `scripts/sdn_scale_all.sh`, `tests/sdn_test.py`, `tests/sdn_scale.py` | SDN control plane + multi-tenant overlay (identity directory, intent → nftables ACLs, service VIPs, WireGuard L3, egress via egressd) |
| `results/*.json`, `docs/results.md`, `docs/adversarial-loop.md`, `docs/sdn.md` | measured results |

## Rerun (from the Mac, boxd CLI signed in)

Copy the repo to `egress-a` and run a harness in one `boxd machine exec` session:

```bash
# 1. sync (from the repo root)
boxd machine cp -r "$PWD" egress-a:/home/boxd/egress/repo
```

Then, on the sandbox host (`boxd machine exec egress-a -- ...`):

```bash
REPO=/home/boxd/egress/repo/boxd-egress-testbed
cd $REPO && bash scripts/build.sh

# bypass matrix (23 cases)
sudo -E env REPO=$REPO bash scripts/run_matrix.sh

# control arms comparison
sudo -E env REPO=$REPO python3 tests/arms.py

# scale sweep (50,100,200,400 sandboxes; 10k rules)
sudo -E env REPO=$REPO python3 tests/scale_sweep.py

# multi-node k3s egress test (needs the k3s cluster below)
sudo -E env REPO=$REPO python3 tests/k8s_test.py
```

One-shot on a fresh pair of boxd machines:

```bash
# machines (8 vCPU / 32 GiB each) — keep them up between rounds
boxd machine new egress-a --vcpu 8
boxd machine new egress-b --vcpu 8

# k3s 2-node cluster (private 10/8 IPs)
boxd machine exec egress-a -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/k3s_install.sh server 10.46.203.232'
boxd machine exec egress-b -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/k3s_install.sh agent 10.35.55.243 10.46.203.232 <TOKEN>'
# pod egress dataplane on both nodes
for m in egress-a egress-b; do
  boxd machine exec $m -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/k8s_egress_setup.sh start'
done
```

The peer IPs are the boxd private mesh addresses (`ip -4 addr show eth0` on each machine).

## Results summary

See [docs/results.md](docs/results.md). Headline numbers from 2026-12-29:

- Bypass matrix: **23/23** pre-registered outcomes; 0/18 attacks passed; fragmented/split ClientHello still allowed.
- Control arms open bypasses: DNS+SNI binding **0**, SNI-only proxy **1**, nftables L3 allowlist **3**.
- Scale: **400** netns/veth sandboxes on 8 vCPU in 27.4 s; 10 003-rule policy applied in 13–20 ms (+3.6 MiB);
  enforcement 9/9 allow and 9/9 deny at every size; burst 300/300 HTTPS, p50 ≈ 18 ms.
- Multi-node k3s (2 nodes, flannel VXLAN): **16/16** — pod→service (CoreDNS), cross-node pod→pod, allowed
  external HTTPS with DNS+SNI binding, unlisted/IP-literal/port-80 denied.
- Adversarial loop (see [docs/adversarial-loop.md](docs/adversarial-loop.md)): round 1 red found 7 bypasses
  (3 from the published agent-egress-bench `ssrf-bypass` corpus + 4 scripted: internal-destination SSRF,
  IP-recycle binding inheritance, TLS domain fronting, keep-alive past TTL); blue patch 1 closed all 7;
  round 2 found one more (keep-alive after policy revocation); patch 2 closed it; rounds 3–4 clean, stop.

## Adversarial loop

```bash
# on egress-a, as root (one command; reuses the lab fabric)
sudo -E env REPO=$PWD bash scripts/run_loop.sh
```

## SDN control plane + virtual network

See [docs/sdn.md](docs/sdn.md). Headline numbers from 2026-12-29:

- Functional suite: **20/20** checks (`results/sdn_suite.json`) — identity→location directory, declarative
  tenant/segment/reachability/service intent compiled per node into nftables, same-tenant allow,
  cross-tenant deny, declared reachability allow/deny, service VIP DNAT to a cross-node backend,
  egress via egressd, relocation, controller restart and stale-state reconciliation.
- Policy-change install latency: p50 **60.5 ms** at 6 endpoints, **64.2 ms** at 240 endpoints; relocation
  API round trip 136 ms; 240 endpoints provisioned in one push in 7.8 s (120 per node, 26 nft lines).
- Isolation at 240 endpoints (4 tenants × 60): cross-tenant blocked 20/20, same-tenant 20/20.
- With the SDN overlay live the earlier bypass matrix still passes **23/23** (`results/matrix.json`).

```bash
# egress-b: keep the peer agent's boxd session open
boxd machine exec egress-b -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/sdn_b_session.sh 300'
# egress-a: suite, then scale sweep
boxd machine exec egress-a -- 'cd /home/boxd/egress/repo/boxd-egress-testbed && sudo -E env REPO=$PWD bash scripts/sdn_run_all.sh'
boxd machine exec egress-a -- 'cd /home/boxd/egress/repo/boxd-egress-testbed && sudo -E env REPO=$PWD bash scripts/sdn_scale_all.sh'
```

## eBPF dataplane (second backend for the SDN overlay)

See [docs/sdn-ebpf.md](docs/sdn-ebpf.md). Same controller/intent, `"backend": "ebpf"` selects a
`tc` classifier (`sdn/bpf/sdn_tc.c`, attached via TCX to each endpoint veth) that resolves the
workload identity from the veth ifindex and enforces the compiled policy from kernel maps
(`ident_map`, `policy_map`, `egress_map`, per-CPU `stats_map`); the nftables backend stays the
default and both are compared by `scripts/sdn_backend_compare.sh`.

- Same functional suite **21/21 on both** backends (incl. per-link partition check).
- Policy change at 6 endpoints: p50 67.7 ms (nftables) vs 66.4 ms (eBPF); at 240 endpoints
  **74.8 ms vs 479.5 ms** — the eBPF map is rebuilt per apply and sized per identity x destination,
  so eBPF loses big on update latency at scale (fine at small working sets).
- Kernel memory for the eBPF maps: 120.6 MB memlock at default max_entries (reserved, not used).
- Telemetry: `GET :8091/stats` gives per-identity pkts/bytes/drops counters and map info.

```bash
bash scripts/sdn_bpf_build.sh                 # clang -target bpf -> sdn/sdn_tc.o
(cd sdn && GOFLAGS=-mod=mod go build -o sdnbin .)
sudo -E env REPO=$PWD bash scripts/sdn_backend_compare.sh
```

## Caveats

- Enforcement is host-side nftables redirect + userspace L7 proxy + default-deny forward drop; the sandbox
  cannot alter it. The earlier TC-eBPF prototype lives in `hu00yan/boxd-ebpf-net`.
- boxd VMs reset netns between exec sessions: each harness sets up and tears down in one session.
- boxd blocks UDP 4789 between VMs (VXLAN default); flannel's own VXLAN and WireGuard on 51820 work.
