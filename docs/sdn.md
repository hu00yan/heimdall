# SDN control plane + multi-tenant virtual network

A small SDN layer on top of the same two boxd machines and the same `egressd` dataplane:
identity→location directory, declarative tenant/segment/reachability/service intent compiled
per node into nftables ACLs, a WireGuard-backed L3 overlay between tenants' endpoints, service
VIPs, and egress chained through the existing egressd SNI/DNS proxy.

Code: `sdn/main.go` (single Go binary, `--mode controller|agent`), `scripts/sdn_start.sh`,
`scripts/sdn_run_all.sh`, `scripts/sdn_scale_all.sh`, `tests/sdn_test.py`, `tests/sdn_scale.py`.
Results: `results/sdn_suite.json`, `results/sdn_scale.json`.

## Topology

```
tenant acme  base 10  (10.210.10.0/24 on egress-a, 10.211.10.0/24 on egress-b)
tenant beta  base 11  (10.210.11.0/24, 10.211.11.0/24)
tenant shared base 12 (10.210.12.0/24, 10.211.12.0/24)

endpoint netns sdn-<identity> --veth--> br-sdn 10.210.0.254/16 (egress-a)
                                              10.211.0.254/16 (egress-b)
br-sdn <-> wg0 10.99.0.1 (a) <-> 10.99.0.2 (b), WireGuard AllowedIPs 10.211/16 on a, 10.210/16 on b
```

Each identity gets a deterministic IP from its tenant's per-node /24 (`<node-base>.<tenant-base>.<h>`),
so a segment stays routable on both nodes and moving an endpoint is a controller-side IP change.
nftables on the host is the enforcement point (no OVS/OpenFlow available in boxd):

- `table ip sdn`, chain `preroute` (dstnat): service VIP dnat, DNS redirect to egressd `:5353`,
  TCP 80/443 redirect to egressd `:15000` — the last two only for destinations **outside** the
  overlay CIDRs, so east-west traffic is never swallowed by the egress proxy.
- chain `fwdfilter` (filter, forward): `ct state established,related accept`, then the compiled
  per-tenant accept rules (same-tenant any-port, then declared reachability `from→to:port`),
  then `ip saddr { <all tenant subnets> } drop` — default deny for the whole overlay.
- Endpoint netns get host routes for service VIPs (`<vip>/32 via <gw>`) so VIP traffic reaches the
  node gateway where the preroute DNAT rule can act on it.

## API (controller `:8090`, agents `:8091`)

| call | meaning |
|---|---|
| `PUT /intent` | set tenants, segments (`base`, `vni`), reachability rules, services (name, vip, port, backends, target_port), per-tenant egress allowlists; compiles and pushes to every node, returns `install_ms` |
| `GET /intent` | current intent |
| `POST /identities` | register `{id, tenant, node}` → allocates IP, allocates netns/veth names, pushes (`defer: true` skips the push for bulk registration) |
| `GET /identities`, `GET /identity?id=` | identity→location directory (node, IP, segment, netns) |
| `POST /relocate` | `{id, to_node}` → new IP on the target node, old endpoint withdrawn from the old node, then push |
| `GET /status` | controller version, identity count, last install ms, per-node status (endpoints, rule lines, last apply ms) |
| agent `POST /apply` | reconcile a compiled `NodeState`: bridge, endpoint netns/veth/addr/gw/resolv.conf, nft table, egressd policy for every endpoint IP |
| agent `GET /status`, `/health` | applied version, endpoint count, nft rule lines, apply duration |
| agent `POST /nsrun` | run a command in an endpoint netns on that node (test/workload hook) |

State is persisted at `/var/lib/sdn/state.json`; the controller reconciles (pushes a full compile to
both nodes) on start, which is also how restart and stale-state recovery work.

## Testbed harness

```bash
# egress-b must keep a boxd exec session open (boxd wipes netns when the session ends)
boxd machine exec egress-b -- 'sudo bash /home/boxd/egress/repo/boxd-egress-testbed/scripts/sdn_b_session.sh 300'

# egress-a: lab fabric + inet server + agent + controller + full suite
boxd machine exec egress-a -- 'cd /home/boxd/egress/repo/boxd-egress-testbed && sudo -E env REPO=$PWD bash scripts/sdn_run_all.sh'

# scale sweep: 4 tenants x 60 endpoints = 240
boxd machine exec egress-a -- 'cd /home/boxd/egress/repo/boxd-egress-testbed && sudo -E env REPO=$PWD bash scripts/sdn_scale_all.sh'
```

## Measurements

Functional suite: `tests/sdn_test.py` — 20 checks, all passing (`results/sdn_suite.json`) —

- intent apply + version, identity registration, directory lookup;
- same-tenant same-node and cross-node allow; cross-tenant deny in all directions (ping and TCP);
- declared reachability allow (`acme→shared:5432`), deny on an undeclared port;
- service VIP DNAT to a cross-node backend, before and after backend relocation;
- egress through egressd: allowed host 200, unlisted host / no-SNI / tenant without allowlist denied;
- policy change install latency (20 toggles, effect verified with a TCP probe after each push);
- endpoint relocation across nodes: connectivity to the new IP, old IP dead, old-node endpoint withdrawn;
- controller restart: directory restored from state, both nodes re-reconciled;
- stale state: node drift (netns/nft wiped) detected and repaired on restart, isolation intact.

Dynamic numbers from the last run (see JSON for the full distribution):

| measurement | value |
|---|---|
| policy-change install latency, 6 endpoints (n=20) | p50 **60.5 ms**, p99 72.9 ms, min 45.0 ms |
| policy-change install latency, 240 endpoints (n=20) | p50 **64.2 ms**, p99 75.6 ms, min 46.3 ms |
| relocation API round trip (incl. install) | **136 ms** (install 134 ms) |
| bulk provisioning: 240 endpoints, one push | **7.8 s** (120 per node, nft 26 lines per node) |
| controller restart → directory restored + reconciled | < 1 s, 6 identities, both nodes at same version |

Scale sweep: 4 tenants × 60 endpoints = 240 endpoints (120 per node, `results/sdn_scale.json`).
Isolation sampling at that size: same-tenant pings **20/20** pass (probed from the endpoint's own
node through the agent's `/nsrun` — an endpoint netns only exists on the node that hosts it), and
cross-tenant was blocked **20/20**. nft rule count per node stays at 26 lines regardless of endpoint
count (rules are per-tenant-subnet, not per-endpoint), and a policy change at 240 endpoints costs
within noise of the 6-endpoint figure.

Regression check: with the overlay live (br-sdn, `table ip sdn`, 240 endpoints) the earlier egress
bypass matrix still passes **23/23** (`results/matrix.json`, `configs/egressd_lab_patch2.json`); on
egress-b only the peer agent was up, the matrix itself runs single-host on egress-a.

## Caveats and constraints found

- boxd end-to-end: `boxd machine exec` wipes netns when the session ends, so the peer node's agent
  must run inside a held-open session (`scripts/sdn_b_session.sh`); a session with no output also
  closes after a few seconds, hence the tick loop.
- A `pkill -f "sdnbin --mode ..."` inside an inline `boxd machine exec` command line kills its own
  shell (self-match). Always wrap in a script file.
- WireGuard (UDP 51820) is the overlay transport; VXLAN on default UDP 4789 is blocked by boxd.
  cross-host netns routing needs source IPs inside the peer's `AllowedIPs` (10.200/16 ↔ 10.201/16).
- k3s sets the iptables FORWARD policy to DROP; the agent inserts explicit ACCEPT rules for `br-sdn`
  and `wg0` (k3s itself is not involved in the SDN dataplane).
- The egress redirect must exclude the overlay CIDRs, otherwise east-west traffic on 80/443 is sent
  to the SNI proxy and reachability toggles have no effect.
- The overlay uses 10.210/16 + 10.211/16, **not** 10.200/16: the earlier lab fabric (br-lab,
  10.200.0.1/16) already owns 10.200/16 on egress-a, and a second bridge on the same /16 silently
  steals the sandbox routes (the egress matrix broke 23/23 -> 8/23 until the overlay was renumbered).
- Endpoint subnets are /16 on the veth while tenant segments are /24 on the node: the endpoint
  gateway (`.0.254`) routes cross-segment traffic, and service VIPs get an explicit host route
  (a /24 endpoint mask was tried and broke cross-node forwarding).
- The WireGuard tunnel is configured imperatively (`wg set` + `ip route replace 10.211/16 dev wg0`
  on a and `10.210/16 dev wg0` on b); there is no persistent `wg0.conf` on the boxd images, so those
  commands have to be replayed if a machine is restarted.
- DNS is redirected for the overlay gateway too (the endpoint's `resolv.conf` points at the node
  gateway), so DNS stays on egressd's `:5353` resolver.
