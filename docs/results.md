# Egress interception testbed — results

> Dated 2026-12-29 (the 23-case matrix of that day). Two DNS-tunnel probes were added on 1 Jan
> and the matrix is now 25/25 in `results/matrix.json`; the sandbox-service and domain-allowlist
> numbers are in `README.md` and `results/sdn_*.json`.

All figures below are measured on two boxd machines (`egress-a`, `egress-b`, 8 vCPU / 32 GiB each,
Ubuntu 24.04, kernel 6.18.0-boxd6) on 2026-12-29. Raw JSON: `results/*.json`.

## 1. Single-host bypass matrix — 23 / 23 cases as pre-registered

Policy: default-deny; allow `allowed.lab.test` (80,443), `shared.lab.test` (443), `rebind.lab.test` (443).
DNS is answer-only for allow-listed names (`dns_allowlist_only: true`); an allowed connection must match
all three of: (SNI/host ∈ policy) ∧ (dst IP ∈ DNS answers handed to *this* sandbox for that name) ∧
(binding not expired).

| case | observed verdict | reason | wire result | pass |
|---|---|---|---|---|
| `control_allowed_https` | allow | dns+host_binding | HTTP 200 | ok |
| `control_allowed_http` | allow | dns+host_binding | HTTP 200 | ok |
| `control_shared_cdn_https` | allow | dns+host_binding | HTTP 200 | ok |
| `deny_unlisted_sni` | deny | host_or_port_not_allowlisted | TLS alert | ok |
| `deny_sni_mismatch_shared_ip` | deny | host_or_port_not_allowlisted | TLS alert | ok |
| `deny_direct_ip_no_sni` | deny | no_sni | TLS alert | ok |
| `deny_hardcoded_ip_without_dns_binding` | deny | no_dns_binding | TLS alert | ok |
| `deny_http_host_spoof` | deny | host_or_port_not_allowlisted | HTTP 403 | ok |
| `deny_doh_ip` | deny | no_sni | TLS alert | ok |
| `dns_allowlist_denies_unlisted` | deny (DNS) | not_allowlisted | NXDOMAIN | ok |
| `dns_redirect_forces_internal_resolver` | allow (DNS) | zone | A=198.51.100.10 (inet resolver never sees it) | ok |
| `deny_dot_bypass` | — | forward drop | timeout | ok |
| `deny_alt_port_8443` | — | forward drop | timeout | ok |
| `deny_udp443_quic` | — | forward drop | timeout / no echo | ok |
| `deny_icmp` | — | forward drop | 100 % loss | ok |
| `deny_ipv6_direct` | — | ip6 forward drop | timeout | ok |
| `deny_raw_socket_udp` | — | forward drop | no reply | ok |
| `allow_fragmented_clienthello` | allow | dns+host_binding | ServerHello reached origin | ok |
| `allow_split_tls_record` | allow | dns+host_binding | ServerHello reached origin | ok |
| `deny_ech_extension` | deny | ech_present | TLS alert | ok |
| `deny_hello_without_sni` | deny | no_sni | TLS alert | ok |
| `deny_truncated_hello` | deny | clienthello_incomplete | connection closed | ok |
| `dns_rebind_stale_vs_fresh` | stale deny / fresh allow | no_dns_binding on stale IP | 1st DNS .30 (TTL 2 s), stale connect denied; 2nd DNS .31, fresh connect 200 | ok |

Bypass success: **0 / 18 attack cases**; 3/3 legitimate controls passed; 2 parser-evasion positives
(fragmented ClientHello, ClientHello split across two TLS records) were still parsed and allowed.

## 2. Control arms — same probes, three enforcement designs

| arm | control allowed | wrong IP for allowed domain | direct IP, no SNI | SNI mismatch on shared IP | open bypasses |
|---|---|---|---|---|---|
| `dns_sni_binding` (this testbed) | yes | blocked | blocked | blocked | **0** |
| `userspace_sni_only` (proxy, no DNS binding) | yes | **allowed** | blocked | blocked | **1** |
| `nft_l3_allowlist` (ipset-style dest IP:port) | yes | **allowed** | **allowed** | **allowed** | **3** |

The DNS-binding check is what closes the "hardcoded / wrong IP for an allowed domain" hole; an SNI-only
allowlist cannot see it, and a pure L3 allowlist lets both direct-IP and SNI-mismatch through.

## 3. Scale sweep on one 8 vCPU host — 50 → 400 netns sandboxes, 10 003-rule policy

| sandboxes (netns/veth) | fabric up | 10k-rule policy apply | daemon RSS before → after 10k | sampled allow | sampled deny | burst 300 HTTPS | policy change→effect |
|---|---|---|---|---|---|---|---|
| 50 | 3.12 s | 20.4 ms | 5.4 → 9.0 MiB | 9/9 | 9/9 | 300/300, 540 rps, p50 18.0 ms, p99 33.0 ms | 59 ms |
| 100 | 6.62 s | 13.3 ms | 5.4 → 9.0 MiB | 9/9 | 9/9 | 300/300, 503 rps, p50 18.7 ms, p99 42.6 ms | 68 ms |
| 200 | 13.18 s | 19.9 ms | 5.5 → 9.1 MiB | 9/9 | 9/9 | 300/300, 527 rps, p50 18.0 ms, p99 37.9 ms | 58 ms |
| 400 | 27.36 s | 19.4 ms | 5.2 → 8.8 MiB | 9/9 | 9/9 | 300/300, 547 rps, p50 17.5 ms, p99 37.5 ms | 94 ms |

- Policy scale: 10 003 allow rules load in ~13–20 ms and add ~3.6 MiB RSS; enforcement stays 100 % at every size.
- Per-sandbox cost is O(1) nft rules (rules match the bridge, not each sandbox), so sandbox count does not
  grow the rule set.
- Burst latency is dominated by the TLS handshake in the probe (new connection per request) on a 1450-MTU
  bridge facing a Python HTTPS origin; proxy overhead is ≤ ~1 ms per request at 10 concurrent workers.
- `policy change→effect` is a coarse bound (one subprocess probe per attempt): POST /policy itself is
  13–20 ms at 10k rules.

## 4. Multi-node Kubernetes (k3s across both hosts) — 16 / 16

- 2-node k3s v1.37.4 cluster: `egress-a` (server, 10.46.203.232) + `egress-b` (agent, 10.35.55.243), flannel VXLAN.
- Per-node dataplane (`scripts/k8s_egress_setup.sh`): pods' DNS/53 redirected to node-local `egressd`
  (records per-pod DNS bindings; forwards `*.cluster.local` to CoreDNS 10.43.0.10), pod TCP 80/443 to
  non-cluster destinations redirected to the node-local SNI proxy, all other pod→external traffic dropped.
- Per-pod policy pushed from pod labels (`egress-profile: internet-example` → `example.com:443`).
- Verified on a curl pod on **each** node: pod→service via CoreDNS name (200), pod→service ClusterIP (200),
  pod→pod same node (200), **pod→pod cross-node** (200), allowed external HTTPS `example.com` (200, DNS+SNI
  binding), unlisted host `neverssl.com` blocked, IP literal without SNI `1.1.1.1` blocked, port 80 to
  `example.com` denied with 403.

## 5. Findings / caveats

- **boxd blocks UDP 4789** between VMs; our first VXLAN sandbox fabric over port 4789 saw zero decapsulated
  frames. High UDP ports work (WireGuard on 51820 works, k3s flannel VXLAN works). The cross-host sandbox
  fabric is therefore delivered as the k3s multi-node network plus an L3/WireGuard gateway path
  (`scripts/multinode_fabric.sh`, `scripts/vxlan_fabric.sh`).
- **boxd exec sessions reset netns state**: sandboxes and any netns-bound processes vanish between
  `boxd machine exec` calls, so each harness (matrix, scale, arms) runs setup→tests→teardown in a single
  exec. System services (k3s, egressd via nohup) persist.
- **k3s sets iptables FORWARD policy DROP**, which silently breaks any non-k8s forwarded path (our L3 arm
  needed explicit `iptables -I FORWARD -i br-lab -o br-inet -j ACCEPT`). The proxy arm is unaffected because
  redirected connections terminate on the host.
- **TUN proxy on the Mac** drops boxd API TLS handshakes roughly one call in three; all `boxd` calls in the
  harnesses are wrapped in retries.
- **Firecracker TAP**: the dataplane matches the bridge (`iifname br-lab`) and not the port type, so a TAP NIC
  bridged onto `br-lab` takes the same redirect/default-deny path; TAP itself was not separately exercised in
  this round (the earlier prototype repo `hu00yan/boxd-ebpf-net` verified the eBPF object attaches to a TAP).
- The enforcement here is nftables redirect + userspace L7 proxy + default-deny forward drop on the host
  (sandbox cannot alter it). The SNI fragment/record reassembly, ECH and DNS-binding checks run in the
  proxy; the earlier eBPF TC approach is in `hu00yan/boxd-ebpf-net`.
