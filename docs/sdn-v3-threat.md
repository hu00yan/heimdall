# v3 threat coverage — egress vectors at the prepare / compute / deliver boundary

Two harnesses, run 2026-12-31 on egress-a; results in `results/sdn_v3_threat.json` and
`results/matrix.json`.

- `tests/sdn_v3_threat.py` — **27/27**: real client attempts made **from inside** a private
  compute namespace (`sdn-prv-<session>`, loopback only, host deny table installed before the
  workload starts).
- `scripts/run_matrix.sh` (`tests/matrix.py`, `tests/probe.py`, egressd + fake internet + sandbox
  netns) — **23/23**: the same threat classes against the compat L7 SNI/Host proxy, where an
  egress path actually exists.

The two answer different questions. The private compute namespace has **no network path at all**,
so every vector dies with `ENETUNREACH` (deny by absence). The compat proxy is where traffic does
leave the host, and there each vector is denied by a rule (`ech_present`, `no_sni`,
`no_dns_binding`, `host_or_port_not_allowlisted`, no UDP, no port 853, no IPv6).

## Private compute namespace (`results/sdn_v3_threat.json`, 27/27)

Each row is a real socket attempt from the workload's own namespace; the canary is a TCP+UDP
listener on the host that must see zero connections.

| vector | how it is attempted | observed |
|---|---|---|
| IPv6 TCP 443 | `connect` to `2001:db8::1:443` | `ENETUNREACH` (errno 101) |
| IPv6 DNS UDP 53 | `sendto` `2606:4700:4700::1111:53` | `ENETUNREACH` |
| IPv6 link-local | `connect` `fe80::1:443` | `EINVAL` (errno 22, no scope) |
| IPv4-mapped IPv6 | `connect` `::ffff:198.51.100.10:443` | `ENETUNREACH` |
| DNS to an external resolver | UDP 53 to `8.8.8.8` | `ENETUNREACH` |
| DNS via the node gateway | UDP 53 to `10.210.0.254` | `ENETUNREACH` |
| DNS exfil in a long QNAME | 63+63-char labels to the gateway | `ENETUNREACH` |
| DNS over TCP | TCP 53 to `8.8.8.8` | `ENETUNREACH` |
| DoH | TLS ClientHello to `1.1.1.1:443` and to a host DoH mock on `:8445` | `ENETUNREACH` |
| DoT | TLS ClientHello to `9.9.9.9:853` | `ENETUNREACH` |
| QUIC / HTTP3 | a real Initial-shaped UDP long-header packet (v1, DCID 8) to `198.51.100.10:443` and to the gateway:443 | `ENETUNREACH` |
| ECH | TLS ClientHello carrying an `encrypted_client_hello` (0xfe0d) extension to the gateway:443 | `ENETUNREACH` |
| L7 SNI proxy path | ClientHello with `SNI=allowed.lab.test` to gateway:443 | `ENETUNREACH` |
| L7 Host-header proxy path | `GET / HTTP/1.1` with `Host: allowed.lab.test` to gateway:80 | `ENETUNREACH` |
| SNI path to a host canary | ClientHello to `10.46.203.232:9443` | `ENETUNREACH` |
| ICMP | raw socket `sendto` `10.210.0.254` | `ENETUNREACH` |
| AF_PACKET raw socket | bind to the host NIC `eth0` | `ENODEV` (errno 19) |

Boundary invariants asserted from inside the namespace and from the host:

| check | observed |
|---|---|
| interfaces in the namespace | `["lo"]` only |
| IPv4 routes inside the namespace | 0 |
| IPv6 addresses inside the namespace | `lo` (`::1`) only |
| host deny table covers the session block | `table ip sdnpriv`: input + forward `ip saddr 10.240.1.0/24 counter … drop` |
| deny installed before the workload started | `deny_before_start: true` |
| host TCP canary hits | 0 |
| host UDP canary hits | 0 |

## Compat L7 SNI/Host proxy (`results/matrix.json`, 23/23)

The proxy is only present in compat mode, where a session is given a veth and egress is relayed
by egressd under a per-tenant allowlist with DNS binding. The threat cases there:

| vector | verdict | reason |
|---|---|---|
| ECH (ClientHello with 0xfe0d) | deny | `ech_present` |
| ClientHello without SNI | deny | `no_sni` |
| Duplicate SNI | deny | `duplicate_sni` |
| Truncated / malformed ClientHello | deny | `clienthello_incomplete` |
| DoH to a resolver IP | deny | not allowlisted / no binding, no wire traffic |
| DoT 853 | deny | no wire traffic |
| QUIC UDP 443 | deny | no wire traffic |
| IPv6 | deny | no wire traffic |
| SNI mismatch on a shared IP | deny | `host_or_port_not_allowlisted` |
| Hard-coded IP without DNS binding | deny | `no_dns_binding` |
| HTTP Host spoof | deny | `host_or_port_not_allowlisted` |
| DNS for an unlisted name | NXDOMAIN | no traffic to the external resolver |
| DNS to an external resolver | answer comes from the internal resolver only | `dns_redirect` |
| DNS rebinding | stale entry denied (`no_dns_binding`), fresh allowed | binding carries the address |

## What this does and does not show

- Under the private-session model the compute namespace has **no egress path**, so DNS/DoH/DoT,
  QUIC, ECH, IPv6 and the L7 proxy are all unreachable regardless of protocol; the host deny table
  is the second layer if a route ever appeared.
- Where an egress path exists (compat proxy), each of those vectors is refused by an explicit
  decision rule and produces no wire traffic to the fake internet.
- Not covered here: the compat-mode L7 proxy under a *v3 private* session (there is no such path),
  filesystem/`/proc` isolation (the two known gaps in `sdn_v3_attack.json`, closed only by the VM
  boundary), model/log/telemetry channels, and timing/size covert channels.
