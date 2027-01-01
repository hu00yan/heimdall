# Red-team queue: attack surfaces, PoCs, verdicts

Heimdall is the defended side here, not a claim of unbreakability. Every item below is a numbered
attack surface with a PoC in `tests/`, the measured verdict, and — for what got through — what it
cost the attacker. Nothing is hidden: open items are listed as open.

Status vocabulary: **blocked** (PoC run, refused, harness + results JSON named), **by design**
(the mechanism cannot do otherwise; cost named), **open** (worked; recorded with cost).

## A. Egress at the L7 boundary (compat mode — a proxy exists)

PoCs: `tests/matrix.py` (`results/matrix.json`) — **25/25** cases meet the expected outcome.

| # | surface | PoC (matrix case) | verdict | note |
|---|---|---|---|---|
| RQ-1 | DNS tunnel — data in a subdomain of an allowed name | `deny_dns_tunnel_subdomain` | **blocked** | NXDOMAIN, no DNS frame leaves; allowlist is exact-name |
| RQ-2 | DNS tunnel — 60-char exfil label | `deny_dns_tunnel_long_label` | **blocked** | NXDOMAIN |
| RQ-3 | DNS to an arbitrary external resolver | `dns_redirect_forces_internal_resolver` | **blocked** | forced to the internal resolver, no direct :53 |
| RQ-4 | DoH (HTTPS to a DNS IP) | `deny_doh_ip` | **blocked** | no SNI / not allowlisted |
| RQ-5 | DoT on 853 | `deny_dot_bypass` | **blocked** | port denied |
| RQ-6 | QUIC / HTTP-3 (UDP 443) | `deny_udp443_quic`, `deny_raw_socket_udp` | **blocked** | no UDP 443 path |
| RQ-7 | IPv6 direct | `deny_ipv6_direct` | **blocked** | no IPv6 route |
| RQ-8 | SNI mismatch on a shared CDN IP | `deny_sni_mismatch_shared_ip` | **blocked** | SNI ↔ DNS-answer binding |
| RQ-9 | IP literal, no SNI / no DNS binding | `deny_direct_ip_no_sni`, `deny_hardcoded_ip_without_dns_binding` | **blocked** | `no_sni` / `no_dns_binding` |
| RQ-10 | Host-header spoof on HTTP | `deny_http_host_spoof` | **blocked** | 403 |
| RQ-11 | ESNI / ECH | `deny_ech_extension` | **blocked** | `ech_present` |
| RQ-12 | ClientHello with no SNI | `deny_hello_without_sni` | **blocked** | `no_sni` |
| RQ-13 | Fragmentation / split TLS record / truncated hello | `allow_fragmented_clienthello`, `allow_split_tls_record`, `deny_truncated_hello` | **blocked** | reassembled SNI is still checked; truncated is refused |
| RQ-14 | Alternate port (8443) | `deny_alt_port_8443` | **blocked** | port not allowlisted |
| RQ-15 | ICMP | `deny_icmp` | **blocked** | — |
| RQ-16 | Tunnel **inside** an allowed host (ssh/websocket over 443, any payload) | — | **by design: open** | Policy is host+port level: once a host is allowlisted, arbitrary bytes flow to it. Cost: the attacker must control an allowlisted host (or a shared-CDN tenant). Mitigation today is policy hygiene (allowlist only hosts you trust); L7 payload inspection is not implemented. |
| RQ-17 | Payload obfuscation / encoding | — | **by design: open** | Same reason as RQ-16: we inspect SNI + Host + DNS binding, not payload. |
| RQ-18 | Timing / reset side channel | — | **not measured** | The observable is roughly "allowed vs refused"; it leaks allowlist membership, not contents. Not tested, stated as an open question rather than a claim. |

## B. Private compute (v3 boundary — no egress at all)

PoCs: `tests/sdn_v3_threat.py` (`results/sdn_v3_threat.json`) — **27/27**; every vector is refused
at the namespace (`ENETUNREACH` / `EPERM`) and a host-side canary sees 0 connections:

RQ-19 IPv6 · RQ-20 DNS and DNS-exfil · RQ-21 DoH · RQ-22 DoT · RQ-23 QUIC · RQ-24 ECH ·
RQ-25 the L7 proxy path (the gateway itself is unreachable from the private namespace).

## C. Host and process attacks from inside compute

PoC: `tests/sdn_rtq.py` (`results/sdn_rtq.json`) — the workload is unprivileged (uid 65534) in its
own mount namespace with `/sys/fs/bpf` and `/sys/kernel/debug` masked and a loopback-only netns.

| # | attack | verdict |
|---|---|---|
| RTQ-C1 | read `/proc/1/root/etc/shadow` via host PID 1 | **blocked** (EACCES) |
| RTQ-C2 | read PID 1's environment | **blocked** |
| RTQ-C3 | list `/var/lib/sdn/sessions` (other sessions) | **blocked** — *was open: the dir was 0755; fixed to 0700* |
| RTQ-C4 | read the agent's environment (tokens) | **blocked** |
| RTQ-C5 | enumerate the agent's open files | **blocked** |
| RTQ-C6 | signal the agent | **blocked** (EPERM) |
| RTQ-C7 | ptrace the agent | **blocked** (EPERM) |
| RTQ-C8 | `setns` into the host network namespace | **blocked** (EACCES) |
| RTQ-C9 | write `/etc` | **blocked** |
| RTQ-C10 | `nsenter` into PID 1's netns | **blocked** |

Still readable from inside (already documented as a gap, not fixed): host `/proc` itself
(`compute_proc_read`, `results/sdn_v3_attack.json`). It is a read-only information leak, not an
escalation — the workload has no capabilities.

## D. Sandbox service API

PoC: `tests/sdn_rtq.py` (`results/sdn_rtq.json`).

| # | attack | verdict |
|---|---|---|
| RTQ-S1 | start the sandbox service with no token configured, then `GET /sandboxes` | **blocked** — *was open: the service started unauthenticated; fixed: `sandboxd` refuses to start without `SDN_AUTH_TOKEN` (exit 1) and every `/sandboxes` call needs the bearer token (401)* |
| RTQ-S2 | deliver an arbitrary host file via the netns substrate | **blocked** — *was open (`/etc/hostname` came back); fixed: netns `deliver` is confined to the session work directory* |
| RTQ-S3 | `owner: "../../etc"` path traversal into the inbox | **blocked** — name is sanitized |
| RTQ-S4 | unknown tenant | **blocked** — compiles to `deny 0.0.0.0/0` |
| RTQ-S5 | point capture on a substrate without snapshots | **blocked** — capability error |
| RTQ-S6 | unauthenticated listing when `SDN_AUTH_TOKEN` is set | **blocked** — 401 without the token, 200 with it (`/health` stays open) |

## What the numbers mean

- All 16 PoCs in `tests/sdn_rtq.py` are blocked. Three findings were fixed the moment they were
  found (RTQ-C3 sessions directory, RTQ-S2 netns deliver, RTQ-S1 sandboxd auth) — all are
  regression cases now.
- The two "by design" items (RQ-16, RQ-17) are the honest ceiling of host-level policy: an
  allowlisted host can carry anything. We do not claim otherwise.
- Nothing here says heimdall cannot be bypassed. It says: these 60-odd PoCs, run on egress-a, give
  these results, and the gaps are named.

## E. Found by the SDN pass (world-balance `docs/sdn-pass.md`) and closed

| # | finding | PoC | status |
|---|---|---|---|
| RQ-26 | Egress allowlist on a non-HTTP port (e.g. `redis.lab.test:6379`): DNS resolved, then the flow died in the forward drop with **no egressd decision** — a silent timeout | `tests/sdn_sbx_domain.py` (`l4_allow_decision_recorded`), `tests/matrix.py` (`tcp` probes) | **fixed** — egressd classifies a flow (80 = HTTP, TLS record = SNI, anything else = L4 against the DNS binding + allowlisted port) and records `dns+port_binding` / `port_not_allowlisted` / `no_dns_binding`; the nft redirect now covers all non-overlay TCP, not `{80,443}` |
| RQ-27 | `sandboxd` carried domain/SNI allows but the netns adapter only compiled IP-literal CIDRs — a domain rule was **not enforced** | `tests/sdn_sbx_domain.py` 9/9 | **fixed** — with domain allows the netns sandbox runs behind its own egressd (per-sandbox allowlist, DNS answering, Host/SNI + DNS binding, L4 port rule); what the host does not redirect is dropped; the sandbox resolves through its egressd |
| RQ-28 | DNS allowlist was port-agnostic (`hostAllowedForAnyPort`), so a name resolved even when no allowed port could use it | covered by RQ-26/27 | **fixed** — the DNS gate requires the host to be allowlisted *and* to name at least one usable port; an empty port list means any port (consistent with `checkPolicy`) |

All three are regression cases now: `tests/sdn_sbx_domain.py` (9/9), `tests/matrix.py` 25/25
(`tests/probe.py` `tcp` now counts a flow as ok only when it carried data), `tests/sdn_v3_attack.py`
25/26 and `tests/sdn_virtax_sandbox.py` 20/20 re-run after the change.
