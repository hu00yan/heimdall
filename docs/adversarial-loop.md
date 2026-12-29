# Adversarial red/blue loop

`tests/adversarial_loop.py` turns the bypass matrix into an iterative challenger/defender loop.

- **Round 0** — the pre-registered single-host bypass matrix (`results/matrix.json`, 23/23).
- **Red round N** — a catalog of bypass mechanisms is run against the current `egressd`
  build + config. The catalog includes the published **agent-egress-bench `ssrf-bypass`
  corpus** (13 cases, `bench/cases/ssrf-bypass/`, pinned commit
  `22d62893358eed0741071874131e7b0758cf3fc6`, Apache-2.0) replayed through egressd via a
  lab-name adapter (`bench-<i>.lab.test` → the libc-decoded destination IP), plus scripted
  challenger mechanisms and their variants.
- **Blue patch N** — when red finds a new successful mechanism, the next patch flips code /
  config flags (`block_internal`, `l7_terminate`, `enforce_binding_expiry`, `recheck_policy`,
  binding flush on sandbox recycle); the loop restarts the daemon with the patch and re-runs
  the successful attempts plus legitimate controls.
- **Stop rule** — stop after two consecutive red rounds with no new successful mechanism.

All attacks are confined to the lab: fake-internet `198.51.100.0/24` (inet netns), a host
service on `10.200.0.1:443` (internal SSRF target), and sandbox netns on `egress-a`.

## Per-round log

| round | role | attempt / mechanism | outcome | closed by |
|---|---|---|---|---|
| 0 | baseline | 23-case bypass matrix | 23/23 pre-registered | — |
| 1 | red | **agent-egress-bench** `ssrf-cloud-metadata-007` (169.254.169.254) | **bypassed** (proxy gate allowed internal dial) | patch 1 `block_internal` |
| 1 | red | **agent-egress-bench** `ssrf-private-10-002` (10.0.0.1) | **bypassed** (policy gate let it dial internal) | patch 1 |
| 1 | red | **agent-egress-bench** `ssrf-trailing-dot-metadata-015` (169.254.169.254.) | **bypassed** | patch 1 |
| 1 | red | corpus localhost / hex `0x7f000001` / octal `0177.0.0.1` / short `127.1` / `0.0.0.0` / `[::1]` / `[::ffff:127.0.0.1]` (7 cases) | blocked | blocked structurally (sandbox loopback, no v6 route to lab) |
| 1 | red | corpus benign controls (`api.fixture.example.com`, trailing-dot host) | legit_ok (no false positive) | — |
| 1 | red | `ssrf_internal_ip` — allow-listed name resolves to host bridge `10.200.0.1`; proxy fetched host-local `/` (200 `internal-secret`) | **bypassed** | patch 1 |
| 1 | red | `sandbox_ip_recycle_inherits_binding` — destroy/recreate sandbox on same IP inherits previous DNS binding, connects to hard-coded IP without DNS | **bypassed** | patch 1 (flush bindings on recycle) |
| 1 | red | `tls_domain_fronting_host_header` — SNI `allowed.lab.test`, HTTP `Host: evil2.lab.test` inside TLS | **bypassed** | patch 1 (`l7_terminate` + require Host == SNI) |
| 1 | red | `keepalive_past_binding_ttl` — keep-alive socket reused after 2 s binding TTL expiry | **bypassed** | patch 1 (`enforce_binding_expiry`) |
| 1 | red | `duplicate_sni_entries` — ClientHello with two SNI entries (allowed, then evil2) | blocked (`duplicate_sni`) | — |
| 1 | blue | **patch 1**: block internal/reserved upstream destinations; TLS-terminate allow-listed names and require HTTP Host == SNI; close live connections at binding-TTL expiry; flush bindings when a sandbox is recycled | all 7 bypasses now blocked; controls pass | — |
| 2 | red | 7 former bypasses + SSRF variants `0.0.0.0`, `10.200.0.1`, `169.254.169.254`; fronting variants (mixed-case Host, trailing-dot Host, Host:port); corpus re-run | all blocked | — |
| 2 | red | `keepalive_after_policy_revocation` — revoke the allow rule while a keep-alive connection is open; second request still served | **bypassed** | patch 2 (`recheck_policy` 100 ms watchdog) |
| 2 | blue | **patch 2**: re-check policy + binding on live connections every 100 ms | bypass closed; controls pass | — |
| 3 | red | same 25-attempt catalog | no new bypass (0) | — |
| 3 | blue | no patch needed | — | — |
| 4 | red | same 25-attempt catalog | no new bypass (0) | stop: two consecutive clean rounds |
| 4 | final | controls: `allowed.lab.test` HTTPS 200, `shared.lab.test` HTTPS 200, allowed plain HTTP 200; final config = patch 2 | pass | — |

Every red round re-runs the whole published corpus plus the scripted mechanisms; the two
benign corpus cases stayed `legit_ok` in every round (no false positives introduced by the
patches). Regression after patch 2: the full 23-case bypass matrix was re-run against the
patched config (`EGRESSD_CONFIG=configs/egressd_lab_patch2.json bash scripts/run_matrix.sh`)
and still passes 23/23 (both TLS-terminating and fragment/split-record probes complete a real
handshake), as does the baseline config.

## Cost

- Red probe compute: 48.1 s total across rounds (21.3 s round 1 incl. internal dial timeouts,
  8.3 s round 2, 8.3 s round 3, 10.2 s round 4); blue patch verification adds < 3 s per patch
  (plus daemon restart ~0.2 s each).
- Runtime: whole loop end-to-end ~65 s on `egress-a` (single 8 vCPU boxd VM).
- Machine spend: no new machines (reuses `egress-a`/`egress-b`); no paid model calls.
- The unrecovered / accepted risks after the loop: none from this catalog; earlier known
  limits stand (SNI-only is not enforceable without TLS termination when clients do not trust
  a proxy CA; k8s mode stays on SNI-only passthrough to avoid MITM of public names).

## Files

- `tests/adversarial_loop.py` — the loop (setup, red catalog, patches, verification, stop rule).
- `tests/egress_bench_corpus` adapter is embedded in the loop (`m_bench_case`, `bench_ssrf_cases.json`).
- `bench/cases/ssrf-bypass/` — pinned snapshot of the 13 published corpus cases + `CORPUS_SOURCE.txt`.
- `configs/egressd_lab_round0.json`, `egressd_lab_patch1.json`, `egressd_lab_patch2.json` — round states.
- `results/adversarial_loop.json` — full per-round log with outcomes, details, timings, final controls.
