# The sandbox service: one API, pluggable substrates

`sandboxd` (a mode of `sdnbin`) is the product surface that answers **"start a sandbox for task
X"**. A caller names a tenant, an owner and a task; the service compiles that tenant's SDN policy
into whatever the substrate enforces, places the workload on it under that policy, pushes the
prepared input in read-only before the task starts, and copies results out as a digest-checked
inbox file.

## Two components, two jobs (do not read one as the other)

| | **v3 boundary** (`sdnbin` agent + broker routes) | **sandbox service** (`sdnbin --mode sandboxd`) |
|---|---|---|
| question | what may *leave* a sandbox, and to whom | where does this sandbox *run*, under which compiled policy |
| routes | `/grants`, `/prepare`, `/private/start`, `/deliver`, `/audit` | `/substrates`, `/sandboxes`, `/sandboxes/<id>/{point,deliver,observe,stop}` |
| enforcement | grants consumed once, private netns with loopback only, digest-checked immutable snapshot, audit + revocation | the tenant's egress policy compiled into the substrate's rule engine |
| egress after it | none at all (compute has no path out) | allowed destinations **are** reachable — this layer is a policy placement, not a last exit |

So: `sandboxd` does **not** have grants, audit or the prepare/compute/deliver grant chain. Its
`deliver` is an artifact copy-out (sha256 + inbox), not a grant-checked snapshot, and its `input`
is a prepared file handed to the substrate before the task starts. The v3 boundary is the
component that stops egress; `sandboxd` is the component that makes a tenant's policy portable
across substrates.

## API

```
GET  /substrates                                            adapters + capabilities
POST /sandboxes     {tenant, owner, task, substrate?, point?, input?}   -> session
GET  /sandboxes                                             list
GET  /sandboxes/<id>                                        status
GET  /sandboxes/<id>/observe                                what the substrate really holds
POST /sandboxes/<id>/point   {name}                         -> point id (substrate capability)
POST /sandboxes/<id>/deliver {path}                         -> sha256 + inbox path
POST /sandboxes/<id>/stop
```

`substrate` defaults to `SDN_SUBSTRATE` (default `virtax`). Every `/sandboxes` call needs
`Authorization: Bearer $SDN_AUTH_TOKEN`; `sandboxd` refuses to start without the token
(`SDN_SBX_OPEN=1` is the explicit unauthenticated development mode on loopback; `/health` is
always open).

## The contract (`sdn/substrate.go`)

| method | meaning |
|---|---|
| `Apply(policy)` | compile the neutral device policy into the substrate's own enforcement shape, report the compiled rules |
| `Start(spec, applied)` | place the workload under that policy |
| `Observe(placement)` | read back what the substrate actually holds (phase, applied rules, addresses) |
| `Deliver(placement, path)` | read one file out of the workload |
| `Stop(placement)` | tear the placement down |
| `Capture(placement, name)` | **optional capability** (`PointCapturer`): snapshot so the next sandbox clones from it |

`POST /sandboxes/<id>/point` on a substrate without `PointCapturer` returns an error saying so
instead of faking a snapshot — the capability is advertised by `GET /substrates`.

## Adapters that ship

**`virtax`** (`sdn/adapter_virtax.go`) — the tenant policy becomes virtax net-device egress rules
(`CompileVirtax`: ordered allows + an explicit deny-all tail so "what no rule matches may leave"
becomes default-deny, capped at 32 rules). The workload is an OCI machine on a per-session virtax
network, on its own copy of the boot disk (two sandboxes never hold the same disk). Prepare
before compute is enforced by a boot gate: when an input is given the machine boots into
`while [ ! -e /input/.sdn-ready ]; do sleep 0.05; done; <task>`, the service writes the input with
`vx machine fs write --mode 444`, then writes the marker that opens the gate — the task cannot
start before its input exists. `capture` takes a point; a clone copies the disk the point was
captured on and boots from the point. `Stop` removes the machine and its disk.

**`netns`** (`sdn/adapter_netns.go`) — the same policy compiled to nftables inside a per-session
network namespace: a veth pair, a free /24 of its own (chosen against the host route table),
masquerade in a per-session NAT table on the host uplink, and an output chain with `policy drop`
and the compiled allows above it, installed before the workload starts. Per-session names
everywhere, so sandboxes coexist and stopping one leaves the others alone. The prepared input is
copied into the session dir read-only and exported as `$SDN_INPUT` (this substrate shares the host
filesystem). No snapshots.

## Measured (egress-a, virtax guest at ssh 2222, 2026-12-31)

`tests/sdn_virtax_sandbox.py` — **20/20** (waits are on the task's own completion marker, never on
a sleep, so an unfinished task can never read as "denied"):

| case | result |
|---|---|
| one policy, two substrates | identical rule list on both: `allow 10.210.30.0/24`, `allow 10.46.203.232/32 tcp 9000`, `deny 0.0.0.0/0` |
| allowed destination reachable (both) | `rc=0` + body |
| unlisted destination denied (both) | wget fails (`rc=1` virtax, `rc=4` netns), after the task's completion marker |
| deliver → sha256 + inbox (both) | digest matches; `…/inbox/sdn-alice/sbx-1-sdn-allowed-txt` |
| prepared input inside the sandbox (both) | `prepared-input-v1` (virtax `/input/…`, netns `$SDN_INPUT`) |
| input present *before* the task starts | a task whose first instruction reads `/input` sees the file |
| point capture | p50 298 ms (n=5, 287–306) |
| clone from a point | p50 1781 ms (n=4, 1714–1816), inherits the prepared input |
| two netns sandboxes at once | both hold the boundary (own subnet, own NAT table); stopping one leaves the other running and enforcing |
| netns observe | `nft list` shows `policy drop` + the allow |
| netns point capture | refused with a capability error |

Timings n=5 per row (clone n=4) with the bare `vx machine create` baseline, re-run 1 Jan after the
sandboxd auth change: `tests/sdn_virtax_sandbox_bench.py`, `results/sdn_virtax_sandbox_bench.json` (ms):

| row | min | p50 | max |
|---|---|---|---|
| bare `vx machine create` (baseline, no service) | 5711 | 5840 | 6006 |
| sandbox create on virtax (own network + compiled egress + own disk) | 6157 | 6406 | 16008 |
| point capture | 287 | 298 | 306 |
| clone from a point (n=4) | 1714 | 1781 | 1816 |
| netns sandbox start | 143 | 144 | 183 |

Every sandbox copies the disk it boots from (a cached copy of the boot disk, or the disk its point
was captured on), with retries while the worker still holds the source (`vx` returns
`failure=conflict` right after a machine is removed); that copy is why a cold start is about a
second longer than the bare baseline, and why the slowest cold sample (17.2 s) sat through a
release.

## Gaps, stated plainly

- **Domain/SNI policy** is enforced on the **netns** substrate: when the policy carries domain
  allows, the sandbox runs behind its own egressd (per-sandbox allowlist, DNS answering,
  Host/SNI + DNS binding for 80/443, and the L4 rule — DNS binding + allowlisted port — for any
  other port), and the host redirects the sandbox's TCP to it, dropping what it does not
  redirect. The **virtax** adapter still carries domains without enforcing them (`policy_note`
  says so) because virtax's rule language is L3/L4; that is the egress hop's job there —
  `tests/sdn_sbx_domain.py` 9/9, `docs/redteam-queue.md` RQ-26..28.
- The `netns` substrate shares the host filesystem: it is network isolation, not a machine
  boundary. Only the virtax adapter gives a real machine boundary.
- The virtax adapter's substrates are a single-node cluster inside a nested KVM guest.
- `point` capture is virtax-only today.
- `sandboxd` has no grants, no audit chain and no one-time delivery — those live in the v3
  boundary component (see the table at the top).
