# The sandbox service: one API, pluggable substrates

`sbx` (the `sandboxd` mode of `sdnbin`) is the product surface of the v3 boundary: a caller
says **"start a sandbox for task X"** and gets a running workload whose egress is the tenant's
compiled SDN policy, with the prepare → compute → deliver boundary carried over it.

It is deliberately **not** built around one VMM or one cloud. The control layer knows one policy
shape (`PolicyDevice`: device + CIDR allows with protocol/ports + domain allows) and one
substrate contract; everything else is an adapter.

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

`substrate` defaults to `SDN_SUBSTRATE` (default `virtax`). `input` is the prepared file: a
read-only artifact pushed into the workload before compute starts. `deliver` copies a file out,
hashes it and drops it in the owner's inbox — the only way bytes leave.

## The contract (`sdn/substrate.go`)

| method | meaning |
|---|---|
| `Apply(policy)` | compile the neutral device policy into the substrate's own enforcement shape, report the compiled rules |
| `Start(spec, applied)` | place the workload under that policy |
| `Observe(placement)` | read back what the substrate actually holds (phase, applied rules) |
| `Deliver(placement, path)` | read one file out of the workload |
| `Stop(placement)` | tear the placement down |
| `Capture(placement, name)` | **optional capability** (`PointCapturer`): snapshot so the next sandbox clones from it |

`POST /sandboxes/<id>/point` on a substrate without `PointCapturer` returns an error saying so
instead of faking a snapshot — the capability is advertised by `GET /substrates`.

## Adapters that ship

**`virtax`** (`sdn/adapter_virtax.go`) — the tenant policy becomes virtax net-device egress rules
(`CompileVirtax`: ordered allow rules + an explicit deny-all tail so "what no rule matches may
leave" becomes default-deny, capped at 32 rules); the workload is an OCI machine on a
per-session virtax network; input is pushed with `vx machine fs write`; `capture` takes a point
and `POST /sandboxes {point}` clones from it on a copied boot disk. Reaches the cluster over SSH
to the guest running the single-node install (docs/sdn-virtax-live.md).

**`netns`** (`sdn/adapter_netns.go`) — the same policy compiled to nftables inside a per-session
network namespace: a veth pair, a /24 of its own, masquerade on the host uplink, and an output
chain with `policy drop` and the compiled allows above it, installed before the workload starts.
No snapshots. This is the repo's own standalone dataplane, so the demo shows one policy
compiled twice.

## Measured (egress-a, virtax guest at ssh 2222, 2026-12-31)

`tests/sdn_virtax_sandbox.py` — **17/17**:

| case | result |
|---|---|
| virtax sandbox created (cold boot, OCI machine, own network, 3 rules) | 7935 ms |
| egress compiled from the tenant policy (virtax / netns) | `allow 10.210.30.0/24`, `allow 10.46.203.232/32 tcp 9000`, `deny 0.0.0.0/0` — identical rule list on both |
| allowed destination reachable (both substrates) | `rc=0` + body |
| unlisted destination denied (both substrates) | wget fails |
| deliver → sha256 + inbox | 19 bytes, digest matches, `…/inbox/sdn-alice/sbx-1-sdn-allowed-txt` |
| prepared input pushed read-only, seen inside | `prepared-input-v1` |
| point captured | 322 ms |
| clone from point running | 2004 ms reported machine start (1110 ms in a second run) |
| clone inherits the prepared input | yes |
| netns sandbox created / observed | 247 ms; `nft list` shows `policy drop` + the allow |
| netns point capture refused | capability error, not a fake point |

## Gaps, stated plainly

- Domain/SNI policy is **not** expressible on either substrate (nftables here matches addresses;
  virtax rules are L3/L4). It stays at the egress hop — the L7 module in this repo.
- The `netns` substrate shares the host filesystem: it is a network-isolation sandbox, not a
  machine boundary. Only the virtax adapter gives a real machine boundary.
- The virtax cluster is a single node inside a nested KVM guest; the clone numbers include the
  disk copy the CLI does per clone.
- `point` capture is virtax-only today.
