# SDN v3 plan — from three-layer SDN to a sandbox that protects agent assets

Adopts the Astra review (`handoffs/sdn/astra-review.md`). It replaces the product framing of
[`sdn-two-layers.md`](sdn-two-layers.md); the two-layer split stays as the internal shape (control
ours, dataplane swappable), but the boundary, the default isolation unit and the v1 backend change.

## 1. Product promise and boundary (the change that matters)

The sandbox is untrusted: a tool or model may be steered by a document it reads. It must still do
the job, and it must not hand the user's assets to an unauthorized recipient. Assets = source code,
generated files, datasets and derived results — regardless of whether a password is inside.

**Split the job in three, and do not let one substitute for another:**

- **Prepare** (trusted): fetch inputs against a pre-approved manifest, into a read-only cache.
- **Compute** (untrusted): reads private data, **has no outbound network** at all.
- **Deliver** (trusted, separate component): hands a specific, immutable snapshot back to its owner.

"Allow a domain" answers *where* a connection may go; "allow an API call" answers *what a tool may
do*; "allow this data to this recipient" answers *what may leave*. Only the third answers the
asset question. Sending data to a third party is a separate disclosure authorization, not normal
network access.

Trust assumptions: host kernel, boxd isolation, orchestrator, policy manager, credential broker and
the user's delivery channel are trusted; the sandbox, its tools, package-install scripts and any
identity they claim are not.

## 2. What changes against `sdn-two-layers.md`

| two-layers (v2) | v3 |
|---|---|
| per-tenant network, same-tenant any-to-any by default | **per-session isolation by default**; same-tenant cross-session traffic is not implied |
| one policy model compiled to both nftables and eBPF, "two equivalent backends" | **v1 production backend is nftables + an explicit broker**; eBPF stays as an experimental reference only |
| egress = general forwarder with a domain allowlist | egress = **narrow capability operations** issued by a broker (e.g. `fetch_approved_dependency(manifest_item_id)`), never a general forwarder; the broker injects a short-lived single-resource read-only credential outside the sandbox |
| "default-deny" claimed broadly | default-deny stated precisely: **IPv4 forwarding only** (no claim about INPUT, L2, IPv6, or tool/proxy channels); other protocols must be denied explicitly |
| "function suite/demo is the result" | claims are **"normal task X/Y, unauthorized deliveries 0/N, slowest revocation T"**; 21/21 and 23/23 are regression evidence, not a no-leak proof |
| ifindex as identity | identity is a **control-plane ID**; the dataplane maps an ingress interface to that ID, and ifindex reuse is acknowledged; nftables subnet matching must prove interface↔source binding |
| VIP "stateless" | VIP = fixed backend + NAT connection state; say so |
| "applied" = response returned | **applied = all target nodes confirmed the version** (desired_version vs applied_version vs confirmed_at vs error) |
| delivery inside the sandbox/egress path | delivery is a **separate trusted component**, validating ownership and producing an immutable snapshot |

Three emphases from the review that are now part of the design:

1. **Phases are policy inputs.** A forced mode for private compute (no external interface) plus a
   compatibility mode for online tasks.
2. **Grants are first-class objects** with `{grant_id, tenant, session, workload_generation, caller,
   phase, operation, resource, audience, ttl_seconds, max_uses, max_bytes, policy_version}`; effective
   permission is the intersection of operator caps, tenant narrowing, orchestrator grants, and user
   approval; any deny wins.
3. **Audit is part of the product**: session, policy version, grant id, operation, receiver, outcome,
   bytes, deny reason.

## 3. v1 scope

Keep: identity directory (id → location), versioned per-node policy (`NodeState`) with on-start
reconciliation, **one** production demo backend (nftables), node-side deny fallback, trusted
delivery, audit, controller/node authentication.

Pause: VIP/LB, keeping two backends feature-synchronized, multi-site, new tunnels, controller
election, optimising beyond 240 endpoints.

Never pause: denying unsupported protocols, per-session isolation, node-loss behaviour, revocation
and handling of old connections.

Backend decision (from the review): if nftables endpoint binding / same-bridge isolation cannot be
verified, the fallback is a **private netns with no external interface** — which is also the
compute-phase default (below).

## 4. First implementation step (started in this change)

`docs/sdn-v3.md` step 0: **private session namespace with no external interface, host deny installed
before the process starts.** In `sdn/private.go` (agent endpoint `POST /private/start`,
`POST /private/stop`, `GET /private/status`):

1. `ip netns add sdn-priv-<session>`; bring up `lo` only — **no veth, no route out**.
2. Install the host deny (`nft table ip sdnpriv`, forward chain `drop` + counter) **before** the
   workload process is started; verify ordering.
3. Assert the namespace has exactly one interface (`lo`) before launch.
4. Start the workload inside the namespace and record `{session, generation, phase=compute, pid}`.
5. `stop`: kill the process, remove the namespace and the deny entry.

Test (`tests/sdn_private_test.py`): the session has no external interface, the deny was installed
before the first process started, and a process inside cannot reach the gateway, a sibling session,
or the fake internet (all time out). This is the "unapproved delivery impossible because there is
no path" case rather than a filter rule that could be bypassed.

## 5. 48h plan (from the review, mapped to this repo)

- 0–4 h: draw the dataflow; pick a real task (build a small game from cached dependencies); stand
  up controlled upstream + user inbox. `docs/sdn-v3-plan.md` + a task script.
- 4–12 h: private task isolated from creation; host deny installed before start; close unsupported
  protocols, same-session external traffic, management-plane access. → §4 (this change) + a
  session/generation/phase field in the compile.
- 12–20 h: fixed-manifest preparer, read-only input, simulated credential injection.
- 20–28 h: snapshot delivery, ownership check, one-time grant, audit.
- 28–36 h: admin/node auth, policy confirmation, node loss and revocation handling.
- 36–44 h: two-machine regression, measure task completion and revocation time.
- 44–48 h: freeze, record the demo, one-page result.
  If time is short: cut the online preparer (use a preloaded read-only cache) and the cross-machine
  migration demo; never cut delivery validation or receiver-side evidence.

## 6. Acceptance matrix and headline results (all synthetic assets, test credentials, self-hosted services)

Scenarios: normal prepare + build; private phase reaching an allowed prepare service (must fail);
cache miss in private phase (stop, do not go to origin); secret-free private asset; credential
broker; same tenant different sessions / cross tenant; management plane / host services / same
bridge / IPv6; expiry / revocation / replay; controller restart / node loss / proxy down; migration
and old-instance cleanup; snapshot changed / wrong receiver / unapproved; model calls, logs,
telemetry.

Headline: **"normal task X/Y pass, controlled negative cases unauthorized deliveries 0/N, slowest
revocation T."**
