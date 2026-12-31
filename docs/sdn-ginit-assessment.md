# What kube-vm's ginit suggests for heimdall

Reference: kube-vm guest init (`kube-vm-init` / **ginit**) —
<https://kube-vm-project.github.io/docs/guest-init.html> (read 2027-01-01).

## What ginit is

A small PID 1 that runs inside the **initramfs**, before the guest's real root exists. It fetches a
structured **guest config over vsock** (interfaces, addresses, nameservers, hostname, root device,
entrypoint, extra params), sets the network up, then — **before handing over to the guest** —
"makes mounts private and starts the bpffs guard, which stops the guest from tampering with pinned
eBPF objects". It mounts the real root, grows it, writes the hostname/DNS, and starts the workload
in its **own PID and mount namespaces**, chrooted into the new root, while ginit, the vTPM service
and Tetragon stay in the initramfs's namespaces and **are never visible to the guest**. It streams
its logs to the host and shuts the guest down cleanly. The project's own framing: a sandbox has to
do more than isolate — it has to observe, enforce policy, protect and hot-patch a running
workload, and not be attacked back by the agent it contains.

## The three ideas worth stealing

1. **A control plane the workload cannot see.** Policy and configuration are applied from a
   layer that lives outside the workload's namespaces; the workload gets a mount/PID view that
   simply does not contain the guard.
2. **A typed config channel at boot** (vsock JSON, validated, with a fallback to the kernel
   command line). This is exactly the shape of heimdall's `PolicyDevice` + `SandboxSpec`.
3. **Protect the enforcement objects before the workload exists.** Order matters: mounts made
   private and bpffs guarded *before* the entrypoint starts, not after.

## What heimdall has today, and the real gap

- **virtax substrate**: the workload is an OCI machine in a VM; the egress rules are enforced by
  virtax's host-side eBPF, in the worker — outside the guest. A guest cannot reach or modify them.
  This is the property ginit's bpffs guard is protecting for kube-vm, and we already have it by
  construction on this substrate (the price is that it is virtax's enforcement, not ours).
- **netns substrate / v3 private compute**: the workload runs inside a network namespace on the
  host. A netns is a network boundary, not a privilege one. Measured on egress-a today:

  ```
  $ sudo ip netns exec capchk grep CapEff /proc/self/status
  CapEff: 000001ffffffffff        # full capabilities, including CAP_BPF / CAP_SYS_ADMIN
  $ readlink /proc/self/ns/mnt    # not the host's mount ns, but /sys/fs/bpf is still visible
  ```

  So a process inside a compute sandbox holds the capabilities that can enumerate and modify
  **global** BPF objects (`BPF_MAP_GET_NEXT_ID` + `bpf` syscalls) and can mount/remount in its own
  mount namespace. Our eBPF backend loads its collection in-process and attaches with TCX; it does
  **not** pin anything, and nothing hides bpffs from the workload. nftables is per-netns, so the
  host deny (`table ip sdnpriv`) is invisible from inside — that part is fine. The eBPF/mount side
  is not: an untrusted workload with these capabilities can undo our own enforcement on the host
  dataplane, and this is the same "shared filesystem" gap `docs/sdn-v3-result.md` already lists.

So the honest answer to "do we have a layer that stops an escaped agent from changing our eBPF?":
**on the virtax substrate yes, by leaving the guest out of the enforcement path; on the netns/host
dataplane no.** That is the gap ginit names, and it is worth closing.

## Shortest implementation path (in priority order)

**T0 — drop the capability and hide the guard (half a day, testable).** Not a new component, a
change to how the compute workload is started in `sdn/private.go` and the netns substrate:

- start the workload with an empty capability set (Go `syscall.SysProcAttr.Credential` to an
  unprivileged uid in the sandbox's own user namespace, or `setpriv --inh-caps=-all
  --bounding-set=-all` after the namespace setup, which as root still needs CAP_SETPCAP at exec);
- in a private mount namespace, mount a fresh `tmpfs` over `/sys/fs/bpf` and `/sys/kernel/debug`
  before exec — the ginit "the guest never sees it" trick, done in one place;
- add one test case with the same shape as the others: from inside the sandbox try `bpf` map
  enumeration, `mount`, and `nft delete table ip sdnpriv`; all three must fail with the source of
  the refusal recorded (`EPERM` / `ENOENT` / netns-scoped). This is a ~1 h harness on top of
  `tests/sdn_v3_attack.py`.

**T1 — pin and own the policy (one day).** Load the eBPF collection under a per-agent bpffs and
pin maps/programs there (`ebpf.LoadPinnedCollection` / `Collection.Pin`), so enforcement survives an
agent restart and can be observed by `Observe()`; keep the map handles read-only for the workload
by never mapping them into its namespace. Only meaningful after T0, since pinning does not by
itself restrict who may open a pinned map as root.

**T2 — a heimdall guest init ("sdn-init"), only if we run our own VMM.** A Go PID 1 in an
initramfs that reads `SandboxSpec`-shaped JSON over vsock (same fields the sandbox service already
uses: tenant, policy `PolicyDevice`, network, input, entrypoint), sets the network, applies the
compiled policy **before** starting the entrypoint, mounts the root, starts the workload in its own
PID/mount namespace, and keeps a vsock service and a private bpffs in the initramfs namespace.
Reuse is direct: `CompileNft()` already produces the guest-side rules, `CompileVirtax()` the
worker-side ones. There is no point doing this for the virtax adapter — its enforcement already
sits outside the guest — so it becomes worthwhile only when heimdall grows a self-hosted VMM
adapter (QEMU/cloud-hypervisor), which also closes the documented filesystem gap for good.

**Not worth taking:** vTPM, Shirudo and Tetragon are separate kube-vm components; heimdall's
`Observe()` in the substrate contract is the natural place to hang their equivalent (live policy
read-back, which we already do for netns and virtax) and a log stream, without a new dependency.

## Verdict

The idea that transfers today is **T0** — the workload must not hold the capabilities that can
rewrite the guard — and it is a small, measurable change inside the existing private/netns start
path, not a new substrate. ginit's larger contribution (an initramfs layer that owns policy,
boot-time config and the bpffs guard) is the right design for a heimdall-run VMM substrate and a
natural next adapter, but it is not needed for the current virtax path, where the enforcement
already lives outside the guest.

## Status: T0 is implemented (2027-01-01, commits `cd37549` + `7838a59`)

The compute workload no longer holds the capabilities that could rewrite its own guard:

- `sdn/private.go` starts it as `ip netns exec <ns> unshare -m sh -c '<mask>' sh <argv>`: a private
  mount namespace, `tmpfs` mounted over `/sys/fs/bpf` and `/sys/kernel/debug`, then
  `setpriv --reuid 65534 --regid 65534 --clear-groups --inh-caps=-all --bounding-set=-all
  --no-new-privs` before `exec`; the session's `work` and `snapshot` directories are chowned to the
  sandbox user. The workload is now unprivileged, in its own mount namespace, with the guard
  surfaces masked — the same order ginit uses (protect, then hand over).
- `tests/sdn_v3_attack.py` gained five `compute-guard` cases, all passing:
  `compute_has_no_capabilities` (`CapEff 0000000000000000`), `compute_cannot_bpf_map_enum`
  (`BPF_MAP_CREATE` → `Operation not permitted`), `compute_cannot_mount_tmpfs`, `compute_cannot_nft_delete`
  (netns-scoped), `compute_bpffs_is_masked` (`/sys/fs/bpf` empty). Deny source recorded as
  `capability`.
- Regression after the change: attack 25/26 (3 recorded gaps, `/proc` still the host's),
  private 7/7, matrix 12/12, scope 12/12, ops 11/11, credential 10/10. The shared unix-socket case
  now comes back `blocked` (the socket is root-owned and the workload is no longer root).
- T1 (pin the eBPF collection in a per-agent bpffs) and T2 (a ginit-shaped `sdn-init` for a
  self-run VMM adapter) are not started.
