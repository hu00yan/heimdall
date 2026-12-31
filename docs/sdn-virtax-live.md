# Live virtax cluster + two-layer egress test (2026-12-31)

Goal from the Captain: install virtax on egress-a, boot OCI machines, and run the SDN
controller's compiled policy through the virtax adapter on a real cluster.

## What is running

- **virtax 0.1.28 single-node** (`ctl-0`, `worker-0`, `ingress-0`) inside a KVM guest on egress-a.
  The guest is Ubuntu 25.10 cloud image (`6.17.0-40-generic`), 4 vCPU / 12 GiB, qemu-system-x86_64
  with `-enable-kvm -cpu host` (nested KVM is available on the boxd VM), at
  `ssh -p 2222 boxd@10.46.203.232` from egress-a (`~/virtax-vm/`).
- Why a guest and not egress-a itself: the boxd kernel `6.18.0-boxd6` ships no
  `/boot/config-*` and no `/lib/modules/6.18.0-boxd6/build`, and `virtax-install` preflight
  refuses: the host module cannot be built for it (`virtax-host-dkms` needs the running kernel's
  headers). The single-node install runs unchanged inside the guest: three nodes on one host,
  the machine block `10.64.0.0/10`, API on `10.0.2.15:7400`.
- Boot disk `dsk_ec9283fc33833fcd11a2` (from `docker.io/library/busybox:1.37`, 10 GiB),
  network `net_2260ca9b3aeb59d9a75a`, machine `10.64.0.2`.

## The two layers

| layer | component | what it decides |
|---|---|---|
| SDN control plane (ours) | `sdnbin --mode controller`, intent → `GET /virtax/policy?tenant=` | per-tenant allows (same-tenant / declared reachability / IP-literal egress rules) → `PolicyDevice` → `CompileVirtax` → virtax `Rule[]` + domain policy |
| virtax | worker egress (BPF, first match) | the machine's net device `egress`: rules tried in order, unmatched traffic allowed → the adapter appends the explicit `deny 0.0.0.0/0` tail |

`GET /virtax/policy?tenant=acme` on the controller returns the device policy and the compiled
virtax egress for it. Host-name egress rules (e.g. `allowed.lab.test:443`) cannot be expressed in a
virtax Rule and come back in `domains` for the egress hop; IP-literal rules become CIDR allows.

## Result — `tests/sdn_virtax_live.py`, 8/8 (`results/sdn_virtax_live.json`)

Intent for tenant `acme`: egress `10.46.203.232:9000` (a local HTTP server) + domain
`allowed.lab.test:443`. Compiled rules:

```
allow 10.210.30.0/24            (same-tenant subnet)
allow 10.46.203.232/32 tcp 9000 (egress rule, IP literal)
deny  0.0.0.0/0                 (adapter's deny tail)
```

| check | observed |
|---|---|
| adapter emits a rule list ending in the deny tail | `deny 0.0.0.0/0` last |
| domain policy kept out of the rules | `allowed.lab.test` in `domains` only |
| machine boots with the adapter rules | machine id returned, phase running |
| virtax shows the compiled egress on the net device | `out: allow 10.210.30.0/24; allow 10.46.203.232/32 tcp 9000; deny 0.0.0.0/0` |
| allowed destination reachable from inside the machine | `wget http://10.46.203.232:9000/ok.txt` → `sdn-ok` |
| same IP, another port (9001) | denied (wget times out) |
| an unlisted destination (1.1.1.1:80) | denied |
| ICMP to the allowed IP | denied (the rule is tcp 9000 only) |

## Rerun

```bash
# egress-a: the guest must be running (qemu pid file ~/virtax-vm/qemu.pid)
cd /home/boxd/egress/repo/boxd-egress-testbed
REPO=$PWD python3 tests/sdn_virtax_live.py     # as boxd, not root (ssh key + vx CLI in the guest)
```

The script starts the controller, asks it for the compiled policy, creates a network and a
machine in the guest with `vx machine create --egress ...`, probes from inside the machine and
cleans the machine up.

Limits: the guest is a KVM guest of a KVM guest (nested), one worker; the machine's egress path is
the guest's qemu user-mode NAT, so the reachable "outside" is the egress-a host and the internet
the VM itself can reach. Egress rules apply to outbound traffic only: machines on the same network
always reach each other (virtax's model), which matches the SDN's same-tenant allow.
