#!/usr/bin/env bash
# Run the same functional suite and scale sweep against both dataplanes and keep both results.
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
cd "$REPO"
for b in nftables ebpf; do
  sudo -E env REPO="$REPO" SDN_BACKEND="$b" bash scripts/sdn_run_all.sh > "/tmp/sdn_suite_$b.out" 2>&1
  echo "suite $b rc=$? $(grep -E 'checks passed' "/tmp/sdn_suite_$b.out")"
  cp results/sdn_suite.json "results/sdn_suite_$b.json"
  sudo -E env REPO="$REPO" SDN_BACKEND="$b" bash scripts/sdn_scale_all.sh > "/tmp/sdn_scale_$b.out" 2>&1
  echo "scale $b rc=$? $(grep -E 'same_tenant_ping_ok|cross_tenant_blocked' "/tmp/sdn_scale_$b.out" | tr -d ' ' | tr '\n' ' ')"
  cp results/sdn_scale.json "results/sdn_scale_$b.json"
done
