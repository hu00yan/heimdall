#!/usr/bin/env bash
# Scale + controller-restart sweep: agent on egress-a, run tests/sdn_scale_restart.py, save results.
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
cd "$REPO"
sudo pkill -9 -f "sdnbin --mode" 2>/dev/null || true
sleep 0.3
sudo rm -f /var/lib/sdn/state.json
for ns in $(ip netns list | awk '/^sdn-t[0-9]+-ep/{print $1}'); do sudo ip netns del "$ns" 2>/dev/null || true; done
sudo bash scripts/sdn_start.sh agent egress-a
sleep 0.5
sudo -E env REPO="$REPO" SDN_BACKEND="${SDN_BACKEND:-nftables}" python3 tests/sdn_scale_restart.py
RC=$?
sudo pkill -9 -f "sdnbin --mode" 2>/dev/null || true
exit $RC
