#!/usr/bin/env bash
# Scale sweep: fresh controller on egress-a, run tests/sdn_scale.py, save results.
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
NODES="egress-a=10.46.203.232=10.210,egress-b=10.35.55.243=10.211"
cd "$REPO"
sudo pkill -f "sdnbin --mode" 2>/dev/null || true
sleep 0.3
sudo rm -f /var/lib/sdn/state.json
# clear endpoints left over from an earlier sweep
for ns in $(ip netns list | awk '/^sdn-t[0-9]+-ep/{print $1}'); do sudo ip netns del "$ns" 2>/dev/null || true; done
sudo bash scripts/sdn_start.sh agent egress-a
sleep 0.5
sudo bash scripts/sdn_start.sh controller "$NODES"
for _ in $(seq 1 50); do curl -sf -m 1 http://127.0.0.1:8090/status >/dev/null 2>&1 && break; sleep 0.1; done
curl -s -m 3 http://127.0.0.1:8090/status; echo
sudo -E env REPO="$REPO" SDN_BACKEND="${SDN_BACKEND:-nftables}" python3 tests/sdn_scale.py
RC=$?
sudo pkill -f "sdnbin --mode" 2>/dev/null || true
exit $RC
