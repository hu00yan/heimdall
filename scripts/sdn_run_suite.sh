#!/usr/bin/env bash
# One-session runner for the SDN functional suite (boxd wipes netns when an exec session ends,
# so the agent on this node, the controller and the test all run inside this session).
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
NODES="egress-a=10.46.203.232=10.210,egress-b=10.35.55.243=10.211"
cd "$REPO"
sudo pkill -f "sdnbin --mode" 2>/dev/null || true
sleep 0.2
sudo rm -f /var/lib/sdn/state.json
sudo bash scripts/sdn_start.sh agent egress-a
sleep 0.4
sudo bash scripts/sdn_start.sh controller "$NODES"
sleep 0.8
curl -s -m 3 http://127.0.0.1:8090/status; echo
sudo -E env REPO=$REPO python3 tests/sdn_test.py
RC=$?
sudo pkill -f "sdnbin --mode" 2>/dev/null || true
exit $RC
