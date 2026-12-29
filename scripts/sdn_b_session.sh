#!/usr/bin/env bash
# Start the SDN agent on node b and keep the boxd exec session alive (boxd wipes netns when it ends).
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
cd "$REPO"
sudo pkill -f "sdnbin --mode agent" 2>/dev/null || true
sleep 0.2
sudo bash scripts/sdn_start.sh agent egress-b
for i in $(seq 1 ${1:-80}); do echo "tick $i"; sleep 4; done
