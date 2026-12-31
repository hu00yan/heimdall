#!/usr/bin/env bash
# Run everything for the SDN suite inside one exec session on egress-a:
# lab inet namespace + fake internet server, local agent, controller, test.
set -uo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
NODES="egress-a=10.46.203.232=10.210,egress-b=10.35.55.243=10.211"
cd "$REPO"

sudo bash scripts/fabric.sh down >/dev/null 2>&1 || true
sudo bash scripts/fabric.sh up 1 >/dev/null 2>&1
export INET_CERT="$REPO/certs/server.pem" INET_KEY="$REPO/certs/server.key" INET_EVENTS=/tmp/sdn_inet.jsonl
sudo -E ip netns exec inet python3 inet_server.py > /tmp/sdn_inet.log 2>&1 &
INET_PID=$!

sudo pkill -f "sdnbin --mode" 2>/dev/null || true
sleep 0.2
sudo rm -f /var/lib/sdn/state.json
sudo bash scripts/sdn_start.sh agent egress-a
sleep 0.5
sudo bash scripts/sdn_start.sh controller "$NODES"
for _ in $(seq 1 60); do curl -sf -m 1 http://127.0.0.1:8090/status >/dev/null 2>&1 && break; sleep 0.1; done
curl -s -m 3 http://127.0.0.1:8090/status; echo
sudo -E env REPO="$REPO" SDN_BACKEND="${SDN_BACKEND:-nftables}" python3 tests/sdn_test.py
RC=$?
echo "suite rc=$RC"
sudo pkill -f "sdnbin --mode" 2>/dev/null || true
kill $INET_PID 2>/dev/null || true
exit $RC
