#!/usr/bin/env bash
# Start/stop the SDN agent or controller. Run as root on the target node.
# usage: sdn_start.sh agent <node-name> [repo]
#        sdn_start.sh controller <nodes-spec> [state-path]
#        sdn_start.sh stop-agent | stop-controller
set -euo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
BIN="$REPO/sdn/sdnbin"
MODE=$1
case "$MODE" in
  agent)
    NODE=$2
    pkill -f "sdnbin --mode agent" 2>/dev/null || true
    for _ in $(seq 1 50); do pgrep -f "sdnbin --mode agent" >/dev/null || break; sleep 0.1; done
    nohup "$BIN" --mode agent --node "$NODE" --listen 0.0.0.0:8091 --repo "$REPO" > "/var/log/sdn-agent-$NODE.log" 2>&1 &
    echo "agent $NODE started";;
  controller)
    NODES=$2
    STATE=${3:-/var/lib/sdn/state.json}
    pkill -f "sdnbin --mode controller" 2>/dev/null || true
    for _ in $(seq 1 50); do pgrep -f "sdnbin --mode controller" >/dev/null || break; sleep 0.1; done
    nohup "$BIN" --mode controller --listen 0.0.0.0:8090 --node "$NODES" --state "$STATE" > /var/log/sdn-controller.log 2>&1 &
    echo "controller started";;
  stop-agent) pkill -f "sdnbin --mode agent" 2>/dev/null || true; echo stopped-agent;;
  stop-controller) pkill -f "sdnbin --mode controller" 2>/dev/null || true; echo stopped-controller;;
  *) echo "usage: $0 agent|controller|stop-agent|stop-controller ..."; exit 1;;
esac
