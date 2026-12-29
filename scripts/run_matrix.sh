#!/usr/bin/env bash
# One-command rerun of the single-host bypass matrix.
set -uo pipefail
REPO=${REPO:-/opt/egress/repo}
export REPO
cd "$REPO"
LOGDIR=/tmp/egressd-run
rm -rf "$LOGDIR"; mkdir -p "$LOGDIR"
export INET_CERT="$REPO/certs/server.pem" INET_KEY="$REPO/certs/server.key"
export INET_EVENTS="$LOGDIR/inet_events.jsonl"

echo "== teardown any stale state"
bash scripts/fabric.sh down >/dev/null 2>&1 || true
pkill -x egressd 2>/dev/null || true
pkill -f inet_server.py 2>/dev/null || true
sleep 0.3

echo "== certs"
bash scripts/certs.sh "$REPO/certs"

echo "== fabric: 6 sandboxes + inet"
bash scripts/fabric.sh up 6

echo "== start fake internet servers"
rm -f "$INET_EVENTS"
ip netns exec inet python3 "$REPO/inet_server.py" > "$LOGDIR/inet_server.log" 2>&1 &
INET_PID=$!
sleep 0.5

echo "== start egressd"
"$REPO/egressd" --config "$REPO/${EGRESSD_CONFIG:-configs/egressd.json}" > "$LOGDIR/egressd.log" 2>&1 &
ED_PID=$!
for i in $(seq 1 40); do
  curl -sf http://127.0.0.1:8080/status >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf http://127.0.0.1:8080/status && echo

echo "== bypass matrix"
python3 "$REPO/tests/matrix.py"
RC=$?

echo "== teardown"
kill "$ED_PID" "$INET_PID" 2>/dev/null || true
wait "$ED_PID" 2>/dev/null || true
kill "$INET_PID" 2>/dev/null || true
bash scripts/fabric.sh down >/dev/null 2>&1 || true
exit $RC
