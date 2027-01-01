#!/usr/bin/env bash
# One-command demo (run as root on egress-a from the repo root):
#
#   sudo bash scripts/demo.sh
#
# Exercises four claims end to end and prints the numbers the docs quote:
#   1. policy install latency       (controller PUT /intent -> agent nftables apply)
#   2. egress allow/deny            (per-sandbox egressd in a netns: DNS + Host/SNI + port)
#   3. cross-tenant isolation       (same-tenant vs cross-tenant reachability, restart reconcile)
#   4. capability drop in compute   (unprivileged, own mount ns: bpf / mount / nft all refused)
set -uo pipefail
REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$REPO"
export REPO

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
fails=0

say "build"
if [ ! -x sdn/sdnbin ] || [ -n "$(find sdn -newer sdn/sdnbin -name '*.go' | head -1)" ]; then
  (cd sdn && GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o sdnbin .) || exit 1
fi
if [ ! -x egressd ] || [ -n "$(find . -maxdepth 1 -name '*.go' -newer egressd | head -1)" ]; then
  GOTOOLCHAIN=go1.25.0 GOFLAGS=-mod=mod go build -o egressd . || exit 1
fi
echo "sdn/sdnbin and egressd ready"

pkill -x sdnbin 2>/dev/null || true
sleep 0.4
rm -f /tmp/sdn_demo_ctrl.log /tmp/sdn_demo_agent.log /tmp/sdn_dom_*.log /tmp/sdn_scope_*.log /tmp/sdn_attack_*.log

say "1/4 policy install latency (24 endpoints, nftables)"
python3 tests/demo_policy_latency.py || fails=$((fails + 1))

say "2/4 egress allow/deny with the per-sandbox netns egressd"
python3 tests/sdn_sbx_domain.py | tee /tmp/sdn_demo_2.log | tail -11
grep -q "9/9" /tmp/sdn_demo_2.log || fails=$((fails + 1))

say "3/4 cross-tenant isolation (scope + restart reconcile)"
python3 tests/sdn_v3_scope.py | tee /tmp/sdn_demo_3.log | tail -14
grep -q "12/12" /tmp/sdn_demo_3.log || fails=$((fails + 1))

say "4/4 capability drop in private compute (compute-guard)"
python3 tests/sdn_v3_attack.py | tee /tmp/sdn_demo_4.log | grep -E "compute-guard|attack cases matched"
grep -q "25/26" /tmp/sdn_demo_4.log || fails=$((fails + 1))

say "summary"
echo "1 policy install latency   : $(python3 -c "import json;d=json.load(open('results/demo_policy_latency.json'));print('PUT p50 %s ms, p99 %s ms; agent last_apply_ms %s' % (d['put_ms']['p50'], d['put_ms']['p99'], d['agent_last_apply_ms']))" 2>/dev/null || echo 'FAILED')"
echo "2 egress allow/deny netns  : $(grep -o '9/9 domain-allowlist cases matched expectation' /tmp/sdn_demo_2.log || echo 'FAILED')"
echo "3 cross-tenant isolation   : $(grep -o '12/12 scope checks passed' /tmp/sdn_demo_3.log || echo 'FAILED')"
echo "4 capability drop (compute): $(grep -o '[0-9]*/[0-9]* attack cases matched expectation' /tmp/sdn_demo_4.log || echo 'FAILED') (5 compute-guard cases)"
echo
if [ "$fails" -eq 0 ]; then echo "ALL DEMO SECTIONS OK"; else echo "$fails section(s) FAILED"; fi
exit "$fails"
