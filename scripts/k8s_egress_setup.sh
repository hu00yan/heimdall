#!/usr/bin/env bash
# Install the pod-egress policy dataplane on a k3s node (run on each node, as root).
# Pod traffic from cni0 (10.42.0.0/16) is:
#   - DNS/53 -> node-local egressd resolver (records per-pod DNS bindings)
#   - TCP 80/443 to non-cluster destinations -> node-local transparent SNI proxy
#   - everything else to non-cluster destinations -> dropped (default deny)
# Cluster traffic (10.42/16, 10.43/16) is untouched (except DNS which goes to the resolver
# first, and the resolver forwards *.cluster.local back to CoreDNS at 10.43.0.10).
# usage: k8s_egress_setup.sh [start|stop]
set -euo pipefail
REPO=${REPO:-/home/boxd/egress/repo/boxd-egress-testbed}
ACTION=${1:-start}

stop() {
  pkill -x egressd 2>/dev/null || true
  nft delete table ip egressd-k8s 2>/dev/null || true
}

start() {
  stop
  mkdir -p /etc/egressd
  cat > /etc/egressd/k8s.json <<EOF
{
  "proxy_listen": "0.0.0.0:15000",
  "dns_listen": "0.0.0.0:5353",
  "api_listen": "0.0.0.0:8080",
  "dns_allowlist_only": false,
  "bind_ttl": 120,
  "cluster_zone": {"cluster.local": "10.43.0.10:53"},
  "zone": {},
  "policy": {"default": [], "sandboxes": {}}
}
EOF
  nohup "$REPO/egressd" --config /etc/egressd/k8s.json > /var/log/egressd-k8s.log 2>&1 &
  nft -f - <<'EOF'
table ip egressd-k8s {
  chain preroute {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "cni0" meta l4proto udp udp dport 53 redirect to :5353
    iifname "cni0" meta l4proto tcp tcp dport 53 redirect to :5353
    iifname "cni0" ip daddr { 10.42.0.0/16, 10.43.0.0/16 } return
    iifname "cni0" meta l4proto tcp tcp dport { 80, 443 } redirect to :15000
  }
  chain fwdfilter {
    type filter hook forward priority filter; policy accept;
    iifname "cni0" oifname { "cni0", "flannel.1" } accept
    iifname "flannel.1" oifname "cni0" accept
    iifname "cni0" ip daddr { 10.42.0.0/16, 10.43.0.0/16 } accept
    iifname "cni0" counter drop
    iifname "flannel.1" counter drop
  }
}
EOF
  for i in $(seq 1 40); do
    curl -sf http://127.0.0.1:8080/status >/dev/null 2>&1 && break
    sleep 0.1
  done
  echo "k8s egress dataplane up: $(curl -s http://127.0.0.1:8080/status)"
}

case "$ACTION" in
  start) start ;;
  stop) stop; echo stopped ;;
  *) echo "usage: $0 [start|stop]"; exit 1 ;;
esac
