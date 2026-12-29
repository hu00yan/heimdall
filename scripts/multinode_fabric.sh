#!/usr/bin/env bash
# Multi-node sandbox fabric (L3 routed across the two hosts' private 10/8 mesh).
# Each host owns a /16 sandbox subnet; traffic to the peer's sandbox subnet is
# routed over eth0 via the peer's private IP. Enforcement is the same host-local
# nft redirect + default-deny chain used by the single-host fabric.
# usage: multinode_fabric.sh up <a|b> <N> <local_ip> <peer_ip> | down
set -euo pipefail
ROLE=${2:-a}
N=${3:-8}
LOCAL_IP=${4:-}
PEER_IP=${5:-}
case "$ROLE" in
  a) SUBNET=10.200; THIRD=1; PEER_SUBNET=10.201 ;;
  b) SUBNET=10.201; THIRD=1; PEER_SUBNET=10.200 ;;
  *) echo "role must be a or b"; exit 1 ;;
esac
GW="$SUBNET.0.1"

down() {
  for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^sb-' || true); do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf /etc/netns/sb-* 2>/dev/null || true
  for i in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^veth-' || true); do
    ip link del "$i" 2>/dev/null || true
  done
  ip link del br-lab 2>/dev/null || true
  nft delete table ip egressd 2>/dev/null || true
  nft delete table ip6 egressd6 2>/dev/null || true
}

up() {
  sysctl -qw net.ipv4.ip_forward=1
  ip link add br-lab type bridge
  ip link set br-lab up
  ip addr add "$GW/16" dev br-lab
  if [ -n "$PEER_IP" ] && ! ip link show wg0 >/dev/null 2>&1; then
    local defgw
    defgw=$(ip route show default | awk '{print $3}' | head -1)
    ip route replace "$PEER_SUBNET.0.0/16" via "$defgw" dev eth0
  fi
  for i in $(seq 1 "$N"); do
    local ns="sb-$i"
    local y=$(( (i-1)%250 + 1 ))
    ip netns add "$ns"
    ip link add "veth-$i" type veth peer name "sb$i"
    ip link set "sb$i" netns "$ns"
    ip link set "veth-$i" master br-lab up
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "sb$i" up
    ip netns exec "$ns" ip addr add "$SUBNET.$THIRD.$y/16" dev "sb$i"
    ip netns exec "$ns" ip route add default via "$GW"
    mkdir -p "/etc/netns/$ns"
    echo "nameserver $GW" > "/etc/netns/$ns/resolv.conf"
  done
  nft -f - <<'EOF'
table ip egressd {
  chain preroute {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "br-lab" meta l4proto udp udp dport 53 redirect to :5353
    iifname "br-lab" meta l4proto tcp tcp dport 53 redirect to :5353
    iifname "br-lab" meta l4proto tcp tcp dport { 80, 443 } redirect to :15000
  }
  chain fwdfilter {
    type filter hook forward priority filter; policy accept;
    iifname "br-lab" oifname "br-lab" counter accept
    iifname "br-lab" oifname "eth0" ip daddr 10.0.0.0/8 counter accept
    iifname "br-lab" oifname "wg0" counter accept
    iifname "br-lab" counter drop
  }
}
EOF
  if ip link show wg0 >/dev/null 2>&1; then
    ip route replace "$PEER_SUBNET.0.0/16" dev wg0
  fi
  echo "multinode fabric up: role=$ROLE N=$N subnet=$SUBNET.0.0/16 gw=$GW peer=$PEER_IP"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up <a|b> <N> <local_ip> <peer_ip> | $0 down"; exit 1 ;;
esac
