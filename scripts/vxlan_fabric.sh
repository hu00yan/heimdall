#!/usr/bin/env bash
# Multi-node sandbox fabric: local netns sandboxes + VXLAN tunnel to the peer host.
# usage: vxlan_fabric.sh up <host: a|b> <N> <local_private_ip> <peer_private_ip>
#        vxlan_fabric.sh down
set -euo pipefail
ROLE=${2:-a}
N=${3:-8}
LOCAL_IP=${4:-}
PEER_IP=${5:-}
case "$ROLE" in
  a) SUBNET_PREFIX=10.200; THIRD_OCTET=1; GW=10.200.0.1 ;;
  b) SUBNET_PREFIX=10.200; THIRD_OCTET=2; GW=10.200.0.2 ;;
  *) echo "role must be a or b"; exit 1 ;;
esac

down() {
  for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^sb-' || true); do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf /etc/netns/sb-* 2>/dev/null || true
  ip link del vx-lab 2>/dev/null || true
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
  if [ -n "$LOCAL_IP" ] && [ -n "$PEER_IP" ]; then
    ip link add vx-lab type vxlan id 100 dstport 47890 local "$LOCAL_IP" remote "$PEER_IP" dev eth0
    ip link set vx-lab master br-lab up
    # static FDB entry so the peer host is reached via the tunnel
    bridge fdb append 00:00:00:00:00:00 dev vx-lab dst "$PEER_IP"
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
    ip netns exec "$ns" ip addr add "$SUBNET_PREFIX.$THIRD_OCTET.$y/16" dev "sb$i"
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
    oifname "vx-lab" counter accept
    iifname "br-lab" counter drop
  }
}
EOF
  echo "vxlan fabric up: role=$ROLE N=$N bridge=$GW/16 tunnel=$LOCAL_IP<->$PEER_IP"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up <a|b> <N> <local_ip> <peer_ip> | $0 down"; exit 1 ;;
esac
