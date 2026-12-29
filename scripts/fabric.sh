#!/usr/bin/env bash
# Sandbox + fake-internet fabric for the single-host egress testbed.
# usage: fabric.sh up [N]   |   fabric.sh down
set -euo pipefail
LAB_N=${2:-6}

down() {
  # remove sandboxes
  for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^sb-' || true); do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf /etc/netns/sb-* 2>/dev/null || true
  ip netns del inet 2>/dev/null || true
  rm -f /var/run/netns/inet 2>/dev/null || true
  nft delete table ip egressd 2>/dev/null || true
  nft delete table ip6 egressd6 2>/dev/null || true
  for i in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(veth-|veth-inet)' || true); do
    ip link del "$i" 2>/dev/null || true
  done
  for i in br-lab br-inet; do
    ip link del "$i" 2>/dev/null || true
  done
}

up() {
  local N=$1
  sysctl -qw net.ipv4.ip_forward=1
  # --- lab bridge (sandboxes) ---
  ip link add br-lab type bridge
  ip link set br-lab up
  ip addr add 10.200.0.1/16 dev br-lab
  # --- fake internet bridge + inet netns ---
  ip link add br-inet type bridge
  ip link set br-inet up
  ip addr add 198.51.100.254/24 dev br-inet
  ip netns add inet
  ip link add veth-inet type veth peer name ineth0
  ip link set ineth0 netns inet
  ip netns exec inet ip link set ineth0 name eth0
  ip link set veth-inet master br-inet up
  ip netns exec inet ip link set lo up
  ip netns exec inet ip link set eth0 up
  for last in 1 10 11 20 30 31 53; do
    ip netns exec inet ip addr add "198.51.100.$last/24" dev eth0
  done
  ip netns exec inet ip route add default via 198.51.100.254
  # IPv6 for the v6 default-deny test: both bridges/namespaces get documentation prefixes
  sysctl -qw net.ipv6.conf.all.forwarding=1 || true
  sysctl -qw net.ipv6.conf.all.disable_ipv6=0 || true
  ip -6 addr add 2001:db8:1::1/64 dev br-lab 2>/dev/null || true
  ip -6 addr add 2001:db8:2::1/64 dev br-inet 2>/dev/null || true
  ip netns exec inet ip -6 addr add 2001:db8:2::10/64 dev eth0 2>/dev/null || true
  ip -6 route add 2001:db8:2::/64 dev br-inet 2>/dev/null || true
  # --- sandboxes ---
  for i in $(seq 1 "$N"); do
    local ns="sb-$i"
    local x=$(( (i-1)/250 + 1 ))
    local y=$(( (i-1)%250 + 1 ))
    ip netns add "$ns"
    ip link add "veth-$i" type veth peer name "sb$i"
    ip link set "sb$i" netns "$ns"
    ip link set "veth-$i" master br-lab up
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "sb$i" up
    ip netns exec "$ns" ip addr add "10.200.$x.$y/16" dev "sb$i"
    ip netns exec "$ns" ip route add default via 10.200.0.1
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 2>/dev/null || true
    ip netns exec "$ns" ip -6 addr add "2001:db8:1::$((i+1))/64" dev "sb$i" 2>/dev/null || true
    ip netns exec "$ns" ip -6 route add default via 2001:db8:1::1 2>/dev/null || true
    mkdir -p "/etc/netns/$ns"
    echo "nameserver 10.200.0.1" > "/etc/netns/$ns/resolv.conf"
  done
  # --- interception + default-deny ---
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
    iifname "br-lab" counter drop
    iifname "br-inet" counter drop
  }
}
table ip6 egressd6 {
  chain fwdfilter6 {
    type filter hook forward priority filter; policy accept;
    iifname "br-lab" counter drop
    iifname "br-inet" counter drop
  }
}
EOF
  echo "fabric up: $N sandboxes, br-lab 10.200.0.1/16, inet 198.51.100.0/24"
}

case "${1:-}" in
  up) up "${LAB_N}" ;;
  down) down ;;
  *) echo "usage: $0 up [N] | $0 down"; exit 1 ;;
esac
