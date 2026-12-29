#!/usr/bin/env bash
# Install k3s: server on machine A, agent on machine B (private IPs over boxd's 10/8 mesh).
# usage: k3s_install.sh server <node_ip> <peer_ip>
#        k3s_install.sh agent  <node_ip> <server_ip> <token>
set -euo pipefail
ROLE=$1
NODE_IP=$2
if [ "$ROLE" = "server" ]; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="server --node-ip $NODE_IP --advertise-address $NODE_IP --flannel-iface eth0 --flannel-backend=vxlan --write-kubeconfig-mode 644 --tls-san $NODE_IP --disable traefik --disable servicelb" sh -
  echo "server installed"
  cat /var/lib/rancher/k3s/server/node-token
else
  SERVER_IP=$3
  TOKEN=$4
  curl -sfL https://get.k3s.io | K3S_URL="https://$SERVER_IP:6443" K3S_TOKEN="$TOKEN" INSTALL_K3S_EXEC="agent --node-ip $NODE_IP --flannel-iface eth0" sh -
  echo "agent installed"
fi
