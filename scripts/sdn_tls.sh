#!/usr/bin/env bash
# Lab CA + server cert for the SDN control API (SANs for both nodes and localhost).
# usage: scripts/sdn_tls.sh [certs-dir]
set -euo pipefail
DIR=${1:-$PWD/certs}
mkdir -p "$DIR"
openssl genrsa -out "$DIR/sdn-ca.key" 2048 2>/dev/null
openssl req -x509 -new -nodes -key "$DIR/sdn-ca.key" -sha256 -days 365 \
  -subj "/CN=sdn-lab-ca" -out "$DIR/sdn-ca.pem" 2>/dev/null
cat > "$DIR/sdn-san.cnf" <<EOF
[req]
distinguished_name = dn
[dn]
[ext]
subjectAltName = IP:127.0.0.1, IP:10.46.203.232, IP:10.35.55.243, DNS:localhost
extendedKeyUsage = serverAuth
EOF
openssl genrsa -out "$DIR/sdn-server.key" 2048 2>/dev/null
openssl req -new -key "$DIR/sdn-server.key" -subj "/CN=sdn-node" -out "$DIR/sdn-server.csr" 2>/dev/null
openssl x509 -req -in "$DIR/sdn-server.csr" -CA "$DIR/sdn-ca.pem" -CAkey "$DIR/sdn-ca.key" \
  -CAcreateserial -out "$DIR/sdn-server.pem" -days 365 -sha256 \
  -extfile "$DIR/sdn-san.cnf" -extensions ext 2>/dev/null
echo "wrote $DIR/sdn-ca.pem, $DIR/sdn-server.pem, $DIR/sdn-server.key"
