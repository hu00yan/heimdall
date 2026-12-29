#!/usr/bin/env bash
# Generate a lab CA + server cert covering all lab hostnames.
set -euo pipefail
DIR=${1:-/opt/egress/repo/certs}
mkdir -p "$DIR"
cd "$DIR"
if [ -f ca.pem ] && [ -f server.pem ]; then
  echo "certs already exist in $DIR"
  exit 0
fi
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 60 \
  -subj "/CN=egress-lab-ca" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=lab.test" 2>/dev/null
cat > ext.cnf <<'EOF'
basicConstraints=CA:FALSE
subjectAltName=DNS:allowed.lab.test,DNS:shared.lab.test,DNS:evil.lab.test,DNS:evil2.lab.test,DNS:rebind.lab.test,DNS:*.lab.test
EOF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem \
  -days 60 -extfile ext.cnf 2>/dev/null
echo "certs generated in $DIR"
