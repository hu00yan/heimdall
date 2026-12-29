#!/usr/bin/env bash
# Compile the tc/eBPF object used by the SDN eBPF backend.
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH=$(uname -m)
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall \
  -I/usr/include/"$([ "$ARCH" = x86_64 ] && echo x86_64 || echo aarch64)"-linux-gnu \
  -c sdn/bpf/sdn_tc.c -o sdn/sdn_tc.o
echo "built sdn/sdn_tc.o"
