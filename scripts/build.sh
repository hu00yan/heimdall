#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
CGO_ENABLED=0 go build -ldflags='-s -w' -o egressd .
echo "built $(pwd)/egressd"
