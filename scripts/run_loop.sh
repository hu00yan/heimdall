#!/usr/bin/env bash
# One-command rerun of the adversarial red/blue loop (run as root on the sandbox host).
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build.sh
sudo -E env REPO=$PWD python3 tests/adversarial_loop.py
