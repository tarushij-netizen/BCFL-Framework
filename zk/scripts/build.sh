#!/usr/bin/env bash
# Compile the C2 circuits (circom 2.2.2, --O2). Then run scripts/ceremony.sh once for the keys.
# Usage (from zk/):  npm install && bash scripts/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
for c in join upload update claim; do
  echo "== $c"
  circom circuits/$c.circom --O2 --r1cs --wasm --sym -o build | grep -E "constraints|inputs"
done
