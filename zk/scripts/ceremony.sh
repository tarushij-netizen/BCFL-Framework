#!/usr/bin/env bash
# C2 Groth16 trusted setup as a multi-party ceremony among the committee (n = 5).
#
# Phase 1 (powers of tau, 2^16) and phase 2 (one per circuit) each get one contribution per
# committee member, with fresh entropy from the OS, then a public random beacon. The setup is
# sound if at least ONE contributor destroyed its toxic waste: under the committee's
# honest-majority assumption (<= 2 of 5 corrupt) at least 3 did.
# Every step is verified (snarkjs powersoftau verify / zkey verify); the transcript of
# contribution hashes goes to build/ceremony_transcript.txt.
#
# Here the five members run one after the other on one machine; in a deployment each member
# runs its `contribute` step on its own machine and passes the file on (same commands).
# Usage (from zk/):  bash scripts/ceremony.sh [beacon_hex]
# CIRCUITS="upload" bash scripts/ceremony.sh   redoes phase 2 of the listed circuits only (needs
# build/ptau/final.ptau from the first run; the transcript is appended to)
set -euo pipefail
cd "$(dirname "$0")/.."
SNARK="node node_modules/snarkjs/build/cli.cjs"
B=build
POW=16
MEMBERS=5
BEACON=${1:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n")}
T=$B/ceremony_transcript.txt
V=../chainEnv/contracts/c2/verifiers
mkdir -p $B/ptau $B/keys $V
[ -n "${CIRCUITS:-}" ] || : > $T
ent () { head -c 64 /dev/urandom | od -An -tx1 | tr -d " \n"; }

if [ ! -f $B/ptau/final.ptau ]; then
  $SNARK powersoftau new bn128 $POW $B/ptau/pot_0.ptau
  for m in $(seq 1 $MEMBERS); do
    $SNARK powersoftau contribute $B/ptau/pot_$((m-1)).ptau $B/ptau/pot_$m.ptau \
      --name="committee member $m" -e="$(ent)" | tee -a $T
  done
  $SNARK powersoftau beacon $B/ptau/pot_$MEMBERS.ptau $B/ptau/pot_beacon.ptau $BEACON 10 \
    -n="phase 1 beacon" | tee -a $T
  $SNARK powersoftau prepare phase2 $B/ptau/pot_beacon.ptau $B/ptau/final.ptau
  $SNARK powersoftau verify $B/ptau/final.ptau | tail -3 | tee -a $T
  rm -f $B/ptau/pot_*.ptau
fi

for c in ${CIRCUITS:-join upload update claim}; do
  K=$B/keys/$c
  $SNARK groth16 setup $B/$c.r1cs $B/ptau/final.ptau ${K}_0.zkey
  for m in $(seq 1 $MEMBERS); do
    $SNARK zkey contribute ${K}_$((m-1)).zkey ${K}_$m.zkey --name="$c: committee member $m" \
      -e="$(ent)" | tee -a $T
  done
  $SNARK zkey beacon ${K}_$MEMBERS.zkey $K.zkey $BEACON 10 -n="$c phase 2 beacon" | tee -a $T
  $SNARK zkey verify $B/$c.r1cs $B/ptau/final.ptau $K.zkey | tail -2 | tee -a $T
  rm -f ${K}_*.zkey
  $SNARK zkey export verificationkey $K.zkey ${K}_vkey.json
  NAME="$(echo ${c:0:1} | tr a-z A-Z)${c:1}Verifier"
  $SNARK zkey export solidityverifier $K.zkey $V/$NAME.sol
  sed -i.bak "s/contract Groth16Verifier/contract $NAME/" $V/$NAME.sol && rm $V/$NAME.sol.bak
done
echo "beacon: $BEACON" | tee -a $T
echo "ceremony done"
