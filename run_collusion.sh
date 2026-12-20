#!/usr/bin/env bash
# Non-IID backdoor: repsketch with and without the collusion check, plus honest runs to
# measure false rejections. ~5 min per run, 8 runs per seed. Skips runs whose result file exists.
# Usage: bash run_collusion.sh [seed ...]      (default: seed 1; e.g. bash run_collusion.sh 1 2 3)
set -e
SEEDS=${@:-1}
for v in $SEEDS; do
  case $v in (*[!0-9]*|"") echo "usage: bash run_collusion.sh [seed ...]  (numbers only, got: $*)"; exit 1;; esac
done
ROUNDS=30
OUTDIR=results/collusion
mkdir -p $OUTDIR
run () {  # $1 label, rest = flags
  local LABEL=$1; shift
  for COL in off on; do
    local OUT=$OUTDIR/${LABEL}_col${COL}_seed${SEED}.csv
    if [ -f "$OUT" ]; then echo "skip $OUT"; continue; fi
    local EXTRA=""
    [ $COL = on ] && EXTRA="--collusion-check"
    echo "=== $LABEL (collusion check $COL, seed $SEED) ==="
    python test.py --benchmark FashionMNIST --rounds $ROUNDS --seed $SEED --no-client-test \
                   --num-malicious 3 --sketch-dim 64 --class-check --aggregator repsketch \
                   $EXTRA --results $OUT "$@"
  done
}
NONIID="--non-iid --alpha 0.5"
for SEED in $SEEDS; do
  run noniid_backdoor $NONIID --attack backdoor
  run noniid_none     $NONIID --attack none
  run iid_backdoor    --attack backdoor
  run iid_none        --attack none
done
python3 compare_c2.py $OUTDIR
