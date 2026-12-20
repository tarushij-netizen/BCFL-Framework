#!/usr/bin/env bash
# Whitewashing with and without probation (repsketch, attacker re-registers whenever its
# reputation drops below tau). Non-IID cases are where screening sometimes misses, so a fresh
# identity can slip into the aggregate; probation keeps new identities out for N rounds.
# ~5 min per run, 6 runs. Skips runs whose result file exists.
# Usage: bash run_probation.sh [seed] [rounds] [probation rounds]
set -e
SEED=${1:-1}
ROUNDS=${2:-30}
PROB=${3:-3}
for v in "$SEED" "$ROUNDS" "$PROB"; do
  case $v in (*[!0-9]*|"") echo "usage: bash run_probation.sh [seed] [rounds] [probation]  (numbers only, got: $*)"; exit 1;; esac
done
OUTDIR=results/probation
mkdir -p $OUTDIR
run () {  # $1 label, rest = flags
  local LABEL=$1; shift
  for P in 0 $PROB; do
    local OUT=$OUTDIR/${LABEL}_prob${P}_seed${SEED}.csv
    if [ -f "$OUT" ]; then echo "skip $OUT"; continue; fi
    echo "=== $LABEL (probation $P) ==="
    python test.py --benchmark FashionMNIST --rounds $ROUNDS --seed $SEED --no-client-test \
                   --num-malicious 3 --sketch-dim 64 --class-check --aggregator repsketch \
                   --whitewash --probation $P --results $OUT "$@"
  done
}
NONIID="--non-iid --alpha 0.5"
run noniid_labelflip_ww $NONIID --attack labelflip
run noniid_signflip_ww  $NONIID --attack signflip
run iid_backdoor_ww     --attack backdoor
python3 compare_c2.py $OUTDIR
