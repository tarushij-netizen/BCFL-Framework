#!/bin/bash
# Every C1 test suite, one after another (the MPC tests share one port, so never in parallel).
#   ./check_c1.sh            (set BCFL_MPSPDZ first to include the MPC checks)
cd "$(dirname "$0")"
pass=0; fail=0
for t in test_similarity_agg test_incentive_logic test_ledger test_phase1 test_phase2 test_phase3 test_phase4 test_phase5; do
  printf "%-22s " "$t"
  out=$(python $t.py 2>&1); code=$?
  echo "$out" | grep -E "checks passed|passed" | tail -1
  [ $code -eq 0 ] && pass=$((pass+1)) || { fail=$((fail+1)); echo "$out" | grep -E "^\[FAIL" | head -5; }
done
echo; echo "$pass suites passed, $fail failed"
[ $fail -eq 0 ]
