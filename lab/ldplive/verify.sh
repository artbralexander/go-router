#!/bin/bash
# LDP through a live upgrade, against FRR, with labelled traffic that is measured. It needs a
# kernel with MPLS (Docker Desktop's has none). Run from the repo root in Git Bash, in your
# private Docker daemon, after the lab image is built (docker compose build):
#   bash lab/ldplive/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-ldplive . >/dev/null || { echo "the lab's image does not build"; exit 2; }
out=$(mktemp)
docker rm -f ldplive-lab >/dev/null 2>&1 # of a run that was stopped
docker run --rm --name ldplive-lab --privileged --network none -v /lib/modules:/lib/modules:ro -e RETURN="${RETURN:-1}" \
  bgplab-ldplive 2>&1 | tee "$out"
pass=$(grep -c '^  PASS' "$out"); fail=$(grep -c '^  FAIL' "$out")
grep -q 'LDP LIVE TEST DONE' "$out" || { echo "  FAIL  the lab did not run to its end"; fail=$((fail+1)); }
rm -f "$out"
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
