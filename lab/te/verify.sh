#!/bin/bash
# RSVP-TE in a container: signalling and the TE database against FRR, and traffic if the
# kernel has MPLS (Docker Desktop's has not). run.sh runs the same in the VM. The topology
# is in vm/test.sh. Run from the repo root in Git Bash, in your private Docker daemon,
# after the lab image is built (docker compose build):  bash lab/te/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-te . >/dev/null || { echo "the lab's image does not build"; exit 2; }
out=$(mktemp)
docker rm -f te-lab >/dev/null 2>&1 # of a run that was stopped
docker run --rm --name te-lab --privileged --network none -e IGPS="$IGPS" bgplab-te 2>&1 | tee "$out"
pass=$(grep -c '^  PASS' "$out"); fail=$(grep -c '^  FAIL' "$out")
grep -q 'TE TEST DONE' "$out" || { echo "  FAIL  the lab did not run to its end"; fail=$((fail+1)); }
rm -f "$out"
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
