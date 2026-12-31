#!/bin/bash
# Flexible algorithms in IS-IS (with FRR), OSPFv2 and OSPFv3 (read by Wireshark's dissector) in a
# container: the control plane, and traffic if the kernel has MPLS (Docker Desktop's has
# not). run.sh runs the same in the VM. The topology is in vm/test.sh. Run from the repo
# root in Git Bash, in your private Docker daemon, after the lab image is built (docker
# compose build):  bash lab/flexalgo/verify.sh
# IGPS=ospf6 in the environment runs one protocol only.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-flexalgo . >/dev/null || { echo "the lab's image does not build"; exit 2; }
out=$(mktemp)
docker rm -f flexalgo-lab >/dev/null 2>&1 # of a run that was stopped
docker run --rm --name flexalgo-lab -e IGPS="${IGPS:-}" --privileged --network none bgplab-flexalgo 2>&1 | tee "$out"
pass=$(grep -c '^  PASS' "$out"); fail=$(grep -c '^  FAIL' "$out")
grep -q 'FLEXALGO TEST DONE' "$out" || { echo "  FAIL  the lab did not run to its end"; fail=$((fail+1)); }
rm -f "$out"
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
