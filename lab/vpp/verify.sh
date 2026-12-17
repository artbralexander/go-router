#!/bin/bash
# The VPP dataplane ("dataplane vpp") with FD.io VPP: AF_PACKET ports mirrored into
# Linux by linux-cp, an OSPF neighbour reached through them, forwarding in VPP and a
# VPP restart. Run from the repo root in Git Bash, in the worktree's private daemon:
#   bash lab/vpp/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 1
docker build -q -f lab/vpp/Dockerfile -t bgplab-vpp . >/dev/null || exit 1
out=$(docker run --rm --privileged --network none bgplab-vpp 2>&1)
echo "$out"
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
