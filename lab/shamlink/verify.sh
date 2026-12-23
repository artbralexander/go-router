#!/bin/bash
# OSPF and OSPFv3 as PE-CE protocol and sham links, with real packets: bgprouter as the
# provider's routers, FRR as the customers', EVPN type-5 routes over VXLAN as the VPN (the
# containers' kernel has no MPLS; vm.sh runs the same checks over MPLS). The topology is in
# vm/test.sh. Run from the repo root in Git Bash, in your private Docker daemon, after the
# lab image is built (docker compose build):  bash lab/shamlink/verify.sh
# LOGS=DIR keeps the routers' logs, their route changes and the pings there.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-shamlink . >/dev/null || { echo "the lab's image does not build"; exit 2; }
out=$(mktemp)
docker run --rm ${LOGS:+-v "$LOGS:/logs" -e LOGS=/logs} --name shamlink-lab --privileged --network none bgplab-shamlink 2>&1 | tee "$out"
pass=$(grep -c '^  PASS' "$out"); fail=$(grep -c '^  FAIL' "$out")
grep -q 'SHAM LINK TEST DONE' "$out" || { echo "  FAIL  the lab did not run to its end"; fail=$((fail+1)); }
rm -f "$out"
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
