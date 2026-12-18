#!/bin/bash
# VRRP lab: two routers and a host (lab/vrrp/inside.sh), in the global table and
# in a VRF. Needs the lab image: docker compose build gorouter.
# Run it in your private Docker daemon (AGENTS.md). HOLD=election or HOLD=end keeps
# the lab running there for debugging (docker exec into it; docker rm -f to stop).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
image=${IMAGE:-bgplab-gorouter}
out=
for vrf in "" blue; do
	echo "== VRF ${vrf:-default} =="
	o=$(docker run -i --rm --network none --privileged -e VRF=$vrf -e HOLD=${HOLD:-} --entrypoint sh "$image" -s < inside.sh 2>&1 | tee /dev/stderr)
	out="$out
$o"
done
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
