#!/bin/bash
# HA lab: conntrack synchronisation between two NAT/firewall routers in a VRRP pair,
# with long-lived TCP and UDP flows through planned and unexpected failovers, in the
# global table and with the LAN in a VRF (lab/ha/inside.sh). Needs the lab image
# (docker compose build gorouter) and golang:1.24-alpine to build flow.go.
# Run it in your private Docker daemon (AGENTS.md). HOLD=start|planned|unexpected|end
# keeps the lab running there for debugging (docker exec into it; docker rm -f to stop).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
image=${IMAGE:-bgplab-gorouter}
docker run --rm -v "$PWD":/w -w /w -e CGO_ENABLED=0 golang:1.24-alpine go build -o flow flow.go || exit 1
out=
for v in ${VRFS:-default red}; do # VRFS=default or VRFS=red runs one pass
	vrf=$v
	[ "$v" = default ] && vrf=
	echo "== VRF $v =="
	o=$(docker run -i --rm --network none --privileged -v "$PWD":/lab -e VRF=$vrf -e HOLD=${HOLD:-} --entrypoint sh "$image" -s < inside.sh 2>&1 | tee /dev/stderr)
	out="$out
$o"
done
rm -f flow
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
