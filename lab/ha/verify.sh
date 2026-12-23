#!/bin/bash
# HA lab: conntrack synchronisation between two NAT/firewall routers in a VRRP pair,
# with long-lived TCP and UDP flows through planned and unexpected failovers, in the
# global table and with the LAN in a VRF (lab/ha/inside.sh), then configuration
# synchronisation between two routers (lab/ha/config.sh). Needs the lab image
# (docker compose build gorouter) and golang:1.24-alpine to build flow.go.
# Run it in your private Docker daemon (AGENTS.md). HOLD=start|planned|unexpected|end
# keeps the lab running there for debugging (docker exec into it; docker rm -f to stop).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
image=${IMAGE:-bgplab-gorouter}
docker run --rm -v "$PWD":/w -w /w -e CGO_ENABLED=0 golang:1.24-alpine go build -o flow flow.go || exit 1
out=
for v in ${VRFS:-default red hsrp hsrp-red}; do # VRFS=default or VRFS=red runs one pass; hsrp: HSRP groups
	[ "$v" = none ] && continue
	vrf= fhrp=vrrp
	case $v in *red) vrf=red ;; esac
	case $v in hsrp*) fhrp=hsrp ;; esac
	echo "== VRF $v =="
	o=$(docker run -i --rm --network none --privileged -v "$PWD":/lab -e VRF=$vrf -e FHRP=$fhrp -e HOLD=${HOLD:-} --entrypoint sh "$image" -s < inside.sh 2>&1 | tee /dev/stderr)
	out="$out
$o"
done
# configuration synchronisation (config.sh): CONFIG=0 skips it, VRFS=none runs only it
if [ "${CONFIG:-1}" = 1 ]; then
	# "an older version": this source without one command
	docker run --rm -v "$PWD/../..":/src:ro -v "$PWD":/out -e CGO_ENABLED=0 golang:1.24-alpine sh -c '
		mkdir /w && cp /src/go.mod /src/*.go /w && cp -r /src/webui /w && cd /w && rm -f *_test.go &&
		sed -i "s/kw(\"hairpin\"/kw(\"unknown-hairpin\"/" ios_nat.go && go build -ldflags "-X main.version=0.2.9-lab" -o /out/bgprouter-old .' || exit 1
	for v in "" hasync hsrp; do
		fhrp=vrrp
		[ "$v" = hsrp ] && fhrp=hsrp v=
		echo "== configuration sync ($fhrp), link in ${v:-the global table} =="
		o=$(docker run -i --rm --network none --privileged -v "$PWD":/lab -e SYNCVRF=$v -e FHRP=$fhrp --entrypoint sh "$image" -s < config.sh 2>&1 | tee /dev/stderr)
		out="$out
$o"
	done
fi
rm -f flow bgprouter-old
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
