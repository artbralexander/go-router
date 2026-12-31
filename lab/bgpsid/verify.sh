#!/bin/bash
# BGP prefix SIDs (RFC 8669) with FRR and traffic: bgprouter between two FRR routers with
# labeled unicast and no IGP, in the Linux kernel's and the eBPF label forwarding, and with
# "bash lab/vpp/verify.sh bgpsid" in VPP. See docs/segment-routing.md. Run from the repo root in
# Git Bash, in your private Docker daemon, after "docker compose build gorouter":
#   bash lab/bgpsid/verify.sh [BACKEND...]
# It needs a kernel with MPLS, and says SKIP without it.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-sr "$dir/../sr" >/dev/null || { echo "cannot build bgplab-sr (is bgplab-gorouter built?)"; exit 2; }
rc=0
for b in ${*:-linux ebpf-xdp}; do
	echo "== backend $b"
	docker rm -f bgpsid >/dev/null 2>&1
	docker run --rm --name bgpsid --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint bash \
		-v "$dir:/fr:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-sr /fr/inside.sh "$b" || rc=1
done
exit $rc
