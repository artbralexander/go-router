#!/bin/bash
# Segment routing in every MPLS forwarding backend, with traffic, and fast reroute of
# labelled packets: bgprouter between FRR routers, IS-IS and OSPFv2, with the Linux
# kernel, eBPF (XDP and tc) and, with "bash lab/vpp/verify.sh sr", VPP. See
# docs/segment-routing.md. Run from the repo root in Git Bash, in your private Docker
# daemon, after "docker compose build gorouter":  bash lab/sr-forward/verify.sh [BACKEND...]
# It needs a kernel with MPLS, and says SKIP without it.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-sr "$dir/../sr" >/dev/null || { echo "cannot build bgplab-sr (is bgplab-gorouter built?)"; exit 2; }
rc=0
for b in ${*:-linux ebpf-xdp ebpf-tc}; do
	echo "== backend $b"
	docker rm -f sr-forward >/dev/null 2>&1
	docker run --rm --name sr-forward --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint bash \
		-v "$dir:/fr:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-sr /fr/inside.sh "$b" || rc=1
done
exit $rc
