#!/bin/bash
# Fast reroute (loop-free alternates) of OSPFv2, OSPFv3 and IS-IS between FRR routers, with
# the packets lost at a link failure, with the feature and without it.
# See docs/routing.md#fast-reroute. Run from the repo root in Git Bash, in your private
# Docker daemon, after "docker compose build gorouter":  bash lab/fastreroute/verify.sh
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-gr "$dir/../gr" >/dev/null || { echo "cannot build bgplab-gr (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-frrlfa >/dev/null 2>&1
docker run --rm --name qa-frrlfa --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 \
	-v "$dir:/fr:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-gr bash /fr/inside.sh "$@"
