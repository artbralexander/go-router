#!/bin/bash
# "reload live" with OSPF, OSPFv3 and IS-IS in a VRF, EIGRP, Babel, RIP and RIPng: the routes of
# FRR, babeld, BIRD and another bgprouter must carry pings every 10 ms without a loss.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/livedv/verify.sh
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-livedv "$dir" >/dev/null || { echo "cannot build bgplab-livedv (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-livedv >/dev/null 2>&1
exec docker run --rm --name qa-livedv -e HOLD --privileged --network none bgplab-livedv
