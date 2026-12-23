#!/bin/bash
# OSPFv3 address families (RFC 5838) against BIRD 2, with FRR as an IPv6-only neighbor.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/ospf6af/verify.sh
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-ospf6af "$dir" >/dev/null || { echo "cannot build bgplab-ospf6af (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-ospf6af >/dev/null 2>&1
exec docker run --rm --name qa-ospf6af -e HOLD --privileged --network none -v "$dir:/lab:ro" --entrypoint sh bgplab-ospf6af /lab/inside.sh
