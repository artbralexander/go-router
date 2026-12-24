#!/bin/bash
# OSPFv3 options (summaries, NSSA, filters, network types, virtual links) against FRR and BIRD 2.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/ospf6parity/verify.sh
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-ospf6parity "$dir" >/dev/null || { echo "cannot build bgplab-ospf6parity (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-ospf6parity >/dev/null 2>&1
exec docker run --rm --name qa-ospf6parity -e HOLD --privileged --network none -v "$dir:/lab:ro" --entrypoint sh bgplab-ospf6parity /lab/inside.sh
