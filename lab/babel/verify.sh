#!/bin/bash
# Babel against babeld, BIRD 2 and FRR's babeld.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/babel/verify.sh
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-babel "$dir" >/dev/null || { echo "cannot build bgplab-babel (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-babel >/dev/null 2>&1
exec docker run --rm --name qa-babel -e HOLD --privileged --network none -v "$dir:/lab:ro" --entrypoint sh bgplab-babel /lab/inside.sh
