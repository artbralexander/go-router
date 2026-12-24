#!/bin/bash
# IS-IS options against FRR in real kernels: multi-topology, SPF back-off, purge originator,
# LDP-IGP synchronization, summaries, clear, and graceful restart between bgprouters (FRR
# has none). Run from the repo root in Git Bash, in your private Docker daemon, after the
# lab image is built (docker compose build):  bash lab/isisopts/verify.sh
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-gr "$dir/../gr" >/dev/null || { echo "cannot build bgplab-gr (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-isisopts >/dev/null 2>&1
exec docker run --rm --name qa-isisopts -e HOLD --privileged --network none -v "$dir:/lab:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-gr bash /lab/inside.sh
