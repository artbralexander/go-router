#!/bin/bash
# The goodbye of OSPF, OSPFv3 and IS-IS at a full stop, measured at FRR neighbors with the
# default timers. Run from the repo root in Git Bash, in your private Docker daemon, after the
# lab image is built (docker compose build):  bash lab/igpgoodbye/verify.sh
# LABS="isis-lan ..." runs some of the triangles. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-gr "$dir/../gr" >/dev/null || { echo "cannot build bgplab-gr (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-igpgoodbye >/dev/null 2>&1
exec docker run --rm --name qa-igpgoodbye -e LABS --privileged --network none -v "$dir:/lab:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-gr bash /lab/inside.sh
