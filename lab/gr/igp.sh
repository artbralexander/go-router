#!/bin/bash
# OSPFv2 and OSPFv3 graceful restart against FRR, both directions:
#   bash lab/gr/igp.sh (from the repo root, in your private Docker daemon, after
#   "docker compose build gorouter"). See docs/operations.md#ospf-graceful-restart.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
docker build -q -t bgplab-gr "$dir" >/dev/null || { echo "cannot build bgplab-gr (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-igpgr >/dev/null 2>&1
docker run --rm --name qa-igpgr -e HOLD --privileged --network none -v "$dir:/gr:ro" -v "$dir/../scenarios/lib.sh:/lib.sh:ro" bgplab-gr bash /gr/igp-inside.sh
