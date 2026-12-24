#!/bin/bash
# Port mapping (docs/port-mapping.md): UPnP, NAT-PMP and PCP with the clients of
# miniupnpc and libnatpmp, real packets through the ports they open, and everything that
# must be refused. Run from the repository root in the worktree's private Docker daemon:
#   bash lab/portmap/verify.sh
# SKIP_BUILD=1 uses the bgplab-gorouter image that is there.
set -eu
export MSYS_NO_PATHCONV=1
[ -n "${SKIP_BUILD:-}" ] || docker build -q -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-portmap lab/portmap >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-portmap bash /lab/portmap/inside.sh
