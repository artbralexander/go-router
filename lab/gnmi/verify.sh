#!/bin/bash
# gNMI against gnmic, OpenConfig's client. Run from the repository root in the worktree's
# private Docker daemon:
#   bash lab/gnmi/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -f lab/restconf/Dockerfile -t bgplab-restconf lab/restconf >/dev/null
docker build -q -f lab/gnmi/Dockerfile -t bgplab-gnmi lab/gnmi >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" \
	--entrypoint sh bgplab-gnmi /lab/gnmi/inside.sh
