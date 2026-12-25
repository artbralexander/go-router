#!/bin/bash
# NETCONF over the router's SSH server against ncclient, OpenSSH and libyang.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/netconf/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -f lab/restconf/Dockerfile -t bgplab-restconf lab/restconf >/dev/null
docker build -q -f lab/netconf/Dockerfile -t bgplab-netconf lab/netconf >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" \
	--entrypoint sh bgplab-netconf /lab/netconf/inside.sh
