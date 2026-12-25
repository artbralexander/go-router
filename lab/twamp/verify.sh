#!/bin/bash
# TWAMP and STAMP with real packets, against perfSONAR's twping and twampd and between two
# bgprouters (lab/twamp/inside.sh). Run from the repository root in the worktree's private
# Docker daemon:
#   bash lab/twamp/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
[ -n "${SKIP_BUILD:-}" ] || docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-twamp lab/twamp >/dev/null
exec docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" \
	--entrypoint sh bgplab-twamp /lab/twamp/inside.sh
