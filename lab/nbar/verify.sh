#!/bin/bash
# Application recognition (docs/nbar.md) with real TLS, QUIC and HTTP connections. No
# network: every server is in the container. Run from the repository root in the
# worktree's private Docker daemon:
#   bash lab/nbar/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
[ -n "${SKIP_BUILD:-}" ] || docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-nbar lab/nbar >/dev/null
exec docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" bgplab-nbar bash /lab/nbar/inside.sh
