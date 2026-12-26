#!/bin/bash
# The BGP routes of multicast VPNs (RFC 6514) with another implementation: freeRtr. FRR has
# none. BGP only: freeRtr knows mLDP tunnels alone, bgprouter ingress replication alone, so
# no multicast can cross between them. The traffic is tested in lab/mvpn, between bgprouters.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/mvpnrtr/verify.sh
# Needs the lab image (docker compose build gorouter), and the network once for freeRtr's source.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-mvpnrtr . >/dev/null || { echo "INFRASTRUCTURE: cannot build the image with freeRtr"; exit 2; }
exec docker run --rm --privileged bgplab-mvpnrtr
