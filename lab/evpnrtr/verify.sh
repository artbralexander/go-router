#!/bin/bash
# EVPN over MPLS with another implementation as PE: freeRtr, which FRR cannot be. EVPN-VPWS
# (RFC 8214) with frames in both directions.
#
# Not here, because freeRtr does not do it the same way: its bridged instances ("encapsulation
# cmac") use the instance's number as Ethernet Tag, which is the VLAN-aware service of RFC 7432
# section 6.3; ours are VLAN-based, with the tag 0. Its type 5 routes carry the address size as
# prefix length and the mask in the gateway field, not what RFC 9136 section 3.1 says, so no
# other implementation can read them. It has no Ethernet segments.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/evpnrtr/verify.sh
# Needs the lab image (docker compose build gorouter), and the network once for freeRtr's source.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-evpnrtr . >/dev/null || { echo "INFRASTRUCTURE: cannot build the image with freeRtr"; exit 2; }
exec docker run --rm --privileged bgplab-evpnrtr
