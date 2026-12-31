#!/bin/bash
# The VPP dataplane ("dataplane vpp") with FD.io VPP: AF_PACKET ports mirrored into
# Linux by linux-cp, an OSPF neighbour reached through them, forwarding in VPP and a
# VPP restart. Run from the repo root in Git Bash, in the worktree's private daemon:
#   bash lab/vpp/verify.sh        # routing, tunnels, EVPN (inside.sh)
#   bash lab/vpp/verify.sh home   # home-router services on VPP (home.sh)
#   bash lab/vpp/verify.sh services  # VRRP, DHCP relay, SSH access classes, firewall,
#                                    # NAT, VRF isolation, live changes (services.sh)
#   bash lab/vpp/verify.sh l2    # pseudowires, VPLS, EVPN over MPLS and VPWS (l2.sh)
#   bash lab/vpp/verify.sh te    # RSVP-TE: labels pushed, swapped and popped in VPP (te.sh)
#   bash lab/vpp/verify.sh lfa   # fast reroute of OSPF and IS-IS on VPP (lab/fastreroute/inside.sh)
#   bash lab/vpp/verify.sh sr    # segment routing, fast reroute of labelled packets, TI-LFA (lab/sr-forward)
#   bash lab/vpp/verify.sh bgpsid  # BGP prefix SIDs with labeled unicast (lab/bgpsid)
#   bash lab/vpp/verify.sh srv6  # SRv6: the ports of the domain are the kernel's, and the border
#                                # holds against the ports of VPP (srv6.sh)
#   bash lab/vpp/verify.sh map   # VPP as the provider: MAP and 6rd border relay (map.sh)
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 1
# a package mirror that stops answering would hang the build, and every later one, for hours
for try in 1 2 3; do
  timeout 900 docker build -q -f lab/vpp/Dockerfile -t bgplab-vpp . >/dev/null && break
  [ $try = 3 ] && { echo "INFRASTRUCTURE: the image bgplab-vpp does not build"; exit 1; }
  echo "building bgplab-vpp failed or took over 15 minutes: again"
done
if [ "$1" = home ]; then
  out=$(docker run --rm --privileged --network none --entrypoint bash bgplab-vpp /usr/local/bin/vpp-home 2>&1)
elif [ "$1" = l2 ]; then
  out=$(docker run --rm --privileged --network none --entrypoint bash bgplab-vpp /usr/local/bin/vpp-l2 2>&1)
elif [ "$1" = services ]; then
  out=$(docker run --rm --privileged --network none --entrypoint bash bgplab-vpp /usr/local/bin/vpp-services 2>&1)
elif [ "$1" = lfa ]; then
  out=$(docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" -v "$PWD/lab/scenarios/lib.sh:/lib.sh:ro" \
    --entrypoint bash bgplab-vpp /lab/fastreroute/inside.sh vpp 2>&1)
elif [ "$1" = te ]; then
  out=$(docker run --rm --privileged --network none --entrypoint bash bgplab-vpp /usr/local/bin/vpp-te 2>&1)
elif [ "$1" = sr ]; then
  out=$(docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" -v "$PWD/lab/scenarios/lib.sh:/lib.sh:ro" \
    --entrypoint bash bgplab-vpp /lab/sr-forward/inside.sh vpp 2>&1)
elif [ "$1" = bgpsid ]; then
  out=$(docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" -v "$PWD/lab/scenarios/lib.sh:/lib.sh:ro" \
    --entrypoint bash bgplab-vpp /lab/bgpsid/inside.sh vpp 2>&1)
elif [ "$1" = srv6 ]; then
  out=$(docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint bash bgplab-vpp /usr/local/bin/vpp-srv6 2>&1)
elif [ "$1" = map ]; then
  out=$(docker run --rm --privileged --network none --entrypoint bash bgplab-vpp /usr/local/bin/vpp-map 2>&1)
else
  out=$(docker run --rm --privileged --network none bgplab-vpp 2>&1)
fi
echo "$out"
pass=$(echo "$out" | grep -c '  PASS'); fail=$(echo "$out" | grep -c '  FAIL')
if echo "$out" | grep -q "^SKIP"; then exit 0; fi
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] && [ "$pass" -gt 0 ]
