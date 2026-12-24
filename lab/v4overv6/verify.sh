#!/bin/bash
# IPv4 through an IPv6-only provider: 464XLAT (CLAT), DS-Lite (B4), MAP-E and MAP-T with real
# packets; and IPv6 through an IPv4-only one, 6rd.
# See docs/ipv4-over-ipv6.md. Run from the repo root in Git Bash (needs bgplab-qa):
#   bash lab/test.sh network:v4overv6
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 1
docker build -q -t bgplab-v4overv6 lab/v4overv6 >/dev/null || { echo "cannot build bgplab-v4overv6"; exit 2; }
rc=0
for s in ${*:-clat dslite map sixrd vrf}; do
  docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" \
    bgplab-v4overv6 bash /lab/v4overv6/$s.sh || rc=1
done
exit $rc
