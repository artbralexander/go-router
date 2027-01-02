#!/bin/bash
# Services bound to sets of VRFs (docs/system.md, "Services in VRFs"): SSH, DNS, NTP,
# web, SNMP and TFTP, reached over IPv4 and IPv6 from a client in the global table and
# in two VRFs. Run from the repository root in the worktree's private Docker daemon:
#   bash lab/svcvrf/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
[ -n "${SKIP_BUILD:-}" ] || docker build -q -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-svcvrf lab/svcvrf >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-svcvrf bash /lab/svcvrf/inside.sh
