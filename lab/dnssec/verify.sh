#!/bin/bash
# DNSSEC validation lab: BIND 9 (test server only) serves a signed root, TLD and
# child zones; the router forwards to it with "ip dns dnssec validate" and that
# root's key as its trust anchor; dig clients check AD, SERVFAIL and the
# extended errors. Run from the repo root in your private Docker daemon
# (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/dnssec/verify.sh
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
qa=${QA_IMAGE:-bgplab-qa}
image=${DNSSEC_IMAGE:-bgplab-dnssec}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$qa" "$dir/../scenarios" >/dev/null || { echo "cannot build $qa (is bgplab-gorouter built?)"; exit 2; }
docker build -q -t "$image" "$dir" >/dev/null || { echo "cannot build $image"; exit 2; }
docker rm -f qa-dnssec >/dev/null 2>&1
docker run --rm --name qa-dnssec --privileged --network none -v "$dir:/dnssec:ro" -v "$dir/../scenarios/lib.sh:/sc/lib.sh:ro" "$image" bash /dnssec/inside.sh
