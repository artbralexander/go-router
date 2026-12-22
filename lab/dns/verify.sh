#!/bin/bash
# DNS forwarder and dynamic DNS lab: real clients (dig) against the router, with
# dnsmasq as the upstream servers. Run from the repo root in your private Docker
# daemon (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/dns/verify.sh
#
# It reuses the QA scenario image (lab/scenarios/Dockerfile) and runs inside.sh in
# one privileged container; the endpoints are network namespaces.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
image=${QA_IMAGE:-bgplab-qa}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$image" "$dir/../scenarios" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-dns >/dev/null 2>&1
docker run --rm --name qa-dns --privileged --network none -v "$dir:/dns:ro" -v "$dir/../scenarios/lib.sh:/sc/lib.sh:ro" "$image" bash /dns/inside.sh
