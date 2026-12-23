#!/bin/bash
# ACME lab: the router gets certificates from Pebble, with BIND 9 for the names and the
# dns-01 records. The container has no network: nothing can reach a real CA. Run from the
# repo root in your private Docker daemon (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/acme/verify.sh
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
qa=${QA_IMAGE:-bgplab-qa}
image=${ACME_IMAGE:-bgplab-acme}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$qa" "$dir/../scenarios" >/dev/null || { echo "cannot build $qa (is bgplab-gorouter built?)"; exit 2; }
docker build -q -t "$image" "$dir" >/dev/null || { echo "cannot build $image"; exit 2; }
docker rm -f qa-acme >/dev/null 2>&1
docker run --rm --name qa-acme --privileged --network none -v "$dir:/acme:ro" -v "$dir/../scenarios/lib.sh:/sc/lib.sh:ro" "$image" bash /acme/inside.sh
