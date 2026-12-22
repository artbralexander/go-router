#!/bin/bash
# Lifecycle soak: link flaps, VRF and tunnel add/remove and configure replace in a
# loop, while the router's goroutines, descriptors, memory and kernel objects are
# sampled. See docs/operations.md ("Lifecycle soak"). Run from the repo root, in your
# private Docker daemon (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/soak/run.sh [ITERATIONS]      # default 50
#
# Exit status is non-zero on any FAIL.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")/.." && pwd)
image=${QA_IMAGE:-bgplab-qa}
docker build -q $(bash "$dir/images.sh" arg tools) -t "$image" "$dir/scenarios" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-soak >/dev/null 2>&1
docker run --rm --name qa-soak --privileged --network none -e SOAK_ITER="${1:-50}" -v "$dir:/lab:ro" "$image" bash /lab/soak/soak.sh
rc=$?
docker image prune -f >/dev/null 2>&1
exit $rc
