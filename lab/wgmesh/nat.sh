#!/bin/bash
# Sites behind NAT: the relay and the hole punching of the WireGuard mesh through real NATs
# (nftables and conntrack in network namespaces), with the kernel's WireGuard.
# Run from the repository root with Git Bash. Requires the standard lab image.
#   bash lab/wgmesh/nat.sh [CASE...]    all cases without an argument; see nat-inside.sh
# This phase tests the engines alone: lab/wgmesh/nat-inside.sh runs them in a test program
# (TestWGNATLab), not in bgprouter.
set -euo pipefail
export MSYS_NO_PATHCONV=1
root=$(pwd -W 2>/dev/null || pwd)
tag=bgp-wgnat-$$-$RANDOM
trap 'docker rm -f "$tag" >/dev/null 2>&1 || true; docker volume rm "$tag" >/dev/null 2>&1 || true' EXIT
# the runtime image has no bash; this layer is built once
image=$(printf 'FROM %s\nRUN apk add --no-cache -q bash\n' "${IMAGE:-bgplab-gorouter}" | docker build -q -)
docker volume create "$tag" >/dev/null
docker run --rm --network none -v "$root:/src:ro" -v "$tag:/lab" -w /src -e CGO_ENABLED=0 golang:1.24 go test -c -o /lab/wgnat.test .
docker run --rm --name "$tag" --privileged --network none -v "$root/lab/wgmesh:/w:ro" -v "$tag:/lab" --entrypoint bash \
  "$image" /w/nat-inside.sh "$@"
