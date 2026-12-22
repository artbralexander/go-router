#!/bin/bash
# Address lists from URLs (docs/firewall.md, "Address lists from URLs") with real packets
# and a list server in the lab; nothing outside is contacted. Run from the repository root
# in the worktree's private Docker daemon, after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/addrlist/verify.sh
#
# It uses the QA scenario image and one privileged container without a network.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
image=${QA_IMAGE:-bgplab-qa}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$image" "$dir/../scenarios" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }
docker run --rm -v "$dir:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o listd listd.go || { echo "cannot build the list server"; exit 2; }
docker rm -f qa-addrlist >/dev/null 2>&1
docker run --rm --name qa-addrlist --privileged --network none -v "$dir:/al:ro" -v "$dir/../scenarios/lib.sh:/sc/lib.sh:ro" "$image" bash /al/inside.sh
