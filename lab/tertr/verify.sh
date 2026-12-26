#!/bin/bash
# RSVP-TE with another implementation: freeRtr as transit router, tail and head end, and its
# OSPF traffic engineering LSAs. FRR has no RSVP.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/tertr/verify.sh
# Needs the lab image (docker compose build gorouter), and the network once for freeRtr's source.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
docker build -q -t bgplab-tertr . >/dev/null || { echo "INFRASTRUCTURE: cannot build the image with freeRtr"; exit 2; }
exec docker run --rm --privileged bgplab-tertr
