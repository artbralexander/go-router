#!/bin/bash
# Builds vm/out/bgprouter.{raw,vhdx,qcow2}: a BIOS (Hyper-V generation 1) Alpine
# image with bgprouter installed as a service. Needs Docker; run in Git Bash.
set -eu
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
OUT=$PWD/vm/out; mkdir -p "$OUT" vm/stage
docker image inspect bgplab-gorouter >/dev/null 2>&1 || docker build -t bgplab-gorouter .
c=$(docker create bgplab-gorouter)
docker cp "$c:/usr/local/bin/bgprouter" vm/stage/bgprouter
docker rm "$c" >/dev/null
cp vm/config.json vm/routershell vm/bgprouter.initd vm/stage/
docker run --rm --privileged -v "$PWD/vm/stage:/in:ro" -v "$OUT:/out" -v "$PWD/vm/mkimage.sh:/mkimage.sh:ro" \
  alpine:3.21 sh /mkimage.sh
