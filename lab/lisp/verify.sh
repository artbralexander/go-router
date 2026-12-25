#!/bin/bash
# LISP against Open Overlay Router, lispers.net, VPP's plugin and the LISP tunnel of freeRtr. Run from the repo root in Git Bash, in
# your private Docker daemon, after the lab image is built (docker compose build):
#   bash lab/lisp/verify.sh [SECTION...]      sections: freertr ours vrf vpp oor lispers
# HOLD=1 keeps the container running after the checks. See docs/operations.md.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
out=$(docker build --progress plain -t bgplab-lisp "$dir" 2>&1) || { tail -n 60 <<<"$out"; echo "cannot build bgplab-lisp (is bgplab-gorouter built?)"; exit 2; }
docker rm -f qa-lisp >/dev/null 2>&1
exec docker run --rm --name qa-lisp -e HOLD --privileged --network none -v "$dir:/lab:ro" --entrypoint bash bgplab-lisp /lab/inside.sh "$@"
