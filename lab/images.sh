#!/usr/bin/env bash
# The images the labs start from, kept on the host so that a new Docker daemon, or one
# without a network, does not download anything:
#
#   bash lab/images.sh fill DAEMON   build or pull them once (needs the network) and keep them
#   bash lab/images.sh load DAEMON   put them into a Docker daemon
#   bash lab/images.sh list          what is kept, and whether it is current
#   bash lab/images.sh arg STAGE     docker build's argument to start from the loaded image of a
#                                    stage (runtime, tools); nothing when it is not loaded
#
#   bgplab-runtime   the packages of the router image (Dockerfile, stage runtime)
#   bgplab-tools     those and the lab endpoints' tools (lab/scenarios/Dockerfile, stage tools)
#   and the public images the labs use.
#
# DAEMON is the container your worktree's private Docker daemon runs in. Nothing is built,
# tagged or pulled in the host's own daemon, which other worktrees share. The
# files are in $BGPLAB_CACHE (default ~/.cache/bgplab), one per image, named after what the image is made from: a changed package list gives a new name.
# lab/test.sh calls "load" for every daemon it uses. Exit status: 0, or 2 (infrastructure).
set -u
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cache=${BGPLAB_CACHE:-$HOME/.cache/bgplab}
public="alpine:3.21 golang:1.24-alpine golang:1.24 quay.io/frrouting/frr:10.2.1 quay.io/frrouting/frr:10.7.1"

# stage FILE NAME: the text of one build stage: what decides the image's content
stage() { awk -v s="$2" '/^FROM /{on = ($NF == s)} on && !/^#/' "$1"; }
source_of() {
  case $1 in
    bgplab-runtime) stage "$root/Dockerfile" runtime ;;
    bgplab-tools) stage "$root/lab/scenarios/Dockerfile" tools ;;
    *) echo "$1" ;;
  esac
}
file_of() { echo "$cache/$(echo "$1" | tr '/:' '__')-$(source_of "$1" | tr -d '\r' | sha256sum | cut -c1-12).tar"; }
fail() { echo "INFRASTRUCTURE: $*" >&2; exit 2; }
all="bgplab-runtime bgplab-tools $public"

case ${1:-list} in
  list)
    for i in $all; do [ -s "$(file_of "$i")" ] && echo "kept     $i" || echo "missing  $i (bash lab/images.sh fill DAEMON)"; done ;;
  fill)
    d=${2:?the container the private Docker daemon runs in}
    docker exec "$d" docker info >/dev/null 2>&1 || fail "no Docker daemon answers in container $d"
    mkdir -p "$cache" || fail "cannot write $cache"
    for i in $all; do
      f=$(file_of "$i"); [ -s "$f" ] && continue
      echo "getting $i"
      for try in 1 2 3; do # a download, not a test: worth repeating
        case $i in
          bgplab-*) source_of "$i" | docker exec -i "$d" docker build -q --target "${i#bgplab-}" -t "$i" - >/dev/null && break ;;
          *) docker exec "$d" docker image inspect "$i" >/dev/null 2>&1 && break; docker exec "$d" docker pull -q "$i" >/dev/null && break ;;
        esac
        [ $try = 3 ] && fail "cannot get $i"
        sleep $((try * 5))
      done
      docker exec "$d" docker save "$i" > "$f.part" && mv "$f.part" "$f" || { rm -f "$f.part"; fail "cannot save $i"; }
      rm -f $(ls "${f%-*}"-????????????.tar | grep -vxF "$f") # what it replaces
    done ;;
  arg) # inside the daemon's container, where load left its mark
    i=bgplab-${2:?stage}
    if [ -e "/bgplab-images/$(basename "$(file_of "$i")" .tar)" ] && docker image inspect "$i" >/dev/null 2>&1; then
      echo "--build-arg $(echo "$2" | tr a-z A-Z)=$i"
    fi ;;
  load)
    d=${2:?the container the Docker daemon runs in}
    for i in $all; do
      f=$(file_of "$i"); id=$(basename "$f" .tar)
      docker exec "$d" test -e "/bgplab-images/$id" && continue
      [ -s "$f" ] || { echo "  ----  $i is not kept on this host: the labs will download it (bash lab/images.sh fill $d)"; continue; }
      docker exec -i "$d" docker load -q < "$f" >/dev/null || fail "cannot load $i into $d"
      docker exec "$d" sh -c "mkdir -p /bgplab-images && : > '/bgplab-images/$id'"
    done ;;
  *) sed -n '2,22p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
exit 0
