#!/usr/bin/env bash
# Makes the downloads of the small anchor (docs/wg-anchor.md) in anchor/out: static programs for
# x86-64 and ARM64 with their SHA-256, and the systemd unit. Needs Docker.
#   build.sh            the programs
#   build.sh image TAG  also the image for this machine, from the programs in anchor/out
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
out=anchor/out
if [ "${1:-}" = image ]; then
  tag=${2:?the name of the image}
  [ -s $out/bgprouter-linux-amd64 ] && [ -s $out/bgprouter-linux-arm64 ] || bash anchor/build.sh
  docker build -q -f anchor/Dockerfile -t "$tag" $out
  exit
fi
mkdir -p $out
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/src" -v bgprouter-gocache:/root/.cache/go-build -w /src golang:1.24-alpine sh -ec "
  for a in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=\$a go build -buildvcs=false -trimpath -ldflags='-s -w' -o $out/bgprouter-linux-\$a .
  done
  chown $(id -u):$(id -g) $out/bgprouter-linux-*"
cp anchor/bgprouter-anchor.service $out/
cd $out
for a in amd64 arm64; do sha256sum bgprouter-linux-$a > bgprouter-linux-$a.sha256; done
cat ./*.sha256
