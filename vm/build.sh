#!/bin/bash
# Builds vm/out/bgprouter.{raw,vhdx,qcow2}: a BIOS (Hyper-V generation 1) Alpine
# image with bgprouter installed as a service, and vm/out/bgprouter.upg, which
# upgrades a running router ("install" in the CLI), and vm/out/bgprouter.iso, which
# installs one onto hardware from a USB stick or DVD. Needs Docker; run in Git Bash.
# VERSION names the build. It defaults to the version in main.go, with "-dev" after it when
# this is not a clean main branch: only main makes a numbered version.
# The build never sees a private key: it writes an unsigned package, and vm/sign.sh signs it
# afterwards. The public keys in vm/upgrade-keys go into the image (docs/upgrades.md).
set -eu
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
OUT=$PWD/vm/out; mkdir -p "$OUT" vm/stage
docker image inspect bgplab-gorouter >/dev/null 2>&1 || docker build -t bgplab-gorouter .
c=$(docker create bgplab-gorouter)
docker cp "$c:/usr/local/bin/bgprouter" vm/stage/bgprouter
docker rm "$c" >/dev/null
cp vm/config.json vm/routershell vm/bgprouter.initd vm/suricata.sh vm/stage/
rm -rf vm/stage/upgrade-keys && cp -r vm/upgrade-keys vm/stage/upgrade-keys
mkdir -p vm/stage/iso && cp vm/iso/* vm/stage/iso/
if [ -z "${VERSION:-}" ]; then
  VERSION="$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)"
  [ "$(git branch --show-current 2>/dev/null)" = main ] && [ -z "$(git status --porcelain -uno)" ] || VERSION="$VERSION-dev"
fi
docker run --rm --privileged -e "VERSION=$VERSION" -v "$PWD/vm/stage:/in:ro" -v "$OUT:/out" -v "$PWD/vm/mkimage.sh:/mkimage.sh:ro" \
  alpine:3.25 sh /mkimage.sh
echo
if ls vm/upgrade-keys/*.pem >/dev/null 2>&1; then
  echo "vm/out/bgprouter.upg is NOT SIGNED: routers that trust an upgrade key refuse it. Sign it:"
  echo "  bash vm/sign.sh KEYFILE vm/out/bgprouter.upg"
else
  echo "vm/out/bgprouter.upg is NOT SIGNED, and this image trusts no upgrade key (vm/upgrade-keys"
  echo "is empty): routers that run it install any image. See docs/upgrades.md, \"Signed images\"."
fi
