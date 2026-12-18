#!/bin/bash
# Builds vm/out/bgprouter.{raw,vhdx,qcow2}: a BIOS (Hyper-V generation 1) Alpine
# image with bgprouter installed as a service, and vm/out/bgprouter.upg, which
# upgrades a running router ("install" in the CLI), and vm/out/bgprouter.iso, which
# installs one onto hardware from a USB stick or DVD. Needs Docker; run in Git Bash.
# VERSION names the build; it defaults to the source version, commit and date.
# UPGRADE_KEY is the Ed25519 private key (PEM) that signs the upgrade package; the image
# trusts its public key, so a router built with it installs only packages signed with
# it. Default vm/keys/upgrade.pem, created on first use: keep that file.
set -eu
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
OUT=$PWD/vm/out; mkdir -p "$OUT" vm/stage
docker image inspect bgplab-gorouter >/dev/null 2>&1 || docker build -t bgplab-gorouter .
c=$(docker create bgplab-gorouter)
docker cp "$c:/usr/local/bin/bgprouter" vm/stage/bgprouter
docker rm "$c" >/dev/null
cp vm/config.json vm/routershell vm/bgprouter.initd vm/stage/
mkdir -p vm/stage/iso && cp vm/iso/* vm/stage/iso/
if [ -z "${VERSION:-}" ]; then
  VERSION="$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)"
  rev=$(git rev-parse --short HEAD 2>/dev/null || true)
  [ -z "$rev" ] || VERSION="$VERSION-$rev"
  VERSION="$VERSION-$(date +%Y%m%d%H%M)"
fi
KEY=${UPGRADE_KEY:-vm/keys/upgrade.pem}
if [ ! -f "$KEY" ]; then
  mkdir -p "$(dirname "$KEY")"
  kdir=$(cd "$(dirname "$KEY")" && pwd)
  docker run --rm -v "$kdir:/k" alpine:3.21 sh -c "apk add -q openssl >/dev/null && umask 077 && openssl genpkey -algorithm ed25519 -out /k/$(basename "$KEY")"
  echo "NOTE: created the upgrade signing key $KEY. Keep it: images built now install only" >&2
  echo "      packages signed with it. It is not in git (vm/keys/ is ignored)." >&2
fi
kdir=$(cd "$(dirname "$KEY")" && pwd)
docker run --rm --privileged -e "VERSION=$VERSION" -e "KEY=/keys/$(basename "$KEY")" -v "$PWD/vm/stage:/in:ro" -v "$OUT:/out" \
  -v "$kdir:/keys:ro" -v "$PWD/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.21 sh /mkimage.sh
