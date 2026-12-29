#!/bin/bash
# Makes a kernel live patch for routers: bash vm/livepatch.sh NAME SOURCE [TEXT]
# SOURCE is a directory with one C file of a livepatch module (see lab/liveupgrade/patch),
# or a finished module (.ko), as the kernel's own klp-build makes from a source patch.
# Writes vm/out/NAME.klp, unsigned: sign it with vm/sign.sh like an image.
# KERNEL_DEV names the linux-lts-dev package of the routers' kernel, which vm/build.sh
# leaves in vm/out. Needs Docker; run in Git Bash. See docs/live-upgrade.md.
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,7p' "$0" | sed 's/^# //' >&2; exit 2; }
export MSYS_NO_PATHCONV=1
name=$1 src=$2 text=${3:-}
cd "$(dirname "$0")/.."
OUT=${OUT:-$PWD/vm/out}; mkdir -p "$OUT"
dev=${KERNEL_DEV:-$(ls "$OUT"/linux-lts-dev-*.apk 2>/dev/null | head -1)}
[ -f "$dev" ] || { echo "no linux-lts-dev package: set KERNEL_DEV, or build the image first (vm/build.sh keeps it in vm/out)" >&2; exit 1; }
[ -e "$src" ] || { echo "no $src" >&2; exit 1; }
docker image inspect bgplab-gorouter >/dev/null 2>&1 || docker build -t bgplab-gorouter .
c=$(docker create -i -e "NAME=$name" -e "TEXT=$text" alpine:3.25 sh -euc '
  mkdir -p /b && cd /b && tar x
  apk add -q gcc make musl-dev kmod >/dev/null
  apk add -q --allow-untrusted ./dev.apk >/dev/null
  tree=$(ls -d /usr/src/linux-headers-* | head -1); rel=${tree#/usr/src/linux-headers-}
  if [ ! -f patch.ko ]; then
    set -- src/*.c; [ $# = 1 ] || { echo "one C file, please" >&2; exit 1; }
    # the name of the module; a dash would become an underscore in the kernel
    mod=klp_$NAME; mv "$1" src/$mod.c
    echo "obj-m := $mod.o" > src/Makefile
    make -s -C "$tree" M=/b/src modules >&2
    strip --strip-debug src/$mod.ko; mv src/$mod.ko patch.ko
  fi
  ./bgprouter system pack-patch --name "$NAME" --kernel "$rel" --text "$TEXT" patch.ko out.klp >&2
  cat out.klp')
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; docker rm -f "$c" "${b:-none}" >/dev/null 2>&1 || true' EXIT
b=$(docker create bgplab-gorouter)
docker cp -q "$b:/usr/local/bin/bgprouter" "$tmp/bgprouter"
cp "$dev" "$tmp/dev.apk"
if [ -d "$src" ]; then mkdir "$tmp/src"; cp "$src"/*.c "$tmp/src/"; else cp "$src" "$tmp/patch.ko"; fi
tar -C "$tmp" -c . | docker start -ai "$c" > "$OUT/$name.klp.new"
mv "$OUT/$name.klp.new" "$OUT/$name.klp"
echo "$OUT/$name.klp (not signed: bash vm/sign.sh KEYFILE $OUT/$name.klp)"
