#!/bin/bash
# Signs an upgrade package: bash vm/sign.sh KEYFILE [vm/out/bgprouter.upg]
# KEYFILE is the Ed25519 private key (PEM), with or without a passphrase, which openssl asks
# for. Run this where the key is, after the build: the key goes through a pipe to the Go
# program and never into a container, an image, the repository or an argument list.
# Needs Go and openssl; run in Git Bash. See docs/upgrades.md, "Signed images".
set -euo pipefail
[ $# -ge 1 ] || { sed -n '2,3p' "$0" | sed 's/^# //' >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
key=$1 pkg=${2:-$root/vm/out/bgprouter.upg}
[ -f "$key" ] || { echo "no key file $key" >&2; exit 1; }
[ -f "$pkg" ] || { echo "no package $pkg: run vm/build.sh first" >&2; exit 1; }
key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key")
pkg=$(cd "$(dirname "$pkg")" && pwd)/$(basename "$pkg")
case $key in "$root"/*) echo "the private key is inside the repository: move it out first (docs/upgrades.md)" >&2; exit 1 ;; esac
# in Git Bash, Windows programs need C:/ paths; do not rely on its automatic conversion,
# which MSYS_NO_PATHCONV switches off
command -v cygpath >/dev/null && { pkg=$(cygpath -m "$pkg"); key=$(cygpath -m "$key"); }
cd "$root"
openssl pkey -in "$key" | go run . system sign-image --key - "$pkg"
