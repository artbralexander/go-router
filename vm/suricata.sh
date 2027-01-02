#!/bin/sh
# suricata.sh ROOT: puts the intrusion detection engine into the Alpine system at ROOT: the
# program and the libraries it links to. Not the package: it would bring Python, for tools
# that the router replaces (rule updates, control, configuration). Used by mkimage.sh and by
# lab/utd. See docs/intrusion-detection.md.
set -eu
R=$1
T=$(mktemp -d)
apk fetch -q -o "$T" suricata
set -- "$T"/suricata-[0-9]*.apk
[ -f "$1" ] || { echo "suricata.sh: no package" >&2; exit 1; }
tar -xzf "$1" -C "$T" .PKGINFO usr/bin/suricata
deps=$(sed -n 's/^depend = \(so:[^ ]*\).*/\1/p' "$T/.PKGINFO")
[ -n "$deps" ] || { echo "suricata.sh: the package names no libraries" >&2; exit 1; }
# shellcheck disable=SC2086
apk add --root "$R" --no-cache --no-scripts --virtual .suricata-libs $deps >/dev/null
install -m 0755 "$T/usr/bin/suricata" "$R/usr/bin/suricata"
rm -rf "$T"
