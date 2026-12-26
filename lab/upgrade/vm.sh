#!/bin/bash
# Boots the VM image under QEMU and upgrades it: from a URL, a USB stick and
# flash:, with broken images that must fall back, and back again; and with unsigned,
# changed, foreign and older packages, which must be refused. About 15 minutes.
# Build two images first, then run from the repo root in Git Bash. The old one can be of a
# release from before signed images: the lab then also shows that it installs a signed one.
#   VERSION=test-1 bash vm/build.sh && cp vm/out/bgprouter.raw vm/stage/old.raw
#   VERSION=test-2 bash vm/build.sh
#   bash lab/upgrade/vm.sh vm/stage/old.raw vm/out/bgprouter.upg
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
old=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
new=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
kvm=
[ -e /dev/kvm ] && kvm="--device /dev/kvm" # without it the lab takes an hour and more
docker run --rm $kvm -v "$here/vm.py:/vm.py:ro" -v "$here/signing.py:/signing.py:ro" -v "$old:/in/bgprouter.raw:ro" -v "$new:/in/new.upg:ro" alpine:3.25 sh -c '
  apk add -q qemu-system-x86_64 python3 py3-pexpect e2fsprogs openssl >/dev/null
  mkdir -p /work && python3 /vm.py || { rc=$?; echo "--- console"; tail -60 /work/console.txt; exit $rc; }'
