#!/bin/bash
# Boots the VM image under QEMU and upgrades it: from a URL, a USB stick and
# flash:, with broken images that must fall back, and back again. About 10 minutes.
# Build two images first, then run from the repo root in Git Bash:
#   VERSION=test-1 bash vm/build.sh && cp vm/out/bgprouter.raw vm/stage/old.raw
#   VERSION=test-2 bash vm/build.sh
#   bash lab/upgrade/vm.sh vm/stage/old.raw vm/out/bgprouter.upg
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
old=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
new=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
docker run --rm -v "$here/vm.py:/vm.py:ro" -v "$old:/in/bgprouter.raw:ro" -v "$new:/in/new.upg:ro" alpine:3.21 sh -c '
  apk add -q qemu-system-x86_64 python3 py3-pexpect e2fsprogs >/dev/null
  mkdir -p /work && python3 /vm.py || { rc=$?; echo "--- console"; tail -60 /work/console.txt; exit $rc; }'
