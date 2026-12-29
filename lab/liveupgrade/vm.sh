#!/bin/bash
# Boots the VM image under QEMU with a host on each side that pings the other through it
# every 10 ms, and counts what is lost during a kernel live patch, "reload live",
# "reload fast" and "reload". About 6 minutes with KVM. After vm/build.sh, from the repo
# root in Git Bash:
#   bash vm/livepatch.sh version lab/liveupgrade/patch "a test"
#   bash lab/liveupgrade/vm.sh vm/out/bgprouter.raw vm/out/bgprouter.upg vm/out/version.klp
set -eu
export MSYS_NO_PATHCONV=1
[ $# = 3 ] || { sed -n '2,8p' "$0" | sed 's/^# //' >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
[ -e /dev/kvm ] || echo "no /dev/kvm: this takes very long" >&2
docker run --rm --privileged -v "$root/lab/liveupgrade/vm.py:/vm.py:ro" -v "$root/lab/upgrade/signing.py:/signing.py:ro" \
  -v "$(abs "$1"):/in/bgprouter.raw:ro" -v "$(abs "$2"):/in/new.upg:ro" -v "$(abs "$3"):/in/patch.klp:ro" alpine:3.25 sh -c '
  apk add -q qemu-system-x86_64 python3 py3-pexpect openssl iproute2 iputils >/dev/null
  mkdir -p /work && python3 /vm.py || { rc=$?; echo "--- console"; tail -80 /work/console.txt; exit $rc; }'
