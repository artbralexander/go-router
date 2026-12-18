#!/bin/bash
# Boots vm/out/bgprouter.iso under QEMU as a DVD and as a USB stick, on BIOS
# (SeaBIOS) and UEFI (OVMF), installs onto blank SATA and NVMe disks, boots the
# installed disks without the ISO and upgrades them. About 15 minutes with KVM.
# Build first, then run from the repo root in Git Bash:
#   bash vm/build.sh && bash lab/install/vm.sh [vm/out/bgprouter.iso [RUN...]]
# A RUN is MEDIUM-FIRMWARE-DISK (cd|usb, bios|uefi, sata|nvme) or "refusals";
# without one, all of them. The router must show the version of the image; set
# EXPECT to also require a string in it, such as the commit.
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
iso=${1:-$here/../../vm/out/bgprouter.iso}
iso=$(cd "$(dirname "$iso")" && pwd)/$(basename "$iso")
upg=${iso%.iso}.upg
# the key that signed the package: the lab signs its own variants of it
key=${UPGRADE_KEY:-$here/../../vm/keys/upgrade.pem}
key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key")
[ $# -gt 0 ] && shift
kvm=
[ -e /dev/kvm ] && kvm="--device /dev/kvm"
docker run --rm $kvm -e "EXPECT=${EXPECT:-}" -v "$here/vm.py:/vm.py:ro" -v "$iso:/in/bgprouter.iso:ro" -v "$upg:/in/new.upg:ro" -v "$key:/in/upgrade.pem:ro" \
  alpine:3.21 sh -c '
  apk add -q qemu-system-x86_64 qemu-img ovmf python3 py3-pexpect openssl >/dev/null
  mkdir -p /work && exec python3 -u /vm.py "$@"' sh "$@"
