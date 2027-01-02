#!/bin/bash
# PTP that sets clocks: two virtual machines with the VM image, joined by a cable (lab/ptp/vm.py).
# Their network cards are QEMU's igb, which stamps packets with a clock of its own (/dev/ptp0).
# The image of lab/ptp/verify.sh goes along as a second disk: ptp4l, as the independent judge.
# Run it in your private Docker daemon (AGENTS.md): bash lab/ptp/vm.sh [--keep]
#   --keep    reuse the VM image built by the previous run
# PTP_PART=hw runs the part about the network card's clock only.
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/ptp}
keep=
for a in "$@"; do case $a in --keep) keep=1 ;; *) echo "usage: vm.sh [--keep]" >&2; exit 2 ;; esac; done

if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  mkdir -p "$work/in" "$work/out"
  docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    sh -c 'go build -trimpath -ldflags="-s -w" -o /o/bgprouter . && go test -c -o /o/ptp.test .'
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.21 sh /mkimage.sh >/dev/null
fi
docker image inspect bgplab-ptp >/dev/null 2>&1 || {
  docker image inspect bgplab-gorouter >/dev/null 2>&1 || docker build -q $(bash "$root/lab/images.sh" arg runtime) -t bgplab-gorouter "$root" >/dev/null
  docker build -q -t bgplab-ptp "$here" >/dev/null
}
c=$(docker create bgplab-ptp)
docker export "$c" > "$work/rootfs.tar"
docker rm "$c" >/dev/null
cp "$here/vm.py" "$work/"
docker run --rm -v "$work:/work" alpine:3.21 sh -c \
  'apk add -q e2fsprogs tar >/dev/null && mkdir -p /r && tar xf /work/rootfs.tar -C /r && cp /work/in/ptp.test /r/ && rm -rf /r/usr/share/doc /r/usr/share/wireshark &&
   rm -f /work/data.img /work/rootfs.tar && truncate -s 1G /work/data.img && mkfs.ext4 -q -F -d /r /work/data.img'
kvm=; [ -e /dev/kvm ] && kvm="--device /dev/kvm"
docker run --rm $kvm -e PTP_PART="${PTP_PART:-}" -v "$work:/work" alpine:3.21 \
  sh -c 'apk add -q qemu-system-x86_64 python3 py3-pexpect >/dev/null && python3 -I /work/vm.py'
