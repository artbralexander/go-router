#!/bin/bash
# lab/qos.sh in the VM image, whose kernel (Alpine linux-lts) has sch_cake, which the
# WSL2 kernel of the Docker labs lacks: there the cake checks only see the failure
# reported. Builds bgprouter and the image, boots it under QEMU in a container and runs
# qos.sh inside. Run it in a private Docker daemon (/dev/kvm makes it fast):
#   bash lab/qos-vm.sh [--keep]     --keep reuses the image of the previous run
# SCRIPT=portsec.sh runs another single-router lab of lab/ the same way (port security
# needs the nftables bridge family, which the WSL2 kernel lacks too); so do qos-more.sh and
# nat/outside-inside.sh, to test them with this kernel, l2tp.sh (L2TPv3) and
# kernel/gotests.sh (the Go tests that need a kernel; RUN=PATTERN for some of them).
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/qos}
keep=
for a in "$@"; do case $a in --keep) keep=1 ;; *) echo "usage: qos-vm.sh [--keep]" >&2; exit 2 ;; esac; done

if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  mkdir -p "$work/in" "$work/out"
  docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.25 sh /mkimage.sh >/dev/null
fi
rm -rf "$work/files"; mkdir -p "$work/files"
script=${SCRIPT:-qos.sh}
cp "$here/$script" "$work/files/lab.sh"
disk=16M
if [ "$script" = kernel/gotests.sh ]; then
  docker run --rm -v "$root:/src:ro" -v "$work/files:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go test -c -o /o/bgprouter.test .
  echo "${RUN:-}" > "$work/files/run.txt"
  disk=160M
fi
cat > "$work/files/run.sh" <<'Y'
rc-service bgprouter stop >/dev/null 2>&1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
echo "=== QOS VM START ==="
# output goes to a file, not a pipe: a process the script leaves behind would hold a
# pipe open and the run would never end
: > /tmp/vm.log; tail -f /tmp/vm.log & tl=$!
sh /mnt/lab.sh </dev/null >>/tmp/vm.log 2>&1
sleep 1; kill $tl
echo "=== QOS VM DONE passed=$(grep -c '  PASS' /tmp/vm.log) failed=$(grep -c '  FAIL' /tmp/vm.log) ==="
Y
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  'apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s '$disk' /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'

kvm=; [ -e /dev/kvm ] && kvm="--device /dev/kvm"
accel=; [ -n "$kvm" ] && accel="-enable-kvm"
qemu="qemu-system-x86_64 $accel -m 1024 -smp 2 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic none -serial mon:stdio"
cat > "$work/test.exp" <<'Y'
set timeout 1800
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt && sh /mnt/run.sh\r" }
expect {
  -re {QOS VM DONE passed=[0-9]+ failed=[0-9]+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
Y
docker run --rm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== QOS VM START/,$p'
grep -q "QOS VM DONE passed=[1-9][0-9]* failed=0" "$work/out.txt"
