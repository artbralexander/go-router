#!/bin/bash
# Firewall checks that need the VM image's kernel (Alpine linux-lts): the SYN proxy
# (nft_synproxy) and port access lists (nf_tables_bridge), which the WSL2 kernel of the
# Docker labs lacks. Builds bgprouter, the probe tool and the image, boots it under QEMU
# in a container and runs synproxy.sh and bridge.sh inside.
# Run from Git Bash (or inside a private Docker daemon): bash lab/firewall/vm.sh [--keep]
#   --keep    reuse the image built by the previous run
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/firewall}
keep=
for a in "$@"; do case $a in --keep) keep=1 ;; *) echo "usage: vm.sh [--keep]" >&2; exit 2 ;; esac; done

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
docker run --rm -v "$root:/src:ro" -v "$work/files:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -o /o/probe ./lab/fwaccel/probe
cp "$here"/synproxy.sh "$here"/bridge.sh "$work/files/"
cat > "$work/files/run.sh" <<'X'
rc-service bgprouter stop >/dev/null 2>&1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
echo "=== FIREWALL VM START ==="
# output goes to a file, not a pipe: a process the scripts leave behind would hold a
# pipe open and the run would never end
: > /tmp/vm.log; tail -f /tmp/vm.log & tl=$!
(PROBE=/mnt/probe sh /mnt/synproxy.sh; pkill bgprouter; sleep 1; ip -all netns delete; nft flush ruleset
 PROBE=/mnt/probe sh /mnt/bridge.sh) </dev/null >>/tmp/vm.log 2>&1
sleep 1; kill $tl
echo "=== FIREWALL VM DONE passed=$(grep -c '  PASS' /tmp/vm.log) failed=$(grep -c '  FAIL' /tmp/vm.log) ==="
X
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  'apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 64M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'

kvm=; [ -e /dev/kvm ] && kvm="--device /dev/kvm"
accel=; [ -n "$kvm" ] && accel="-enable-kvm"
qemu="qemu-system-x86_64 $accel -m 2048 -smp 4 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic none -serial mon:stdio"
cat > "$work/test.exp" <<'X'
set timeout 900
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt && sh /mnt/run.sh\r" }
expect {
  -re {FIREWALL VM DONE passed=[0-9]+ failed=[0-9]+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
docker run --rm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== FIREWALL VM START/,$p'
grep -q "FIREWALL VM DONE passed=[1-9][0-9]* failed=0" "$work/out.txt"
