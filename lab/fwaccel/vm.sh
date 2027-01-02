#!/bin/bash
# Firewall acceleration lab on the VM image's kernel (Alpine linux-lts, which has
# nf_flow_table): all three backends, the flowtable included. Builds bgprouter, the probe
# tool and the image, boots it under QEMU in a container and runs accel.sh inside
# (and bench.sh with --bench). Run from Git Bash: bash lab/fwaccel/vm.sh [--keep] [--bench|--hooks]
#   --keep    reuse the image built by the previous run
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=$root/vm/stage/fwaccel
keep= script=accel.sh marker="FWACCEL TEST"
for a in "$@"; do case $a in --keep) keep=1 ;; --bench) script=bench.sh marker="FWACCEL BENCH" ;; --hooks) script=hooks.sh marker="FWACCEL HOOKS" ;; *) echo "usage: vm.sh [--keep] [--bench|--hooks]" >&2; exit 2 ;; esac; done

if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  mkdir -p "$work/in" "$work/out"
  docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"   # mkimage.sh builds the live system too
  docker run --rm --privileged -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.25 sh /mkimage.sh >/dev/null
fi
rm -rf "$work/files"; mkdir -p "$work/files"
docker run --rm -v "$root:/src:ro" -v "$work/files:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -o /o/probe ./lab/fwaccel/probe
cp "$here"/accel.sh "$here"/bench.sh "$here"/hooks.sh "$work/files/"
cat > "$work/files/run.sh" <<X
rc-service bgprouter stop >/dev/null 2>&1
modprobe -r tun 2>/dev/null   # the router must load it itself when NAT64 needs it
echo "=== $marker START ==="
BENCH_SIZES="${BENCH_SIZES:-10 100 1000 10000}" BENCH_SECS=${BENCH_SECS:-5} BENCH_QUEUES=${BENCH_QUEUES:-4} PROBE=/mnt/probe sh /mnt/$script
X
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  'apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 64M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'

qemu='qemu-system-x86_64 -m 2048 -smp 4 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic none -serial mon:stdio'
cat > "$work/test.exp" <<X
set timeout 5400
eval spawn \$env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt && sh /mnt/run.sh\r" }
expect {
  -re {$marker DONE( passed=[0-9]+ failed=[0-9]+| ===)} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
docker run --rm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n "/=== $marker START/,\$p"
grep -q "$marker DONE.*failed=0\|FWACCEL BENCH DONE" "$work/out.txt"
