#!/bin/bash
# MPLS/LDP interoperability test against FRR on a kernel with MPLS: builds bgprouter and a
# test image (the VM image plus FRR), boots it under QEMU in a container and runs test.sh
# inside it. Run from Git Bash: bash lab/mpls/run.sh
#   --shell        instead boot the image with SSH on the container's port 22 for debugging
#   --keep         reuse the image built by the previous run
#   --backend B    run with "mpls forwarding backend B" (linux, ebpf-tc, ebpf-xdp, hybrid), or
#                  ebpf-xdp-native: ebpf-xdp with xdp-mode native and the peers' tx checksum
#                  offload off
#   --bench        instead run the dataplane equivalence tests and the benchmark of the
#                  MPLS backends (bench-vm.sh) on 4 vCPUs; the report goes to
#                  vm/stage/mpls/bench.md
#   --equiv        the same without the benchmark
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=$root/vm/stage/mpls
mode=test keep= backend=linux equiv=
while [ $# -gt 0 ]; do
  case $1 in
    --shell) mode=shell ;;
    --keep) keep=1 ;;
    --backend) backend=$2; shift ;;
    --bench) mode=bench ;;
    --equiv) mode=bench; equiv=1 ;;
    *) echo "usage: run.sh [--shell] [--keep] [--backend linux|ebpf-tc|ebpf-xdp|ebpf-xdp-native|hybrid] [--bench]" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  mkdir -p "$work/in" "$work/out"
  docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"   # mkimage.sh builds the live system too
  docker run --rm --privileged -e EXTRA_PKGS="frr ethtool" -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.25 sh /mkimage.sh >/dev/null
fi
rm -rf "$work/files"; mkdir -p "$work/files"
cp "$here"/setup.sh "$here"/test.sh "$here"/bench-vm.sh "$here"/*.cfg "$here"/*.conf "$work/files/"
echo "$backend" > "$work/files/backend"
[ -n "$equiv" ] && touch "$work/files/nobench"
smp=2 disk=16M
if [ $mode = bench ]; then
  docker run --rm -v "$root:/src:ro" -v "$work/files:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go test -c -o /o/bgprouter.test .
  smp=4 disk=96M
fi
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  "apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s $disk /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img"

# The test files go on a virtio disk: the image boots from /dev/sda, and a second SCSI or
# IDE disk would sometimes be probed first and take that name.
qemu="qemu-system-x86_64 -m 1536 -smp $smp -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic user,model=e1000,hostfwd=tcp::22-:22 -serial mon:stdio"
login='set timeout 2400
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt\r" }'
if [ $mode = shell ]; then
  cat > "$work/shell.exp" <<X
$login
expect "# " { send "udhcpc -i eth0 -q -n && ssh-keygen -A && /usr/sbin/sshd -o PermitRootLogin=yes; echo SSH READY\r" }
expect "SSH READY\r\n"
set timeout -1
expect eof
X
  # named after the worktree, so another agent's debug VM is left alone
  vm=$(basename "$root")-mplsvm
  docker rm -f $vm >/dev/null 2>&1 || true
  docker run -d --name $vm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
    sh -c 'apk add -q qemu-system-x86_64 expect openssh-client sshpass >/dev/null && expect /work/shell.exp' >/dev/null
  echo "VM booting; when \"docker logs $vm\" shows SSH READY:"
  echo "  docker exec -it $vm sshpass -p bgprouter ssh -o StrictHostKeyChecking=no linux@127.0.0.1"
  exit 0
fi
script=test.sh
[ $mode = bench ] && script=bench-vm.sh
cat > "$work/test.exp" <<X
$login
expect "# " { send "sh /mnt/$script\r" }
expect {
  -re {MPLS VM TEST DONE passed=\d+ failed=\d+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
docker run --rm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== MPLS VM TEST START/,$p'
if [ $mode = bench ]; then
  tr -d '\r' < "$work/out.txt" | sed -n '/^=== BENCH REPORT START/,/^=== BENCH REPORT END/p' | sed '1d;$d' > "$work/bench.md"
  grep -q 'MPLS VM TEST DONE passed=[0-9]* failed=0' "$work/out.txt"
  exit
fi
cp "$work/out.txt" "$work/out-$backend.txt"
grep -q 'MPLS VM TEST DONE passed=[0-9]* failed=0' "$work/out.txt"
