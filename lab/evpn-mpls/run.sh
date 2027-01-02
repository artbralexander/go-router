#!/bin/bash
# EVPN over MPLS on a kernel with MPLS: three bgprouter PEs, FRR as the P router and the
# route reflector (it cannot be a PE: FRR has no EVPN with MPLS labels). Builds bgprouter
# and the VM image with FRR, boots it under QEMU in a container and runs test.sh inside
# it. Run it in the worktree's private Docker daemon: bash lab/evpn-mpls/run.sh [--keep] [--shell]
#   --keep    reuse the image built by the previous run, with bgprouter built again
#   --crash   only the section where the daemon of the forwarder dies or stands still
#   --shell   boot the image with SSH on the container's port 22 instead, for debugging
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=$root/vm/stage/evpn-mpls
mode=test keep= only=
while [ $# -gt 0 ]; do
  case $1 in
    --keep) keep=1 ;;
    --crash) only=crash ;;
    --shell) mode=shell ;;
    *) echo "usage: run.sh [--keep] [--crash] [--shell]" >&2; exit 2 ;;
  esac
  shift
done
mkdir -p "$work/in" "$work/out"
docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -v bgprouter-gocache:/root/.cache/go-build -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -e EXTRA_PKGS="frr ethtool python3" -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.25 sh /mkimage.sh >/dev/null
fi
rm -rf "$work/files"; mkdir -p "$work/files"
cp "$here"/setup.sh "$here"/test.sh "$here"/*.cfg "$here"/*.conf "$root"/lab/evpnmh/probe.py "$work/in/bgprouter" "$work/files/"
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  "apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 128M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img"
qemu="qemu-system-x86_64 -m 1536 -smp 2 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic user,model=e1000,hostfwd=tcp::22-:22 -serial mon:stdio"
kvm=
[ -e /dev/kvm ] && { qemu="$qemu -enable-kvm"; kvm="--device /dev/kvm"; }
login='set timeout 3600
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
expect "# " { send "sh /mnt/setup.sh; udhcpc -i eth0 -q -n && ssh-keygen -A && /usr/sbin/sshd -o PermitRootLogin=yes; echo SSH READY\r" }
expect "SSH READY\r\n"
set timeout -1
expect eof
X
  vm=$(basename "$root")-evpnmplsvm
  docker rm -f $vm >/dev/null 2>&1 || true
  docker run -d --name $vm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
    sh -c 'apk add -q qemu-system-x86_64 expect openssh-client sshpass >/dev/null && expect /work/shell.exp' >/dev/null
  echo "VM booting; when \"docker logs $vm\" shows SSH READY:"
  echo "  docker exec -it $vm sshpass -p bgprouter ssh -o StrictHostKeyChecking=no linux@127.0.0.1"
  exit 0
fi
cat > "$work/test.exp" <<X
$login
expect "# " { send "sh /mnt/test.sh $only\r" }
expect {
  -re {EVPN MPLS VM TEST DONE passed=\d+ failed=\d+\r} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
docker run --rm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== EVPN MPLS VM TEST START/,$p'
grep -q 'EVPN MPLS VM TEST DONE passed=[0-9]* failed=0' "$work/out.txt"
