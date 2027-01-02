#!/bin/bash
# Inter-AS MPLS VPN lab (RFC 4364 section 10 options A, B and C, and a BGP-only MPLS
# network) on a kernel with MPLS: boots the VM image under QEMU and runs vm/test.sh,
# which builds a two-AS topology of network namespaces per scenario with several
# bgprouter instances (and FRR where a scenario asks for it). See docs/interas.md.
#
# Run it inside your private Docker daemon (AGENTS.md), from a copy of this repository:
#   docker exec -w /src-N $lab bash lab/interas/run.sh [options] [SCENARIO...]
#
#   SCENARIO     optionA, optionB, optionC, bgponly; "@ROUTER=frr,..." replaces routers
#                by FRR, e.g. optionB@asbr2=frr. "all" runs the four with bgprouter
#                only, "interop" the FRR variants, "full" both. Default: all.
#   --src DIR    the bgprouter source tree to test (default: this repository). The lab
#                scripts always come from this repository, so the same checks run
#                against any branch.
#   --keep       reuse the VM image built by a previous run (it does not depend on --src)
#   --shell      boot the VM with SSH on the container's port 22 instead, for debugging
#   --mem MB     VM memory (default 3072)
# WORK=DIR keeps the image and the run files there instead of vm/stage/interas.
# The output ends with a result matrix; the full log is in vm/stage/interas/out.txt.
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
src=$root work=${WORK:-$root/vm/stage/interas} mode=test keep= mem=3072 scen=
while [ $# -gt 0 ]; do
  case $1 in
    --src) src=$(cd "$2" && pwd); shift ;;
    --keep) keep=1 ;;
    --shell) mode=shell ;;
    --mem) mem=$2; shift ;;
    -*) sed -n '2,20p' "$0" >&2; exit 2 ;;
    *) scen="$scen $1" ;;
  esac
  shift
done
all="optionA optionB optionC bgponly"
interop="optionA@asbr2=frr optionB@asbr2=frr optionC@asbr2=frr optionA@asbr2=frr,p2=frr,pe2=frr optionB@asbr2=frr,p2=frr,pe2=frr optionC@asbr2=frr,p2=frr,pe2=frr"
[ -z "$scen" ] && scen=all
list=
for s in $scen; do
  case $s in all) list="$list $all" ;; interop) list="$list $interop" ;; full) list="$list $all $interop" ;; *) list="$list $s" ;; esac
done

mkdir -p "$work/in" "$work/out" "$work/files"
# the image: the VM image of this repository plus FRR, jq and ethtool; built once
if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -e EXTRA_PKGS="frr ethtool jq" -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.25 sh /mkimage.sh >/dev/null
  # only the raw image is booted
  find "$work/out" -type f ! -name bgprouter.raw -delete
fi
# the binary under test goes on the data disk with the scripts
rm -rf "$work/files"; mkdir -p "$work/files"
docker run --rm -v "$src:/src:ro" -v "$work/files:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
cp "${SCRIPTS:-$here/vm}"/*.sh "$work/files/" # SCRIPTS=DIR: another lab in the same VM (lab/shamlink/vm.sh)
echo $list | tr ' ' '\n' > "$work/files/scenarios"
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  "apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 96M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img"

kvm= dev=
if [ -c /dev/kvm ]; then kvm="-accel kvm -cpu host"; dev="--device /dev/kvm"; fi
qemu="qemu-system-x86_64 $kvm -m $mem -smp 2 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic user,model=e1000,hostfwd=tcp::22-:22 -serial mon:stdio"
login='set timeout 21600
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt\r" }'
vm=$(basename "$root")-interasvm
if [ $mode = shell ]; then
  cat > "$work/shell.exp" <<X
$login
expect "# " { send "cp /mnt/bgprouter /usr/bin/bgprouter; udhcpc -i eth0 -q -n && ssh-keygen -A && /usr/sbin/sshd -o PermitRootLogin=yes; echo SSH READY\r" }
expect "SSH READY\r\n"
set timeout -1
expect eof
X
  docker rm -f $vm >/dev/null 2>&1 || true
  docker run -d --name $vm $dev -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
    sh -c 'apk add -q qemu-system-x86_64 expect openssh-client sshpass >/dev/null && expect /work/shell.exp' >/dev/null
  echo "VM booting; when \"docker logs $vm\" shows SSH READY:"
  echo "  docker exec -it $vm sshpass -p bgprouter ssh -o StrictHostKeyChecking=no linux@127.0.0.1"
  echo "  then as root: sh /mnt/test.sh, or source /mnt/*.sh and drive the routers by hand"
  exit 0
fi
cat > "$work/test.exp" <<X
$login
expect "# " { send "sh /mnt/test.sh\r" }
expect {
  -re {INTERAS VM TEST DONE passed=\d+ failed=\d+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
echo "running:$list ($([ -n "$kvm" ] && echo KVM || echo TCG))"
docker rm -f $vm >/dev/null 2>&1 || true
docker run --rm --name $vm $dev -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== INTERAS VM TEST START/,$p'
grep -q 'INTERAS VM TEST DONE passed=[0-9]* failed=0' "$work/out.txt"
