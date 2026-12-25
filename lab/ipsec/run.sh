#!/bin/bash
# IPsec against strongSwan and between two bgprouters (docs/ipsec.md), on the kernel of
# the VM image: the WSL2 kernel of the Docker labs has no XFRM interfaces. Builds
# bgprouter and a test image (the VM image plus strongSwan), boots it under QEMU in a
# container and runs test.sh inside. Run it in a private Docker daemon (/dev/kvm makes it
# fast): bash lab/ipsec/run.sh [options] [SECTION...]     sections: see the scripts
#   --vpn      vpn.sh instead: protected GRE and DMVPN, revocation, remote access
#   --l2tp     l2tp.sh instead: L2TP version 2, with and without IPsec (xl2tpd, PPPoE)
#   --ppp      ppp.sh instead: RADIUS for the users of the PPPoE server and of L2TP
#   --maps     cmap.sh instead: crypto maps
#   --gkm      gkm.sh instead: GETVPN, a key server and three members
#   --keep     reuse the image of the previous run (the binary is always built)
#   --shell    boot the image with SSH on the container's port 22, for debugging
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/ipsec}
keep= mode=test script=test.sh sections=
while [ $# -gt 0 ]; do
  case $1 in
    --keep) keep=1 ;;
    --shell) mode=shell ;;
    --vpn) script=vpn.sh ;;
    --l2tp) script=l2tp.sh ;;
    --ppp) script=ppp.sh ;;
    --maps) script=cmap.sh ;;
    --gkm) script=gkm.sh ;;
    -*) echo "usage: run.sh [--vpn|--maps|--gkm|--l2tp|--ppp] [--keep] [--shell] [SECTION...]" >&2; exit 2 ;;
    *) sections="$sections $1" ;;
  esac
  shift
done

mkdir -p "$work/in" "$work/out"
docker run --rm -v "$root:/src:ro" -v "$work/in:/o" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -ldflags="-s -w" -o /o/bgprouter .
if [ -z "$keep" ] || [ ! -f "$work/out/bgprouter.raw" ]; then
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -e EXTRA_PKGS="strongswan iperf3 conntrack-tools openssl busybox-extras frr freeradius freeradius-eap freeradius-utils xl2tpd" -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.21 sh /mkimage.sh >/dev/null
fi
rm -rf "$work/files"; mkdir -p "$work/files"
cp "$here/lib.sh" "$here/test.sh" "$here/vpn.sh" "$here/cmap.sh" "$here/gkm.sh" "$here/l2tp.sh" "$here/ppp.sh" "$work/in/bgprouter" "$work/files/"
echo "$sections" > "$work/files/sections"
# A subscriber with a newer pppd: that of Alpine up to 3.23 dies when it has to refuse an
# LCP option after the MRU, as every PPPoE client refuses the asyncmap of an LNS (docs/l2tp.md).
[ $script != l2tp.sh ] || docker run --rm alpine:3.24 sh -c \
  'apk add -q ppp-pppoe >/dev/null && tar cz -C / bin sbin lib usr etc' > "$work/files/pppd.tgz"
docker run --rm -v "$work:/work" alpine:3.21 sh -c \
  'apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 64M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'

kvm=; [ -e /dev/kvm ] && kvm="--device /dev/kvm"
accel="-cpu max"; [ -n "$kvm" ] && accel="-enable-kvm -cpu host"
qemu="qemu-system-x86_64 $accel -m 1536 -smp 2 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic user,model=e1000,hostfwd=tcp::22-:22 -serial mon:stdio"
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
expect "# " { send "rc-service bgprouter stop; udhcpc -i eth0 -q -n; ssh-keygen -A; /usr/sbin/sshd -o PermitRootLogin=yes; echo SSH READY\r" }
expect "SSH READY\r\n"
set timeout -1
expect eof
X
  vm=$(basename "$root")-ipsecvm
  docker rm -f $vm >/dev/null 2>&1 || true
  docker run -d --name $vm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.21 \
    sh -c 'apk add -q qemu-system-x86_64 expect openssh-client sshpass >/dev/null && expect /work/shell.exp' >/dev/null
  echo "VM booting; when \"docker logs $vm\" shows SSH READY:"
  echo "  docker exec -it $vm sshpass -p bgprouter ssh -o StrictHostKeyChecking=no linux@127.0.0.1"
  exit 0
fi
cat > "$work/test.exp" <<X
$login
expect "# " { send "rc-service bgprouter stop; sh /mnt/$script\r" }
expect {
  -re {IPSEC VM DONE passed=[0-9]+ failed=[0-9]+ ===} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
docker run --rm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.21 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== IPSEC VM START/,$p'
grep -q "IPSEC VM DONE passed=[1-9][0-9]* failed=0 ===" "$work/out.txt"
