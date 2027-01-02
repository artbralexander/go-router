#!/bin/bash
# The MACsec lab (lab/macsec/inside.sh) on the kernel of the VM image: for machines whose own
# kernel has no MACsec, and to see that the image's has it. The lab's container image goes
# along as a second disk, and the lab runs in it with chroot.
# Run it in your private Docker daemon (AGENTS.md): bash lab/macsec/vm.sh [--keep]
#   --keep    reuse the VM image built by the previous run
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/macsec}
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
docker build -q -t bgplab-macsec "$here" >/dev/null
c=$(docker create bgplab-macsec)
docker export "$c" > "$work/rootfs.tar"
docker rm "$c" >/dev/null
cp "$here/inside.sh" "$here/radiusd.conf" "$work/"
cat > "$work/run.sh" <<'END_OF_RUN'
rc-service bgprouter stop >/dev/null 2>&1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for d in proc sys dev; do mount --rbind /$d /mnt/$d; done
mount -t tmpfs t /mnt/run; mount -t tmpfs t /mnt/tmp
echo "=== MACSEC VM START ==="
# output goes to a file, not a pipe: a process the scripts leave behind would hold a
# pipe open and the run would never end
: > /tmp/vm.log; tail -f /tmp/vm.log & tl=$!
chroot /mnt sh /lab/inside.sh </dev/null >>/tmp/vm.log 2>&1
sleep 1; kill $tl
echo "=== MACSEC VM DONE passed=$(grep -c '  PASS' /tmp/vm.log) failed=$(grep -c '  FAIL' /tmp/vm.log) ==="
END_OF_RUN
docker run --rm -v "$work:/work" alpine:3.25 sh -c \
  'apk add -q e2fsprogs tar >/dev/null && mkdir -p /r/lab && tar xf /work/rootfs.tar -C /r && cp /work/inside.sh /work/radiusd.conf /r/lab/ && cp /work/run.sh /r/ &&
   rm -f /work/data.img /work/rootfs.tar && truncate -s 1G /work/data.img && mkfs.ext4 -q -F -d /r /work/data.img'

kvm=; [ -e /dev/kvm ] && kvm="--device /dev/kvm"
accel=; [ -n "$kvm" ] && accel="-enable-kvm -cpu host"
qemu="qemu-system-x86_64 $accel -m 2048 -smp 4 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -nic none -serial mon:stdio"
cat > "$work/test.exp" <<'END_OF_EXPECT'
set timeout 1500
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/vda /mnt && sh /mnt/run.sh\r" }
expect {
  -re {MACSEC VM DONE passed=[0-9]+ failed=[0-9]+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
END_OF_EXPECT
docker run --rm $kvm -e QEMU="$qemu" -v "$work:/work" alpine:3.25 \
  sh -c 'apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/test.exp' > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== MACSEC VM START/,$p'
grep -q "MACSEC VM DONE passed=[1-9][0-9]* failed=0" "$work/out.txt"
