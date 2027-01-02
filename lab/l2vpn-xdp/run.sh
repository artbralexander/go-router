#!/bin/bash
# Benchmark: decapsulation of pseudowires in a driver's XDP hook, in the generic one and in
# tc, between two virtual machines with virtio network cards of 4 queues. Prints the TCP
# throughput, small frames per second, CPU time and bad checksums of the receiver.
# Needs /dev/kvm. bash lab/l2vpn-xdp/run.sh, in the worktree's private Docker daemon.
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$root/vm/stage/l2vpn-xdp
mkdir -p "$work/in" "$work/out" "$work/files"
docker run --rm -v "$root:/src:ro" -v "$work:/o" -v bgprouter-gocache:/root/.cache/go-build -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  sh -c 'go build -trimpath -ldflags="-s -w" -o /o/in/bgprouter . && go test -c -o /o/files/l2vpn.test .'
if [ ! -f "$work/out/bgprouter.raw" ]; then
  cp "$root"/vm/config.json "$root"/vm/routershell "$root"/vm/bgprouter.initd "$root"/vm/suricata.sh "$work/in/"
  mkdir -p "$work/in/iso" && cp "$root"/vm/iso/* "$work/in/iso/"
  docker run --rm --privileged -e EXTRA_PKGS="ethtool iperf3 iproute2" -v "$work/in:/in:ro" -v "$work/out:/out" \
    -v "$root/vm/mkimage.sh:/mkimage.sh:ro" alpine:3.21 sh /mkimage.sh >/dev/null
fi
cp "$here/guest.sh" "$work/files/"
printf 'MODES="%s"\nROUNDS="%s"\n' "${MODES:-}" "${ROUNDS:-}" > "$work/files/env" # e.g. MODES="generic:off native:on"
docker run --rm -v "$work:/work" alpine:3.21 sh -c \
  "apk add -q e2fsprogs >/dev/null && rm -f /work/data.img && truncate -s 256M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img"
cat > "$work/vm.exp" <<'X'
set timeout 1800
eval spawn $env(QEMU)
expect {
  "emergency recovery shell" { puts "\nBOOT FAILED: run again"; exit 2 }
  "login:" { send "linux\r" }
}
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount -o ro /dev/vda /mnt; sh /mnt/guest.sh\r" }
expect {
  -re {=== GUEST DONE\r} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 3
X
cat > "$work/both.sh" <<'X'
apk add -q qemu-system-x86_64 expect iproute2 >/dev/null
ip link add br0 type bridge && ip link set br0 mtu 1600 up
for i in 1 2; do
  ip tuntap add tap$i mode tap multi_queue && ip link set tap$i mtu 1600 master br0 up
  QEMU="qemu-system-x86_64 -enable-kvm -cpu host -m 1536 -smp 4 -nographic -drive file=/work/out/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=virtio,snapshot=on -netdev tap,id=n,ifname=tap$i,script=no,downscript=no,queues=4,vhost=on -device virtio-net-pci,netdev=n,mac=52:54:00:00:00:0$i,mq=on,vectors=10,host_mtu=1600 -serial mon:stdio" \
    expect /work/vm.exp > /work/out$i.txt 2>&1 &
done
wait
X
docker run --rm --privileged --device /dev/kvm --device /dev/vhost-net --device /dev/net/tun -v "$work:/work" alpine:3.21 sh /work/both.sh || true
for i in 1 2; do echo "--- machine $i"; tr -d '\r' < "$work/out$i.txt" | sed -n '/=== GUEST/,$p'; done
grep -q 'GUEST DONE' "$work/out2.txt"
