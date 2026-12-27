#!/bin/bash
# Runs lab.sh, or another script, in a small VM with the kernel of the VM image (Alpine linux-lts), which has
# the SRv6 lightweight tunnels that the WSL2 kernel of the Docker labs lacks
# (CONFIG_IPV6_SEG6_LWTUNNEL). The VM has no disk: the root file system (iproute2, nftables,
# FRR, tcpdump) is the initramfs, so it boots in seconds. Everything runs in network
# namespaces of the one VM.
#   bash lab/srv6/vm.sh [--keep] [--test REGEX] [SCRIPT [ARGS]]
#   --keep         reuse the root file system of an earlier run
#   --test REGEX   run "go test -run REGEX" of the repository as root in the VM instead
#   SCRIPT         a file of lab/srv6 (default: lab.sh)
# The output is in vm/stage/srv6/out.txt; exit 0 when the script says "failed=0".
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
work=${WORK:-$root/vm/stage/srv6} keep= test=
while [ $# -gt 0 ]; do
  case $1 in
    --keep) keep=1 ;;
    --test) test=$2; shift ;;
    -*) sed -n '2,14p' "$0" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
script=${1:-lab.sh}; [ $# -gt 0 ] && shift
mkdir -p "$work"
if [ -z "$keep" ] || [ ! -f "$work/base.cpio.gz" ]; then
  docker run --rm -v "$work:/work" alpine:3.25 sh -c '
    set -e
    apk add -q cpio kmod >/dev/null
    mkdir -p /r/etc/apk; cp /etc/apk/repositories /r/etc/apk/; cp -r /etc/apk/keys /r/etc/apk/
    apk add -q --root /r --initdb --no-scripts alpine-baselayout busybox musl-utils bash iproute2 nftables frr tcpdump jq iputils \
      linux-lts linux-firmware-none >/dev/null 2>&1
    mv /r/boot/vmlinuz-lts /work/vmlinuz; rm -rf /r/boot
    K=$(ls /r/lib/modules); M=/r/lib/modules/$K/kernel
    for d in $M/*; do case ${d##*/} in net|drivers|lib|crypto|arch) ;; *) rm -rf $d ;; esac; done
    for d in $M/drivers/*; do [ ${d##*/} = net ] || rm -rf $d; done
    for d in $M/drivers/net/*; do case ${d##*/} in veth*|vrf*|dummy*|tun*|vxlan|bonding) ;; *) rm -rf $d ;; esac; done
    rm -rf $M/net/bluetooth $M/net/mac80211 $M/net/wireless $M/net/batman-adv $M/net/ceph $M/net/tipc $M/net/sctp $M/net/rxrpc
    depmod -b /r $K
    rm -rf /r/var/cache/apk /r/usr/share/man
    for a in $(busybox --list-full); do [ -e /r/$a ] || { mkdir -p /r/$(dirname $a); ln -s /bin/busybox /r/$a; }; done
    cat > /r/init <<X
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mkdir -p /dev/pts /run /tmp /dev/shm; mount -t devpts pts /dev/pts; mount -t tmpfs run /run; mount -t tmpfs tmp /tmp
stty -onlcr 2>/dev/null
ip link set lo up
for m in veth vrf dummy bonding bridge ip6_tunnel tunnel6 nf_tables nft_ct; do modprobe \$m; done
echo "=== SRV6 VM START \$(uname -r) ==="
cd /lab && bash ./run </dev/null 2>&1
echo "=== SRV6 VM END ==="
poweroff -f
X
    chmod +x /r/init; chown -R 0:0 /r
    mkdir -p /r/var/run /r/run/frr
    cd /r && find . | cpio -o -H newc 2>/dev/null | gzip -1 > /work/base.cpio.gz'
fi
# go here, or in a container where there is none (the private daemon)
build() {
  if command -v go >/dev/null; then (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go "$@"); return; fi
  docker run --rm -v "$root:/src" -v "$work:$work" -w /src -e CGO_ENABLED=0 golang:1.24-alpine go "$@"
}
rm -rf "$work/files"; mkdir -p "$work/files/lab"
cp "$here"/*.sh "$work/files/lab/"
if [ -n "$test" ]; then
  build test -c -o "$work/files/lab/bgprouter.test" .
  printf 'export SRV6_KERNEL=1; ./bgprouter.test -test.v -test.run %q && echo failed=0 || echo failed=1\n' "$test" > "$work/files/lab/run"
else
  build build -trimpath -buildvcs=false -o "$work/files/lab/bgprouter" .
  printf 'bash ./%q' "$script" > "$work/files/lab/run"
  printf ' %q' "$@" >> "$work/files/lab/run"; echo >> "$work/files/lab/run"
fi
docker run --rm --privileged -v "$work:/work" alpine:3.25 sh -c '
  apk add -q cpio qemu-system-x86_64 >/dev/null
  cd /work/files && chmod +x lab/* && { cat ../base.cpio.gz; find . | cpio -o -H newc -R 0:0 2>/dev/null | gzip -1; } > ../initrd
  a=; [ -c /dev/kvm ] && a="-enable-kvm -cpu host"
  timeout ${LIMIT:-1500} qemu-system-x86_64 $a -m '"${MEM:-1536}"' -smp 2 -nographic -no-reboot -nic none \
    -kernel /work/vmlinuz -initrd /work/initrd -append "console=ttyS0 quiet panic=-1 net.ifnames=0"' > "$work/out.txt" 2>&1 || true
rm -f "$work/initrd"
tr -d '\r' < "$work/out.txt" | sed -n '/=== SRV6 VM START/,$p'
grep -q 'failed=0' "$work/out.txt"
