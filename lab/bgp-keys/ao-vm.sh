#!/bin/bash
# TCP-AO needs CONFIG_TCP_AO (Linux 6.7), which neither Docker Desktop's nor Alpine's
# kernel has. This boots Fedora's kernel under QEMU, with Alpine as its initramfs, and runs
# the key tests of bgp_listen_linux_test.go and bgp_ao_linux_test.go on it, with TCP-AO and
# MD5. Run inside the private Docker daemon (/dev/kvm makes it fast):
#   bash lab/bgp-keys/ao-vm.sh
set -eu
cd "$(dirname "$0")/../.."
w=$PWD/vm/stage/ao; rm -rf "$w"; mkdir -p "$w"
docker run --rm -v "$PWD:/src" -v "$w:/w" -w /src -e CGO_ENABLED=0 golang:1.24-alpine go test -c -o /w/bgp.test .
docker build -q -t bky-aokernel - >/dev/null <<'D'
FROM fedora:latest
RUN cd /tmp && dnf -q -y install cpio kmod >/dev/null && dnf -q -y download kernel-core kernel-modules-core >/dev/null && \
    mkdir /k && for f in *.rpm; do rpm2archive - <$f | tar xz -C /k; done && rm -f *.rpm
D
docker run --rm -v "$w:/w" alpine:3.21 sh -ec '
  mkdir /r; apk add -q --initdb --root /r -X https://dl-cdn.alpinelinux.org/alpine/v3.21/main --keys-dir /etc/apk/keys busybox iproute2 musl
  /r/bin/busybox --install -s /r/bin 2>/dev/null || true
  tar cf /w/root.tar -C /r .'
cat >"$w/init" <<'I'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs tmp /tmp; mount -t tmpfs run /run
mkdir /run/netns; rm -rf /var/run; ln -s /run /var/run
for m in vrf veth cmac; do modprobe $m; done
ip link set lo up; ip addr add 127.0.0.2/8 dev lo 2>/dev/null
cd /tmp
uname -r
KEYS_KERNEL=1 AO_KERNEL=1 /bgp.test -test.v -test.run 'TestBGPKeys|TestTCPAO|TestTCPMD5'
echo "TESTS EXIT $?"
poweroff -f
I
docker run --rm -v "$w:/w" bky-aokernel sh -ec '
  mkdir /r; tar xf /w/root.tar -C /r; v=$(ls /k/lib/modules); m=/r/lib/modules/$v; mkdir -p $m/kernel /r/proc /r/sys /r/tmp /r/run
  for d in drivers/net net crypto lib arch/x86/crypto; do [ -d /k/lib/modules/$v/kernel/$d ] && mkdir -p $m/kernel/$d && cp -r /k/lib/modules/$v/kernel/$d/. $m/kernel/$d; done
  cp /k/lib/modules/$v/modules.builtin* /k/lib/modules/$v/modules.order $m/; depmod -b /r $v
  cp /w/bgp.test /r/; install -m755 /w/init /r/init
  cp /k/lib/modules/$v/vmlinuz /w/; cd /r; find . | cpio -o -H newc --quiet | gzip -1 >/w/initrd'
kvm=; [ -e /dev/kvm ] && kvm="-enable-kvm -cpu host"
docker run --rm --privileged -v "$w:/w" alpine:3.21 sh -c "apk add -q qemu-system-x86_64 >/dev/null && timeout 1500 qemu-system-x86_64 $kvm -m 2048 -smp 2 -nographic -no-reboot \
  -kernel /w/vmlinuz -initrd /w/initrd -append 'console=ttyS0 quiet panic=1'" | tr -d '\r' | tee "$w/log"
grep -q "TESTS EXIT 0" "$w/log"
