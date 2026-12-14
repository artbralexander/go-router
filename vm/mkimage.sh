#!/bin/sh
# Runs inside a privileged alpine container (see vm/build.sh).
# Inputs: /in/bgprouter (static binary), /in/config.json, /in/bgprouter.initd
# Outputs: /out/bgprouter.raw, bgprouter.vhdx, bgprouter.qcow2, and the upgrade package
# bgprouter.upg with its bgprouter.upg.sha256
#
# Disk: a boot partition, which is also the router's flash:, and two system slots of
# the same size, so that an upgrade never writes the running system.
set -eu
VERSION=${VERSION:-unknown}
BOOT_MB=${BOOT_MB:-512}
SLOT_MB=${SLOT_MB:-640}
R=/rootfs
apk add --no-cache e2fsprogs dosfstools mtools syslinux util-linux sfdisk qemu-img openssl >/dev/null

mkdir -p $R/etc/apk
cp -r /etc/apk/keys $R/etc/apk/
echo "https://dl-cdn.alpinelinux.org/alpine/v3.21/main" > $R/etc/apk/repositories
echo "https://dl-cdn.alpinelinux.org/alpine/v3.21/community" >> $R/etc/apk/repositories
# linux-lts, not linux-virt: the virt kernel has no PPPoE. linux-firmware-none keeps out
# the firmware blobs a virtual machine never loads.
apk add --root $R --initdb --no-scripts alpine-base linux-lts linux-firmware-none mkinitfs openrc \
  iproute2 iputils tcpdump nftables ppp-pppoe rp-pppoe ca-certificates-bundle e2fsprogs dosfstools openssh-server openssh-keygen syslinux ${EXTRA_PKGS:-} >/dev/null

install -m 0755 /in/bgprouter $R/usr/local/bin/bgprouter
install -m 0755 /in/routershell $R/usr/local/bin/routershell
install -m 0755 /in/bgprouter.initd $R/etc/init.d/bgprouter
mkdir -p $R/etc/bgprouter $R/var/lib/bgprouter
cp /in/config.json $R/etc/bgprouter/config.json

echo bgprouter > $R/etc/hostname
# Loopback only: addresses come from the router configuration, never from the OS.
cat > $R/etc/network/interfaces <<'N'
auto lo
iface lo inet loopback
N
# the bonding module otherwise creates an unconfigured bond0
mkdir -p $R/etc/modprobe.d
echo 'options bonding max_bonds=0' > $R/etc/modprobe.d/bonding.conf
cat > $R/etc/fstab <<'N'
/dev/sda2 / ext4 defaults,noatime 0 1
/dev/sda1 /boot vfat defaults 0 2
N
printf 'vrf\nvxlan\nbridge\n8021q\nbonding\nveth\nnf_tables\nnf_nat\nnf_conntrack\nusb_storage\nvfat\nisofs\nwireguard\ntun\npppoe\nmpls_router\nmpls_iptunnel\nhv_netvsc\n' > $R/etc/modules
# pppd reads CHAP passwords from here, and PPPoE does not start without the file
mkdir -p $R/etc/ppp
: > $R/etc/ppp/chap-secrets
chmod 600 $R/etc/ppp/chap-secrets
mkdir -p $R/etc/sysctl.d
cat > $R/etc/sysctl.d/90-router.conf <<'N'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.tcp_l3mdev_accept = 1
net.ipv4.udp_l3mdev_accept = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.ping_group_range = 0 2147483647
N
cat > $R/etc/motd <<'N'

  bgprouter VM - you are in the router CLI (log in as "linux" for a Linux shell).
  Configuration: /etc/bgprouter/config.json   Log: /var/log/bgprouter.log
  Enable SSH: "ip ssh server" + "username NAME ssh secret PASSWORD", then "write memory".
  Change the passwords with "passwd" from the Linux shell.

N
# serial console as well as the Hyper-V video console
sed -i '/ttyS0/d' $R/etc/inittab
echo 'ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100' >> $R/etc/inittab
mkdir -p $R/etc/mkinitfs/features.d
printf 'kernel/drivers/hv\nkernel/drivers/scsi/hv_storvsc.ko*\nkernel/drivers/scsi/scsi_transport_fc.ko*\n' > $R/etc/mkinitfs/features.d/hyperv.modules
echo 'features="base ext4 scsi ata virtio hyperv"' > $R/etc/mkinitfs/mkinitfs.conf

for p in proc sys dev; do mount --bind /$p $R/$p; done
cp /etc/resolv.conf $R/etc/resolv.conf
chroot $R /bin/busybox sh -e <<'C'
/bin/busybox --install -s
for s in devfs dmesg mdev; do rc-update add $s sysinit; done
for s in localmount hwdrivers modules sysctl hostname bootmisc syslog networking; do rc-update add $s boot; done
for s in bgprouter local; do rc-update add $s default; done
K=$(ls /lib/modules | head -1)
mkinitfs -o /boot/initramfs-lts $K
C
HASH=$(openssl passwd -6 bgprouter)
sed -i "s|^root:[^:]*:|root:$HASH:|" $R/etc/shadow
# root logs straight into the router CLI; user "linux" (uid 0) gets a Linux shell
sed -i 's|^root:\(.*\):[^:]*$|root:\1:/usr/local/bin/routershell|' $R/etc/passwd; grep '^root' $R/etc/passwd
echo /usr/local/bin/routershell >> $R/etc/shells
echo 'linux:x:0:0:linux shell:/root:/bin/ash' >> $R/etc/passwd
echo "linux:$HASH:19000:0:::::" >> $R/etc/shadow
for p in dev sys proc; do umount $R/$p; done

SLOT_SECTORS=$((SLOT_MB*2048))
A_START=$((2048 + BOOT_MB*2048))
B_START=$((A_START + SLOT_SECTORS))
TOTAL=$(((B_START + SLOT_SECTORS)*512))
IMG=/out/bgprouter.raw
rm -f $IMG; truncate -s $TOTAL $IMG
sfdisk $IMG >/dev/null <<S
label: dos
start=2048, size=$((BOOT_MB*2048)), type=c, bootable
start=$A_START, size=$SLOT_SECTORS, type=83
start=$B_START, size=$SLOT_SECTORS, type=83
S
mkfs.vfat -F32 --offset 2048 $IMG $((BOOT_MB*1024)) >/dev/null

cp $R/boot/vmlinuz-lts /tmp/vmlinuz
cp $R/boot/initramfs-lts /tmp/initramfs
rm -rf $R/boot/*

slot_label() {
  cat <<S
LABEL $1
  LINUX /$1/vmlinuz
  INITRD /$1/initramfs
  APPEND root=/dev/sda$2 bgpslot=$1 rootfstype=ext4 modules=ext4,hv_storvsc,sd-mod panic=10 console=tty0 console=ttyS0,115200 quiet
S
}
{ printf 'DEFAULT a\nONERROR a\nPROMPT 0\nTIMEOUT 10\n'; slot_label a 2; slot_label b 3; } > /tmp/syslinux.cfg
echo "$VERSION" > /tmp/version
mmd -i $IMG@@1M ::a ::b ::images
mcopy -i $IMG@@1M /tmp/vmlinuz /tmp/initramfs /tmp/version ::a/
mcopy -i $IMG@@1M /tmp/syslinux.cfg ::syslinux.cfg
syslinux --offset 1048576 --install $IMG
# the installer changes the boot sector but not FAT32's backup copy of it, which
# fsck.vfat reports at every boot
dd if=$IMG of=$IMG bs=512 skip=2048 seek=2054 count=1 conv=notrunc 2>/dev/null
dd if=/usr/share/syslinux/mbr.bin of=$IMG bs=440 count=1 conv=notrunc 2>/dev/null

# the second slot stays empty until the first upgrade
mke2fs -q -t ext4 -L bgp-a -d $R -E offset=$((A_START*512)) $IMG $((SLOT_MB*1024))k

# the upgrade package: a tar whose first member describes the rest
mkdir -p /tmp/pkg
cp /tmp/vmlinuz /tmp/initramfs /tmp/pkg/
tar -C $R -czf /tmp/pkg/rootfs.tar.gz .
member() {
  printf '"%s":{"size":%s,"sha256":"%s"}' "$1" "$(stat -c %s /tmp/pkg/$1)" "$(sha256sum /tmp/pkg/$1 | cut -d' ' -f1)"
}
printf '{"format":1,"product":"bgprouter","version":"%s","files":{%s,%s,%s}}\n' \
  "$VERSION" "$(member vmlinuz)" "$(member initramfs)" "$(member rootfs.tar.gz)" > /tmp/pkg/manifest.json
tar -C /tmp/pkg -cf /out/bgprouter.upg manifest.json vmlinuz initramfs rootfs.tar.gz
(cd /out && sha256sum bgprouter.upg > bgprouter.upg.sha256)

qemu-img convert -f raw -O vhdx -o subformat=dynamic $IMG /out/bgprouter.vhdx
qemu-img convert -f raw -O qcow2 -c $IMG /out/bgprouter.qcow2
ls -l /out
