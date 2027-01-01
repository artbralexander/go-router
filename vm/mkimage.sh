#!/bin/sh
# Runs inside a privileged alpine container (see vm/build.sh).
# Inputs: /in/bgprouter (static binary), /in/config.json, /in/bgprouter.initd, /in/suricata.sh, /in/iso,
# /in/upgrade-keys (public keys the image accepts upgrades from; never a private one)
# Outputs: /out/bgprouter.raw, bgprouter.vhdx, bgprouter.qcow2, the upgrade package
# bgprouter.upg (unsigned, see vm/sign.sh) and the installer bgprouter.iso, both with a
# .sha256 file
#
# Disk: a boot partition, which is also the router's flash:, and two system slots of
# the same size, so that an upgrade never writes the running system. The layout and
# boot menu come from the router binary (bootdisk.go), as for installed disks.
set -eu
VERSION=${VERSION:-unknown}
BOOT_MB=${BOOT_MB:-512}
SLOT_MB=${SLOT_MB:-640}
R=/rootfs
apk add --no-cache e2fsprogs dosfstools mtools syslinux strace qemu-img openssl grub grub-efi xorriso squashfs-tools >/dev/null

mkdir -p $R/etc/apk
cp -r /etc/apk/keys $R/etc/apk/
cp /etc/apk/repositories $R/etc/apk/repositories # the release of this container
# linux-lts, not linux-virt: the virt kernel has no PPPoE. linux-firmware-none keeps out
# the firmware blobs a virtual machine never loads.
apk add --root $R --initdb --no-scripts alpine-base linux-lts linux-firmware-none mkinitfs openrc kexec-tools \
  iproute2 iputils tcpdump nftables ppp-pppoe ppp-l2tp ppp-radius rp-pppoe ca-certificates-bundle e2fsprogs dosfstools openssh-server openssh-keygen openssh-client-default syslinux mtools ${EXTRA_PKGS:-} >/dev/null
# the intrusion detection engine, which runs only when it is configured
sh /in/suricata.sh $R

install -m 0755 /in/bgprouter $R/usr/local/bin/bgprouter
install -m 0755 /in/routershell $R/usr/local/bin/routershell
install -m 0755 /in/bgprouter.initd $R/etc/init.d/bgprouter
mkdir -p $R/etc/bgprouter $R/var/lib/bgprouter
cp /in/config.json $R/etc/bgprouter/config.json
# what "install" checks images against: trusted keys, and the age of this image
mkdir -p $R/usr/share/bgprouter/upgrade-keys
/in/bgprouter system check-keys /in/upgrade-keys
for f in /in/upgrade-keys/*.pem /in/upgrade-keys/revoked; do
  [ ! -f "$f" ] || install -m 0644 "$f" $R/usr/share/bgprouter/upgrade-keys/
done
BUILT=$(date +%s)
echo "$BUILT" > $R/usr/share/bgprouter/built

echo bgprouter > $R/etc/hostname
# Loopback only: addresses come from the router configuration, never from the OS.
cat > $R/etc/network/interfaces <<'N'
auto lo
iface lo inet loopback
N
# the bonding module otherwise creates an unconfigured bond0
mkdir -p $R/etc/modprobe.d
echo 'options bonding max_bonds=0' > $R/etc/modprobe.d/bonding.conf
# shaping of received traffic makes its own ifb devices: no idle ifb0 and ifb1 beside them
echo 'options ifb numifbs=0' > $R/etc/modprobe.d/ifb.conf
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
# every disk a router may be installed on: SATA/AHCI, NVMe, USB, eMMC, virtio, Hyper-V
echo 'features="base ext4 scsi ata nvme usb mmc virtio hyperv cdrom"' > $R/etc/mkinitfs/mkinitfs.conf
# the UEFI boot loader of the ISO, and of the disks "system install" writes
mkdir -p $R/usr/share/bgprouter
grub-mkstandalone -O x86_64-efi -o $R/usr/share/bgprouter/BOOTX64.EFI \
  --modules="part_msdos part_gpt fat iso9660 linux normal configfile search search_fs_file regexp loadenv test echo" \
  "boot/grub/grub.cfg=/in/iso/grub-stub.cfg"

cp /in/iso/live-init $R/tmp/live-init
chmod 755 $R/tmp/live-init
for p in proc sys dev; do mount --bind /$p $R/$p; done
cp /etc/resolv.conf $R/etc/resolv.conf
chroot $R /bin/busybox sh -e <<'C'
/bin/busybox --install -s
for s in devfs dmesg mdev; do rc-update add $s sysinit; done
for s in localmount hwdrivers modules sysctl hostname bootmisc syslog networking; do rc-update add $s boot; done
for s in bgprouter local; do rc-update add $s default; done
K=$(ls /lib/modules | head -1)
mkinitfs -o /boot/initramfs-lts $K
mkinitfs -i /tmp/live-init -F "base ext4 scsi ata nvme usb mmc virtio hyperv cdrom squashfs" -o /tmp/initramfs-live $K
C
mv "${R:?}"/tmp/initramfs-live /tmp/live-initramfs
rm "${R:?}"/tmp/live-init
HASH=$(openssl passwd -6 bgprouter)
sed -i "s|^root:[^:]*:|root:$HASH:|" $R/etc/shadow
# root logs straight into the router CLI; user "linux" (uid 0) gets a Linux shell
sed -i 's|^root:\(.*\):[^:]*$|root:\1:/usr/local/bin/routershell|' $R/etc/passwd; grep '^root' $R/etc/passwd
echo /usr/local/bin/routershell >> $R/etc/shells
echo 'linux:x:0:0:linux shell:/root:/bin/ash' >> $R/etc/passwd
echo "linux:$HASH:19000:0:::::" >> $R/etc/shadow
for p in dev sys proc; do umount $R/$p; done

IMG=/out/bgprouter.raw
rm -f $IMG; mkdir -p /tmp/bootfiles
layout=$(/in/bgprouter system image-layout $IMG /tmp/bootfiles $BOOT_MB $SLOT_MB)
eval "$layout"
BOOT_OFFSET=$((BOOT_START*512))
mkfs.vfat -F32 --offset $BOOT_START $IMG $((BOOT_MB*1024)) >/dev/null

cp $R/boot/vmlinuz-lts /tmp/vmlinuz
cp $R/boot/initramfs-lts /tmp/initramfs
rm -rf "${R:?}"/boot/*

echo "$VERSION" > /tmp/version
mmd -i $IMG@@$BOOT_OFFSET ::a ::b ::images
mcopy -i $IMG@@$BOOT_OFFSET /tmp/vmlinuz /tmp/initramfs /tmp/version ::a/
mcopy -i $IMG@@$BOOT_OFFSET /tmp/bootfiles/syslinux.cfg ::syslinux.cfg
# syslinux ends with sync(2), which writes out every file system of the machine that builds:
# it stalls whatever else runs there, and never returns when one of them does not answer
# (a dead FUSE mount in Docker Desktop). A file in a container does not need it.
strace -f -qq -o /dev/null -e trace=sync -e inject=sync:retval=0 syslinux --offset $BOOT_OFFSET --install $IMG
# the installer changes the boot sector but not FAT32's backup copy of it, which
# fsck.vfat reports at every boot
dd if=$IMG of=$IMG bs=512 skip=$BOOT_START seek=$((BOOT_START+6)) count=1 conv=notrunc 2>/dev/null
dd if=/usr/share/syslinux/mbr.bin of=$IMG bs=440 count=1 conv=notrunc 2>/dev/null

# the second slot stays empty until the first upgrade
mke2fs -q -t ext4 -L bgp-a -d $R -E offset=$((A_START*512)) $IMG $((SLOT_SECTORS/2))k

# the upgrade package: a tar whose first member describes the rest
mkdir -p /tmp/pkg
cp /tmp/vmlinuz /tmp/initramfs /tmp/pkg/
tar -C $R -czf /tmp/pkg/rootfs.tar.gz .
member() {
  printf '"%s":{"size":%s,"sha256":"%s"}' "$1" "$(stat -c %s /tmp/pkg/$1)" "$(sha256sum /tmp/pkg/$1 | cut -d' ' -f1)"
}
printf '{"format":1,"product":"bgprouter","version":"%s","built":%s,"features":["uuid-root"],"files":{%s,%s,%s}}\n' \
  "$VERSION" "$BUILT" "$(member vmlinuz)" "$(member initramfs)" "$(member rootfs.tar.gz)" > /tmp/pkg/manifest.json
tar -C /tmp/pkg -cf /out/bgprouter.upg manifest.json vmlinuz initramfs rootfs.tar.gz
(cd /out && sha256sum bgprouter.upg > bgprouter.upg.sha256)

# a live patch of this kernel can only be built with exactly its headers, and Alpine
# deletes a package when the next one comes: keep it beside the image (vm/livepatch.sh)
KREL=$(ls $R/lib/modules | head -1)
rm -f /out/linux-lts-dev-*.apk
(cd /tmp && apk fetch -q linux-lts-dev && mv linux-lts-dev-*.apk "/out/linux-lts-dev-$KREL.apk") || echo "linux-lts-dev was not kept" >&2

qemu-img convert -f raw -O vhdx -o subformat=dynamic $IMG /out/bgprouter.vhdx
qemu-img convert -f raw -O qcow2 -c $IMG /out/bgprouter.qcow2

# ---------------------------------------------------------------- installer ISO
# The live system is the same root file system, compressed, with the router not
# started and a banner. It carries the upgrade package, which "system install"
# writes to the disk.
rm "${R:?}"/etc/runlevels/default/bgprouter
: > $R/etc/fstab
# either login gives a shell: there is no router running for the CLI to talk to
sed -i 's|^\(root:.*\):/usr/local/bin/routershell$|\1:/bin/ash|' $R/etc/passwd
cat > $R/etc/issue <<N

  bgprouter $VERSION installer (live system). Nothing has been written to this machine.

  Log in as "linux" (password "bgprouter") and run:

      bgprouter system install

N
cat > $R/etc/motd <<'N'

  Live system: the router is not running and changes are lost at reboot.
  "bgprouter system install" writes it to a disk. A configuration saved in
  /etc/bgprouter/config.json and passwords set with "passwd" are carried over.

N
ISO=/tmp/iso
mkdir -p $ISO/live $ISO/isolinux $ISO/boot/grub
cp /tmp/vmlinuz $ISO/live/vmlinuz
cp /tmp/live-initramfs $ISO/live/initramfs
cp /out/bgprouter.upg $ISO/bgprouter.upg
id=$(echo "$VERSION" | tr ' ' '-')
echo "$id" > $ISO/live/id
mksquashfs $R $ISO/live/rootfs.squashfs -comp xz -noappend -quiet -no-progress
sed "s|@ID@|$id|" /in/iso/isolinux.cfg > $ISO/isolinux/isolinux.cfg
sed "s|@ID@|$id|" /in/iso/live.cfg > $ISO/boot/grub/live.cfg
cp /usr/share/syslinux/isolinux.bin /usr/share/syslinux/ldlinux.c32 $ISO/isolinux/
# the EFI system partition, seen by firmware as a partition of a USB stick and as
# the El Torito UEFI image of a DVD
EFI=$ISO/boot/grub/efi.img
truncate -s $(( ($(stat -c %s $R/usr/share/bgprouter/BOOTX64.EFI) / 1048576 + 2) * 1048576 )) $EFI
mkfs.vfat $EFI >/dev/null
mmd -i $EFI ::EFI ::EFI/BOOT
mcopy -i $EFI $R/usr/share/bgprouter/BOOTX64.EFI ::EFI/BOOT/BOOTX64.EFI
xorriso -as mkisofs -quiet -o /out/bgprouter.iso -V BGPROUTER -J -r \
  -isohybrid-mbr /usr/share/syslinux/isohdpfx.bin \
  -c isolinux/boot.cat -b isolinux/isolinux.bin -no-emul-boot -boot-load-size 4 -boot-info-table \
  -eltorito-alt-boot -e boot/grub/efi.img -no-emul-boot -isohybrid-gpt-basdat $ISO
(cd /out && sha256sum bgprouter.iso > bgprouter.iso.sha256)
ls -l /out
