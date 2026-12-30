package main

// ============================================================================
// The disk of an installed router, as data: the partition layout, the MBR, the
// boot loader configuration and the choice of a target disk. Everything here is
// pure or reads only the directories it is given. vm/mkimage.sh builds the VM
// images with the same code (bgprouter system image-layout), so the images and
// installed disks cannot drift apart.
//
// Partition 1 is the boot partition and flash: (FAT32), partitions 2 and 3 are
// the system slots a and b, of equal size. The configuration lives in the slots
// (see upgrade.go), so there is no data partition: on a large disk the two slots
// share the space.
// ============================================================================

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	sectorSize    = 512
	mibSectors    = 1 << 20 / sectorSize
	firstSector   = mibSectors // partitions are aligned to 1 MiB
	defaultBootMB = 512
	defaultSlotMB = 640

	partFAT32 = 0x0c // the boot partition of the VM images
	partESP   = 0xef // of installed disks, which UEFI firmware must recognise
	partLinux = 0x83

	// mbrTableOffset is where the disk signature and partition table start; the
	// boot code of syslinux goes before it.
	mbrTableOffset = 440
)

type diskPart struct {
	Start, Sectors uint32
	Type           byte
	Active         bool
}

// minDiskBytes is the smallest disk the layout fits on.
func minDiskBytes(bootMB, slotMB int) uint64 {
	return uint64(1+bootMB+2*slotMB) << 20
}

// planLayout returns the boot partition and the two slots. With diskBytes 0 the
// slots have slotMB each (the VM images); otherwise they share everything after
// the boot partition, up to the 2 TiB an MBR can describe.
func planLayout(diskBytes uint64, bootMB, slotMB int) ([]diskPart, error) {
	if bootMB <= 0 || slotMB <= 0 {
		return nil, errors.New("partition sizes must be positive")
	}
	boot := uint64(bootMB) * mibSectors
	slot := uint64(slotMB) * mibSectors
	if diskBytes > 0 {
		if diskBytes < minDiskBytes(bootMB, slotMB) {
			return nil, fmt.Errorf("the disk holds %s, the system needs at least %s", sizeText(diskBytes), sizeText(minDiskBytes(bootMB, slotMB)))
		}
		sectors := min(diskBytes/sectorSize, 1<<32-1)
		slot = (sectors - firstSector - boot) / 2 / mibSectors * mibSectors
	}
	a := firstSector + boot
	return []diskPart{
		{Start: firstSector, Sectors: uint32(boot), Type: partFAT32, Active: true},
		{Start: uint32(a), Sectors: uint32(slot), Type: partLinux},
		{Start: uint32(a + slot), Sectors: uint32(slot), Type: partLinux},
	}, nil
}

// encodeMBRTable is the 72 bytes at offset 440 of the first sector: the disk
// signature, four partition entries and the boot signature.
func encodeMBRTable(parts []diskPart, diskID uint32) []byte {
	b := make([]byte, sectorSize-mbrTableOffset)
	binary.LittleEndian.PutUint32(b, diskID)
	for i, p := range parts[:min(len(parts), 4)] {
		e := b[6+16*i:]
		if p.Active {
			e[0] = 0x80
		}
		copy(e[1:4], chs(p.Start))
		e[4] = p.Type
		copy(e[5:8], chs(p.Start+p.Sectors-1))
		binary.LittleEndian.PutUint32(e[8:], p.Start)
		binary.LittleEndian.PutUint32(e[12:], p.Sectors)
	}
	b[len(b)-2], b[len(b)-1] = 0x55, 0xaa
	return b
}

// chs is the cylinder/head/sector form of an address with the usual 255 heads
// and 63 sectors, pinned to the last one for addresses it cannot express.
func chs(lba uint32) []byte {
	c, h, s := lba/(255*63), lba/63%255, lba%63+1
	if c > 1023 {
		c, h, s = 1023, 254, 63
	}
	return []byte{byte(h), byte(s) | byte(c>>8)<<6, byte(c)}
}

// ---------------------------------------------------------------- boot files

// bootRoots are the kernel's root= values of the two slots.
type bootRoots struct{ A, B string }

func (r bootRoots) of(slot string) string {
	if slot == "b" {
		return r.B
	}
	return r.A
}

// The VM images are only ever a hypervisor's first disk. Installed disks can be
// anything, so they also load the NVMe and USB drivers early.
const (
	imageModules     = "ext4,hv_storvsc,sd-mod"
	installedModules = "ext4,sd-mod,nvme,usb-storage,uas,hv_storvsc"
	// the last console= is where boot messages and an emergency shell appear:
	// the serial port on a VM, the screen on hardware
	imageConsoles     = "console=tty0 console=ttyS0,115200"
	installedConsoles = "console=ttyS0,115200 console=tty0"
)

const (
	bootPanic = "panic=10"
	// bootKexec: Alpine's kernel refuses kexec without it, and that cannot be changed once
	// it runs. "reload fast" needs it. It gives root nothing new: root may load kernel
	// modules without a signature.
	bootKexec = "kexec_load_disabled=0"
)

func kernelArgs(root, slot, modules, consoles string) string {
	return fmt.Sprintf("root=%s bgpslot=%s rootfstype=ext4 modules=%s "+bootPanic+" "+bootKexec+" %s quiet", root, slot, modules, consoles)
}

// syslinuxConfig is syslinux.cfg, the BIOS boot menu.
func syslinuxConfig(r bootRoots, modules, consoles string) string {
	var b strings.Builder
	b.WriteString("DEFAULT a\nONERROR a\nPROMPT 0\nTIMEOUT 10\n")
	for _, s := range []string{"a", "b"} {
		fmt.Fprintf(&b, "LABEL %s\n  LINUX /%s/vmlinuz\n  INITRD /%s/initramfs\n  APPEND %s\n", s, s, s, kernelArgs(r.of(s), s, modules, consoles))
	}
	return b.String()
}

// grubConfig is grub.cfg, the UEFI boot menu. Like syslinux it boots the
// default slot, or once the slot named in grubenv, and falls back to the
// default when a kernel cannot be loaded. The one-time choice is used only if
// it could be cleared, so that a broken slot is never booted twice.
func grubConfig(r bootRoots, modules, consoles string) string {
	var b strings.Builder
	b.WriteString(`set timeout=1
set default=a
source /default.cfg
# unlike default, fallback takes only the number of an entry, not its id
if [ "$default" = b ]; then set fallback=1; else set fallback=0; fi
load_env -f /grubenv next_entry
if [ -n "$next_entry" ]; then
  set once="$next_entry"
  set next_entry=
  if save_env -f /grubenv next_entry; then
    set default="$once"
  fi
fi
`)
	for _, s := range []string{"a", "b"} {
		fmt.Fprintf(&b, "menuentry \"bgprouter slot %s\" --id %s {\n  linux /%s/vmlinuz %s\n  initrd /%s/initramfs\n}\n", s, s, s, kernelArgs(r.of(s), s, modules, consoles), s)
	}
	return b.String()
}

func grubDefault(slot string) string { return "set default=" + slot + "\n" }

// grubEnv is GRUB's environment block: a file of exactly 1024 bytes that GRUB
// rewrites in place.
func grubEnv(vars map[string]string) []byte {
	const size = 1024
	s := "# GRUB Environment Block\n"
	for _, k := range sortedKeys(vars) {
		s += k + "=" + vars[k] + "\n"
	}
	return []byte(s + strings.Repeat("#", max(0, size-len(s))))
}

// slotRoot returns the root= value syslinux.cfg gives a slot.
func slotRoot(cfg, slot string) string {
	label := ""
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[0] == "LABEL" {
			label = f[1]
		}
		if label != slot || len(f) == 0 || f[0] != "APPEND" {
			continue
		}
		for _, a := range f[1:] {
			if v, ok := strings.CutPrefix(a, "root="); ok {
				return v
			}
		}
	}
	return ""
}

// newUUID is a random (version 4) UUID, for a file system made by the installer.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// ---------------------------------------------------------------- disks

type diskInfo struct {
	Name      string // sda, nvme0n1
	Bytes     uint64
	Model     string
	Transport string
	Parts     []string
	ReadOnly  bool
	BlockSize int    // bytes in a logical sector
	Boot      bool   // the live system was booted from it
	InUse     string // why it is in use: mounted, swap, part of an array
}

func sizeText(n uint64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.1f TB", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	}
	return fmt.Sprintf("%d MB", n/1e6)
}

// refusal says why the installer will not write to a disk, or "".
func (d diskInfo) refusal() string {
	switch {
	case d.Boot:
		return "the live system was booted from it"
	case d.InUse != "":
		return d.InUse
	case d.ReadOnly:
		return "it is read-only"
	case d.BlockSize > sectorSize:
		return fmt.Sprintf("it has %d-byte sectors, the layout needs %d", d.BlockSize, sectorSize)
	case d.Bytes < minDiskBytes(defaultBootMB, defaultSlotMB):
		return "too small: the system needs " + sizeText(minDiskBytes(defaultBootMB, defaultSlotMB))
	}
	return ""
}

func (d diskInfo) String() string {
	model := d.Model
	if model == "" {
		model = "unknown model"
	}
	return fmt.Sprintf("%-10s %9s  %-8s %s", d.Name, sizeText(d.Bytes), d.Transport, model)
}

// chooseDisk returns the disk a name means, unless it must not be written.
func chooseDisk(disks []diskInfo, name string) (diskInfo, error) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "/dev/")
	for _, d := range disks {
		if d.Name == name {
			if why := d.refusal(); why != "" {
				return d, fmt.Errorf("%s: refused, %s", d.Name, why)
			}
			return d, nil
		}
		if slices.Contains(d.Parts, name) {
			return d, fmt.Errorf("%s is a partition; name the whole disk, %s", name, d.Name)
		}
	}
	return diskInfo{}, fmt.Errorf("%q: no such disk", name)
}

func candidateDisks(disks []diskInfo) []diskInfo {
	var out []diskInfo
	for _, d := range disks {
		if d.refusal() == "" {
			out = append(out, d)
		}
	}
	return out
}

// diskTransport names how a disk is attached, from its sysfs device path.
func diskTransport(name, devicePath string) string {
	p := strings.ToLower(filepath.ToSlash(devicePath))
	switch {
	case strings.Contains(p, "/usb"):
		return "usb"
	case strings.HasPrefix(name, "nvme"):
		return "nvme"
	case strings.HasPrefix(name, "mmcblk"):
		return "mmc"
	case strings.Contains(p, "/ata"):
		return "sata"
	case strings.Contains(p, "/virtio"):
		return "virtio"
	case strings.Contains(p, "vmbus"):
		return "hyper-v"
	}
	return "scsi"
}

// scanDisks reads the disks from sysfs (sysBlock is /sys/block) and marks those
// in use according to the text of /proc/mounts and /proc/swaps. boot is the
// device the live system came from, a disk or one of its partitions.
func scanDisks(sysBlock, mounts, swaps, boot string) ([]diskInfo, error) {
	es, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, err
	}
	used := map[string]string{}
	for text, why := range map[string]string{mounts: "a file system on it is mounted", swaps: "it holds active swap"} {
		for _, l := range strings.Split(text, "\n") {
			if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(f[0], "/dev/") {
				used[path.Base(f[0])] = why
			}
		}
	}
	var out []diskInfo
	for _, e := range es {
		name := e.Name()
		if slices.ContainsFunc([]string{"loop", "ram", "zram", "dm-", "md", "fd", "sr", "nbd"}, func(p string) bool {
			return strings.HasPrefix(name, p)
		}) {
			continue
		}
		dir := filepath.Join(sysBlock, name)
		read := func(p string) string { return readTrimmed(filepath.Join(dir, p)) }
		sectors, _ := strconv.ParseUint(read("size"), 10, 64)
		if sectors == 0 {
			continue // an empty card reader or drive
		}
		full, err := filepath.EvalSymlinks(dir)
		if err != nil {
			full = dir
		}
		block, _ := strconv.Atoi(read("queue/logical_block_size"))
		d := diskInfo{Name: name, BlockSize: block, Bytes: sectors * sectorSize, ReadOnly: read("ro") == "1",
			Model:     strings.TrimSpace(read("device/vendor") + " " + read("device/model")),
			Transport: diskTransport(name, full)}
		if strings.HasPrefix(read("device/vendor"), "0x") {
			d.Model = read("device/model") // a PCI vendor id says nothing
		}
		parts, _ := filepath.Glob(filepath.Join(dir, name+"*"))
		for _, p := range parts {
			d.Parts = append(d.Parts, filepath.Base(p))
		}
		for _, dev := range append([]string{name}, d.Parts...) {
			if dev == boot {
				d.Boot = true
			}
			if why := used[dev]; why != "" {
				d.InUse = why
			}
			sub := dir
			if dev != name {
				sub = filepath.Join(dir, dev)
			}
			if h, _ := os.ReadDir(filepath.Join(sub, "holders")); len(h) > 0 {
				d.InUse = "it is part of " + h[0].Name() + " (RAID or volume group)"
			}
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
