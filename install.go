package main

// ============================================================================
// "bgprouter system install": writes the router from the installer's live
// system (bgprouter.iso, see vm/) onto a disk of the machine. The disk gets the
// layout of bootdisk.go and both boot loaders, so it boots by BIOS or UEFI and
// is upgraded like a VM. The system comes from the upgrade package on the
// installer medium, checked like any upgrade.
//
// The loaders are written last: until then, and after any failure, nothing on
// the disk boots.
// ============================================================================

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// liveMarker is written by the live system's init and names the device it
	// booted from.
	liveMarker  = "etc/bgprouter-live"
	liveMedia   = "/media/install"
	livePackage = "bgprouter.upg"

	efiLoader   = "usr/share/bgprouter/BOOTX64.EFI" // made by vm/mkimage.sh
	mbrBootCode = "usr/share/syslinux/mbr.bin"
	eraseBytes  = 1 << 20
)

type installer struct {
	*upgrader
	dev   string // /dev
	proc  string // /proc
	media string
	out   io.Writer
	wait  time.Duration // for partition device nodes
	// access to disk and partition devices; replaced by tests
	writeAt func(dev string, off int64, b []byte) error
	readAt  func(dev string, off int64, n int) ([]byte, error)
}

func newInstaller(out io.Writer) *installer {
	return &installer{upgrader: system, dev: "/dev", proc: "/proc", media: liveMedia, out: out, wait: 10 * time.Second,
		writeAt: writeDevice, readAt: readDevice}
}

// liveDevice is the device the live system booted from: "sr0", "sdb".
func (i *installer) liveDevice() (string, error) {
	d := readTrimmed(filepath.Join(i.root, liveMarker))
	if d == "" {
		return "", errors.New("install runs on the installer's live system: boot bgprouter.iso from a USB stick or CD/DVD")
	}
	return d, nil
}

func (i *installer) disks() ([]diskInfo, error) {
	boot, err := i.liveDevice()
	if err != nil {
		return nil, err
	}
	return scanDisks(i.sys, readTrimmed(filepath.Join(i.proc, "mounts")), readTrimmed(filepath.Join(i.proc, "swaps")), boot)
}

// runSystemInstall is "bgprouter system install [DISK] [--yes]".
func runSystemInstall(args []string, in io.Reader, out io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	i := newInstaller(out)
	if _, err := i.liveDevice(); err != nil {
		return err
	}
	if os.Geteuid() > 0 {
		return errors.New("installing needs root: log in as \"linux\"")
	}
	return i.command(ctx, args, bufio.NewReader(in))
}

func (i *installer) command(ctx context.Context, args []string, in *bufio.Reader) error {
	name, yes := "", false
	for _, a := range args {
		switch {
		case a == "--yes":
			yes = true
		case name == "" && !strings.HasPrefix(a, "-"):
			name = a
		default:
			return errors.New("usage: bgprouter system install [DISK] [--yes]")
		}
	}
	if yes && name == "" {
		return errors.New("--yes needs the disk to be named")
	}
	disks, err := i.disks()
	if err != nil {
		return err
	}
	ask := func(prompt string) string {
		fmt.Fprint(i.out, prompt)
		l, _ := in.ReadString('\n')
		return strings.TrimSpace(l)
	}
	if name == "" {
		c := candidateDisks(disks)
		for _, d := range disks {
			if why := d.refusal(); why != "" {
				fmt.Fprintf(i.out, "Not offered: %s (%s)\n", d.Name, why)
			}
		}
		if len(c) == 0 {
			return errors.New("no disk to install to: none was found that the installer may write (a missing disk may need another controller mode, such as AHCI)")
		}
		fmt.Fprintf(i.out, "\nDisks:\n  %-10s %9s  %-8s %s\n", "NAME", "SIZE", "BUS", "MODEL")
		for _, d := range c {
			fmt.Fprintf(i.out, "  %s\n", d)
		}
		if name = ask("\nDisk to install to (empty to cancel): "); name == "" {
			return errors.New("cancelled, nothing was written")
		}
	}
	d, err := chooseDisk(disks, name)
	if err != nil {
		return err
	}
	if !yes {
		fmt.Fprintf(i.out, "\nEVERYTHING on this disk will be erased:\n  %s\n", d)
		if ask(fmt.Sprintf("Type %s to continue: ", d.Name)) != d.Name {
			return errors.New("cancelled, nothing was written")
		}
	}
	return i.install(ctx, d)
}

// writeDevice writes to a disk or partition device.
func writeDevice(dev string, off int64, b []byte) error {
	f, err := os.OpenFile(dev, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, off)
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

func readDevice(dev string, off int64, n int) ([]byte, error) {
	f, err := os.Open(dev)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	_, err = f.ReadAt(b, off)
	return b, err
}

// erase clears the ends of a disk: the partition table, boot code and any
// backup GPT, after which nothing on it boots.
func (i *installer) erase(disk string, size uint64) error {
	zero := make([]byte, eraseBytes)
	if err := i.writeAt(disk, 0, zero); err != nil {
		return err
	}
	return i.writeAt(disk, int64(size-eraseBytes), zero)
}

func (i *installer) rereadTable(disk string, parts []string) error {
	if err := i.run(nil, "blockdev", "--rereadpt", disk); err != nil {
		return err
	}
	_ = i.run(nil, "mdev", "-s") // make the device nodes, if nothing else has
	for end := time.Now().Add(i.wait); ; time.Sleep(200 * time.Millisecond) {
		missing := slices.IndexFunc(parts, func(p string) bool { return !fileExists(p) })
		if missing < 0 {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("%s did not appear", parts[missing])
		}
	}
}

// mounted runs fn with dev mounted.
func (i *installer) mounted(dev, fstype, mode string, fn func(mnt string) error) (err error) {
	mnt := filepath.Join(i.work, "install-"+fstype)
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		return err
	}
	if err := i.run(nil, "mount", "-t", fstype, "-o", mode, dev, mnt); err != nil {
		return err
	}
	defer func() {
		if e := i.run(nil, "umount", mnt); err == nil {
			err = e
		}
	}()
	return fn(mnt)
}

// plan is what one installation writes.
type installPlan struct {
	pkg                string // the upgrade package on the installer medium
	manifest           upgradeManifest
	disk               string
	size               uint64
	id                 uint32
	parts              []diskPart
	boot, slotA, slotB string // partition devices
	bootID             string // of the FAT file system, "1234-ABCD"
	roots              bootRoots
}

func (i *installer) plan(d diskInfo) (installPlan, error) {
	p := installPlan{pkg: filepath.Join(i.media, livePackage), disk: filepath.Join(i.dev, d.Name), size: d.Bytes,
		roots: bootRoots{A: "UUID=" + newUUID(), B: "UUID=" + newUUID()}}
	var err error
	if p.parts, err = planLayout(d.Bytes, defaultBootMB, defaultSlotMB); err != nil {
		return p, err
	}
	p.parts[0].Type = partESP
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return p, err
	}
	p.id = binary.LittleEndian.Uint32(r[:4])
	h := strings.ToUpper(hex.EncodeToString(r[4:]))
	p.bootID = h[:4] + "-" + h[4:]
	s := bootSlot{Disk: p.disk}
	p.boot, p.slotA, p.slotB = s.part("1"), s.part("2"), s.part("3")
	return p, nil
}

// table is the partition table; only a finished disk has an active partition.
func (p installPlan) table(active bool) []byte {
	parts := slices.Clone(p.parts)
	parts[0].Active = active
	return encodeMBRTable(parts, p.id)
}

// install writes the system to d. Whatever fails, the step is named and the
// disk is left unbootable.
func (i *installer) install(ctx context.Context, d diskInfo) error {
	var p installPlan
	written := false
	steps := []struct {
		name string
		run  func() error
	}{
		{"Checking the system image", func() error {
			var err error
			if p, err = i.plan(d); err != nil {
				return err
			}
			if p.manifest, _, err = checkPackage(p.pkg); err != nil {
				return err
			}
			if !slices.Contains(p.manifest.Features, featureUUIDRoot) {
				return errors.New("the package on the installer medium cannot run from an installed disk")
			}
			for _, f := range []string{efiLoader, mbrBootCode} {
				if !fileExists(filepath.Join(i.root, f)) {
					return fmt.Errorf("/%s is missing from the live system", f)
				}
			}
			return nil
		}},
		{"Checking the configuration", func() error {
			_, err := loadConfig(filepath.Join(i.root, "etc", "bgprouter", "config.json"))
			return err
		}},
		{"Partitioning", func() error {
			written = true
			if err := i.erase(p.disk, p.size); err != nil {
				return err
			}
			if err := i.writeAt(p.disk, mbrTableOffset, p.table(false)); err != nil {
				return err
			}
			return i.rereadTable(p.disk, []string{p.boot, p.slotA, p.slotB})
		}},
		{"Formatting", func() error {
			if err := i.run(nil, "mkfs.vfat", "-F", "32", "-n", "BGPBOOT", "-i", strings.ReplaceAll(p.bootID, "-", ""), p.boot); err != nil {
				return err
			}
			// slot b stays empty until the first upgrade
			if err := i.writeAt(p.slotB, 0, make([]byte, eraseBytes)); err != nil {
				return err
			}
			return i.run(nil, "mkfs.ext4", "-q", "-F", "-L", "bgp-a", "-U", strings.TrimPrefix(p.roots.A, "UUID="), p.slotA)
		}},
		{"Copying the system", func() error { return i.copySystem(p) }},
		{"Verifying", func() error { return i.verifyDisk(p) }},
		{"Installing the boot loaders", func() error { return i.makeBootable(p) }},
	}
	for _, s := range steps {
		fmt.Fprintf(i.out, "%s...\n", s.name)
		err := ctx.Err()
		if err == nil {
			err = s.run()
		}
		if err == nil {
			err = ctx.Err() // interrupted during the step
		}
		if err != nil {
			err = fmt.Errorf("installation failed at %q: %w", strings.ToLower(s.name), err)
			if !written {
				return fmt.Errorf("%w\nNothing was written to %s", err, d.Name)
			}
			if e := i.erase(p.disk, p.size); e != nil {
				return fmt.Errorf("%w\n%s could not be erased (%v): do not boot from it", err, d.Name, e)
			}
			_ = i.run(nil, "blockdev", "--rereadpt", p.disk)
			return fmt.Errorf("%w\nThe partition table of %s was erased; it does not boot", err, d.Name)
		}
	}
	fmt.Fprintf(i.out, "\nInstalled version %s on %s (%s).\nRemove the USB stick or CD/DVD, then type \"reboot\".\n",
		p.manifest.Version, d.Name, sizeText(d.Bytes))
	return nil
}

// copySystem fills the boot partition, except for the loaders, and slot a.
func (i *installer) copySystem(p installPlan) error {
	return i.mounted(p.boot, "vfat", "rw", func(boot string) error {
		bootDir := filepath.Join(boot, "a")
		for _, dir := range []string{bootDir, filepath.Join(boot, "images")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		err := i.mounted(p.slotA, "ext4", "rw", func(mnt string) error {
			f, err := os.Open(p.pkg)
			if err != nil {
				return err
			}
			defer f.Close()
			if _, err := readPackage(f, i.unpack(mnt, bootDir)); err != nil {
				return err
			}
			if err := writeFstab(mnt, p.roots.A, "UUID="+p.bootID); err != nil {
				return err
			}
			// the live system's configuration and passwords, edited or not
			for _, keep := range persistent {
				if err := copyTree(filepath.Join(i.root, keep), filepath.Join(mnt, keep)); err != nil {
					return err
				}
			}
			return copyPasswords(filepath.Join(i.root, "etc", "shadow"), filepath.Join(mnt, "etc", "shadow"))
		})
		if err != nil {
			return err
		}
		for name, content := range map[string][]byte{
			"a/version":    []byte(p.manifest.Version + "\n"),
			"syslinux.cfg": []byte(syslinuxConfig(p.roots, installedModules, installedConsoles)),
			"grub.cfg":     []byte(grubConfig(p.roots, installedModules, installedConsoles)),
			"default.cfg":  []byte(grubDefault("a")),
			"grubenv":      grubEnv(nil),
		} {
			if err := writeFileSync(filepath.Join(boot, name), content); err != nil {
				return err
			}
		}
		return nil
	})
}

// verifyDisk reads back what copySystem wrote, from the disk rather than the
// page cache.
func (i *installer) verifyDisk(p installPlan) error {
	_ = i.run(nil, "sync")
	_ = os.WriteFile(filepath.Join(i.proc, "sys", "vm", "drop_caches"), []byte("3\n"), 0o200)
	got, err := i.readAt(p.disk, mbrTableOffset, sectorSize-mbrTableOffset)
	if err != nil || !bytes.Equal(got, p.table(false)) {
		return fmt.Errorf("the partition table was not stored: %v", err)
	}
	return i.mounted(p.boot, "vfat", "ro", func(boot string) error {
		for _, name := range []string{"vmlinuz", "initramfs"} {
			sum, err := fileSHA256(filepath.Join(boot, "a", name))
			if err != nil {
				return err
			}
			if sum != p.manifest.Files[name].SHA256 {
				return fmt.Errorf("%s was not stored correctly", name)
			}
		}
		return i.mounted(p.slotA, "ext4", "ro", func(mnt string) error { return verifyRoot(p.pkg, mnt) })
	})
}

func fileSHA256(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

// verifyRoot compares every file and link of the package's root file system
// with the one in mnt, apart from those the installer replaces.
func verifyRoot(pkg, mnt string) error {
	f, err := os.Open(pkg)
	if err != nil {
		return err
	}
	defer f.Close()
	outer := tar.NewReader(f)
	for {
		h, err := outer.Next()
		if err != nil {
			return fmt.Errorf("no root file system in the package: %w", err)
		}
		if h.Name == "rootfs.tar.gz" {
			break
		}
	}
	z, err := gzip.NewReader(outer)
	if err != nil {
		return err
	}
	in := tar.NewReader(z)
	replaced := append([]string{"etc/fstab", "etc/shadow"}, persistent...)
	for {
		h, err := in.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if slices.ContainsFunc(replaced, func(r string) bool { return name == r || strings.HasPrefix(name, r+"/") }) {
			continue
		}
		file := filepath.Join(mnt, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeSymlink:
			if t, err := os.Readlink(file); err != nil || t != h.Linkname {
				return fmt.Errorf("/%s was not stored correctly", name)
			}
		case tar.TypeReg:
			want := sha256.New()
			if _, err := io.Copy(want, in); err != nil {
				return err
			}
			if got, err := fileSHA256(file); err != nil || got != hex.EncodeToString(want.Sum(nil)) {
				return fmt.Errorf("/%s was not stored correctly", name)
			}
		}
	}
}

// makeBootable writes the UEFI loader and syslinux, then the boot code and the
// active flag.
func (i *installer) makeBootable(p installPlan) error {
	loader, err := os.ReadFile(filepath.Join(i.root, efiLoader))
	if err != nil {
		return err
	}
	code, err := os.ReadFile(filepath.Join(i.root, mbrBootCode))
	if err != nil {
		return err
	}
	// the removable-media path, which needs no entry in the firmware's variables
	err = i.mounted(p.boot, "vfat", "rw", func(boot string) error {
		dir := filepath.Join(boot, "EFI", "BOOT")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		return writeFileSync(filepath.Join(dir, "BOOTX64.EFI"), loader)
	})
	if err != nil {
		return err
	}
	if err := i.run(nil, "syslinux", "--install", p.boot); err != nil {
		return err
	}
	// the installer changes the boot sector but not FAT32's backup copy of it
	sector, err := i.readAt(p.boot, 0, sectorSize)
	if err != nil {
		return err
	}
	if err := i.writeAt(p.boot, 6*sectorSize, sector); err != nil {
		return err
	}
	if err := i.writeAt(p.disk, 0, code[:min(len(code), mbrTableOffset)]); err != nil {
		return err
	}
	if err := i.writeAt(p.disk, mbrTableOffset, p.table(true)); err != nil {
		return err
	}
	return i.run(nil, "sync")
}

// imageLayout is "bgprouter system image-layout IMAGE BOOTDIR [BOOT_MB SLOT_MB]",
// for vm/mkimage.sh: it sizes IMAGE, writes its partition table, writes
// syslinux.cfg into BOOTDIR and prints where the partitions are.
func imageLayout(args []string, out io.Writer) error {
	usage := errors.New("usage: bgprouter system image-layout IMAGE BOOTDIR [BOOT_MB SLOT_MB]")
	mb := [2]int{defaultBootMB, defaultSlotMB}
	if len(args) != 2 && len(args) != 4 {
		return usage
	}
	for n, a := range args[2:] {
		v, err := strconv.Atoi(a)
		if err != nil {
			return usage
		}
		mb[n] = v
	}
	parts, err := planLayout(0, mb[0], mb[1])
	if err != nil {
		return err
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(parts[2].Start+parts[2].Sectors) * sectorSize); err != nil {
		return err
	}
	if _, err := f.WriteAt(encodeMBRTable(parts, binary.LittleEndian.Uint32(id[:])), mbrTableOffset); err != nil {
		return err
	}
	cfg := syslinuxConfig(bootRoots{A: "/dev/sda2", B: "/dev/sda3"}, imageModules, imageConsoles)
	if err := os.WriteFile(filepath.Join(args[1], "syslinux.cfg"), []byte(cfg), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "BOOT_START=%d\nBOOT_SECTORS=%d\nA_START=%d\nSLOT_SECTORS=%d\n",
		parts[0].Start, parts[0].Sectors, parts[1].Start, parts[1].Sectors)
	return f.Sync()
}
