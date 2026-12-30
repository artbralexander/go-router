package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const testGB = 1_000_000_000

func TestPlanLayout(t *testing.T) {
	// the VM images: the sizes they have always had
	p, err := planLayout(0, defaultBootMB, defaultSlotMB)
	if err != nil {
		t.Fatal(err)
	}
	want := []diskPart{
		{Start: 2048, Sectors: 512 * 2048, Type: partFAT32, Active: true},
		{Start: 2048 + 512*2048, Sectors: 640 * 2048, Type: partLinux},
		{Start: 2048 + 1152*2048, Sectors: 640 * 2048, Type: partLinux},
	}
	for i := range want {
		if p[i] != want[i] {
			t.Errorf("image partition %d: %+v, want %+v", i+1, p[i], want[i])
		}
	}
	// a disk: the same boot partition, and two equal slots that fill the rest
	for _, size := range []uint64{minDiskBytes(defaultBootMB, defaultSlotMB), 8 * testGB, 256 * testGB, 8000 * testGB} {
		p, err := planLayout(size, defaultBootMB, defaultSlotMB)
		if err != nil {
			t.Fatal(size, err)
		}
		a, b := p[1], p[2]
		end := uint64(b.Start) + uint64(b.Sectors)
		if p[0] != want[0] || a.Start != want[1].Start || a.Sectors != b.Sectors || b.Start != a.Start+a.Sectors {
			t.Errorf("%d: %+v", size, p)
		}
		if a.Sectors < 640*2048 || a.Sectors%2048 != 0 || end*sectorSize > size || end > 1<<32-1 {
			t.Errorf("%d: slots of %d sectors ending at %d", size, a.Sectors, end)
		}
		if size < 2000*testGB && size-end*sectorSize > 3<<20 {
			t.Errorf("%d: %d bytes left unused", size, size-end*sectorSize)
		}
	}
	if _, err := planLayout(minDiskBytes(defaultBootMB, defaultSlotMB)-1, defaultBootMB, defaultSlotMB); err == nil {
		t.Error("a disk that is too small was accepted")
	}
	if _, err := planLayout(0, 0, 640); err == nil {
		t.Error("an empty partition was accepted")
	}
}

func TestEncodeMBRTable(t *testing.T) {
	b := encodeMBRTable([]diskPart{{Start: 2048, Sectors: 1048576, Type: partESP, Active: true},
		{Start: 1050624, Sectors: 1310720, Type: partLinux}, {Start: 40_000_000, Sectors: 100, Type: partLinux}}, 0x11223344)
	if len(b) != 72 || mbrTableOffset+len(b) != 512 {
		t.Fatal(len(b))
	}
	// disk signature, then the first entry: active, CHS 0/32/33, type EF
	want := []byte{0x44, 0x33, 0x22, 0x11, 0, 0, 0x80, 0x20, 0x21, 0x00, 0xef}
	if !bytes.Equal(b[:len(want)], want) {
		t.Errorf("% x", b[:len(want)])
	}
	e := func(i int) []byte { return b[6+16*i:][:16] }
	if binary.LittleEndian.Uint32(e(0)[8:]) != 2048 || binary.LittleEndian.Uint32(e(1)[12:]) != 1310720 || e(1)[0] != 0 || e(1)[4] != 0x83 {
		t.Errorf("% x % x", e(0), e(1))
	}
	if !bytes.Equal(e(2)[1:4], []byte{254, 0xff, 0xff}) {
		t.Errorf("an address beyond CHS: % x", e(2)[1:4])
	}
	if !bytes.Equal(e(3), make([]byte, 16)) || b[70] != 0x55 || b[71] != 0xaa {
		t.Errorf("% x", b[54:])
	}
}

func TestBootConfigs(t *testing.T) {
	r := bootRoots{A: "UUID=aaaa", B: "UUID=bbbb"}
	cfg := syslinuxConfig(r, installedModules, installedConsoles)
	if slotRoot(cfg, "a") != "UUID=aaaa" || slotRoot(cfg, "b") != "UUID=bbbb" || slotRoot(cfg, "c") != "" {
		t.Error(cfg)
	}
	if bootDefaultRE.FindStringSubmatch(cfg)[1] != "a" || !bootOnErrorRE.MatchString(cfg) {
		t.Error("upgrades cannot change the default:", cfg)
	}
	img := syslinuxConfig(bootRoots{A: "/dev/sda2", B: "/dev/sda3"}, imageModules, imageConsoles)
	if !strings.Contains(img, "APPEND root=/dev/sda3 bgpslot=b rootfstype=ext4 modules=ext4,hv_storvsc,sd-mod panic=10 kexec_load_disabled=0 console=tty0 console=ttyS0,115200 quiet\n") {
		t.Error("the VM images' command line changed:", img)
	}
	g := grubConfig(r, installedModules, installedConsoles)
	for _, s := range []string{"source /default.cfg", "save_env -f /grubenv next_entry", `[ "$default" = b ]; then set fallback=1; else set fallback=0; fi`,
		"--id b {\n  linux /b/vmlinuz root=UUID=bbbb bgpslot=b", "initrd /a/initramfs"} {
		if !strings.Contains(g, s) {
			t.Errorf("grub.cfg lacks %q:\n%s", s, g)
		}
	}
	env := grubEnv(map[string]string{"next_entry": "b"})
	if len(env) != 1024 || !strings.HasPrefix(string(env), "# GRUB Environment Block\nnext_entry=b\n#") || len(grubEnv(nil)) != 1024 {
		t.Errorf("%d %q", len(env), env[:60])
	}
	id := newUUID()
	if len(id) != 36 || id[14] != '4' || id == newUUID() {
		t.Error(id)
	}
}

func TestDiskRefusals(t *testing.T) {
	ok := diskInfo{Name: "sda", Bytes: 8 * testGB, Parts: []string{"sda1"}}
	boot, mounted, ro, small := ok, ok, ok, ok
	boot.Name, boot.Boot, boot.Parts = "sdb", true, nil
	mounted.Name, mounted.InUse, mounted.Parts = "sdc", "a file system on it is mounted", nil
	ro.Name, ro.ReadOnly, ro.Parts = "sdd", true, nil
	small.Name, small.Bytes, small.Parts = "sde", testGB, nil
	big := ok
	big.Name, big.BlockSize, big.Parts = "sdf", 4096, nil
	disks := []diskInfo{ok, boot, mounted, ro, small, big}
	if c := candidateDisks(disks); len(c) != 1 || c[0].Name != "sda" {
		t.Error(c)
	}
	for name, why := range map[string]string{"sdb": "booted from it", "sdc": "mounted", "/dev/sdd": "read-only",
		"sde": "too small", "sdf": "4096-byte sectors", "sdz": "no such disk", "sda1": "is a partition", "": "no such disk"} {
		if _, err := chooseDisk(disks, name); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %v, want %q", name, err, why)
		}
	}
	if d, err := chooseDisk(disks, " /dev/sda\n"); err != nil || d.Name != "sda" {
		t.Error(d, err)
	}
	for path, want := range map[string]string{
		"/sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/host6/block/sda": "usb",
		"/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/block/sda":     "sata",
		"/sys/devices/pci0000:00/virtio2/block/vda":                     "virtio",
		"/sys/devices/LNXSYSTM:00/VMBUS:00/host0/block/sda":             "hyper-v",
		"/sys/devices/whatever":                                         "scsi",
	} {
		if got := diskTransport("sda", path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	if diskTransport("nvme0n1", "/sys/x") != "nvme" || diskTransport("mmcblk0", "/sys/x") != "mmc" {
		t.Error("nvme or mmc")
	}
}

// fakeDisk adds a disk and its partitions to a fake /sys/block.
func fakeDisk(t *testing.T, sys, name string, bytes uint64, parts ...string) {
	t.Helper()
	w := func(p, s string) {
		t.Helper()
		p = filepath.Join(sys, name, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("size", strconv.FormatUint(bytes/512, 10)+"\n")
	w("ro", "0\n")
	w("device/model", "Model "+name+"  \n")
	for _, p := range parts {
		w(p+"/partition", "1\n")
	}
}

func TestScanDisks(t *testing.T) {
	sys := t.TempDir()
	fakeDisk(t, sys, "sda", 8*testGB, "sda1")
	fakeDisk(t, sys, "sdb", 8*testGB, "sdb1", "sdb2")
	fakeDisk(t, sys, "nvme0n1", 256*testGB, "nvme0n1p1")
	fakeDisk(t, sys, "sdc", 8*testGB)
	fakeDisk(t, sys, "mmcblk0", 8*testGB, "mmcblk0p1")
	fakeDisk(t, sys, "loop0", testGB)
	fakeDisk(t, sys, "sr0", testGB)
	fakeDisk(t, sys, "sdd", 0) // a card reader without a card
	fakeDisk(t, sys, "sde", 8*testGB)
	if err := os.MkdirAll(filepath.Join(sys, "sde", "queue"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "sde", "queue", "logical_block_size"), []byte("4096\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sys, "mmcblk0", "mmcblk0p1", "holders", "md0"), 0o755); err != nil {
		t.Fatal(err)
	}
	disks, err := scanDisks(sys, "tmpfs /run tmpfs rw 0 0\n/dev/sdb2 /mnt ext4 rw 0 0\n",
		"Filename Type\n/dev/nvme0n1p1 partition 1 0 -1\n", "sda1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range disks {
		got[d.Name] = d.refusal()
	}
	want := map[string]string{"sda": "the live system was booted from it", "sdb": "a file system on it is mounted",
		"nvme0n1": "it holds active swap", "mmcblk0": "it is part of md0 (RAID or volume group)", "sdc": "",
		"sde": "it has 4096-byte sectors, the layout needs 512"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for n, why := range want {
		if got[n] != why {
			t.Errorf("%s: %q, want %q", n, got[n], why)
		}
	}
	for _, d := range disks {
		if d.Name == "sdc" && (d.Bytes != 8*testGB || d.Model != "Model sdc" || !strings.Contains(d.String(), "8.0 GB")) {
			t.Errorf("%+v %s", d, d)
		}
	}
}

// installPackage is a package with a root file system the fake tar unpacks.
func installPackage(t *testing.T, version string, features []string) []byte {
	t.Helper()
	tarball := func(files map[string]string, compress bool) []byte {
		var buf bytes.Buffer
		var out io.Writer = &buf
		z := gzip.NewWriter(&buf)
		if compress {
			out = z
		}
		w := tar.NewWriter(out)
		for _, n := range sortedKeys(files) {
			if err := w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n]))}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(files[n]))
		}
		_ = w.Close()
		if compress {
			_ = z.Close()
		}
		return buf.Bytes()
	}
	files := map[string][]byte{"vmlinuz": []byte("kernel"), "initramfs": []byte("initramfs"),
		"rootfs.tar.gz": tarball(map[string]string{"./bin/router": "binary", "./etc/bgprouter/config.json": "{}",
			"./etc/shadow": "root:image:1:::::\nsshd:!:1:::::\n", "./etc/fstab": "/dev/sda2 / ext4\n"}, true)}
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: version, Features: features, Files: map[string]packageFile{}}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, b []byte) {
		_ = w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))})
		_, _ = w.Write(b)
	}
	for n, b := range files {
		sum := sha256.Sum256(b)
		m.Files[n] = packageFile{Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
	}
	mj, _ := json.Marshal(m)
	add("manifest.json", mj)
	for _, n := range packageMembers {
		add(n, files[n])
	}
	_ = w.Close()
	return buf.Bytes()
}

// memDisk stands for disk devices: the pages that were written, by device.
type memDisk map[string]map[int64]*[4096]byte

func (m memDisk) each(dev string, off int64, n int, fn func(page *[4096]byte, from, at, size int)) {
	if m[dev] == nil {
		m[dev] = map[int64]*[4096]byte{}
	}
	for done := 0; done < n; {
		at := off + int64(done)
		page, from := at/4096, int(at%4096)
		if m[dev][page] == nil {
			m[dev][page] = new([4096]byte)
		}
		size := min(4096-from, n-done)
		fn(m[dev][page], from, done, size)
		done += size
	}
}

func (m memDisk) write(dev string, off int64, b []byte) error {
	m.each(dev, off, len(b), func(p *[4096]byte, from, at, size int) { copy(p[from:from+size], b[at:]) })
	return nil
}

func (m memDisk) read(dev string, off int64, n int) ([]byte, error) {
	b := make([]byte, n)
	m.each(dev, off, n, func(p *[4096]byte, from, at, size int) { copy(b[at:at+size], p[from:]) })
	return b, nil
}

type testInstaller struct {
	*installer
	mem   memDisk
	cmds  []string
	fail  string
	disk  string // the file standing for /dev/sda
	saved map[string]string
	out   *bytes.Buffer
}

// newTestInstaller is a live system booted from sdb with a blank 4 GB disk sda.
// The disk is in memory; mounting a partition shows a directory.
func newTestInstaller(t *testing.T) *testInstaller {
	t.Helper()
	d := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		p = filepath.Join(d, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("root/etc/bgprouter-live", "sdb\n")
	write("root/etc/bgprouter/config.json", `{"hostname":"edited","router_id":"10.0.0.1"}`)
	write("root/etc/shadow", "root:changed:1:::::\nlinux:changed2:1:::::\n")
	write("root/usr/share/bgprouter/BOOTX64.EFI", "efi loader")
	write("root/usr/share/syslinux/mbr.bin", strings.Repeat("M", 440))
	write("media/bgprouter.upg", string(installPackage(t, "3.0", []string{featureUUIDRoot})))
	fakeDisk(t, filepath.Join(d, "sys"), "sda", 4*testGB)
	fakeDisk(t, filepath.Join(d, "sys"), "sdb", testGB*16)
	s := &testInstaller{mem: memDisk{}, disk: filepath.Join(d, "dev", "sda"), saved: map[string]string{}, out: &bytes.Buffer{}}
	_ = s.mem.write(s.disk, 0, []byte("old contents"))
	s.installer = &installer{dev: filepath.Join(d, "dev"), proc: filepath.Join(d, "proc"), media: filepath.Join(d, "media"), out: s.out,
		writeAt: s.mem.write, readAt: s.mem.read,
		upgrader: &upgrader{root: filepath.Join(d, "root"), work: filepath.Join(d, "work"), sys: filepath.Join(d, "sys")}}
	mounted := map[string]string{}
	s.run = func(stdin io.Reader, name string, args ...string) error {
		c := strings.ReplaceAll(filepath.ToSlash(name+" "+strings.Join(args, " ")), filepath.ToSlash(d), "")
		s.cmds = append(s.cmds, c)
		if s.fail != "" && strings.HasPrefix(c, s.fail) {
			return errors.New("broken")
		}
		last := ""
		if len(args) > 0 {
			last = args[len(args)-1]
		}
		switch name {
		case "blockdev": // the partitions appear
			for _, p := range []string{"sda1", "sda2", "sda3"} {
				write("dev/"+p, "") // the device node
			}
		case "mount":
			dev := filepath.Base(args[len(args)-2])
			mounted[last] = filepath.Join(d, "fs", dev)
			_ = os.MkdirAll(mounted[last], 0o755)
			return copyTree(mounted[last], last)
		case "umount":
			fs := mounted[last]
			if err := os.RemoveAll(fs); err != nil {
				return err
			}
			err := copyTree(last, fs)
			_ = os.RemoveAll(last)
			return err
		case "tar":
			z, err := gzip.NewReader(stdin)
			if err != nil {
				return err
			}
			r := tar.NewReader(z)
			for {
				h, err := r.Next()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				p := filepath.Join(last, filepath.FromSlash(h.Name))
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				b, _ := io.ReadAll(r)
				if err := os.WriteFile(p, b, 0o644); err != nil {
					return err
				}
			}
		}
		return nil
	}
	s.saved["dir"] = d
	return s
}

func (s *testInstaller) file(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.saved["dir"], filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sector0 is the first sector of the disk.
func (s *testInstaller) sector0(t *testing.T) []byte {
	t.Helper()
	b, err := s.mem.read(s.disk, 0, 512)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s *testInstaller) command(args []string, answers string) error {
	return s.installer.command(context.Background(), args, bufio.NewReader(strings.NewReader(answers)))
}

func TestInstall(t *testing.T) {
	s := newTestInstaller(t)
	if err := s.command(nil, "sda\nsda\n"); err != nil {
		t.Fatal(err, s.out, s.cmds)
	}
	out := s.out.String()
	if !strings.Contains(out, "Not offered: sdb (the live system was booted from it)") || !strings.Contains(out, "Model sda") ||
		!strings.Contains(out, "Installed version 3.0 on sda") || !strings.Contains(out, "reboot") {
		t.Error(out)
	}
	mbr := s.sector0(t)
	if mbr[0] != 'M' || mbr[439] != 'M' || mbr[446] != 0x80 || mbr[450] != partESP || mbr[510] != 0x55 {
		t.Errorf("boot code and table: % x", mbr[440:])
	}
	cfg := s.file(t, "fs/sda1/syslinux.cfg")
	a, b := slotRoot(cfg, "a"), slotRoot(cfg, "b")
	if !strings.HasPrefix(a, "UUID=") || a == b || !strings.Contains(s.file(t, "fs/sda1/grub.cfg"), a) {
		t.Error(cfg)
	}
	fstab := s.file(t, "fs/sda2/etc/fstab")
	if !strings.HasPrefix(fstab, a+" / ext4") || !strings.Contains(fstab, "\nUUID=") || strings.Contains(fstab, "/dev/") {
		t.Error(fstab)
	}
	if got := s.file(t, "fs/sda2/etc/bgprouter/config.json"); !strings.Contains(got, "edited") {
		t.Error("the live configuration was not carried over:", got)
	}
	if got := s.file(t, "fs/sda2/etc/shadow"); got != "root:changed:1:::::\nsshd:!:1:::::\n" {
		t.Errorf("%q", got)
	}
	for p, want := range map[string]string{"fs/sda1/a/version": "3.0\n", "fs/sda1/a/vmlinuz": "kernel",
		"fs/sda1/default.cfg": "set default=a\n", "fs/sda1/EFI/BOOT/BOOTX64.EFI": "efi loader"} {
		if got := s.file(t, p); got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
	order := strings.Join(s.cmds, "\n")
	if strings.Index(order, "syslinux --install /dev/sda1") < strings.LastIndex(order, "tar -xzf") || !strings.Contains(order, "mkfs.ext4 -q -F -L bgp-a -U "+a[5:]+" /dev/sda2") {
		t.Error(order)
	}
}

func TestInstallFailureLeavesNoBootableDisk(t *testing.T) {
	for _, fail := range []string{"mkfs.vfat", "mkfs.ext4", "tar ", "syslinux "} {
		s := newTestInstaller(t)
		s.fail = fail
		err := s.command([]string{"sda", "--yes"}, "")
		if err == nil || !strings.Contains(err.Error(), "installation failed at") || !strings.Contains(err.Error(), "erased") {
			t.Errorf("%s: %v", fail, err)
			continue
		}
		if !bytes.Equal(s.sector0(t), make([]byte, 512)) {
			t.Errorf("%s: the disk still has a partition table or boot code", fail)
		}
	}
}

func TestInstallRefusals(t *testing.T) {
	s := newTestInstaller(t)
	for _, c := range []struct {
		args    []string
		answers string
		want    string
	}{
		{[]string{"sdb", "--yes"}, "", "booted from it"},
		{[]string{"sdq", "--yes"}, "", "no such disk"},
		{[]string{"--yes"}, "", "needs the disk"},
		{[]string{"sda", "extra"}, "", "usage"},
		{[]string{"sda"}, "yes\n", "cancelled"},
		{nil, "\n", "cancelled"},
		{nil, "sda\n", "cancelled"},
	} {
		if err := s.command(c.args, c.answers); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v %q: %v, want %q", c.args, c.answers, err, c.want)
		}
	}
	// a damaged or outdated package is found before the disk is touched
	for want, pkg := range map[string][]byte{"not an upgrade package": []byte("junk"), "cannot run from an installed disk": installPackage(t, "1.0", nil)} {
		if err := os.WriteFile(filepath.Join(s.media, livePackage), pkg, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.command([]string{"sda", "--yes"}, ""); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Nothing was written") {
			t.Error(err)
		}
	}
	if string(s.sector0(t)[:12]) != "old contents" || len(s.cmds) != 0 {
		t.Error("a refused installation touched the disk:", s.cmds)
	}
	// not on the live system
	if err := os.Remove(filepath.Join(s.root, liveMarker)); err != nil {
		t.Fatal(err)
	}
	if err := s.command([]string{"sda", "--yes"}, ""); err == nil || !strings.Contains(err.Error(), "bgprouter.iso") {
		t.Error(err)
	}
}

func TestImageLayout(t *testing.T) {
	d := t.TempDir()
	img := filepath.Join(d, "img")
	var out bytes.Buffer
	if err := imageLayout([]string{img, d, "512", "640"}, &out); err != nil {
		t.Fatal(err)
	}
	if want := "BOOT_START=2048\nBOOT_SECTORS=1048576\nA_START=1050624\nSLOT_SECTORS=1310720\n"; out.String() != want {
		t.Error(out.String())
	}
	if i, err := os.Stat(img); err != nil || i.Size() != (2048+1048576+2*1310720)*512 {
		t.Error(err)
	}
	b, err := readDevice(img, 446, 66)
	if err != nil || b[0] != 0x80 || b[4] != partFAT32 || b[64] != 0x55 {
		t.Error(b, err)
	}
	if cfg, err := os.ReadFile(filepath.Join(d, "syslinux.cfg")); err != nil || slotRoot(string(cfg), "b") != "/dev/sda3" {
		t.Error(string(cfg), err)
	}
	for _, bad := range [][]string{{img}, {img, d, "x", "640"}} {
		if imageLayout(bad, io.Discard) == nil {
			t.Error(bad)
		}
	}
}

func TestUpgradeOnInstalledDisk(t *testing.T) {
	s := newTestSystem(t)
	// an NVMe disk booted by UUID: the device comes from what is mounted on /
	s.slots = map[string]string{"/dev/nvme0n1p2": s.slots["/dev/sda2"], "/dev/nvme0n1p3": s.slots["/dev/sda3"]}
	s.mounts, s.efi = filepath.Join(s.root, "mountinfo"), filepath.Join(s.root, "efi")
	s.write(t, s.cmdline, "root=UUID=aaaa bgpslot=a quiet")
	s.write(t, s.mounts, "20 1 259:2 / / rw,noatime - ext4 /dev/root rw\n")
	s.write(t, filepath.Join(s.sys, "nvme0n1", "nvme0n1p2", "dev"), "259:2\n")
	cfg := syslinuxConfig(bootRoots{A: "UUID=aaaa", B: "UUID=bbbb"}, installedModules, installedConsoles)
	s.write(t, filepath.Join(s.boot, "syslinux.cfg"), cfg)
	s.write(t, filepath.Join(s.boot, "default.cfg"), grubDefault("a"))
	s.write(t, filepath.Join(s.boot, "grubenv"), string(grubEnv(nil)))
	s.write(t, filepath.Join(s.root, "etc", "fstab"), "UUID=aaaa / ext4 x 0 1\nUUID=1234-ABCD /boot vfat defaults 0 2\n")
	run, err := s.running()
	if err != nil || run != (bootSlot{"a", "/dev/nvme0n1"}) {
		t.Fatal(run, err)
	}

	// an image from before the installer could not boot from this disk
	s.write(t, filepath.Join(s.flash(), "old.upg"), string(testPackage(t, "1.0", false)))
	if err := s.install(context.Background(), "flash:old.upg", installOptions{}, io.Discard); err == nil || !strings.Contains(err.Error(), "older than the installer") {
		t.Fatal(err)
	}
	if len(s.cmds) != 0 {
		t.Fatal(s.cmds)
	}

	s.write(t, filepath.Join(s.flash(), "new.upg"), string(installPackage(t, "4.0", []string{featureUUIDRoot})))
	s.run = wrapTar(s)
	s.write(t, s.efi+"/x", "") // booted by UEFI
	if err := s.install(context.Background(), "flash:new.upg", installOptions{}, io.Discard); err != nil {
		t.Fatal(err, s.cmds)
	}
	all := strings.Join(s.cmds, "\n")
	if !strings.Contains(all, "mkfs.ext4 -q -F -L bgp-b -U bbbb /dev/nvme0n1p3") || strings.Contains(all, "extlinux") {
		t.Error(all)
	}
	fstab := readTrimmed(filepath.Join(s.slots["/dev/nvme0n1p3"], "etc", "fstab"))
	if fstab != "UUID=bbbb / ext4 defaults,noatime 0 1\nUUID=1234-ABCD /boot vfat defaults 0 2" {
		t.Error(fstab)
	}
	if env := readTrimmed(filepath.Join(s.boot, "grubenv")); !strings.Contains(env, "next_entry=b\n") {
		t.Error("GRUB is not told to boot slot b once:", env[:60])
	}
	// committing the new slot changes both loaders' defaults
	if err := s.setDefault("b"); err != nil {
		t.Fatal(err)
	}
	if readTrimmed(filepath.Join(s.boot, "default.cfg")) != "set default=b" || s.defaultSlot() != "b" {
		t.Error("defaults:", s.defaultSlot())
	}
	// booted by BIOS, syslinux is told instead
	if err := os.RemoveAll(s.efi); err != nil {
		t.Fatal(err)
	}
	if err := s.bootOnce("b"); err != nil || !strings.HasPrefix(s.cmds[len(s.cmds)-1], "extlinux --once=b") {
		t.Error(err, s.cmds)
	}
}

// wrapTar makes the upgrade rig accept a real rootfs.tar.gz.
func wrapTar(s *testSystem) func(io.Reader, string, ...string) error {
	run := s.run
	return func(stdin io.Reader, name string, args ...string) error {
		if name == "tar" {
			_, _ = io.Copy(io.Discard, stdin)
			return nil
		}
		return run(stdin, name, args...)
	}
}
