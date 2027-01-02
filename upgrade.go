package main

// ============================================================================
// System upgrades of the VM image. The disk holds two system slots ("a" and
// "b") and a boot partition that is also flash:. A new image is written to the
// slot that is not running, booted once on trial, and made the default only if
// the router comes up healthy; otherwise the next boot returns to the old one.
// ============================================================================

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// upgradeManifest is manifest.json, the first member of an upgrade package (a tar).
type upgradeManifest struct {
	Format   int                    `json:"format"`
	Product  string                 `json:"product"`
	Version  string                 `json:"version"`
	Features []string               `json:"features,omitempty"`
	Files    map[string]packageFile `json:"files"`
	// Built is when the image was made, in Unix seconds: signed packages are ordered by
	// it, because a version name says nothing about age. See upgrade_sign.go.
	Built      int64              `json:"built,omitempty"`
	Signatures []packageSignature `json:"signatures,omitempty"`
	// Patch is set when the package holds a kernel live patch (livepatch.go).
	Patch *patchInfo `json:"patch,omitempty"`
}

// maxManifest bounds manifest.json; releases since the first package format read no more.
const maxManifest = 64 << 10

// featureUUIDRoot marks a system that runs from a disk whose kernel command line
// names the slot by file system UUID, which installed disks do.
const featureUUIDRoot = "uuid-root"

type packageFile struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

var packageMembers = []string{"vmlinuz", "initramfs", "rootfs.tar.gz"}

var flashNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)

var bootDefaultRE = regexp.MustCompile(`(?m)^DEFAULT[ \t]+(\S+)`)

// ONERROR is what the boot loader runs when a kernel cannot be loaded.
var bootOnErrorRE = regexp.MustCompile(`(?m)^ONERROR[ \t]+\S+`)

// upgrader works on the running system. The fields are replaced by tests.
type upgrader struct {
	boot    string // mount point of the boot partition
	root    string // "/" of the running system
	work    string // where other file systems are mounted
	cmdline string // /proc/cmdline
	bootID  string // /proc/sys/kernel/random/boot_id
	sys     string // /sys/block
	mounts  string // /proc/self/mountinfo
	efi     string // /sys/firmware/efi, present when booted by UEFI
	kexec   string // /proc/sys/kernel/kexec_load_disabled
	run     func(stdin io.Reader, name string, args ...string) error
	version string                      // of the router that runs; see upgrade_slots.go
	probe   func(program string) string // the version that a program of ours names

	mu sync.Mutex // one change at a time
}

var system = &upgrader{
	boot: "/boot", root: "/", work: "/run/bgprouter-slot", cmdline: "/proc/cmdline",
	bootID: "/proc/sys/kernel/random/boot_id", sys: "/sys/block", run: runSystem,
	mounts: "/proc/self/mountinfo", efi: "/sys/firmware/efi",
	kexec: "/proc/sys/kernel/kexec_load_disabled", version: version, probe: programVersion,
}

func runSystem(stdin io.Reader, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// bootSlot is what the kernel command line says about the running system.
type bootSlot struct {
	Slot string // "a" or "b"
	Disk string // /dev/sda
}

var errNoSlots = errors.New("this system has no second system slot; upgrades need the VM image (reinstall it once from a current image)")

func (u *upgrader) running() (bootSlot, error) {
	var s bootSlot
	b, err := os.ReadFile(u.cmdline)
	if err != nil {
		return s, errNoSlots
	}
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "bgpslot="); ok {
			s.Slot = v
		}
		if v, ok := strings.CutPrefix(f, "root="); ok {
			if strings.HasPrefix(v, "UUID=") {
				v = u.rootDevice()
			}
			s.Disk = diskOfPartition(v)
		}
	}
	if (s.Slot != "a" && s.Slot != "b") || !strings.HasPrefix(s.Disk, "/dev/") {
		return s, errNoSlots
	}
	return s, nil
}

// diskOfPartition strips the partition number: /dev/sda2 is on /dev/sda, and
// /dev/nvme0n1p2 on /dev/nvme0n1.
func diskOfPartition(dev string) string {
	disk := strings.TrimRight(dev, "0123456789")
	if t, ok := strings.CutSuffix(disk, "p"); ok && t != "" && t[len(t)-1] >= '0' && t[len(t)-1] <= '9' {
		return t
	}
	return disk
}

// rootDevice is the device mounted on "/". The kernel command line of an
// installed disk names a UUID, and device names depend on what else is plugged
// in, so ask which device was mounted.
func (u *upgrader) rootDevice() string {
	b, err := os.ReadFile(u.mounts)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || f[4] != "/" {
			continue
		}
		// field 3 is major:minor, which each partition names in sysfs
		files, _ := filepath.Glob(filepath.Join(u.sys, "*", "*", "dev"))
		for _, file := range files {
			if readTrimmed(file) == f[2] {
				return "/dev/" + filepath.Base(filepath.Dir(file))
			}
		}
	}
	return ""
}

func otherSlot(s string) string {
	if s == "a" {
		return "b"
	}
	return "a"
}

func (s bootSlot) part(n string) string {
	if c := s.Disk[len(s.Disk)-1]; c >= '0' && c <= '9' {
		return s.Disk + "p" + n
	}
	return s.Disk + n
}

// partition of a slot: 2 is "a", 3 is "b"; 1 is the boot partition.
func (s bootSlot) partition(slot string) string {
	if slot == "b" {
		return s.part("3")
	}
	return s.part("2")
}

func (u *upgrader) flash() string { return filepath.Join(u.boot, "images") }

func readTrimmed(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (u *upgrader) slotVersion(slot string) string {
	return readTrimmed(filepath.Join(u.boot, slot, "version"))
}

func (u *upgrader) defaultSlot() string {
	m := bootDefaultRE.FindStringSubmatch(readTrimmed(filepath.Join(u.boot, "syslinux.cfg")))
	if m == nil {
		return ""
	}
	return m[1]
}

func (u *upgrader) setDefault(slot string) error {
	p := filepath.Join(u.boot, "syslinux.cfg")
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if !bootDefaultRE.Match(b) {
		return fmt.Errorf("%s has no DEFAULT line", p)
	}
	b = bootDefaultRE.ReplaceAll(b, []byte("DEFAULT "+slot))
	// an installed disk has a second boot loader, for UEFI, with its own default
	if g := filepath.Join(u.boot, "default.cfg"); fileExists(g) {
		if err := writeFileSync(g, []byte(grubDefault(slot))); err != nil {
			return err
		}
	}
	return writeFileSync(p, bootOnErrorRE.ReplaceAll(b, []byte("ONERROR "+slot)))
}

// writePackage makes a package of a manifest, whose Files it fills in, and its members.
func writePackage(file string, m upgradeManifest, members map[string][]byte) error {
	m.Files = map[string]packageFile{}
	for _, n := range m.members() {
		sum := sha256.Sum256(members[n])
		m.Files[n] = packageFile{int64(len(members[n])), hex.EncodeToString(sum[:])}
	}
	mj, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, b []byte) {
		if err == nil {
			err = w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))})
		}
		if err == nil {
			_, err = w.Write(b)
		}
	}
	add("manifest.json", mj)
	for _, n := range m.members() {
		add(n, members[n])
	}
	if e := w.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return writeFileSync(file, buf.Bytes())
}

func writeFileSync(p string, b []byte) error {
	f, err := os.OpenFile(p+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(p+".new", p)
}

// BootStatus is "show boot".
type BootStatus struct {
	Slot     string            `json:"slot"`
	Default  string            `json:"default"`
	Versions map[string]string `json:"versions"`
	Next     string            `json:"next"`   // slot on trial at the next reload
	Failed   string            `json:"failed"` // why the last trial was abandoned
	// Trial is set while the running slot is on its first boot and not the default yet.
	Trial bool `json:"trial,omitempty"`
	// Router is the version of the router itself when it is not that of its slot's image:
	// "reload live" replaces only the router.
	Router string `json:"router,omitempty"`
	// Back is the version of the router that "install previous" has chosen for the next start.
	Back string `json:"back,omitempty"`
}

// trial is the slot armed for one boot, and the boot it was armed in.
func (u *upgrader) trial() (slot, boot string) {
	f := strings.Fields(readTrimmed(filepath.Join(u.boot, "trial")))
	if len(f) != 2 {
		return "", ""
	}
	return f[0], f[1]
}

func (u *upgrader) status() (BootStatus, error) {
	run, err := u.running()
	if err != nil {
		return BootStatus{}, err
	}
	s := BootStatus{Slot: run.Slot, Default: u.defaultSlot(), Failed: readTrimmed(filepath.Join(u.boot, "failed")),
		Versions: map[string]string{"a": u.slotVersion("a"), "b": u.slotVersion("b")}}
	if slot, _ := u.trial(); slot != run.Slot {
		s.Next = slot
	} else {
		s.Trial = true
	}
	s.Router = u.otherRouter(run)
	if b := u.program() + ".back"; fileExists(b) {
		s.Back = orStr(u.probe(b), "unknown")
	}
	return s, nil
}

// ---------------------------------------------------------------- packages

type byteCounter int64

func (c *byteCounter) Write(b []byte) (int, error) { *c += byteCounter(len(b)); return len(b), nil }

// readPackage checks every member of a package against its manifest and hands
// each to use (which may be nil) as it is read. A member's checksum is known
// only after use has returned, so use must not act irreversibly on a member.
func readPackage(r io.Reader, use func(name string, r io.Reader) error) (upgradeManifest, error) {
	var m upgradeManifest
	tr := tar.NewReader(r)
	h, err := tr.Next()
	if err != nil || h.Name != "manifest.json" {
		return m, errors.New("not an upgrade package")
	}
	if h.Size > maxManifest {
		return m, errors.New("not a bgprouter upgrade package: its manifest is too large")
	}
	b, err := io.ReadAll(tr)
	if err != nil || json.Unmarshal(b, &m) != nil || m.Product != imageProduct && m.Product != patchProduct || m.Version == "" {
		return m, errors.New("not a bgprouter upgrade package")
	}
	if m.Format != 1 {
		return m, fmt.Errorf("package format %d is not supported", m.Format)
	}
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, fmt.Errorf("package is damaged: %w", err)
		}
		want, ok := m.Files[h.Name]
		if !ok || seen[h.Name] || !slices.Contains(m.members(), h.Name) {
			return m, fmt.Errorf("unexpected file %q in the package", h.Name)
		}
		seen[h.Name] = true
		if h.Size != want.Size {
			return m, fmt.Errorf("%s does not have the size the manifest says: the package is damaged", h.Name)
		}
		sum := sha256.New()
		var n byteCounter
		in := io.TeeReader(tr, io.MultiWriter(sum, &n))
		if use != nil {
			if err := use(h.Name, in); err != nil {
				return m, err
			}
		}
		if _, err := io.Copy(io.Discard, in); err != nil {
			return m, fmt.Errorf("package is damaged: %w", err)
		}
		if int64(n) != want.Size || hex.EncodeToString(sum.Sum(nil)) != want.SHA256 {
			return m, fmt.Errorf("%s does not match its checksum: the package is damaged", h.Name)
		}
	}
	for _, name := range m.members() {
		if !seen[name] {
			return m, fmt.Errorf("package is incomplete: %s is missing", name)
		}
	}
	return m, nil
}

// checkPackage reads a whole package file and returns its SHA-256.
func checkPackage(file string) (upgradeManifest, string, error) {
	f, err := os.Open(file)
	if err != nil {
		return upgradeManifest{}, "", err
	}
	defer f.Close()
	return checkPackageFrom(f)
}

func checkPackageFrom(r io.Reader) (upgradeManifest, string, error) {
	sum := sha256.New()
	all := io.TeeReader(r, sum)
	m, err := readPackage(all, nil)
	if err != nil {
		return m, "", err
	}
	if _, err := io.Copy(io.Discard, all); err != nil {
		return m, "", err
	}
	return m, hex.EncodeToString(sum.Sum(nil)), nil
}

// verify checks a package in flash:, and its SHA-256 when one is given.
func (u *upgrader) verify(name, want string) (upgradeManifest, string, error) {
	p, err := u.flashPath(name)
	if err != nil {
		return upgradeManifest{}, "", err
	}
	m, got, err := checkPackage(p)
	if errors.Is(err, os.ErrNotExist) {
		err = fmt.Errorf("%s: no such file in flash:", name)
	}
	if err == nil && want != "" && !strings.EqualFold(want, got) {
		err = fmt.Errorf("SHA-256 mismatch: the file is %s", got)
	}
	return m, got, err
}

// ---------------------------------------------------------------- sources

// FlashFile is one line of "dir".
type FlashFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func listDir(dir string) ([]FlashFile, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []FlashFile
	for _, e := range es {
		if i, err := e.Info(); err == nil && !strings.HasSuffix(e.Name(), ".part") {
			name := e.Name()
			if e.IsDir() {
				name += "/"
			}
			out = append(out, FlashFile{name, i.Size()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (u *upgrader) flashPath(name string) (string, error) {
	name = strings.TrimPrefix(name, "flash:")
	if !flashNameRE.MatchString(name) {
		return "", fmt.Errorf("bad file name %q", name)
	}
	return filepath.Join(u.flash(), name), nil
}

// removable mounts, read-only, each file system that is not on the system disk
// and calls fn with its directory until fn reports that it is done. It covers
// USB sticks, a CD/DVD drive and a second virtual disk.
func (u *upgrader) removable(run bootSlot, fn func(dir string) (bool, error)) error {
	disks, err := os.ReadDir(u.sys)
	if err != nil {
		return err
	}
	for _, m := range []string{"usb_storage", "vfat", "isofs", "exfat"} {
		_ = u.run(nil, "modprobe", m) // some are built in or absent
	}
	mnt := filepath.Join(u.work, "media")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		return err
	}
	found := false
	for _, d := range disks {
		name := d.Name()
		if "/dev/"+name == run.Disk || slices.ContainsFunc([]string{"loop", "ram", "zram", "dm-", "fd"}, func(p string) bool {
			return strings.HasPrefix(name, p)
		}) {
			continue
		}
		devs := []string{name}
		if parts, _ := filepath.Glob(filepath.Join(u.sys, name, name+"*")); len(parts) > 0 {
			devs = nil
			for _, p := range parts {
				devs = append(devs, filepath.Base(p))
			}
		}
		for _, dev := range devs {
			if u.run(nil, "mount", "-o", "ro", "/dev/"+dev, mnt) != nil {
				continue
			}
			found = true
			done, err := fn(mnt)
			_ = u.run(nil, "umount", mnt)
			if done || err != nil {
				return err
			}
		}
	}
	if !found {
		return errors.New("no USB stick, CD/DVD or second disk with a readable file system")
	}
	return nil
}

func mediaName(src string) (string, bool) {
	for _, p := range []string{"usb:", "usb0:", "cdrom:"} {
		if rest, ok := strings.CutPrefix(src, p); ok {
			return rest, true
		}
	}
	return "", false
}

// mediaPath joins a name from the user to a mount point without leaving it.
func mediaPath(dir, name string) string {
	return filepath.Join(dir, filepath.FromSlash(path.Clean("/"+name)))
}

// dir lists flash: or removable media.
func (u *upgrader) dir(where string) ([]FlashFile, error) {
	run, err := u.running()
	if err != nil {
		return nil, err
	}
	if where == "flash:" || where == "" {
		l, err := listDir(u.flash())
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return l, err
	}
	sub, ok := mediaName(where)
	if !ok {
		return nil, fmt.Errorf("unknown file system %q (flash:, usb: or cdrom:)", where)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var all []FlashFile
	err = u.removable(run, func(dir string) (bool, error) {
		if l, err := listDir(mediaPath(dir, sub)); err == nil {
			all = append(all, l...)
		}
		return false, nil
	})
	return all, err
}

// copyIn copies an image from a URL, removable media, flash: or a path into
// flash:, keeps it only if it is a sound package, and returns its name there.
// The caller holds u.mu.
func (u *upgrader) copyIn(ctx context.Context, src, name string, out io.Writer) (string, error) {
	run, err := u.running()
	if err != nil {
		return "", err
	}
	name = strings.TrimPrefix(name, "flash:")
	if name == "" {
		name = src
		if i := strings.IndexAny(name, "?#"); i >= 0 && strings.Contains(src, "://") {
			name = name[:i]
		}
		name = name[strings.LastIndexAny(name, "/:")+1:]
	}
	dst, err := u.flashPath(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(u.flash(), 0o755); err != nil {
		return "", err
	}
	store := func(r io.Reader) error {
		part := dst + ".part"
		f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer os.Remove(part)
		n, err := io.Copy(f, r)
		if e := f.Sync(); err == nil {
			err = e
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return fmt.Errorf("copying failed (is flash: full? see \"dir flash:\"): %w", err)
		}
		fmt.Fprintf(out, "%d bytes copied, checking the image...\n", n)
		if _, _, err := checkPackage(part); err != nil {
			return err
		}
		return os.Rename(part, dst)
	}
	fromFile := func(file string) error {
		f, err := os.Open(file)
		if err != nil {
			return fmt.Errorf("%s: no such file", src)
		}
		defer f.Close()
		return store(f)
	}
	switch {
	case strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://"):
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return "", err
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = 30 * time.Second
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("the server answered %s", resp.Status)
		}
		fmt.Fprintln(out, "Downloading...")
		return name, store(resp.Body)
	case strings.HasPrefix(src, "flash:"):
		from, err := u.flashPath(src)
		if err != nil {
			return "", err
		}
		return name, fromFile(from)
	case strings.HasPrefix(src, "/"):
		return name, fromFile(src)
	}
	file, ok := mediaName(src)
	if !ok || file == "" {
		return "", fmt.Errorf("unknown source %q: use http://, https://, usb:NAME, cdrom:NAME, flash:NAME or a path", src)
	}
	copied := false
	err = u.removable(run, func(dir string) (bool, error) {
		p := mediaPath(dir, file)
		if _, err := os.Stat(p); err != nil {
			return false, nil
		}
		copied = true
		return true, fromFile(p)
	})
	if err == nil && !copied {
		err = fmt.Errorf("%s: no such file on any removable medium", src)
	}
	return name, err
}

func (u *upgrader) copyImage(ctx context.Context, src, name string, out io.Writer) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.copyIn(ctx, src, name, out)
}

func (u *upgrader) remove(name string) error {
	p, err := u.flashPath(name)
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return os.Remove(p)
}

// ---------------------------------------------------------------- install

// install writes an image to the slot that is not running and arms it for one
// boot. The running system is not touched, and nothing is written to the other
// slot before the whole package and its signature have been checked.
func (u *upgrader) install(ctx context.Context, src string, opt installOptions, out io.Writer) error {
	run, err := u.running()
	if err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	waits, err := u.checkSlotChange(run)
	if err != nil {
		return err
	}
	name, ok := strings.CutPrefix(src, "flash:")
	if !ok {
		if name, err = u.copyIn(ctx, src, "", out); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Verifying flash:%s...\n", name)
	file, err := u.flashPath(name)
	if err != nil {
		return err
	}
	// one open file for the check and for unpacking
	pkg, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("%s: no such file in flash:", name)
	}
	defer pkg.Close()
	m, _, err := checkPackageFrom(pkg)
	if err != nil {
		return err
	}
	if m.isPatch() {
		return errors.New("this is a kernel live patch, not a system image: use \"install patch SOURCE\"")
	}
	if err := u.admit(m, opt, out); err != nil {
		return err
	}
	slot := otherSlot(run.Slot)
	dev := run.partition(slot)
	// A disk made by the installer boots its slots by UUID: the new file system
	// takes the UUID the boot menu names, and the image must understand that.
	root, mkfs := dev, []string{"-q", "-F", "-L", "bgp-" + slot}
	cfg := readTrimmed(filepath.Join(u.boot, "syslinux.cfg"))
	if id, ok := strings.CutPrefix(slotRoot(cfg, slot), "UUID="); ok {
		if !slices.Contains(m.Features, featureUUIDRoot) {
			return fmt.Errorf("version %s is older than the installer and cannot run from an installed disk", m.Version)
		}
		root, mkfs = "UUID="+id, append(mkfs, "-U", id)
	}
	fmt.Fprintf(out, "Installing version %s into slot %s (%s)...\n", printable(m.Version), slot, dev)

	// The slot is unusable until this finishes. So the boot loader must have forgotten it
	// before, for the case that the power fails; until here the version in it still waits.
	if waits {
		fmt.Fprintf(out, "Version %s, which waited in slot %s for its first boot, is replaced.\n", orStr(printable(u.slotVersion(slot)), "(unknown)"), slot)
		if err := u.disarm(); err != nil {
			return err
		}
	}
	bootDir := filepath.Join(u.boot, slot)
	if err := os.Remove(filepath.Join(bootDir, "version")); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		return err
	}
	if err := u.run(nil, "mkfs.ext4", append(mkfs, dev)...); err != nil {
		return err
	}
	err = u.withSlot(dev, "rw", func(mnt string) error {
		if _, err := pkg.Seek(0, io.SeekStart); err != nil {
			return err
		}
		written, err := readPackage(pkg, u.unpack(mnt, bootDir))
		if err != nil {
			return err
		}
		// what was written is what was checked: every member matches the manifest just
		// read, so that must be the one that was admitted
		if !reflect.DeepEqual(written, m) {
			return errors.New("the image in flash: changed while it was installed")
		}
		return writeFstab(mnt, root, u.bootSpec(run))
	})
	if err != nil {
		return err
	}
	if err := writeFileSync(filepath.Join(bootDir, "version"), []byte(m.Version+"\n")); err != nil {
		return err
	}
	if _, err := u.arm(run, slot); err != nil {
		return err
	}
	fmt.Fprintf(out, "Installed. Version %s boots at the next \"reload\"; if it does not come up,\nthe router returns to the version running now.\n", printable(m.Version))
	return nil
}

// unpack writes the members of a package: the root file system into mnt, the
// kernel and initramfs into the slot's directory on the boot partition.
func (u *upgrader) unpack(mnt, bootDir string) func(string, io.Reader) error {
	return func(member string, r io.Reader) error {
		if member == "rootfs.tar.gz" {
			return u.run(r, "tar", "-xzf", "-", "-C", mnt)
		}
		w, err := os.Create(filepath.Join(bootDir, member))
		if err != nil {
			return err
		}
		_, err = io.Copy(w, r)
		if e := w.Sync(); err == nil {
			err = e
		}
		if e := w.Close(); err == nil {
			err = e
		}
		return err
	}
}

// bootSpec is how fstab names the boot partition: as the running system does,
// else by device.
func (u *upgrader) bootSpec(run bootSlot) string {
	for _, l := range strings.Split(readTrimmed(filepath.Join(u.root, "etc", "fstab")), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "/boot" {
			return f[0]
		}
	}
	return run.part("1")
}

func writeFstab(mnt, root, boot string) error {
	fstab := fmt.Sprintf("%s / ext4 defaults,noatime 0 1\n%s /boot vfat defaults 0 2\n", root, boot)
	if err := os.MkdirAll(filepath.Join(mnt, "etc"), 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(mnt, "etc", "fstab"), []byte(fstab), 0o644)
}

func (u *upgrader) withSlot(dev, mode string, fn func(mnt string) error) (err error) {
	mnt := filepath.Join(u.work, "slot")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		return err
	}
	if err := u.run(nil, "mount", "-t", "ext4", "-o", mode, dev, mnt); err != nil {
		return err
	}
	defer func() {
		if e := u.run(nil, "umount", mnt); err == nil {
			err = e
		}
	}()
	return fn(mnt)
}

const migrateMarker = "etc/bgprouter-migrate"

// arm makes slot boot once: it fetches this slot's configuration when it
// starts, and becomes the default only if it proves healthy.
// router is the version of the router in slot if that is not the one of its image.
func (u *upgrader) arm(run bootSlot, slot string) (router string, err error) {
	err = u.withSlot(run.partition(slot), "rw", func(mnt string) error {
		if router, err = u.restoreImage(mnt, slot); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(mnt, migrateMarker), []byte(run.Slot+"\n"), 0o600)
	})
	if err != nil {
		return "", err
	}
	trial := filepath.Join(u.boot, "trial")
	err = writeFileSync(trial, []byte(slot+" "+readTrimmed(u.bootID)+"\n"))
	if err == nil {
		// the marker first: a slot that boots without it is not on trial
		if err = u.run(nil, "sync"); err == nil {
			err = u.bootOnce(slot)
		}
		if err == nil {
			_ = os.Remove(filepath.Join(u.boot, "failed"))
			_ = os.Remove(u.program() + ".back")
			return router, nil
		}
		err = errors.Join(err, os.Remove(trial))
	}
	return "", errors.Join(err, u.withSlot(run.partition(slot), "rw", func(mnt string) error {
		return os.Remove(filepath.Join(mnt, migrateMarker))
	}))
}

// bootOnce tells the boot loader in use to start slot at the next boot only:
// GRUB when the router was booted by UEFI, else syslinux.
func (u *upgrader) bootOnce(slot string) error {
	env := filepath.Join(u.boot, "grubenv")
	if fileExists(u.efi) && fileExists(env) {
		return writeFileSync(env, grubEnv(map[string]string{"next_entry": slot}))
	}
	return u.run(nil, "extlinux", "--once="+slot, u.boot)
}

// ---------------------------------------------------------------- at boot

// persistent is what follows the router from one slot to the other.
var persistent = []string{"etc/bgprouter", "var/lib/bgprouter", "etc/ssh", "etc/ppp/chap-secrets", "root"}

// migrate runs before the daemon on the first boot of a slot and copies the
// configuration, keys and passwords from the slot that was running before.
func (u *upgrader) migrate() error {
	u.startBack()
	marker := filepath.Join(u.root, migrateMarker)
	from := readTrimmed(marker)
	if from == "" {
		return nil
	}
	run, err := u.running()
	if err != nil {
		return err
	}
	if from != otherSlot(run.Slot) {
		return os.Remove(marker)
	}
	err = u.withSlot(run.partition(from), "ro", func(mnt string) error {
		for _, p := range persistent {
			if err := copyTree(filepath.Join(mnt, p), filepath.Join(u.root, p)); err != nil {
				return err
			}
		}
		return copyPasswords(filepath.Join(mnt, "etc", "shadow"), filepath.Join(u.root, "etc", "shadow"))
	})
	if err != nil {
		return err
	}
	return os.Remove(marker)
}

// copyTree copies files, directories and symbolic links; a missing source is fine.
func copyTree(src, dst string) error {
	info, err := os.Lstat(src)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case info.IsDir():
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		es, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range es {
			if err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	case info.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.Remove(dst)
		return os.Symlink(t, dst)
	case !info.Mode().IsRegular():
		return nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, info.Mode().Perm()); err != nil {
		return err
	}
	return os.Chmod(dst, info.Mode().Perm())
}

// copyPasswords carries the passwords of the two console accounts into the new
// system's shadow file, which may list accounts the old one did not.
func copyPasswords(from, to string) error {
	old, err := os.ReadFile(from)
	if err != nil {
		return nil
	}
	cur, err := os.ReadFile(to)
	if err != nil {
		return err
	}
	keep := map[string]string{}
	for _, l := range strings.Split(string(old), "\n") {
		if name, _, ok := strings.Cut(l, ":"); ok && (name == "root" || name == "linux") {
			keep[name] = l
		}
	}
	lines := strings.Split(string(cur), "\n")
	for i, l := range lines {
		if name, _, ok := strings.Cut(l, ":"); ok && keep[name] != "" {
			lines[i] = keep[name]
		}
	}
	return os.WriteFile(to, []byte(strings.Join(lines, "\n")), 0o600)
}

// bootCheck runs after every boot. On a trial boot it waits for healthy to
// succeed twice and then makes this slot the default; if that does not happen
// in the time allowed, it reboots, which returns to the default.
func (u *upgrader) bootCheck(healthy func() error, timeout, pause time.Duration) error {
	run, err := u.running()
	if err != nil {
		return nil
	}
	slot, armed := u.trial()
	if slot == "" || armed == readTrimmed(u.bootID) {
		return nil // nothing on trial, or not rebooted since it was armed
	}
	trial := filepath.Join(u.boot, "trial")
	if slot != run.Slot {
		msg := fmt.Sprintf("version %s in slot %s did not come up; still running version %s", u.slotVersion(slot), slot, u.runs(run))
		if err := writeFileSync(filepath.Join(u.boot, "failed"), []byte(msg+"\n")); err != nil {
			return err
		}
		return os.Remove(trial)
	}
	deadline := time.Now().Add(timeout)
	for good := 0; good < 2; {
		if err = healthy(); err == nil {
			good++
		} else {
			good = 0
			if time.Now().After(deadline) {
				// the trial file stays: the old system reports the failure
				_ = u.run(nil, "reboot")
				return fmt.Errorf("the new system is not healthy, rebooting: %w", err)
			}
		}
		if good < 2 {
			time.Sleep(pause)
		}
	}
	if err := u.setDefault(run.Slot); err != nil {
		return err
	}
	// without the marker, the old default would start again and nobody would know why
	if err := u.run(nil, "sync"); err != nil {
		return err
	}
	return os.Remove(trial)
}
