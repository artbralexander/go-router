package main

// ============================================================================
// reload fast: start another kernel without going through the firmware and the boot
// loader (kexec). The slow part, reading the kernel and its initramfs into memory,
// happens while the router still forwards. Then the router says goodbye to its
// neighbors, the file systems are closed and the new kernel starts.
//
// A trial boot stays one: the boot loader's one-time choice is taken back before the
// jump, so that a new kernel that hangs or panics is followed by the old one, and
// bootCheck decides as after a normal reload.
// ============================================================================

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// menuArgs returns the kernel command line syslinux.cfg gives a slot. The file is
// kept for UEFI systems too.
func menuArgs(cfg, slot string) string {
	label := ""
	for _, l := range strings.Split(cfg, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "LABEL "); ok {
			label = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(l, "APPEND "); ok && label == slot {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// allowKexec adds the kernel parameter to the boot menus of a disk installed before they
// had it. Upgrades keep the menus.
func (u *upgrader) allowKexec() error {
	for _, n := range []string{"syslinux.cfg", "grub.cfg"} {
		p := filepath.Join(u.boot, n)
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) && n == "grub.cfg" {
			continue // a VM image has no UEFI boot loader
		}
		if err != nil {
			return err
		}
		if strings.Contains(string(b), bootKexec) {
			continue
		}
		s := strings.ReplaceAll(string(b), " "+bootPanic+" ", " "+bootPanic+" "+bootKexec+" ")
		if s == string(b) {
			return fmt.Errorf("%s has no kernel command line of ours", p)
		}
		if err := writeFileSync(p, []byte(s)); err != nil {
			return err
		}
	}
	return nil
}

// loadKernel puts the kernel of the next start into memory: the slot on trial, or the
// running one. It returns that slot.
func (u *upgrader) loadKernel() (slot string, trial bool, err error) {
	run, err := u.running()
	if err != nil {
		return "", false, err
	}
	slot = run.Slot
	if next, armed := u.trial(); next != "" && armed == readTrimmed(u.bootID) {
		slot, trial = next, true
	} else if next != "" {
		return "", false, errors.New("the running version is still on trial: wait until \"show boot\" says that it is the default")
	}
	args := menuArgs(readTrimmed(filepath.Join(u.boot, "syslinux.cfg")), slot)
	if args == "" || !strings.Contains(" "+args+" ", " bgpslot="+slot+" ") {
		return "", false, errors.New("the boot menu has no entry for this version")
	}
	if readTrimmed(u.kexec) == "1" {
		if err := u.allowKexec(); err != nil {
			return "", false, fmt.Errorf("the running kernel was started without %s, and the boot menu cannot be changed: %w", bootKexec, err)
		}
		return "", false, errors.New("the running kernel was started by an older boot menu, which does not allow this. The menu is updated: use \"reload\" this time, \"reload fast\" works after it")
	}
	dir := filepath.Join(u.boot, slot)
	// -c: Alpine's kernel only has the older of the two system calls
	if err := u.run(nil, "kexec", "-c", "-l", filepath.Join(dir, "vmlinuz"), "--initrd="+filepath.Join(dir, "initramfs"), "--command-line="+args); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			err = errors.New("the running image has no kexec: use \"reload\" once, later images have it")
		}
		return "", false, err
	}
	return slot, trial, nil
}

// clearOnce takes back bootOnce.
func (u *upgrader) clearOnce() error {
	env := filepath.Join(u.boot, "grubenv")
	if fileExists(u.efi) && fileExists(env) {
		return writeFileSync(env, grubEnv(nil))
	}
	return u.run(nil, "extlinux", "--clear-once", u.boot)
}

// fastReload prepares everything and leaves the jump to jump, a process of its own,
// because the router is stopped before it.
func (u *upgrader) fastReload(jump func() error, out io.Writer) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(out, "Loading the kernel while the router goes on...")
	slot, trial, err := u.loadKernel()
	if err != nil {
		return err
	}
	if trial {
		if err := u.clearOnce(); err != nil {
			return errors.Join(err, u.run(nil, "kexec", "-c", "-u"))
		}
	}
	if err := jump(); err != nil {
		err = errors.Join(err, u.run(nil, "kexec", "-c", "-u"))
		if trial {
			err = errors.Join(err, u.bootOnce(slot))
		}
		return err
	}
	slog.Warn("fast reload", "version", u.slotVersion(slot), "slot", slot, "trial", trial)
	fmt.Fprintf(out, "Starting version %s...\n", printable(u.slotVersion(slot)))
	return nil
}

// startJump runs "bgprouter system kexec" outside this process's session.
func startJump() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "system", "kexec")
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// jumpKernel is "bgprouter system kexec". From here there is no way back to the running
// system: whatever fails, the machine restarts.
func jumpKernel() error {
	time.Sleep(300 * time.Millisecond) // the answer to the CLI
	// a full stop: neighbors are told, and use other paths at once
	_ = system.run(nil, "rc-service", "bgprouter", "stop")
	_ = system.run(nil, "sync")
	// remount every file system read-only, as the kernel does it in an emergency: the
	// remaining processes need not end for that
	for _, c := range []string{"s", "u"} {
		_ = os.WriteFile("/proc/sysrq-trigger", []byte(c), 0)
	}
	for range 50 {
		if rootReadOnly(readTrimmed("/proc/mounts")) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	err := system.run(nil, "kexec", "-c", "-e")
	time.Sleep(time.Second)
	return errors.Join(err, system.run(nil, "reboot", "-f"))
}

func rootReadOnly(mounts string) bool {
	ro := false
	for _, l := range strings.Split(mounts, "\n") {
		if f := strings.Fields(l); len(f) > 3 && f[1] == "/" {
			ro = strings.HasPrefix(f[3]+",", "ro,")
		}
	}
	return ro
}
