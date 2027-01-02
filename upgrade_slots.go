package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// What may happen to the slot that does not run, and which version of the router a slot
// starts.
//
// The marker /boot/trial names the slot that is to boot once and the boot in which this was
// decided. In that same boot the slot only waits for its first start: it can be replaced, or
// left out. In any later boot the trial goes on, or has failed and boot-check has not said so
// yet: then the other slot is what the router returns to, and nothing may touch it.
//
// Power can fail between any two writes. The boot loader's own note (bootOnce) therefore
// never names a slot that is being written, and never one without the marker, which would
// boot without a trial: the marker is written before it and removed after it.
//
// "reload live" replaces only the router in the running slot, so that slot then starts the
// kernel and the system of its image with a newer router. Beside the program there are:
//
//	.prev   the router that ran before the last accepted live upgrade
//	.image  the router that came with the slot's image, kept from the first one on
//	.back   the router for the next start, chosen with "install previous"

// program is the router in the running system.
func (u *upgrader) program() string { return slotProgram(u.root) }

func slotProgram(root string) string {
	return filepath.Join(root, "usr", "local", "bin", "bgprouter")
}

// programVersion asks a program of ours for its version; "" when it does not say.
func programVersion(program string) string {
	p, _ := checkLiveProgram(context.Background(), program, "")
	return p.Version
}

// checkSlotChange allows or refuses a change of the other slot: the running slot and the boot
// loader's default must be the same, and sound. waits is set when a version in the other slot
// waits for its first boot; take it back with disarm before changing anything.
func (u *upgrader) checkSlotChange(run bootSlot) (waits bool, err error) {
	if liveStatus().State == "on trial" {
		return false, errLiveBusy
	}
	if _, err := os.Stat(filepath.Join(u.boot, "trial")); err == nil {
		waits = true
	} else if !os.IsNotExist(err) {
		return false, err
	}
	// a marker that cannot be read (power failed while it was written) is no trial: the
	// default below tells whether the running slot has proven itself
	slot, armed := u.trial()
	switch {
	case slot == "":
	case slot == run.Slot:
		return false, fmt.Errorf("version %s is on its first boot and not proven yet: wait until \"show boot\" says that it is the default", u.slotVersion(slot))
	case armed != readTrimmed(u.bootID):
		return false, fmt.Errorf("the first boot of version %s in slot %s has just failed: try again when \"show boot\" says so", u.slotVersion(slot), slot)
	}
	if u.defaultSlot() != run.Slot {
		return false, errors.New("cannot confirm the running slot is the boot default; check show boot")
	}
	return waits, nil
}

// disarm takes back what arm told the boot loader: the running version starts again. When
// the power fails before the marker is gone, the next boot reports a trial that did not come
// up, although it was not tried; that is all.
func (u *upgrader) disarm() error {
	if err := u.clearOnce(); err != nil {
		return err
	}
	if err := u.run(nil, "sync"); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(u.boot, "trial")); err != nil {
		return err
	}
	return u.run(nil, "sync")
}

// sameVersion ignores the mark of images that were not built from a release.
func sameVersion(a, b string) bool {
	return strings.TrimSuffix(a, "-dev") == strings.TrimSuffix(b, "-dev")
}

// otherRouter is the running router's version if a live upgrade has replaced the one of its
// slot's image. Different names alone say nothing: an image can have any.
func (u *upgrader) otherRouter(run bootSlot) string {
	if v := u.slotVersion(run.Slot); v == "" || sameVersion(v, u.version) || !fileExists(u.program()+".prev") {
		return ""
	}
	return u.version
}

func (u *upgrader) runs(run bootSlot) string {
	v := u.slotVersion(run.Slot)
	if o := u.otherRouter(run); o != "" {
		v += " with router " + o
	}
	return v
}

// imageProgram finds the router that came with the image in slot, whose root file system is
// at root; "" when it is gone.
func (u *upgrader) imageProgram(root, slot string) string {
	p := slotProgram(root)
	if fileExists(p + ".image") {
		return p + ".image"
	}
	if !fileExists(p + ".prev") {
		return p // never replaced
	}
	// replaced by a release that did not keep it: it may be the one before
	for _, c := range []string{p, p + ".prev"} {
		if sameVersion(u.probe(c), u.slotVersion(slot)) {
			return c
		}
	}
	return ""
}

// keepImage is called before a live upgrade is accepted.
func (u *upgrader) keepImage() {
	run, err := u.running()
	if err != nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.program()
	if img := u.imageProgram(u.root, run.Slot); img != "" && img != p+".image" {
		if err := os.Link(img, p+".image"); err != nil {
			slog.Warn("live upgrade: the router of the installed image is not kept", "err", err)
		}
	}
}

// restoreImage gives a slot that is to boot the router of its image again: "install
// previous" goes back to that version, not to the one that replaced it live. When it is
// gone, the slot keeps the router it has, whose version is returned.
func (u *upgrader) restoreImage(root, slot string) (other string, err error) {
	p := slotProgram(root)
	_ = os.Remove(p + ".back")
	img := u.imageProgram(root, slot)
	if img == "" {
		return orStr(u.probe(p), "(unknown)"), nil
	}
	if img != p {
		_ = os.Remove(p + ".new")
		if err := os.Link(img, p+".new"); err != nil {
			return "", err
		}
		if err := os.Rename(p+".new", p); err != nil {
			return "", err
		}
	}
	_ = os.Remove(p + ".prev")
	_ = os.Remove(p + ".image")
	return "", nil
}

// upgradedLive says whether the running slot has another router than that of its image, and
// still has the one before.
func (u *upgrader) upgradedLive(run bootSlot) bool {
	p := u.program()
	if !fileExists(p + ".prev") {
		return false
	}
	img := u.imageProgram(u.root, run.Slot)
	return img == "" || img != p && !sameFileContent(img, p)
}

func sameFileContent(a, b string) bool {
	x, err := os.ReadFile(a)
	if err != nil {
		return false
	}
	y, err := os.ReadFile(b)
	return err == nil && bytes.Equal(x, y)
}

// bootPrevious is "install previous": back to what ran before. After a live upgrade that is
// the router before it, in the same slot. Else it is the version in the other slot, unless
// that one is newer and still waits for its first boot: then it only has to stay away.
// config is the running configuration, which the router before must understand.
func (u *upgrader) bootPrevious(ctx context.Context, config string, out io.Writer) error {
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
	slot := otherSlot(run.Slot)
	v := orStr(printable(u.slotVersion(slot)), "(unknown)")
	back := u.program() + ".back"
	if u.upgradedLive(run) {
		if fileExists(back) {
			return errors.New("the version before is already chosen: \"reload live\" or \"reload\" starts it, \"install SOURCE\" chooses another one")
		}
		prev := u.program() + ".prev"
		p, err := checkLiveProgram(ctx, prev, config)
		if err != nil && (p.Live == 0 || p.Live == liveFormat) {
			return err
		}
		if e := os.Link(prev, back); e != nil {
			return e
		}
		if waits {
			if e := u.disarm(); e != nil {
				return errors.Join(e, os.Remove(back))
			}
			fmt.Fprintf(out, "Version %s in slot %s does not boot at the next \"reload\" any more.\n", v, slot)
		}
		how := "\"reload live\", or at the next \"reload\""
		if err != nil { // another form of the handover
			how = "the next \"reload\" (not with \"reload live\")"
		}
		fmt.Fprintf(out, "The router goes back to version %s with %s.\n", printable(p.Version), how)
		return nil
	}
	if waits {
		if err := u.disarm(); err != nil {
			return err
		}
		fmt.Fprintf(out, "Version %s in slot %s does not boot any more: the next \"reload\" starts the running version %s again.\n", v, slot, printable(u.runs(run)))
		return nil
	}
	if u.slotVersion(slot) == "" {
		return errors.New("the other slot holds no system")
	}
	router, err := u.arm(run, slot)
	if err != nil {
		return err
	}
	if router != "" {
		fmt.Fprintf(out, "The router software of that image is gone: slot %s runs version %s of it, which replaced it live.\n", slot, printable(router))
	}
	fmt.Fprintf(out, "Version %s boots at the next \"reload\".\n", v)
	return nil
}

// startBack runs before the router starts and puts the one in place that "install previous"
// chose, if "reload live" has not done it.
func (u *upgrader) startBack() {
	p := u.program()
	if !fileExists(p + ".back") {
		return
	}
	if err := acceptLive(p+".back", p); err != nil {
		slog.Error("cannot go back to the previous version of the router", "err", err)
	}
}
