package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bootRig is a machine with a boot loader, whose power can fail before or after any command.
type bootRig struct {
	*testSystem
	once string // what the boot loader starts once (BIOS)
	cut  int    // the power fails at this command; 0: never
	half bool   // before the command does something, else after it
	n    int
}

type powerCut struct{}

func newBootRig(t *testing.T, uefi bool) *bootRig {
	r := &bootRig{testSystem: newTestSystem(t)}
	if uefi {
		r.efi = filepath.Join(r.boot, "..", "efi")
		r.write(t, r.efi, "")
		r.write(t, filepath.Join(r.boot, "grubenv"), string(grubEnv(nil)))
	}
	r.write(t, r.cmdline, "root=/dev/sda2 bgpslot=a")
	r.version = "1.0"
	r.probe = func(p string) string { return strings.TrimPrefix(readTrimmed(p), "router ") }
	r.write(t, r.program(), "router 1.0")
	run := r.run
	r.run = func(in io.Reader, name string, args ...string) error {
		r.n++
		if r.n == r.cut && r.half {
			panic(powerCut{})
		}
		err := run(in, name, args...)
		if err == nil && name == "extlinux" {
			r.once, _ = strings.CutPrefix(args[0], "--once=")
			if args[0] == "--clear-once" {
				r.once = ""
			}
		}
		if name == "mkfs.ext4" {
			os.RemoveAll(r.slots[args[len(args)-1]])
			r.write(t, filepath.Join(r.slots[args[len(args)-1]], "empty"), "")
		}
		if r.n == r.cut {
			panic(powerCut{})
		}
		return err
	}
	return r
}

// until runs f; true when the power failed in it.
func (r *bootRig) until(f func()) (cut bool) {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(powerCut); !ok {
				panic(e)
			}
			cut = true
		}
		r.cut = 0
	}()
	r.n = 0
	f()
	return false
}

// next is the slot that the boot loader starts, and whether only this once.
func (r *bootRig) next() (string, bool) {
	env := readTrimmed(filepath.Join(r.boot, "grubenv"))
	if fileExists(r.efi) && env != "" {
		if _, v, ok := strings.Cut(env, "next_entry="); ok {
			return v[:1], true
		}
	} else if r.once != "" {
		return r.once, true
	}
	return r.defaultSlot(), false
}

// start boots the machine: the slot must be whole, and on trial if it is not the default.
func (r *bootRig) start(t *testing.T, id string) string {
	t.Helper()
	slot, once := r.next()
	r.once = ""
	if fileExists(r.efi) {
		r.write(t, filepath.Join(r.boot, "grubenv"), string(grubEnv(nil)))
	}
	if r.slotVersion(slot) == "" {
		t.Errorf("slot %s boots and is not whole", slot)
	}
	if once {
		if tr, _ := r.trial(); tr != slot {
			t.Errorf("slot %s boots without a trial", slot)
		}
		if !fileExists(filepath.Join(r.slots["/dev/sda3"], migrateMarker)) {
			t.Errorf("slot %s boots without the configuration", slot)
		}
	}
	r.write(t, r.bootID, id)
	r.write(t, r.cmdline, "root="+map[string]string{"a": "/dev/sda2", "b": "/dev/sda3"}[slot]+" bgpslot="+slot)
	return slot
}

func (r *bootRig) image(t *testing.T, v string) {
	r.write(t, filepath.Join(r.flash(), v+".upg"), string(testPackage(t, v, false)))
}

// Whenever the power fails while a waiting version is replaced or cancelled, the machine
// starts a whole slot, and can be upgraded afterwards.
func TestUpgradePowerFails(t *testing.T) {
	for _, uefi := range []bool{false, true} {
		for what, op := range map[string]func(r *bootRig) error{
			"install": func(r *bootRig) error {
				return r.install(context.Background(), "flash:3.0.upg", installOptions{}, io.Discard)
			},
			"install previous": func(r *bootRig) error { return r.bootPrevious(context.Background(), "", io.Discard) },
		} {
			cuts := 0
			for i := 1; ; i++ {
				r := newBootRig(t, uefi)
				r.image(t, "2.0")
				r.image(t, "3.0")
				if err := r.install(context.Background(), "flash:2.0.upg", installOptions{}, io.Discard); err != nil {
					t.Fatal(err)
				}
				r.cut, r.half = (i+1)/2, i%2 == 1
				var err error
				if !r.until(func() { err = op(r) }) {
					if err != nil {
						t.Fatal(what, err)
					}
					want := map[string]string{"install": "b", "install previous": "a"}[what]
					if got := r.start(t, "boot-2"); got != want || t.Failed() {
						t.Fatalf("%s: slot %s boots", what, got)
					}
					break
				}
				cuts++
				slot := r.start(t, "boot-2")
				if err := r.bootCheck(func() error { return nil }, time.Second, 0); err != nil {
					t.Fatal(err)
				}
				if st, err := r.status(); err != nil || st.Slot != slot || st.Default != slot || st.Next != "" || st.Trial {
					t.Fatalf("%s, power fails at %d: %+v %v", what, i, st, err)
				}
				if slot == "a" {
					if err := r.install(context.Background(), "flash:3.0.upg", installOptions{}, io.Discard); err != nil {
						t.Fatalf("%s, power fails at %d: no upgrade afterwards: %v", what, i, err)
					}
				}
				if t.Failed() {
					t.Fatalf("%s, power fails at %d (uefi %v): %v", what, i, uefi, r.cmds)
				}
			}
			if cuts < 4 {
				t.Errorf("%s: only %d cuts", what, cuts)
			}
		}
	}
}

// live is an accepted "reload live" to the version waiting in the other slot, as
// liveReload, the next process and its acceptance do it.
func (r *bootRig) live(t *testing.T, v string) {
	t.Helper()
	p := r.program()
	r.write(t, p+".next", "router "+v)
	r.version = v
	r.keepImage()
	if err := acceptLive(p+".next", p); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeAfterLive(t *testing.T) {
	r := newBootRig(t, false)
	for _, v := range []string{"2.0", "3.0"} {
		r.image(t, v)
		if err := r.install(context.Background(), "flash:"+v+".upg", installOptions{}, io.Discard); err != nil {
			t.Fatal(v, err)
		}
		r.live(t, v)
		st, err := r.status()
		if err != nil || st.Versions["a"] != "1.0" || st.Router != v || st.Next != "b" || st.Versions["b"] != v || st.Trial {
			t.Fatalf("%+v %v", st, err)
		}
	}
	if readTrimmed(r.program()+".image") != "router 1.0" || readTrimmed(r.program()+".prev") != "router 2.0" {
		t.Fatal("the routers before are not kept")
	}
	// the normal reload starts the whole of 3.0, and back means all of 1.0
	if r.start(t, "boot-2") != "b" {
		t.Fatal("slot a boots")
	}
	a := filepath.Join(filepath.Dir(r.slots["/dev/sda2"]), "sda2")
	if err := copyTree(filepath.Join(r.root, "usr"), filepath.Join(a, "usr")); err != nil { // the slot as it was left
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(r.root, "usr"))
	r.write(t, r.program(), "router 3.0")
	if st, _ := r.status(); !st.Trial || st.Next != "" {
		t.Fatalf("the trial is not shown: %+v", st)
	}
	if err := r.bootPrevious(context.Background(), "", io.Discard); err == nil || !strings.Contains(err.Error(), "first boot") {
		t.Fatal("a trial was disturbed:", err)
	}
	if err := r.bootCheck(func() error { return nil }, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.bootPrevious(context.Background(), "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := readTrimmed(slotProgram(a)); got != "router 1.0" {
		t.Errorf("version 1.0 boots with %q", got)
	}
}

// A release that kept only the router before has accepted the live upgrade.
func TestUpgradeRestoresImageOfOlderRelease(t *testing.T) {
	r := newBootRig(t, false)
	p := r.program()
	r.write(t, p+".prev", "router 1.0")
	r.write(t, p, "router 2.0")
	r.version = "2.0"
	run, _ := r.running()
	if !r.upgradedLive(run) || r.imageProgram(r.root, "a") != p+".prev" {
		t.Fatal("not recognised")
	}
	r.version = "3.0"
	r.keepImage()
	if readTrimmed(p+".image") != "router 1.0" {
		t.Fatal("the router of the image is not kept")
	}
	if o, err := r.restoreImage(r.root, "a"); err != nil || o != "" || readTrimmed(p) != "router 1.0" || fileExists(p+".prev") {
		t.Fatal(err)
	}
	// both gone: nothing is guessed
	r.write(t, p, "router 3.0")
	r.write(t, p+".prev", "router 2.0")
	if o, err := r.restoreImage(r.root, "a"); err != nil || o != "3.0" || readTrimmed(p) != "router 3.0" || !fileExists(p+".prev") {
		t.Fatal(err)
	}
}

func TestInstallPreviousWhileOneWaits(t *testing.T) {
	r := newBootRig(t, false)
	r.image(t, "2.0")
	if err := r.install(context.Background(), "flash:2.0.upg", installOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.bootPrevious(context.Background(), "", &out); err != nil || !strings.Contains(out.String(), "running version 1.0") {
		t.Fatal(err, out.String())
	}
	if s, once := r.next(); s != "a" || once {
		t.Fatal("slot b still boots")
	}
	if err := r.bootPrevious(context.Background(), "", &out); err != nil { // and after all
		t.Fatal(err)
	}
	if s, once := r.next(); s != "b" || !once {
		t.Fatal("slot b does not boot")
	}
	// a boot loader that cannot be changed: what was decided stays
	r.fail = "extlinux"
	if err := r.bootPrevious(context.Background(), "", &out); err == nil {
		t.Fatal("failure ignored")
	}
	if st, _ := r.status(); st.Next != "b" {
		t.Fatal(st)
	}
	// a marker that was cut off must not block upgrades for ever
	r.fail = ""
	r.write(t, filepath.Join(r.boot, "trial"), "")
	if err := r.install(context.Background(), "flash:2.0.upg", installOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	// nor may anything change while a live upgrade is on trial
	liveTrialRig(t, &liveHandover{})
	if err := r.install(context.Background(), "flash:2.0.upg", installOptions{}, io.Discard); !errors.Is(err, errLiveBusy) {
		t.Fatal(err)
	}
}

// Going back after an accepted live upgrade, with a real program for the check.
func TestInstallPreviousAfterLive(t *testing.T) {
	self, err := os.Executable()
	if err != nil || os.Getenv("BGPROUTER_PREV") != "" {
		t.Skip()
	}
	script := "#!/bin/sh\nexec '" + self + "' -test.run='^TestLiveCheckHelper$'\n"
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no shell")
	}
	t.Setenv("BGPROUTER_PREV", "1")
	r := newBootRig(t, false)
	r.image(t, "2.0")
	if err := r.install(context.Background(), "flash:2.0.upg", installOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.live(t, "2.0")
	prev := r.program() + ".prev"
	r.write(t, prev, script)
	if err := os.Chmod(prev, 0o755); err != nil {
		t.Fatal(err)
	}
	// it must understand the configuration
	if err := r.bootPrevious(context.Background(), "nonsense here\n", io.Discard); err == nil || !strings.Contains(err.Error(), "refuses") {
		t.Fatal(err)
	}
	if st, _ := r.status(); st.Next != "b" || st.Back != "" {
		t.Fatalf("%+v", st)
	}
	var out bytes.Buffer
	if err := r.bootPrevious(context.Background(), "hostname r1\nrouter-id 192.0.2.1\n", &out); err != nil || !strings.Contains(out.String(), "goes back to version "+version) {
		t.Fatal(err, out.String())
	}
	if st, _ := r.status(); st.Next != "" || st.Back == "" {
		t.Fatalf("%+v", st)
	}
	if err := r.bootPrevious(context.Background(), "", &out); err == nil {
		t.Fatal("chosen twice")
	}
	if r.start(t, "boot-2") != "a" {
		t.Fatal("slot b boots")
	}
	if err := r.migrate(); err != nil { // what the service runs before the router
		t.Fatal(err)
	}
	if readTrimmed(r.program()) != strings.TrimSpace(script) || readTrimmed(prev) != "router 2.0" || fileExists(r.program()+".back") {
		t.Fatal("the router before does not start")
	}
}

// TestLiveCheckHelper is "bgprouter system live-check" for TestInstallPreviousAfterLive.
func TestLiveCheckHelper(t *testing.T) {
	if os.Getenv("BGPROUTER_PREV") == "" {
		t.Skip()
	}
	if err := runLiveCheck(os.Stdin, os.Stdout); err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	os.Exit(0)
}
