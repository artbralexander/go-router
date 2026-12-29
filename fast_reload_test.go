package main

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func fastRig(t *testing.T) *testSystem {
	s := newTestSystem(t)
	s.write(t, s.cmdline, "root=/dev/sda2 bgpslot=a")
	s.write(t, s.bootID, "boot-1")
	s.write(t, filepath.Join(s.boot, "syslinux.cfg"), syslinuxConfig(bootRoots{A: "/dev/sda2", B: "/dev/sda3"}, imageModules, imageConsoles))
	s.write(t, filepath.Join(s.boot, "a", "version"), "one")
	s.write(t, filepath.Join(s.boot, "b", "version"), "two")
	return s
}

func TestFastReload(t *testing.T) {
	s := fastRig(t)
	jumped := 0
	jump := func() error { jumped++; return nil }
	if err := s.fastReload(jump, io.Discard); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(s.cmds, "\n")
	if jumped != 1 || !strings.Contains(got, "/boot/a/vmlinuz") || !strings.Contains(got, "--command-line=root=/dev/sda2 bgpslot=a ") || strings.Contains(got, "clear-once") {
		t.Errorf("without an upgrade the running version starts again:\n%s", got)
	}

	// a version on trial: loaded, and the boot loader goes back to the old one
	s.write(t, filepath.Join(s.boot, "trial"), "b boot-1")
	s.cmds = nil
	if err := s.fastReload(jump, io.Discard); err != nil {
		t.Fatal(err)
	}
	got = strings.Join(s.cmds, "\n")
	load, clear := strings.Index(got, "/boot/b/vmlinuz"), strings.Index(got, "extlinux --clear-once")
	if load < 0 || clear < load || !strings.Contains(got, "root=/dev/sda3 bgpslot=b ") {
		t.Errorf("commands:\n%s", got)
	}

	// nothing happens when the jump cannot start: the trial stays armed
	s.cmds = nil
	if err := s.fastReload(func() error { return errors.New("no") }, io.Discard); err == nil {
		t.Error("the failure was not reported")
	}
	got = strings.Join(s.cmds, "\n")
	if !strings.Contains(got, "kexec -c -u") || !strings.Contains(got, "extlinux --once=b") {
		t.Errorf("after a failure:\n%s", got)
	}

	s.fail = "kexec"
	jumped = 0
	if err := s.fastReload(jump, io.Discard); err == nil || jumped != 0 {
		t.Error("jumped without a kernel")
	}
	s.fail = ""

	// this boot is the trial itself: starting again now would lose the way back
	s.write(t, filepath.Join(s.boot, "trial"), "a boot-0")
	if err := s.fastReload(jump, io.Discard); err == nil || jumped != 0 {
		t.Error("a trial was cut short")
	}
}

func TestRootReadOnly(t *testing.T) {
	for in, want := range map[string]bool{
		"/dev/sda2 / ext4 rw,noatime 0 0\n":                                  false,
		"/dev/sda2 / ext4 ro,noatime 0 0\n/dev/sda1 /boot vfat rw 0 0\n":     true,
		"/dev/sda2 / ext4 rw,errors=remount-ro 0 0\n/dev/x /mnt ext4 ro 0 0": false,
	} {
		if got := rootReadOnly(in); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}
