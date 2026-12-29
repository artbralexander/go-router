package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testModule is the smallest ELF file with a .modinfo section.
func testModule(name, kernel string, more ...string) []byte {
	info := "name=" + name + "\x00vermagic=" + kernel + " SMP preempt mod_unload\x00" + strings.Join(more, "\x00") + "\x00"
	strs := "\x00.modinfo\x00.shstrtab\x00"
	le := binary.LittleEndian
	h := make([]byte, 64)
	copy(h, "\x7fELF\x02\x01\x01")
	le.PutUint16(h[16:], 1)  // relocatable
	le.PutUint16(h[18:], 62) // x86-64
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[40:], uint64(64+len(info)+len(strs)))
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], 3)
	le.PutUint16(h[62:], 2)
	b := append(append(h, info...), strs...)
	sec := func(name, typ uint32, off, size int) {
		s := make([]byte, 64)
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[24:], uint64(off))
		le.PutUint64(s[32:], uint64(size))
		b = append(b, s...)
	}
	sec(0, 0, 0, 0)
	sec(1, 1, 64, len(info))
	sec(10, 3, 64+len(info), len(strs))
	return b
}

// patchKernel is a kernel with live patching.
type patchKernel struct {
	mu            sync.Mutex
	release, boot string
	on            map[string]bool // known patches
	stuck, oops   bool
	refuse        error
	loads         int
	replace       bool // a new patch switches the others off
}

func (k *patchKernel) lock() func() { k.mu.Lock(); return k.mu.Unlock }

func (k *patchKernel) Release() string           { return k.release }
func (k *patchKernel) BootID() string            { defer k.lock()(); return k.boot }
func (k *patchKernel) Supported() bool           { return true }
func (k *patchKernel) Functions(string) []string { return []string{"cmdline_proc_show"} }
func (k *patchKernel) Oops() bool                { defer k.lock()(); return k.oops }
func (k *patchKernel) Load(b []byte) error {
	defer k.lock()()
	k.loads++
	if k.refuse != nil {
		return k.refuse
	}
	name, err := livePatchModule(b, k.release)
	if err != nil {
		return err
	}
	if k.replace {
		clear(k.on)
	}
	k.on[name] = true
	return nil
}

func (k *patchKernel) Enabled(m string) (bool, bool, bool) {
	defer k.lock()()
	on, known := k.on[m]
	return known, on, known && k.stuck
}

func (k *patchKernel) Disable(m string) error {
	defer k.lock()()
	k.on[m], k.stuck = false, false
	return nil
}
func (k *patchKernel) Unload(m string) error { defer k.lock()(); delete(k.on, m); return nil }

func (k *patchKernel) reboot(boot string) {
	defer k.lock()()
	k.boot, k.on, k.oops, k.loads = boot, map[string]bool{}, false, 0
}

type patchRig struct {
	*livePatcher
	k *patchKernel
	t *testing.T
	d string
}

func newPatchRig(t *testing.T) *patchRig {
	r := &patchRig{k: &patchKernel{release: "7.3.11-0-lts", boot: "one", on: map[string]bool{}}, t: t, d: t.TempDir()}
	r.again()
	return r
}

// again is a new process on the same disk.
func (r *patchRig) again() {
	r.livePatcher = &livePatcher{dir: filepath.Join(r.d, "patches"), k: r.k, wait: 60 * time.Millisecond,
		trial: 120 * time.Millisecond, pause: time.Millisecond,
		admit: func(m upgradeManifest, unverified bool, _ io.Writer) error {
			if len(m.Signatures) == 0 && !unverified {
				return errors.New("not signed")
			}
			return nil
		}}
}

func (r *patchRig) pack(name, kernel string) string {
	r.t.Helper()
	ko, file := filepath.Join(r.d, name+".ko"), filepath.Join(r.d, name+".klp")
	if err := os.WriteFile(ko, testModule("klp_"+name, kernel, "livepatch=Y"), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := packPatch([]string{"--name", name, "--kernel", kernel, "--text", "a test", ko, file}, io.Discard); err != nil {
		r.t.Fatal(err)
	}
	return file
}

func (r *patchRig) state(name string) livePatch {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.status()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, p := range s.Patches {
		if p.Name == name {
			return p
		}
	}
	return livePatch{}
}

func (r *patchRig) reaches(name, state string) livePatch {
	r.t.Helper()
	var p livePatch
	eventually(r.t, 10*time.Second, name+" "+state, func() bool { p = r.state(name); return p.State == state })
	return p
}

func TestLivePatchLifecycle(t *testing.T) {
	r := newPatchRig(t)
	file := r.pack("fix1", r.k.release)
	if err := r.install(file, false, io.Discard); err == nil || len(r.k.on) != 0 {
		t.Fatalf("an unsigned patch was loaded (%v)", err)
	}
	if err := r.install(file, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if p := r.state("fix1"); p.State != "trial" || !p.Loaded || len(p.Functions) != 1 {
		t.Fatalf("after loading: %+v", p)
	}
	if err := r.install(file, true, io.Discard); err == nil {
		t.Error("the same patch was loaded twice")
	}
	r.reaches("fix1", "committed")

	r.again() // the router alone starts again: the kernel has the patch
	r.start(nil)
	if r.k.loads != 1 {
		t.Errorf("loaded %d times", r.k.loads)
	}
	r.k.reboot("two")
	r.again()
	r.start(nil)
	if p := r.state("fix1"); !p.Loaded {
		t.Fatalf("not loaded after a reboot: %+v", p)
	}
	eventually(t, 10*time.Second, "proven again", func() bool { return r.state("fix1").Starts == 0 })

	r.k.reboot("three")
	r.k.release = "7.3.12-0-lts"
	r.again()
	r.start(nil)
	if r.k.loads != 0 {
		t.Error("a patch for another kernel was loaded")
	}
	r.k.release = "7.3.11-0-lts"
	r.start(nil)
	if err := r.remove("fix1", io.Discard); err != nil {
		t.Fatal(err)
	}
	if p := r.state("fix1"); p.Name != "" || len(r.k.on) != 0 {
		t.Errorf("still there: %+v %v", p, r.k.on)
	}
}

// A patch that brings the system down must not be loaded at each start for ever.
func TestLivePatchThatCrashes(t *testing.T) {
	r := newPatchRig(t)
	r.trial = time.Hour
	if err := r.install(r.pack("bad", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.k.reboot("two")
	r.again()
	r.start(nil)
	if p := r.state("bad"); p.State != "failed" || p.Reason == "" || r.k.loads != 0 {
		t.Fatalf("after a crash on trial: %+v", p)
	}
	// a proven one gets a few starts
	if err := r.install(r.pack("later", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.reaches("later", "committed")
	for i := range livePatchStarts + 1 {
		r.k.reboot(string(rune('a' + i)))
		r.again()
		r.trial = time.Hour
		r.start(nil)
		if want := i < livePatchStarts; r.state("later").Loaded != want {
			t.Fatalf("start %d: loaded is %v", i, !want)
		}
	}
	r.reaches("later", "failed")
}

// Planned restarts in quick succession must not cost the router a security fix.
func TestLivePatchPlannedRestarts(t *testing.T) {
	r := newPatchRig(t)
	if err := r.install(r.pack("fix", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.reaches("fix", "committed")
	r.trial = time.Hour
	for i := range 2 * livePatchStarts {
		r.k.reboot(string(rune('a' + i)))
		r.again()
		r.trial = time.Hour
		r.start(nil)
		if p := r.state("fix"); !p.Loaded || p.State != "committed" {
			t.Fatalf("start %d: %+v", i, p)
		}
		r.orderly()
	}
	// after a fault of the kernel the start counts, planned stop or not
	r.k.oops = true
	r.k.reboot("z")
	r.again()
	r.trial = time.Hour
	r.start(nil)
	r.k.oops = true
	r.orderly()
	if p := r.state("fix"); p.Starts != 1 {
		t.Errorf("starts %d", p.Starts)
	}
}

func TestLivePatchTakenBack(t *testing.T) {
	r := newPatchRig(t)
	r.k.stuck = true
	if err := r.install(r.pack("stuck", r.k.release), true, io.Discard); err == nil || !strings.Contains(err.Error(), "taken back") {
		t.Errorf("a patch that never settles: %v", err)
	}
	r.reaches("stuck", "failed")
	r.k.refuse = errors.New("invalid module format")
	if err := r.install(r.pack("refused", r.k.release), true, io.Discard); err == nil {
		t.Error("the kernel's refusal was not reported")
	}
	r.k.refuse = nil

	r.trial = time.Second
	if err := r.install(r.pack("oops", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	unlock := r.k.lock()
	r.k.oops = true
	unlock()
	if p := r.reaches("oops", "failed"); p.Loaded {
		t.Error("still loaded after a kernel fault")
	}

	var sick sync.Map
	r.start(func() error {
		if _, bad := sick.Load("x"); bad {
			return errors.New("bgp is down")
		}
		return nil
	})
	if err := r.install(r.pack("sick", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	sick.Store("x", true)
	if p := r.reaches("sick", "failed"); p.Loaded || !strings.Contains(p.Reason, "bgp is down") {
		t.Errorf("a router that stopped working: %+v", p)
	}
}

func TestLivePatchReplaced(t *testing.T) {
	r := newPatchRig(t)
	if err := r.install(r.pack("one", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.reaches("one", "committed")
	r.k.replace = true
	if err := r.install(r.pack("two", r.k.release), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.reaches("two", "committed")
	r.reaches("one", "replaced")
	r.k.reboot("two")
	r.again()
	r.start(nil)
	if r.k.loads != 1 || !r.k.on["klp_two"] {
		t.Errorf("after a reboot: %v", r.k.on)
	}
}

func TestLivePatchModule(t *testing.T) {
	const k = "7.3.11-0-lts"
	if n, err := livePatchModule(testModule("a-b", k, "livepatch=Y"), k); err != nil || n != "a_b" {
		t.Errorf("%q %v", n, err)
	}
	for what, b := range map[string][]byte{
		"no live patch": testModule("x", k), "other kernel": testModule("x", "6.1.0", "livepatch=Y"),
		"path as name": testModule("../x", k, "livepatch=Y"), "no module": []byte("hello"), "empty": nil,
	} {
		if n, err := livePatchModule(b, k); err == nil {
			t.Errorf("%s: accepted as %q", what, n)
		}
	}
}

// Patches and images are signed with the same keys, and neither passes for the other.
func TestLivePatchSigned(t *testing.T) {
	r := newPatchRig(t)
	file := r.pack("fix1", r.k.release)
	pub, priv, _ := ed25519.GenerateKey(nil)
	trust := upgradeTrust{image: map[string]ed25519.PublicKey{upgradeKeyID(pub): pub}}
	m, _, err := checkPackage(file)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := m.signedMessage()
	if err != nil {
		t.Fatal(err)
	}
	m.Signatures = []packageSignature{{upgradeKeyID(pub), base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}}
	if err := replaceManifest(file, m); err != nil {
		t.Fatal(err)
	}
	if m, _, err = checkPackage(file); err != nil {
		t.Fatal(err)
	}
	if st, _ := trust.check(m); st != sigVerified {
		t.Fatalf("state %v", st)
	}
	for what, edit := range map[string]func(*upgradeManifest){
		"kernel": func(m *upgradeManifest) { m.Patch.Kernel = "9.9.9" },
		"name":   func(m *upgradeManifest) { m.Patch.Name = "other" },
		"text":   func(m *upgradeManifest) { m.Patch.Text = "harmless\nkernel 1" },
		"image":  func(m *upgradeManifest) { m.Product = imageProduct },
	} {
		p := *m.Patch
		c := m
		c.Patch = &p
		edit(&c)
		if st, _ := trust.check(c); st == sigVerified {
			t.Errorf("a changed %s passes", what)
		}
	}
	s := newTestSystem(t)
	b, _ := os.ReadFile(file)
	if err := os.MkdirAll(s.flash(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.flash(), "x.klp"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if m, _, err := s.verify("flash:x.klp", ""); err != nil || !m.isPatch() {
		t.Errorf("verify: %v", err)
	}
	if err := s.install(t.Context(), "flash:x.klp", installOptions{Unverified: true}, io.Discard); err == nil || !strings.Contains(err.Error(), "live patch") {
		t.Errorf("a patch was installed as an image: %v", err)
	}
	if _, _, _, err := r.open(filepath.Join(s.flash(), "x.klp")); err != nil {
		t.Error(err)
	}
	var none bytes.Buffer
	if err := r.install(filepath.Join(s.flash(), "missing"), true, &none); err == nil {
		t.Error("a missing file was installed")
	}
}
