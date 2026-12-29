package main

// ============================================================================
// Kernel live patches: fixes of the running kernel without a restart, by the
// kernel's own livepatch mechanism. A patch is a kernel module that replaces
// functions; the kernel moves each task to the new ones when it is in none of the
// old. Packets are forwarded all the time.
//
// A patch comes as a package like an image's (manifest, checksums, signatures by the
// same keys), with the product "bgprouter-livepatch" and the kernel release it was
// built for. It is kept in livePatchDir, which follows the router into the other slot,
// and loaded again after each start with that kernel, and with no other.
//
// A bad patch must not leave a router that never comes up: a new patch is on trial,
// written down before it is loaded. A restart while on trial means that it is not
// loaded again. A proven one is given up after livePatchStarts starts that did not
// last. See docs/live-upgrade.md.
// ============================================================================

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	imageProduct = "bgprouter"
	patchProduct = "bgprouter-livepatch"
	patchMember  = "patch.ko"
	maxPatchSize = 32 << 20

	livePatchDir    = "var/lib/bgprouter/livepatch"
	livePatchTrial  = 2 * time.Minute  // a patch that ran this long is proven
	livePatchWait   = 60 * time.Second // for the kernel to move every task
	livePatchStarts = 3
)

// patchInfo is what a manifest says about a live patch.
type patchInfo struct {
	Name   string `json:"name"`
	Kernel string `json:"kernel"` // uname -r
	Text   string `json:"text,omitempty"`
}

var (
	livePatchNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,40}$`)
	kernelReleaseRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
)

func (p *patchInfo) valid() error {
	switch {
	case p == nil:
		return errors.New("the package does not say which kernel it is for")
	case !livePatchNameRE.MatchString(p.Name):
		return errors.New("the package has no valid patch name")
	case !kernelReleaseRE.MatchString(p.Kernel):
		return errors.New("the package has no valid kernel release")
	case len(p.Text) > 200 || p.Text != printable(p.Text):
		return errors.New("the package has no valid description")
	}
	return nil
}

// members lists the files a package of this product must have.
func (m upgradeManifest) members() []string {
	if m.Product == patchProduct {
		return []string{patchMember}
	}
	return packageMembers
}

func (m upgradeManifest) isPatch() bool { return m.Product == patchProduct }

// ---------------------------------------------------------------- state

// livePatch is one installed patch, in the state file and in "show install patch".
type livePatch struct {
	Name       string `json:"name"`
	Kernel     string `json:"kernel"`
	Text       string `json:"text,omitempty"`
	Module     string `json:"module"`
	State      string `json:"state"`                // trial, committed, failed, replaced
	Unverified bool   `json:"unverified,omitempty"` // accepted without a trusted signature
	Starts     int    `json:"starts,omitempty"`     // starts since it was last proven
	Boot       string `json:"boot,omitempty"`       // the boot it is on trial in
	Reason     string `json:"reason,omitempty"`

	Loaded    bool     `json:"loaded"`
	Functions []string `json:"functions,omitempty"`
}

// LivePatchStatus is GET /api/system/livepatch.
type LivePatchStatus struct {
	Kernel    string      `json:"kernel"`
	Supported bool        `json:"supported"`
	Patches   []livePatch `json:"patches"`
}

// livePatchKernel is what the kernel does; the tests have one of their own.
type livePatchKernel interface {
	Release() string
	BootID() string
	Supported() bool
	Load(module []byte) error
	// Enabled reports a patch by its module name: known to the kernel at all, on, and
	// whether tasks are still being moved.
	Enabled(module string) (known, on, moving bool)
	Functions(module string) []string
	Disable(module string) error // starts moving the tasks back
	Unload(module string) error
	Oops() bool // the kernel has reported a fault since it started
}

type livePatcher struct {
	mu     sync.Mutex
	dir    string
	k      livePatchKernel
	admit  func(m upgradeManifest, unverified bool, out io.Writer) error
	health func() error // of the router; nil when nobody can tell
	wait   time.Duration
	trial  time.Duration
	pause  time.Duration
}

func newLivePatcher(u *upgrader, k livePatchKernel) *livePatcher {
	return &livePatcher{
		dir: filepath.Join(u.root, livePatchDir), k: k,
		admit: func(m upgradeManifest, unverified bool, out io.Writer) error {
			return u.admit(m, installOptions{Unverified: unverified}, out)
		},
		wait: livePatchWait, trial: livePatchTrial, pause: 100 * time.Millisecond,
	}
}

func (l *livePatcher) stateFile() string       { return filepath.Join(l.dir, "state.json") }
func (l *livePatcher) file(name string) string { return filepath.Join(l.dir, name+".klp") }
func (l *livePatcher) read() ([]livePatch, error) {
	b, err := os.ReadFile(l.stateFile())
	if os.IsNotExist(err) {
		return nil, nil
	}
	var ps []livePatch
	if err == nil {
		err = json.Unmarshal(b, &ps)
	}
	if err != nil {
		return nil, fmt.Errorf("the list of live patches is damaged: %w", err)
	}
	for _, p := range ps {
		if !livePatchNameRE.MatchString(p.Name) {
			return nil, errors.New("the list of live patches is damaged")
		}
	}
	return ps, nil
}

func (l *livePatcher) write(ps []livePatch) error {
	ps = slices.Clone(ps)
	for i := range ps {
		ps[i].Loaded, ps[i].Functions = false, nil // what the kernel says is asked for each time
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	return writeFileSync(l.stateFile(), append(b, '\n'))
}

// change edits one patch in the file.
func (l *livePatcher) change(name string, edit func(*livePatch)) error {
	ps, err := l.read()
	if err != nil {
		return err
	}
	for i := range ps {
		if ps[i].Name == name {
			edit(&ps[i])
			return l.write(ps)
		}
	}
	return fmt.Errorf("no live patch %s is installed", name)
}

func (l *livePatcher) status() (LivePatchStatus, error) {
	s := LivePatchStatus{Kernel: l.k.Release(), Supported: l.k.Supported(), Patches: []livePatch{}}
	ps, err := l.read()
	for _, p := range ps {
		if p.Kernel == s.Kernel {
			_, p.Loaded, _ = l.k.Enabled(p.Module)
			if p.Loaded {
				p.Functions = l.k.Functions(p.Module)
			}
		}
		s.Patches = append(s.Patches, p)
	}
	return s, err
}

// ---------------------------------------------------------------- the module

// livePatchModule reads what a module says of itself. It refuses one that is no live
// patch: loading anything else would be no fix that can be taken back.
func livePatchModule(b []byte, kernel string) (name string, err error) {
	defer recoverInput("live patch", &err)
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return "", errors.New("the patch is not a kernel module")
	}
	sec := f.Section(".modinfo")
	if sec == nil || sec.Size > 1<<20 {
		return "", errors.New("the patch is not a kernel module")
	}
	data, err := sec.Data()
	if err != nil {
		return "", errors.New("the patch is not a kernel module")
	}
	info := map[string]string{}
	for _, kv := range strings.Split(string(data), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			info[k] = v
		}
	}
	magic, _, _ := strings.Cut(info["vermagic"], " ")
	name = strings.ReplaceAll(info["name"], "-", "_")
	switch {
	case info["livepatch"] != "Y":
		return "", errors.New("the module is not a live patch (it lacks MODULE_INFO(livepatch, \"Y\"))")
	case !livePatchNameRE.MatchString(name):
		return "", errors.New("the module has no usable name")
	case magic != kernel:
		return "", fmt.Errorf("the module was built for kernel %s, not %s", printable(magic), kernel)
	}
	return name, nil
}

// open reads a patch package completely: its manifest and its module.
func (l *livePatcher) open(file string) (m upgradeManifest, module, pkg []byte, err error) {
	f, err := os.Open(file)
	if os.IsNotExist(err) {
		err = fmt.Errorf("%s: no such file", filepath.Base(file))
	}
	if err != nil {
		return m, nil, nil, err
	}
	defer f.Close()
	// read once: what is checked, kept and loaded are the same bytes
	if pkg, err = io.ReadAll(io.LimitReader(f, maxPatchSize)); err != nil {
		return m, nil, nil, err
	}
	m, err = readPackage(bytes.NewReader(pkg), func(name string, r io.Reader) error {
		if name != patchMember {
			return errNoPatch
		}
		module, err = io.ReadAll(r)
		return err
	})
	if err == nil && !m.isPatch() {
		err = errNoPatch
	}
	if err == nil {
		err = m.Patch.valid()
	}
	return m, module, pkg, err
}

var errNoPatch = errors.New("this is a system image, not a live patch: use \"install SOURCE\"")

// ---------------------------------------------------------------- install, remove

// install loads a patch into the running kernel and keeps it for later starts once it
// has proven itself.
func (l *livePatcher) install(file string, unverified bool, out io.Writer) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	m, module, pkg, err := l.open(file)
	if err != nil {
		return err
	}
	kernel := l.k.Release()
	if m.Patch.Kernel != kernel {
		return fmt.Errorf("the patch is for kernel %s, this router runs %s", m.Patch.Kernel, kernel)
	}
	name, err := livePatchModule(module, kernel)
	if err != nil {
		return err
	}
	if err := l.admit(m, unverified, out); err != nil {
		return err
	}
	if !l.k.Supported() {
		return errors.New("this kernel has no live patching")
	}
	ps, err := l.read()
	if err != nil {
		return err
	}
	if known, _, _ := l.k.Enabled(name); known {
		return fmt.Errorf("the kernel has a patch %s already: remove it first", name)
	}
	for _, p := range ps {
		if p.Module == name && p.Name != m.Patch.Name {
			return fmt.Errorf("the installed patch %s has the same module name", p.Name)
		}
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	if err := writeFileSync(l.file(m.Patch.Name), pkg); err != nil {
		return err
	}
	p := livePatch{Name: m.Patch.Name, Kernel: kernel, Text: m.Patch.Text, Module: name, State: "trial",
		Unverified: unverified, Boot: l.k.BootID()}
	ps = slices.DeleteFunc(ps, func(o livePatch) bool { return o.Name == p.Name })
	if err := l.write(append(ps, p)); err != nil { // before it is loaded: see the top
		return err
	}
	oops := l.k.Oops()
	fmt.Fprintf(out, "Loading patch %s into the running kernel...\n", p.Name)
	if err := l.load(name, module); err != nil {
		return errors.Join(err, l.fail(p.Name, err.Error()))
	}
	slog.Warn("kernel live patch loaded", "patch", p.Name, "kernel", kernel)
	fmt.Fprintf(out, "Patch %s is active: %s\nIt is on trial for %s, then it is kept for later starts.\n",
		p.Name, strings.Join(l.k.Functions(name), ", "), l.trial)
	go l.prove(p.Name, name, oops, l.health)
	return nil
}

// load gives a module to the kernel and waits until every task uses the new code. If
// that does not happen the patch is taken back, so that the kernel is never left with
// two versions of a function in use.
func (l *livePatcher) load(name string, module []byte) error {
	if err := l.k.Load(module); err != nil {
		return fmt.Errorf("the kernel refused the patch: %w", err)
	}
	if l.settled(name, true) {
		return nil
	}
	err := fmt.Errorf("some tasks were still running the old code after %s, so the patch was taken back", l.wait)
	if known, _, _ := l.k.Enabled(name); !known {
		err = errors.New("the module did not register a live patch")
		_ = l.k.Unload(name)
		return err
	}
	return errors.Join(err, l.takeOut(name))
}

// settled waits until no task is being moved and the patch is on, or off.
func (l *livePatcher) settled(name string, on bool) bool {
	for end := time.Now().Add(l.wait); ; time.Sleep(l.pause) {
		_, is, moving := l.k.Enabled(name)
		if is == on && !moving {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// takeOut gives the kernel its own functions back and unloads the module.
func (l *livePatcher) takeOut(name string) error {
	if known, on, _ := l.k.Enabled(name); known && on {
		if err := l.k.Disable(name); err != nil {
			return fmt.Errorf("the kernel does not take the patch back: %w", err)
		}
	}
	if !l.settled(name, false) {
		return errors.New("some tasks are still running the patched code; the patch goes when they leave it, try again later")
	}
	var err error
	for end := time.Now().Add(l.wait); ; time.Sleep(l.pause) { // the last reference goes a moment later
		if err = l.k.Unload(name); err == nil || time.Now().After(end) {
			return err
		}
	}
}

func (l *livePatcher) fail(name, why string) error {
	slog.Error("kernel live patch given up", "patch", name, "reason", why)
	return l.change(name, func(p *livePatch) { p.State, p.Reason, p.Boot, p.Starts = "failed", why, "", 0 })
}

// prove watches a loaded patch during its trial. A fault in the kernel, or a router
// that stops working, takes it out again.
func (l *livePatcher) prove(name, module string, oopsBefore bool, health func() error) {
	wasWell := health == nil || health() == nil
	bad := 0
	for end := time.Now().Add(l.trial); time.Now().Before(end); {
		time.Sleep(l.trial / 24)
		if _, on, _ := l.k.Enabled(module); !on {
			return // removed or replaced meanwhile
		}
		why := ""
		if !oopsBefore && l.k.Oops() {
			why = "the kernel reported a fault after the patch was loaded"
		} else if health != nil && wasWell {
			if err := health(); err != nil {
				if bad++; bad >= 3 {
					why = "the router stopped working after the patch was loaded: " + err.Error()
				}
			} else {
				bad = 0
			}
		}
		if why != "" {
			l.mu.Lock()
			defer l.mu.Unlock()
			if err := errors.Join(l.takeOut(module), l.fail(name, why)); err != nil {
				slog.Error("taking back a kernel live patch", "patch", name, "err", err)
			}
			return
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, on, _ := l.k.Enabled(module); !on {
		return
	}
	if err := l.change(name, func(p *livePatch) { p.State, p.Boot, p.Starts, p.Reason = "committed", "", 0, "" }); err != nil {
		slog.Error("keeping a kernel live patch", "patch", name, "err", err)
		return
	}
	slog.Info("kernel live patch proven", "patch", name)
	l.dropReplaced(name)
}

// dropReplaced looks for patches that a cumulative one ("replace" in the module) has
// switched off. They are not loaded any more, or they would undo it.
func (l *livePatcher) dropReplaced(by string) {
	ps, err := l.read()
	if err != nil {
		return
	}
	for i, p := range ps {
		if p.Name == by || p.State != "committed" || p.Kernel != l.k.Release() {
			continue
		}
		if _, on, _ := l.k.Enabled(p.Module); !on {
			ps[i].State, ps[i].Reason = "replaced", "by "+by
			_ = l.k.Unload(p.Module)
			slog.Info("kernel live patch replaced", "patch", p.Name, "by", by)
		}
	}
	if err := l.write(ps); err != nil {
		slog.Error("the list of live patches was not saved", "err", err)
	}
}

// remove takes a patch out of the kernel and forgets it.
func (l *livePatcher) remove(name string, out io.Writer) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	ps, err := l.read()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ps, func(p livePatch) bool { return p.Name == name })
	if i < 0 {
		return fmt.Errorf("no live patch %s is installed", printable(name))
	}
	if p := ps[i]; p.Kernel == l.k.Release() {
		if known, _, _ := l.k.Enabled(p.Module); known {
			if err := l.takeOut(p.Module); err != nil {
				return err
			}
			fmt.Fprintf(out, "Patch %s is out of the running kernel\n", name)
		}
	}
	if err := l.write(slices.Delete(ps, i, i+1)); err != nil {
		return err
	}
	slog.Warn("kernel live patch removed", "patch", name)
	return os.Remove(l.file(name))
}

// start loads the proven patches after a start of the system. After a restart of the
// router alone they are in the kernel still, and nothing happens.
// orderly is called when the router stops because it was told to: a start that ends in a
// planned restart, however soon, says nothing against the patches.
func (l *livePatcher) orderly() {
	if !l.mu.TryLock() {
		return // one is being loaded or taken out: nothing to wait for now
	}
	defer l.mu.Unlock()
	ps, err := l.read()
	if err != nil || l.k.Oops() {
		return
	}
	for _, p := range ps {
		if _, on, _ := l.k.Enabled(p.Module); on && p.State == "committed" && p.Starts > 0 && p.Kernel == l.k.Release() {
			if err := l.change(p.Name, func(p *livePatch) { p.Starts-- }); err != nil {
				slog.Warn("kernel live patch: the planned stop is not recorded", "patch", p.Name, "err", err)
			}
		}
	}
}

func (l *livePatcher) start(health func() error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.health = health
	ps, err := l.read()
	if err != nil {
		slog.Error("kernel live patches are not loaded", "err", err)
		return
	}
	kernel, boot := l.k.Release(), l.k.BootID()
	for _, p := range ps {
		if p.Kernel != kernel || p.State != "trial" && p.State != "committed" {
			continue
		}
		oops := l.k.Oops()
		known, on, _ := l.k.Enabled(p.Module)
		switch {
		case p.State == "trial" && p.Boot != boot:
			_ = l.fail(p.Name, "the system started again while the patch was on trial")
			continue
		case on && p.State == "committed" && p.Starts == 0:
			continue
		case on: // only the router was restarted: go on with the trial
			go l.prove(p.Name, p.Module, oops, health)
			continue
		case known:
			continue // being taken out
		case p.State == "trial":
			_ = l.fail(p.Name, "the router stopped while the patch was being loaded")
			continue
		case p.Starts >= livePatchStarts:
			_ = l.fail(p.Name, fmt.Sprintf("the system did not stay up after %d starts with it", p.Starts))
			continue
		}
		if err := l.change(p.Name, func(p *livePatch) { p.Starts++ }); err != nil {
			slog.Error("a kernel live patch is not loaded: its start cannot be recorded", "patch", p.Name, "err", err)
			continue
		}
		if err := l.startOne(p, kernel); err != nil {
			// not given up: a key may be missing only now, and the fix is wanted
			slog.Error("a kernel live patch is NOT active", "patch", p.Name, "err", err)
			_ = l.change(p.Name, func(p *livePatch) { p.Reason = err.Error() })
			continue
		}
		slog.Info("kernel live patch loaded", "patch", p.Name)
		go l.prove(p.Name, p.Module, oops, health)
	}
}

// startOne checks a kept patch as if it were new: a key may have been revoked since.
func (l *livePatcher) startOne(p livePatch, kernel string) error {
	m, module, _, err := l.open(l.file(p.Name))
	if err != nil {
		return err
	}
	name, err := livePatchModule(module, kernel)
	if err != nil {
		return err
	}
	if name != p.Module || m.Patch.Name != p.Name {
		return errors.New("the file is not the patch that was installed")
	}
	if err := l.admit(m, p.Unverified, io.Discard); err != nil {
		return err
	}
	return l.load(name, module)
}

// ---------------------------------------------------------------- the build side

// packPatch is "bgprouter system pack-patch --name N --kernel R [--text T] MODULE OUT",
// for vm/livepatch.sh.
func packPatch(args []string, out io.Writer) error {
	usage := errors.New("usage: bgprouter system pack-patch --name NAME --kernel RELEASE [--text TEXT] MODULE.ko OUT.klp")
	fs := flag.NewFlagSet("pack-patch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var p patchInfo
	fs.StringVar(&p.Name, "name", "", "")
	fs.StringVar(&p.Kernel, "kernel", "", "")
	fs.StringVar(&p.Text, "text", "", "")
	built := fs.Int64("built", 0, "")
	if fs.Parse(args) != nil || fs.NArg() != 2 {
		return usage
	}
	if err := p.valid(); err != nil {
		return fmt.Errorf("%w; %w", err, usage)
	}
	mod, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if len(mod) > maxPatchSize-1<<20 { // with room for the rest of the package
		return errors.New("the module is too large")
	}
	name, err := livePatchModule(mod, p.Kernel)
	if err != nil {
		return err
	}
	if *built == 0 {
		*built = time.Now().Unix()
	}
	m := upgradeManifest{Format: 1, Product: patchProduct, Version: p.Name, Built: *built, Patch: &p}
	if err := writePackage(fs.Arg(1), m, map[string][]byte{patchMember: mod}); err != nil {
		return err
	}
	fmt.Fprintf(out, "Patch %s (module %s) for kernel %s: %s\n", p.Name, name, p.Kernel, fs.Arg(1))
	return nil
}

// ---------------------------------------------------------------- text

func (c *cliCtx) showPatches() error {
	var s LivePatchStatus
	if err := c.get("/api/system/livepatch", &s); err != nil {
		return err
	}
	note := ""
	if !s.Supported {
		note = " (without live patching)"
	}
	fmt.Fprintf(c.out, "Running kernel %s%s\n", s.Kernel, note)
	if len(s.Patches) == 0 {
		fmt.Fprintln(c.out, "No live patches are installed")
		return nil
	}
	for _, p := range s.Patches {
		state := map[string]string{"trial": "on trial", "committed": "kept for later starts"}[p.State]
		if state == "" {
			state = p.State
		}
		active := "not active"
		if p.Loaded {
			active = "active"
		}
		if p.Kernel != s.Kernel {
			state = "waits for kernel " + p.Kernel
		}
		fmt.Fprintf(c.out, "\nPatch %s: %s, %s\n", p.Name, active, state)
		if p.Text != "" {
			fmt.Fprintf(c.out, "  %s\n", p.Text)
		}
		if p.Reason != "" {
			fmt.Fprintf(c.out, "  Reason: %s\n", p.Reason)
		}
		if p.Unverified {
			fmt.Fprintln(c.out, "  Installed without a trusted signature")
		}
		if len(p.Functions) > 0 {
			fmt.Fprintf(c.out, "  Replaces %s\n", strings.Join(p.Functions, ", "))
		}
	}
	return nil
}

// livePatchFunctions reads the functions of a patch from sysfs: a directory per object
// (vmlinux or a module), and in it one per function, "NAME,POSITION".
func livePatchFunctions(dir string) []string {
	var out []string
	objs, _ := os.ReadDir(dir)
	for _, o := range objs {
		if !o.IsDir() {
			continue
		}
		fns, _ := os.ReadDir(filepath.Join(dir, o.Name()))
		for _, f := range fns {
			if name, pos, ok := strings.Cut(f.Name(), ","); ok {
				if _, err := strconv.Atoi(pos); err == nil {
					if o.Name() != "vmlinux" {
						name += " (" + o.Name() + ")"
					}
					out = append(out, name)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// installPatch brings a patch from any source of images and loads it.
func (u *upgrader) installPatch(ctx context.Context, src string, unverified bool, out io.Writer) error {
	name, ok := strings.CutPrefix(src, "flash:")
	if !ok {
		var err error
		if name, err = u.copyImage(ctx, src, "", out); err != nil {
			return err
		}
	}
	file, err := u.flashPath(name)
	if err != nil {
		return err
	}
	return kernelPatches.install(file, unverified, out)
}

var kernelPatches = newLivePatcher(system, livePatchSystem{})
