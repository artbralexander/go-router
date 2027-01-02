package main

// Intrusion detection at run time (docs/intrusion-detection.md#how-it-works): which
// signatures are used, when the engine is started, told to read them again, or stopped, and
// what it reports.
//
// One goroutine calls step once a second. step never waits: whatever takes time (reading
// rule sets, a check, a question to the engine) is a job beside it, which takes the lock
// again for its result. Nothing else in the router waits for any of this, and a failure of
// the engine is a state to show, never an error of the unit.
//
// Signatures go through four files in utdState:
//
//	set-NAME.rules  what the configuration chooses of one rule set
//	rules.new-*     all of them together, while the engine checks it
//	rules.good      the last ones that passed: what the engine loads, at a start as well
//	rules.json      what is in rules.good

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Directories; tests replace them.
var (
	utdRunDir = "/run/bgprouter/utd"
	utdState  = "/var/lib/bgprouter/utd"
)

// What the engine needs, measured with the configuration of utd_engine.go (see the
// document): large public sets at their peak, while they are loaded, and something for little
// traffic. What much traffic needs is utdSetup.trafficMB.
const (
	utdBaseMB      = 100
	utdRuleKB      = 7
	utdSpareMB     = 64 // what the router keeps for itself beside an estimate
	utdMaxBadShare = 10 // percent of the signatures that the engine may refuse
)

func utdNeedMB(rules int) int { return utdBaseMB + rules*utdRuleKB/1024 }

const (
	utdStartTime  = 15 * time.Minute // loading many signatures on a slow machine
	utdCheckTime  = 15 * time.Minute
	utdStopTime   = 10 * time.Second
	utdHangChecks = 6 // seconds without progress although packets wait
	utdMuteTime   = 3 * time.Minute
	utdStatsEvery = 5 * time.Second
	utdFileEvery  = 10 * time.Second
	utdSettle     = 2 * time.Second // several sets that change together are checked once
	utdBackoffMin = 2 * time.Second
	utdBackoffMax = 5 * time.Minute
	utdSteady     = 10 * time.Minute // after this long an exit starts the back-off anew
	utdRetryCheck = time.Hour
	// other programs may have given memory back
	utdRetryMemory = 5 * time.Minute
)

// utdProc is a running engine.
type utdProc interface {
	PID() int
	Stop(kill bool)
	Exited() (bool, string) // and why
	MemoryMB() int
	Output() []string // the last lines
}

// utdOS is what the runtime needs of the system.
type utdOS interface {
	Installed() error
	Version() string
	CPUs() int
	Memory() (total, available int) // megabytes
	// Prepare makes the directories and writes files into the run directory
	Prepare(files map[string]string) error
	Start(s utdSetup, rules string) (utdProc, error)
	Check(ctx context.Context, s utdSetup, rules string) (output string, err error)
	Listen() (net.Listener, error) // for events
	Listeners() (queues, logs map[int]utdListener)
	LoadNFT(script string) error
	Seen() (packets, bytes uint64, err error) // handed to the engine since the table was loaded
	Command(command string, timeout time.Duration) (json.RawMessage, error)
}

// utdSet is a rule set after the choice.
type utdSet struct {
	Key     string // the choice it was made with
	Hash    string
	Known   int
	Used    int
	Drops   int
	Helpers int
	Skipped int
	Bad     string
	// of a file
	size   int64
	mtime  time.Time
	tried  string // Key of the last attempt
	err    string
	loaded bool
}

// utdGood describes rules.good.
type utdGood struct {
	Hash    string            `json:"sha256"`
	Want    string            `json:"chosen_sha256"` // before refused signatures were left out
	Rules   int               `json:"rules"`
	Drops   int               `json:"drops"`
	Refused int               `json:"refused"`
	Protect bool              `json:"protection"` // chosen for protection: some may drop
	Sets    map[string]string `json:"sets"`       // name and hash
	Time    time.Time         `json:"time"`
}

// utdRuntime is the one running intrusion detection; the kernel's queues are one per host.
type utdRuntime struct {
	mu    sync.Mutex
	os    utdOS
	now   func() time.Time
	lists *listEngine

	on     bool
	epoch  int // counts starts: a job of an earlier one has no effect
	ctx    context.Context
	cancel context.CancelFunc
	cfg    *Config
	setup  utdSetup
	files  map[string]string
	script string
	choice utdChoice
	wake   chan struct{}
	jobs   []func() // to start once the lock is free
	stats  utdTraffic
	events utdEvents

	// signatures
	configure, configuring bool // the lists have to take a new configuration
	sets                   map[string]*utdSet
	fileAt                 time.Time
	fileBusy               bool
	dirty                  bool
	dirtyAt                time.Time
	merging, checking      bool
	good                   utdGood
	failed                 string // what was refused: chosen hash and memory limit
	retry                  time.Time
	said                   string // of the last refusal that was logged
	problem                string // why the signatures in use are not those chosen
	pause                  bool   // the engine may be stopped for a check

	// the engine
	version   string
	proc      utdProc
	procSetup string
	procRules string
	procProt  bool // its signatures were chosen for protection
	procN     int
	started   time.Time
	ready     time.Time
	stopping  time.Time
	stopWhy   string
	reloading bool
	nextStart time.Time
	fails     int
	restarts  int
	lastExit  string
	lastExitT time.Time
	idle      string // why it is not started
	hang      int
	progress  map[int]uint64
	answered  time.Time
	asking    bool
	statsAt   time.Time
	overload  bool
}

// utdTraffic is what the kernel and the engine counted.
type utdTraffic struct {
	SeenPackets, SeenBytes uint64 // given to the engine, or let through without it
	base, last             [2]uint64
	engine                 map[string]uint64 // of this engine
	past                   map[string]uint64 // of those before
	startSeen              uint64            // bytes, when this engine began
	lastSeen               uint64
	missed, missedPast     uint64
	full                   uint64    // seconds with a full queue
	zero                   [2]uint64 // when the statistics were cleared
}

var utdRT = newUTDRuntime(utdSystem{})

func newUTDRuntime(o utdOS) *utdRuntime {
	u := &utdRuntime{os: o, now: time.Now, wake: make(chan struct{}, 1)}
	u.lists = newListEngine("utd", "signature set")
	u.lists.now = func() time.Time { return u.now() }
	return u
}

func (u *utdRuntime) poke() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *utdRuntime) goodFile() string { return filepath.Join(utdState, "rules.good") }
func utdSetFile(name string) string    { return filepath.Join(utdState, "set-"+name+".rules") }

func (u *utdRuntime) start(c *Config) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.on = true
	u.epoch++
	u.ctx, u.cancel = context.WithCancel(context.Background())
	u.sets, u.good, u.failed, u.problem, u.pause = map[string]*utdSet{}, utdGood{}, "", "", false
	u.configuring, u.fileBusy, u.merging, u.checking, u.dirty = false, false, false, false, true
	u.proc, u.reloading, u.asking, u.stopping, u.nextStart = nil, false, false, time.Time{}, time.Time{}
	u.fails, u.restarts, u.lastExit, u.idle, u.script, u.version = 0, 0, "", "", "", ""
	u.stats = utdTraffic{}
	u.files, u.said = nil, ""
	if b, err := os.ReadFile(filepath.Join(utdState, "rules.json")); err == nil {
		if json.Unmarshal(b, &u.good) != nil {
			u.good = utdGood{}
		}
	}
	if _, err := os.Stat(u.goodFile()); err != nil {
		u.good = utdGood{}
	}
	return u.apply(c)
}

// apply takes a configuration: the nftables table at once, the rest in step.
func (u *utdRuntime) apply(c *Config) error {
	total, _ := u.os.Memory()
	s := utdSetupOf(c.UTD, u.os.CPUs(), total)
	s.Run, s.Engine, s.Rules = utdRunDir, utdRunDir+"/engine", u.goodFile()
	if script := utdScript(c, s.Threads); script != u.script {
		if err := u.os.LoadNFT(script); err != nil {
			return fmt.Errorf("intrusion detection: %w", err)
		}
		u.stats.newTable()
		u.script = script
	}
	u.cfg, u.setup = c, s
	u.choice = utdChoiceOf(c.UTD)
	u.failed, u.retry = "", time.Time{}
	for _, x := range u.sets {
		if x.err != "" {
			x.tried = "" // max-size may have changed
		}
	}
	files := map[string]string{"suricata.yaml": s.yaml(), "classification.config": utdClassification(), "reference.config": utdReferences, "threshold.config": ""}
	if jsonOf(files) != jsonOf(u.files) {
		u.files = files
		if err := u.os.Prepare(files); err != nil {
			// the engine will say what it misses; the router goes on
			slog.Warn("intrusion detection: cannot write the engine's configuration", "err", err)
		}
	}
	for _, w := range utdWarnings(c) {
		slog.Warn("intrusion detection: " + w)
	}
	u.configure = true
	u.touch()
	u.poke()
	return nil
}

func (u *utdRuntime) update(c *Config) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.on {
		return nil
	}
	return u.apply(c)
}

func (u *utdRuntime) stop() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.on {
		return
	}
	if err := u.os.LoadNFT(utdNftClear); err != nil {
		slog.Warn("intrusion detection: cannot remove table inet "+utdTable, "err", err)
	}
	u.cancel()
	u.on = false
	u.epoch++
	u.jobs = nil
	u.lists.stop()
	if u.proc != nil {
		u.proc.Stop(true)
		for range 200 { // the next one needs its queues
			if gone, _ := u.proc.Exited(); gone {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		u.proc = nil
	}
	u.events.clear()
	u.events.counts = utdEventCounts{}
}

// touch says that the signatures have to be put together again.
func (u *utdRuntime) touch() { u.dirty, u.dirtyAt = true, u.now() }

// job runs f beside step; f gets a function that takes the lock for the result, which
// returns false when it is not wanted any more.
func (u *utdRuntime) job(f func(lock func() bool)) {
	epoch := u.epoch
	u.jobs = append(u.jobs, func() {
		f(func() bool {
			u.mu.Lock()
			if u.epoch != epoch {
				u.mu.Unlock()
				return false
			}
			return true
		})
		u.poke()
	})
}

func (u *utdRuntime) takeJobs() []func() {
	u.mu.Lock()
	defer u.mu.Unlock()
	j := u.jobs
	u.jobs = nil
	return j
}

// run drives everything until ctx ends.
func (u *utdRuntime) run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wg.Add(2)
	go func() { defer wg.Done(); _ = u.lists.run(ctx) }()
	go func() { defer wg.Done(); u.listen(ctx) }()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		u.step()
		for _, j := range u.takeJobs() {
			go j() // may outlive run: its result is then ignored
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-u.wake:
		}
	}
}

// step looks at everything once.
func (u *utdRuntime) step() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.on {
		return
	}
	now := u.now()
	if u.version == "" {
		u.version = "?"
		u.job(func(lock func() bool) {
			v := u.os.Version()
			if lock() {
				u.version = orStr(v, "?")
				u.mu.Unlock()
			}
		})
	}
	u.stepSets(now)
	u.stepRules(now)
	u.stepEngine(now)
}

// ---------------------------------------------------------------- signatures

func (u *utdRuntime) updates() []UTDUpdate { return u.cfg.UTD.Engine.Threat.Updates }

// utdRead is the parser of both kinds of sources.
func utdRead(ch utdChoice, body []byte) (listContent, error) {
	d, err := parseUTDDoc(body)
	if err != nil {
		return listContent{}, err
	}
	sel := ch.choose(d)
	lc := listContent{Entries: sel.Known, Skipped: d.Skipped, BadLine: printable(d.Bad), Data: sel}
	if sel.Known > 0 && sel.Used == 0 {
		lc.Warnings = append(lc.Warnings, "the policy takes none of its signatures")
	}
	return lc, nil
}

// store takes the signatures chosen of a set.
func (u *utdRuntime) store(name, key string, lc listContent, epoch int, size int64, mtime time.Time) {
	sel, _ := lc.Data.(utdSelected)
	h := listHash(sel.Text)
	file := utdSetFile(name)
	var err error
	if old, e := os.ReadFile(file); e != nil || listHash(old) != h {
		if err = os.MkdirAll(utdState, 0o755); err == nil {
			err = atomicWriteFile(file, sel.Text, 0o644)
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.epoch != epoch || u.choice.key() != key {
		return // read again with the new choice
	}
	s := u.sets[name]
	if s == nil {
		s = &utdSet{}
		u.sets[name] = s
	}
	s.size, s.mtime, s.tried = size, mtime, key
	if err != nil {
		s.err = "cannot be saved: " + err.Error()
		slog.Warn("intrusion detection: signature set cannot be saved", "name", name, "err", err)
		return
	}
	if !s.loaded || s.Hash != h {
		u.touch()
	}
	s.loaded, s.err, s.Key, s.Hash = true, "", key, h
	s.Known, s.Used, s.Drops, s.Helpers, s.Skipped, s.Bad = sel.Known, sel.Used, sel.Drops, sel.Helpers, lc.Skipped, lc.BadLine
}

// stepSets keeps the sets in step with their sources.
func (u *utdRuntime) stepSets(now time.Time) {
	if u.configure && !u.configuring {
		u.configure, u.configuring = false, true
		ch, key, epoch := u.choice, u.choice.key(), u.epoch
		var jobs []listJob
		names, files := []string{}, map[string]bool{}
		for _, s := range u.updates() {
			s.MaxSize = s.maxMB()
			names = append(names, s.Name)
			files[s.Name] = s.File != ""
			if s.File != "" || s.URL == "" {
				continue
			}
			jobs = append(jobs, listJob{Name: s.Name, Src: s.ListSource, VRF: u.cfg.utdSourceVRF(s.ListSource), Key: key,
				parse: func(b []byte) (listContent, error) { return utdRead(ch, b) },
				apply: func(n string, lc listContent) { u.store(n, key, lc, epoch, 0, time.Time{}) }})
		}
		for n := range u.sets {
			if !slices.Contains(names, n) {
				delete(u.sets, n)
				_ = os.Remove(utdSetFile(n))
			}
		}
		u.fileAt = time.Time{}
		u.job(func(lock func() bool) {
			cleanListFiles("utd", names)
			if !lock() {
				return
			}
			u.mu.Unlock()
			u.lists.configure(jobs)
			if lock() {
				u.configuring = false
				u.touch()
				u.mu.Unlock()
			}
		})
	}
	if u.fileBusy || now.Before(u.fileAt) {
		return
	}
	u.fileAt = now.Add(utdFileEvery)
	type file struct {
		UTDUpdate
		set *utdSet
		was utdSet
	}
	var files []file
	for _, s := range u.updates() {
		if s.File == "" {
			continue
		}
		x := u.sets[s.Name]
		if x == nil {
			x = &utdSet{}
			u.sets[s.Name] = x
		}
		files = append(files, file{s, x, *x})
	}
	if len(files) == 0 {
		return
	}
	ch, key, epoch := u.choice, u.choice.key(), u.epoch
	u.fileBusy = true
	u.job(func(lock func() bool) {
		for _, f := range files { // one after the other: each is in memory
			err := u.readFile(f.UTDUpdate, f.was, ch, key, epoch)
			if !lock() {
				return
			}
			if err != nil && f.set.err != err.Error() {
				f.set.err = err.Error()
				slog.Warn("intrusion detection: signature file refused; the signatures in use stay", "name", f.Name, "file", f.File, "err", err)
			} else if err == nil {
				f.set.err = ""
			}
			u.mu.Unlock()
		}
		if lock() {
			u.fileBusy = false
			u.mu.Unlock()
		}
	})
}

// readFile reads a rule set from a file if it has changed since the last time.
func (u *utdRuntime) readFile(s UTDUpdate, was utdSet, ch utdChoice, key string, epoch int) error {
	st, err := os.Stat(s.File)
	if err != nil {
		return errors.New(fileError(err))
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a file")
	}
	if was.tried == key && was.size == st.Size() && was.mtime.Equal(st.ModTime()) {
		if was.err != "" {
			return errors.New(was.err)
		}
		return nil
	}
	u.mu.Lock()
	if x := u.sets[s.Name]; x != nil && u.epoch == epoch {
		x.size, x.mtime, x.tried = st.Size(), st.ModTime(), key
	}
	u.mu.Unlock()
	f, err := os.Open(s.File)
	if err != nil {
		return errors.New(fileError(err))
	}
	defer f.Close()
	s.MaxSize = s.maxMB()
	body, err := readLimited(f, s.maxBytes())
	if err == nil && bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		body, err = gunzipLimited(body, s.maxBytes())
	}
	if err != nil {
		return err
	}
	lc, err := parseList(listJob{Name: s.Name, parse: func(b []byte) (listContent, error) { return utdRead(ch, b) }}, body)
	if err != nil {
		return err
	}
	if lc.Entries == 0 {
		return errors.New("no signatures in it")
	}
	u.store(s.Name, key, lc, epoch, st.Size(), st.ModTime())
	return nil
}

func fileError(err error) string {
	var p *fs.PathError
	if errors.As(err, &p) {
		return p.Err.Error()
	}
	return err.Error()
}

// utdSourceVRF is the VRF to fetch from: that of the source interface unless one is named.
func (c *Config) utdSourceVRF(s ListSource) string {
	if s.VRF == "" && s.SourceIface != "" {
		return c.interfaceVRF(s.SourceIface)
	}
	return s.VRF
}

// stepRules puts the sets together, and has the engine check what comes out.
func (u *utdRuntime) stepRules(now time.Time) {
	if !u.retry.IsZero() && !now.Before(u.retry) {
		u.retry, u.failed = time.Time{}, ""
		u.touch()
	}
	if !u.dirty || u.configure || u.configuring || u.fileBusy || u.merging || u.checking || now.Sub(u.dirtyAt) < utdSettle {
		return
	}
	key, prot := u.choice.key(), u.choice.Protect
	sets, want := []string{}, map[string]string{}
	for _, s := range u.updates() {
		x := u.sets[s.Name]
		switch {
		case x != nil && x.loaded && x.Key == key:
			sets, want[s.Name] = append(sets, s.Name), x.Hash
		case x != nil && x.loaded, u.good.Sets[s.Name] != "" && u.good.Rules > 0:
			// being read again, or in use and lost: without it there would be fewer
			u.problem = "signature set " + s.Name + " is not read yet"
			return
		}
	}
	u.dirty, u.merging = false, true
	u.job(func(lock func() bool) {
		var all [][]byte
		var err error
		for _, n := range sets {
			b, e := os.ReadFile(utdSetFile(n))
			err = errors.Join(err, e)
			all = append(all, b)
		}
		text, n := mergeUTDRules(append(all, nil)[:max(len(all), 1)])
		h := listHash(text)
		if !lock() {
			return
		}
		defer u.mu.Unlock()
		u.merging = false
		if err != nil {
			u.problem = "the signature sets cannot be read: " + err.Error()
			return
		}
		u.problem = ""
		if n == 0 || h == u.good.Want {
			u.pause = false
		}
		switch {
		case n == 0:
			if u.good.Rules > 0 {
				slog.Warn("intrusion detection: the configuration chooses no signatures; nothing is inspected")
			}
			u.good = utdGood{}
			_ = os.Remove(filepath.Join(utdState, "rules.json"))
			_ = os.Remove(u.goodFile())
		case h == u.good.Want:
			if u.good.Sets, u.good.Protect = want, prot; u.procRules == u.good.Hash {
				u.procProt = prot // the same text for both
			}
		default:
			u.check(text, h, n, prot, want)
		}
	})
}

// refuse keeps the signatures in use and says why.
func (u *utdRuntime) refuse(h, why string, again time.Duration) {
	use := "those in use stay"
	if u.good.Rules == 0 {
		use = "there are none to use instead"
	}
	// once for each set and kind of reason, not with every attempt; the numbers in it change
	said := h + strings.TrimRight(why[:len(why)-len(strings.TrimLeft(why, "abcdefghijklmnopqrstuvwxyz' "))], " ")
	if u.problem = why; u.said != said {
		u.said = said
		slog.Warn("intrusion detection: new signatures are not used; "+use, "err", why)
	}
	u.failed, u.pause = h, false
	if again > 0 {
		u.retry = u.now().Add(again)
	}
}

// check has the engine read the signatures before they are used.
func (u *utdRuntime) check(text []byte, h string, n int, prot bool, sets map[string]string) {
	if u.failed == h {
		return
	}
	if err := u.os.Installed(); err != nil {
		u.refuse(h, err.Error(), utdRetryCheck)
		return
	}
	need := utdNeedMB(n)
	if tr := u.setup.trafficMB(); need+tr > u.setup.LimitMB {
		u.refuse(h, fmt.Sprintf("%d signatures need about %d MB, and %d MB for the traffic, and the memory limit is %d MB: choose fewer (policy, signature class ... disable) or raise memory-limit", n, need, tr, u.setup.LimitMB), 0)
		return
	}
	if _, free := u.os.Memory(); free < need+utdSpareMB {
		if u.proc == nil || !u.pause || free+u.proc.MemoryMB() < need+utdSpareMB {
			hint := ""
			if u.proc != nil {
				hint = " beside the running engine (\"utd signature update force\" stops it for the check)"
			}
			u.refuse(h, fmt.Sprintf("checking %d signatures needs about %d MB, and %d MB are free%s", n, need, free, hint), utdRetryMemory)
			return
		}
		u.stopEngine(u.now(), "makes room for the check of new signatures")
		u.dirty, u.dirtyAt = true, u.now() // again when it has gone
		return
	}
	u.checking = true
	setup, ctx := u.setup, u.ctx
	u.job(func(lock func() bool) {
		g, body, err := u.tryRules(ctx, setup, text, n)
		if !lock() {
			return
		}
		defer u.mu.Unlock()
		u.checking, u.pause = false, false
		if err != nil {
			u.refuse(h, err.Error(), utdRetryCheck)
			return
		}
		g.Want, g.Sets, g.Time, g.Protect = h, sets, u.now(), prot
		b, _ := json.Marshal(g)
		if err := errors.Join(atomicWriteFile(u.goodFile(), body, 0o644), atomicWriteFile(filepath.Join(utdState, "rules.json"), b, 0o644)); err != nil {
			u.refuse(h, "cannot be saved: "+err.Error(), utdRetryCheck)
			return
		}
		u.good, u.failed, u.problem = g, "", ""
		u.said = ""
		slog.Info("intrusion detection: new signatures passed the engine's check", "signatures", g.Rules, "refused", g.Refused)
	})
}

// tryRules runs the engine's check, leaving out what it refuses, as long as that is little.
func (u *utdRuntime) tryRules(ctx context.Context, s utdSetup, text []byte, n int) (g utdGood, body []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, utdCheckTime)
	defer cancel()
	refused := 0
	for range 4 {
		f, err := os.CreateTemp(utdState, "rules.new-*")
		if err != nil {
			return g, nil, err
		}
		name := f.Name()
		_, err = f.Write(text)
		err = errors.Join(err, f.Chmod(0o644), f.Close())
		var out string
		if err == nil {
			out, err = u.os.Check(ctx, s, name)
		}
		_ = os.Remove(name)
		if err == nil {
			g = utdGood{Hash: listHash(text), Rules: n - refused, Refused: refused, Drops: bytes.Count(append([]byte("\n"), text...), []byte("\ndrop "))}
			return g, text, nil
		}
		if ctx.Err() != nil {
			return g, nil, fmt.Errorf("the check did not end within %s", utdCheckTime)
		}
		lines, first := utdCheckOutput(out)
		if len(lines) == 0 {
			return g, nil, fmt.Errorf("the engine's check failed: %s", orStr(first, err.Error()))
		}
		if refused += len(lines); refused*100 > n*utdMaxBadShare {
			return g, nil, fmt.Errorf("the engine refuses %d of %d signatures, more than %d %%: %s", refused, n, utdMaxBadShare, orStr(first, "no reason given"))
		}
		slog.Warn("intrusion detection: signatures that the engine refuses are left out", "count", len(lines), "first", first)
		text = dropUTDLines(text, lines)
	}
	return g, nil, errors.New("the engine refuses signatures again and again")
}

// ---------------------------------------------------------------- the engine

func (u *utdRuntime) uninspected() string {
	switch {
	case !u.setup.Protect:
		return "traffic is not inspected, and not affected"
	case u.setup.FailClose:
		return "traffic of the inspected interfaces is dropped (fail close)"
	}
	return "traffic passes without inspection"
}

func (u *utdRuntime) stopEngine(now time.Time, why string) {
	if u.proc != nil && u.stopping.IsZero() {
		u.stopping, u.stopWhy = now, why
		u.proc.Stop(false)
		slog.Info("intrusion detection: the engine is stopped", "why", why)
	}
}

// kill ends an engine that does harm or does nothing.
func (u *utdRuntime) kill(why string) {
	u.stopWhy = why
	u.proc.Stop(true)
}

func (u *utdRuntime) setupKey() string {
	return jsonOf(u.files) + strings.Join(u.setup.args("", false), " ") + fmt.Sprint(u.setup.LimitMB)
}

func (u *utdRuntime) stepEngine(now time.Time) {
	if u.proc != nil {
		if gone, why := u.proc.Exited(); gone {
			u.exited(now, why)
		}
	}
	if u.proc == nil {
		u.launch(now)
		return
	}
	if !u.stopping.IsZero() {
		if now.Sub(u.stopping) >= utdStopTime {
			u.proc.Stop(true)
		}
		return
	}
	// what is wrong with it
	if m := u.proc.MemoryMB(); m > u.setup.LimitMB+32 {
		u.kill(fmt.Sprintf("it used %d MB, more than the limit of %d MB", m, u.setup.LimitMB))
		return
	}
	switch {
	case u.procSetup != u.setupKey():
		u.stopEngine(now, "its configuration has changed")
		return
	case u.good.Rules == 0:
		u.stopEngine(now, "no signatures are chosen")
		return
	}
	queues, logs := u.os.Listeners()
	if u.ready.IsZero() {
		if u.setup.listening(queues, logs) {
			u.ready, u.answered, u.hang = now, now, 0
			u.progress = map[int]uint64{}
			u.stats.newEngine()
			slog.Info("intrusion detection: the engine inspects traffic", "signatures", u.procN, "loading", now.Sub(u.started).Round(time.Second), "memory_mb", u.proc.MemoryMB())
		} else if now.Sub(u.started) > utdStartTime {
			u.kill(fmt.Sprintf("it was not ready within %s", utdStartTime))
		}
		return
	}
	u.watchQueues(queues)
	if u.hang >= utdHangChecks {
		u.kill("it hung: packets waited and none was taken")
		return
	}
	if !u.reloading && now.Sub(u.answered) > utdMuteTime {
		u.kill(fmt.Sprintf("it did not answer for %s", utdMuteTime))
		return
	}
	if u.procRules != u.good.Hash && !u.reloading && !u.checking && !u.asking {
		u.reload(now)
	}
	if !u.asking && !u.reloading && !now.Before(u.statsAt) {
		u.ask(now)
	}
}

// listening: the engine binds its queues when it has loaded everything.
func (s utdSetup) listening(queues, logs map[int]utdListener) bool {
	if !s.Protect {
		_, ok := logs[utdLogGroup]
		return ok
	}
	for i := range s.Threads {
		if _, ok := queues[utdQueue+i]; !ok {
			return false
		}
	}
	return true
}

// watchQueues finds an engine that takes no packets although some wait.
func (u *utdRuntime) watchQueues(queues map[int]utdListener) {
	if !u.setup.Protect {
		return
	}
	stuck, full := false, false
	for i := range u.setup.Threads {
		q, ok := queues[utdQueue+i]
		if !ok {
			continue
		}
		done := q.Sequence - q.Waiting
		if old, ok := u.progress[i]; ok && q.Waiting > 0 && done == old {
			stuck = true
		}
		u.progress[i] = done
		full = full || q.Waiting >= 4096*9/10
	}
	if stuck {
		u.hang++
	} else {
		u.hang = 0
	}
	if full {
		u.stats.full++
	}
	if full != u.overload && !stuck {
		if u.overload = full; full {
			slog.Warn("intrusion detection: the engine does not keep up; of what does not fit into its queue, " +
				map[bool]string{true: "everything is dropped (fail close)", false: "everything passes without inspection"}[u.setup.FailClose])
		}
	}
}

func (u *utdRuntime) launch(now time.Time) {
	why := ""
	switch _, free := u.os.Memory(); {
	case u.good.Rules == 0:
		why = "no signatures"
	case u.pause && u.dirty || u.pause && u.checking:
		why = "new signatures are checked"
	case now.Before(u.nextStart):
		return
	case free < utdNeedMB(u.good.Rules)+utdSpareMB:
		why = fmt.Sprintf("not enough memory: %d signatures need about %d MB, and %d MB are free", u.good.Rules, utdNeedMB(u.good.Rules), free)
		u.nextStart = now.Add(time.Minute)
	case utdNeedMB(u.good.Rules)+u.setup.trafficMB() > u.setup.LimitMB:
		why = fmt.Sprintf("not enough memory: %d signatures need about %d MB, and %d MB for the traffic, and the limit is %d MB", u.good.Rules, utdNeedMB(u.good.Rules), u.setup.trafficMB(), u.setup.LimitMB)
	}
	if why == "" {
		if err := u.os.Installed(); err != nil {
			why = err.Error()
			u.nextStart = now.Add(time.Minute)
		}
	}
	if why != "" {
		if why != u.idle {
			u.idle = why
			if why != "no signatures" || len(u.sets) > 0 {
				slog.Warn("intrusion detection: the engine is not started: "+why, "effect", u.uninspected())
			}
		}
		return
	}
	u.idle = ""
	p, err := u.os.Start(u.setup, u.goodFile())
	u.started, u.ready, u.stopping, u.stopWhy, u.reloading = now, time.Time{}, time.Time{}, "", false
	if err != nil {
		u.failedStart(now, "it cannot be started: "+err.Error())
		return
	}
	u.proc, u.procSetup, u.procRules, u.procN, u.procProt = p, u.setupKey(), u.good.Hash, u.good.Rules, u.good.Protect
	u.statsAt = now
}

func (u *utdRuntime) failedStart(now time.Time, why string) {
	u.lastExit, u.lastExitT = why, now
	u.restarts++
	u.fails++
	d := utdBackoffMax
	if u.fails < 9 {
		d = min(d, utdBackoffMin<<(u.fails-1))
	}
	u.nextStart = now.Add(d)
	slog.Warn("intrusion detection: the engine ended: "+why, "effect", u.uninspected(), "again_in", d)
}

func (u *utdRuntime) exited(now time.Time, why string) {
	ran := !u.ready.IsZero() && now.Sub(u.ready) >= utdSteady
	out := u.proc.Output()
	asked, reason := !u.stopping.IsZero(), u.stopWhy
	u.proc, u.ready, u.stopping, u.stopWhy, u.reloading, u.overload = nil, time.Time{}, time.Time{}, "", false, false
	u.stats.endEngine()
	if asked {
		u.nextStart = now
		return
	}
	if reason == "" {
		reason = why
		for _, l := range slices.Backward(out) {
			if m := utdErrorRE.FindStringSubmatch(l); m != nil {
				reason += " (" + printable(m[1]) + ")"
				break
			}
		}
	}
	if ran {
		u.fails = 0
	}
	u.failedStart(now, reason)
}

// reload has the running engine read rules.good. It holds both sets for a while; where the
// memory does not suffice for that, it is started again instead.
func (u *utdRuntime) reload(now time.Time) {
	more := utdNeedMB(u.good.Rules) - utdBaseMB + 32
	if _, free := u.os.Memory(); u.proc.MemoryMB()+more > u.setup.LimitMB || free < more+utdSpareMB {
		u.stopEngine(now, "new signatures, and not enough memory to hold them beside the old ones")
		return
	}
	u.reloading = true
	p, hash, n, prot := u.proc, u.good.Hash, u.good.Rules, u.good.Protect
	// once in a while the engine never ends a reload (seen with Suricata 8.0.8 shortly after
	// its start); it is then started again
	limit := min(30*time.Second+5*u.ready.Sub(u.started)*time.Duration(max(1, n/max(u.procN, 1))), utdStartTime)
	u.job(func(lock func() bool) {
		_, err := u.os.Command("reload-rules", limit)
		if !lock() {
			return
		}
		defer u.mu.Unlock()
		if u.proc != p {
			return
		}
		u.reloading, u.answered = false, u.now()
		if err != nil {
			u.stopEngine(u.now(), "it did not take new signatures: "+err.Error())
			return
		}
		u.procRules, u.procN, u.procProt = hash, n, prot
		slog.Info("intrusion detection: the engine uses the new signatures", "signatures", n, "took", u.now().Sub(now).Round(time.Millisecond))
	})
}

// ask gets the counters.
func (u *utdRuntime) ask(now time.Time) {
	u.asking, u.statsAt = true, now.Add(utdStatsEvery)
	p := u.proc
	u.job(func(lock func() bool) {
		pk, by, err1 := u.os.Seen()
		msg, err2 := u.os.Command("dump-counters", 20*time.Second)
		if !lock() {
			return
		}
		defer u.mu.Unlock()
		u.asking = false
		if d := u.now().Sub(now); err2 != nil || d > 3*time.Second {
			slog.Debug("intrusion detection: counters", "took", d.Round(time.Millisecond), "err", err2)
		}
		if err1 == nil {
			u.stats.seen(pk, by)
		}
		if err2 == nil && u.proc == p {
			u.answered = u.now()
			u.stats.counters(parseUTDCounters(msg))
		}
	})
}

// ---------------------------------------------------------------- traffic counters

func (t *utdTraffic) newTable() {
	t.base = [2]uint64{t.SeenPackets, t.SeenBytes}
	t.last = [2]uint64{}
}

func (t *utdTraffic) seen(packets, bytes uint64) {
	if packets < t.last[0] { // somebody reloaded the table
		t.newTable()
	}
	t.last = [2]uint64{packets, bytes}
	t.lastSeen = t.SeenBytes
	t.SeenPackets, t.SeenBytes = t.base[0]+packets, t.base[1]+bytes
}

func (t *utdTraffic) newEngine() { t.startSeen, t.lastSeen, t.engine = t.SeenBytes, t.SeenBytes, nil }

// counters takes the engine's. What it missed is at least what had been given to it a
// question ago and is not counted now.
func (t *utdTraffic) counters(c map[string]uint64) {
	t.engine = c
	if given := t.lastSeen - min(t.startSeen, t.lastSeen); given > c["decoder.bytes"] {
		t.missed = max(t.missed, given-c["decoder.bytes"])
	}
}

func (t *utdTraffic) endEngine() {
	if t.past == nil {
		t.past = map[string]uint64{}
	}
	for k, v := range t.engine {
		t.past[k] += v
	}
	t.missedPast += t.missed
	t.engine, t.missed = nil, 0
}

// clear counts from zero. The kernel and the engine go on with theirs, which are therefore
// subtracted; unsigned numbers may wrap around meanwhile.
func (t *utdTraffic) clear() {
	t.zero, t.full, t.missedPast = [2]uint64{t.SeenPackets, t.SeenBytes}, 0, -t.missed
	t.past = map[string]uint64{}
	for k, v := range t.engine {
		t.past[k] = -v
	}
}

func (t *utdTraffic) get(k string) uint64 { return t.past[k] + t.engine[k] }

// ---------------------------------------------------------------- events

const (
	utdMaxEvents   = 1000
	utdSameEvent   = time.Minute
	utdEventRate   = 2000 // lines a second that are read; the others are counted
	utdLogBurst    = 20   // log lines in utdLogWindow
	utdLogWindow   = 10 * time.Second
	utdLookBack    = 64
	utdMaxEventCon = 8
)

type utdEventCounts struct {
	Alerts     uint64    `json:"alerts"`
	Dropped    uint64    `json:"dropped"`
	ByPriority [5]uint64 `json:"by_priority"` // 0: none given, or over 4
	Unreadable uint64    `json:"unreadable"`
	Skipped    uint64    `json:"skipped"` // over utdEventRate
}

// utdEvents holds the last alerts.
type utdEvents struct {
	mu     sync.Mutex
	list   []UTDEvent // oldest first
	counts utdEventCounts
	second int64
	lines  int
	logAt  time.Time
	logged int
	held   int
}

func (s *utdEvents) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = nil
}

// line takes a line of the engine's event log.
func (s *utdEvents) line(b []byte, now time.Time, syslog bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sec := now.Unix(); sec != s.second {
		s.second, s.lines = sec, 0
	}
	if s.lines++; s.lines > utdEventRate {
		s.counts.Skipped++
		return
	}
	e, err := parseUTDEvent(b)
	switch {
	case errors.Is(err, errUTDOther):
		return
	case err != nil:
		s.counts.Unreadable++
		return
	}
	if d := now.Sub(e.Time); d < -time.Minute || d > time.Hour {
		e.Time = now
	}
	e.Last = e.Time
	s.counts.Alerts++
	if e.Action == "drop" {
		s.counts.Dropped++
	}
	p := e.Priority
	if p > 4 {
		p = 0
	}
	s.counts.ByPriority[p]++
	for i := len(s.list) - 1; i >= max(0, len(s.list)-utdLookBack); i-- {
		o := &s.list[i]
		if o.ID == e.ID && o.Generator == e.Generator && o.Src == e.Src && o.Dst == e.Dst && o.DstPort == e.DstPort && o.Action == e.Action &&
			e.Time.Sub(o.Time) < utdSameEvent {
			o.Count++
			o.Last = e.Time
			return
		}
	}
	if len(s.list) >= utdMaxEvents {
		s.list = append(s.list[:0], s.list[len(s.list)-utdMaxEvents+1:]...)
	}
	s.list = append(s.list, e)
	if !syslog {
		return
	}
	if now.Sub(s.logAt) >= utdLogWindow || now.Before(s.logAt) {
		if s.held > 0 {
			slog.Warn("intrusion detection: more alerts than are logged; see show utd engine standard logging events", "not_logged", s.held)
		}
		s.logAt, s.logged, s.held = now, 0, 0
	}
	if s.logged++; s.logged > utdLogBurst {
		s.held++
		return
	}
	slog.Warn("intrusion detection: "+map[bool]string{true: "dropped", false: "alert"}[e.Action == "drop"]+": "+e.Message,
		"signature", fmt.Sprintf("%d:%d:%d", e.Generator, e.ID, e.Revision), "class", e.Class, "priority", e.Priority, "protocol", e.Protocol,
		"from", utdEndpoint(e.Src, e.SrcPort), "to", utdEndpoint(e.Dst, e.DstPort))
}

// newest returns the last alerts, newest first.
func (s *utdEvents) newest(limit int) ([]UTDEvent, utdEventCounts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.list[max(0, len(s.list)-limit):])
	slices.Reverse(out)
	if out == nil {
		out = []UTDEvent{}
	}
	return out, s.counts
}

// listen takes the engine's events until ctx ends.
func (u *utdRuntime) listen(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	room := make(chan struct{}, utdMaxEventCon)
	for ctx.Err() == nil {
		l, err := u.os.Listen()
		if err != nil {
			slog.Warn("intrusion detection: no events: cannot listen", "err", err)
		} else {
			stop := context.AfterFunc(ctx, func() { l.Close() })
			for {
				c, err := l.Accept()
				if err != nil {
					break
				}
				select {
				case room <- struct{}{}:
				default:
					c.Close()
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-room }()
					defer context.AfterFunc(ctx, func() { c.Close() })()
					defer c.Close()
					readUTDLines(c, func(b []byte) {
						u.events.line(b, u.now(), u.syslog())
					}, func() {
						u.events.mu.Lock()
						u.events.counts.Unreadable++
						u.events.mu.Unlock()
					})
				}()
			}
			stop()
			l.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

func (u *utdRuntime) syslog() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.on && u.cfg.UTD.Engine.Syslog
}

// readUTDLines cuts a stream into lines; those that are too long are left out.
func readUTDLines(c net.Conn, line func([]byte), long func()) {
	buf := make([]byte, 0, utdMaxEventLine)
	skip := false
	for {
		if len(buf) == cap(buf) {
			if !skip {
				long()
			}
			buf, skip = buf[:0], true
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if !skip && i > 0 {
				line(buf[:i])
			}
			skip = false
			buf = buf[:copy(buf, buf[i+1:])]
		}
		if err != nil {
			return
		}
	}
}
