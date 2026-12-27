package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Differential configuration testing.
//
// Two routers must end in the same state whatever way they got there: one typed into
// line by line through the CLI, the other started on the finished configuration. The
// state compared is what can be known without a kernel: the running configuration as
// the operator sees it, the full configuration (IOS text and JSON), and the units the
// reconciler runs with the slice of the configuration each was given. The units are
// the real ones (Router.units) with their start, stop and update replaced by a
// recorder, so the plan of every change is the production plan.
//
// lab/kernel does the same against a kernel: addresses, routes, rules, nftables.

// unitModel runs the router's real units without their effects.
type unitModel struct {
	r      *Router
	live   map[string]int // starts minus stops per unit: 1 while it runs, never more
	log    []string       // "start bgp", "update policy", ... since the last take
	failOn string         // an action that fails once, as "start bgp"
}

func newUnitModel(r *Router) *unitModel {
	m := &unitModel{r: r, live: map[string]int{}}
	if r.st == nil {
		r.st = newUnitState()
	}
	if r.mfwd == nil {
		r.mfwd = newMPLSFwd()
	}
	r.rec = newReconciler(m.units)
	return m
}

func (m *unitModel) step(action, name string) error {
	if m.failOn == action+" "+name {
		m.failOn = ""
		m.log = append(m.log, action+" "+name+" FAILED")
		return errors.New("injected failure")
	}
	m.log = append(m.log, action+" "+name)
	return nil
}

func (m *unitModel) units(old, target *Config) []*unit {
	list := m.r.units(old, target)
	for _, u := range list {
		name := u.name
		u.start = func(*Config) error {
			if err := m.step("start", name); err != nil {
				return err
			}
			m.live[name]++
			return nil
		}
		u.stop = func() { m.live[name]--; m.log = append(m.log, "stop "+name) }
		if u.update != nil {
			u.update = func(_, _ *Config) error { return m.step("update", name) }
		}
	}
	return list
}

func (m *unitModel) take() []string {
	out := m.log
	m.log = nil
	return out
}

// routerState is what two routers are compared by.
type routerState struct {
	running string            // show running-config
	ios     string            // the whole configuration, secrets included
	json    string            // the same as JSON
	units   map[string]string // running unit -> the configuration it runs with
}

func stateOf(r *Router, m *unitModel) routerState {
	c := canonicalConfig(r.config())
	js, _ := json.MarshalIndent(c, "", " ")
	st := routerState{running: redactIOS(r.runningIOS()), ios: renderIOS(c), json: string(js), units: map[string]string{}}
	// VRFs have the numbers of this router's history (vrf_number.go): compare the units as
	// if they were numbered in the order of their names
	copies := map[*Config]*Config{}
	renumbered := func(c *Config) *Config {
		if len(c.VRFs) == 0 {
			return c
		}
		if copies[c] == nil {
			nums := map[string]int{}
			for _, v := range c.VRFs {
				nums[v.Name] = 0
			}
			for i, n := range sortedKeys(nums) {
				nums[n] = i
			}
			copies[c] = canonicalConfig(c)
			copies[c].numberVRFs(nums)
		}
		return copies[c]
	}
	r.rec.mu.Lock()
	defer r.rec.mu.Unlock()
	for name, cfg := range r.rec.running {
		st.units[name], _ = specJSON(r.rec.known[name], renumbered(cfg))
	}
	for name, n := range m.live {
		if want := 0; n != want && r.rec.running[name] == nil {
			st.units["ORPHAN "+name] = fmt.Sprint(n, " instances of a unit that is not configured")
		} else if n > 1 || n < 0 {
			st.units["LEAK "+name] = fmt.Sprint(n, " instances")
		}
	}
	return st
}

// textDiff lists the lines only one side has.
func textDiff(a, b string) string {
	if a == b {
		return ""
	}
	count := map[string]int{}
	for _, l := range strings.Split(a, "\n") {
		count[l]++
	}
	var out []string
	for _, l := range strings.Split(b, "\n") {
		if count[l] > 0 {
			count[l]--
		} else {
			out = append(out, "    + "+l)
		}
	}
	for _, l := range strings.Split(a, "\n") {
		if count[l] > 0 {
			count[l]--
			out = append(out, "    - "+l)
		}
	}
	if len(out) == 0 {
		return "    same lines in a different order\n"
	}
	return strings.Join(out, "\n") + "\n"
}

// diff describes how b differs from a ("-" lines are a's); "" when the two are equivalent.
func (a routerState) diff(b routerState) string {
	var out strings.Builder
	if d := textDiff(a.running, b.running); d != "" {
		out.WriteString("  running configuration:\n" + d)
	}
	if d := textDiff(a.ios, b.ios); d != "" && a.running == b.running {
		out.WriteString("  configuration (not visible in show running-config):\n" + d)
	}
	if d := textDiff(a.json, b.json); d != "" && a.ios == b.ios {
		out.WriteString("  JSON configuration (the IOS text is the same):\n" + d)
	}
	names := map[string]bool{}
	for n := range a.units {
		names[n] = true
	}
	for n := range b.units {
		names[n] = true
	}
	for _, n := range slices.Sorted(maps.Keys(names)) {
		sa, oka := a.units[n]
		sb, okb := b.units[n]
		switch {
		case oka && !okb:
			out.WriteString("  unit " + n + " runs only on the first\n")
		case okb && !oka:
			out.WriteString("  unit " + n + " runs only on the second\n")
		case sa != sb:
			out.WriteString("  unit " + n + " runs with a different configuration: " + changedPaths(sa, sb) + "\n")
		}
	}
	return out.String()
}

// sortJSON orders every array of a JSON value, so that two lists with the same members
// compare equal.
func sortJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = sortJSON(e)
		}
	case []any:
		for i, e := range x {
			x[i] = sortJSON(e)
		}
		sort.Slice(x, func(i, j int) bool {
			a, _ := json.Marshal(x[i])
			b, _ := json.Marshal(x[j])
			return string(a) < string(b)
		})
	}
	return v
}

func sortLines(text string) string {
	l := strings.Split(text, "\n")
	sort.Strings(l)
	return strings.Join(l, "\n")
}

// unordered is the state with the order of entry taken out: configuration lines and
// list members sorted. Use it where the order of entry legitimately differs; every
// line and every setting still has to be there.
func (a routerState) unordered() routerState {
	out := routerState{running: sortLines(a.running), ios: sortLines(a.ios), units: map[string]string{}}
	for name, spec := range a.units {
		var v any
		if json.Unmarshal([]byte(spec), &v) != nil {
			out.units[name] = spec
			continue
		}
		if m, ok := v.(map[string]any); ok && name == "firewall" {
			// the generated ruleset lists zones in configuration order; its content is
			// compared through the settings it is generated from
			delete(m, "Script")
		}
		b, _ := json.Marshal(sortJSON(v))
		out.units[name] = string(b)
	}
	return out
}

// modelRig is the CLI rig with the unit model behind the API.
type modelRig struct {
	*e2eRig
	m *unitModel
}

func newModelRig(t *testing.T, initial string, ports ...string) *modelRig {
	t.Helper()
	if len(ports) == 0 {
		ports = portsOf(initial)
	}
	e := newE2ERigPorts(t, initial, ports...)
	cm := cfgMgr(e.path) // thousands of revisions nobody reads: not on the disk
	cm.memArchive = true
	cm.arch.setDir("")
	m := newUnitModel(e.r)
	if _, err := e.r.rec.apply(nil, canonicalConfig(e.r.cfg)); err != nil {
		t.Fatal(err)
	}
	e.reloaded = func(c *Config) { // a full restart: everything stops and starts on c
		e.r.rec.close()
		m.log = append(m.log, "restart router")
		if _, err := e.r.rec.apply(nil, canonicalConfig(c)); err != nil {
			t.Errorf("restart: %v", err)
		}
	}
	m.take()
	return &modelRig{e, m}
}

func (g *modelRig) state() routerState { return stateOf(g.r, g.m) }

// session types the lines; under "service commit-mode" it commits before leaving, as
// an operator who wants the change must.
func (g *modelRig) session(t *testing.T, lines ...string) string {
	t.Helper()
	if g.r.config().CommitMode && len(lines) > 0 && lines[len(lines)-1] == "end" {
		lines = append(slices.Clone(lines[:len(lines)-1]), "commit", "end")
	}
	g.c.refreshNaming() // as the CLI does when it starts
	return g.e2eRig.session(t, lines...)
}

func (g *modelRig) mustApply(t *testing.T, lines ...string) {
	t.Helper()
	if bad := refusals(g.session(t, lines...)); len(bad) > 0 {
		t.Fatalf("session %q failed: %s", lines, strings.Join(bad, "; "))
	}
}

// negated is what an operator types to take a line back: "no LINE", and for a line
// that is itself a "no", the line without it.
func negated(line string) string {
	if rest, ok := strings.CutPrefix(line, "no "); ok {
		return rest
	}
	return "no " + line
}

// freshState is the state of a router started on text.
func freshState(t *testing.T, text string, ports ...string) routerState {
	t.Helper()
	cfg, err := parseIOS(text)
	if err != nil {
		t.Fatalf("configuration does not load: %v\n%s", err, text)
	}
	var inv []ifaceView
	for _, p := range ports {
		inv = append(inv, ifaceView{Name: p, Physical: true})
	}
	r := &Router{inventory: func() ([]ifaceView, error) { return inv, nil }, cfg: cfg, mrib: newMainRIB(nil)}
	m := newUnitModel(r)
	if _, err := r.rec.apply(nil, canonicalConfig(cfg)); err != nil {
		t.Fatal(err)
	}
	return stateOf(r, m)
}

// portsOf names the physical ports a configuration is written for: its interfaces that
// the router does not create itself.
func portsOf(text string) []string {
	ports := []string{"eth0", "eth1", "eth5"}
	for _, l := range parseCfgTree(text) {
		name, ok := strings.CutPrefix(l.text, "interface ")
		if !ok {
			continue
		}
		name = linuxName(strings.TrimSpace(name))
		if i := strings.IndexByte(name, '.'); i > 0 {
			name = name[:i]
		}
		low := strings.ToLower(name)
		created := low == "lo" || isPWEther(name) || loopbackRE.MatchString(name)
		for _, p := range []string{"loopback", "tunnel", "vlan", "bvi", "port-channel", "po", "bond", "wg", "nve", "loop0", "vxlan", "geneve"} {
			created = created || strings.HasPrefix(low, p)
		}
		for _, c := range l.children { // PPPoE and GRE interfaces are defined by their lines
			created = created || strings.HasPrefix(c.text, "source interface ") || strings.HasPrefix(c.text, "tunnel ")
		}
		if _, err := netip.ParseAddr(name); err == nil {
			created = true
		}
		if !created && !slices.Contains(ports, name) {
			ports = append(ports, name)
		}
	}
	return ports
}

// baseOf is the least a router starts on: the router ID of the configuration, and the
// blocks nobody can type (see untypable).
func baseOf(text string) string {
	base := ""
	for _, l := range parseCfgTree(text) {
		if strings.HasPrefix(l.text, "router-id ") {
			base = l.text + "\n" + base
		}
		if untypable(l) {
			base += renderCfgTree([]*cfgLine{l})
		}
	}
	if !strings.Contains(base, "router-id ") {
		base = "router-id 10.255.255.1\n" + base
	}
	return base
}

// untypable: an interface selected by its address ("interface 10.91.2.2"), which the
// JSON model has for the Docker labs, where interface names are not predictable. The
// CLI takes interface names only, so such a block can be edited but not created.
// TestDiffAddressSelectorCannotBeCreated pins that down.
func untypable(l *cfgLine) bool {
	name, ok := strings.CutPrefix(l.text, "interface ")
	if !ok {
		return false
	}
	_, err := netip.ParseAddr(name)
	return err == nil
}

// typable drops the blocks that cannot be typed.
func typable(blocks []*cfgLine) (out []*cfgLine) {
	for _, b := range blocks {
		if !untypable(b) && !strings.HasPrefix(b.text, "router-id ") {
			out = append(out, b)
		}
	}
	return
}

// refusals reports the lines of a session's output that say a command was not taken.
func refusals(out string) (bad []string) {
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "%") {
			continue
		}
		if strings.Contains(t, "differs from the saved one") || strings.Contains(t, "Uncommitted changes discarded") ||
			strings.Contains(t, "removed from the routing process") || strings.Contains(t, " removed due to ") {
			continue
		}
		bad = append(bad, t)
	}
	return
}

// typed is what an operator types to enter the lines: each of them, and "exit" where a
// sub-mode below the first level ends.
func typed(lines []*cfgLine, depth int) (out []string) {
	for _, l := range lines {
		out = append(out, l.text)
		if len(l.children) > 0 {
			out = append(out, typed(l.children, depth+1)...)
			if depth > 0 {
				out = append(out, "exit")
			}
		}
	}
	return
}

// blockSession is the session that enters one top-level block.
func blockSession(b *cfgLine) []string {
	return append(typed([]*cfgLine{b}, 0), "end")
}

// repoConfigs are the configurations the labs run, as canonical IOS text by file name.
// They are the largest realistic configurations in the repository.
func repoConfigs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	var files []string
	for _, pat := range []string{"lab/*.json", "lab/*/*.cfg", "vm/config.json"} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	for _, f := range files {
		if filepath.Base(f) == "cisco.cfg" { // a Cisco router's own configuration
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := configFromBytes(b)
		if err != nil {
			t.Errorf("%s does not load: %v", f, err)
			continue
		}
		out[filepath.ToSlash(f)] = renderIOS(cfg)
	}
	if len(out) < 8 {
		t.Fatalf("only %d lab configurations found: run the test from the repository root", len(out))
	}
	docs := 0
	for name, text := range docExamples(t) {
		out[name] = text
		docs++
	}
	if docs < 40 && haveDocs() {
		t.Errorf("only %d documentation examples load as configurations", docs)
	}
	for name, text := range scenarioConfigs {
		cfg, err := parseIOS(text)
		if err != nil {
			t.Errorf("scenario %s does not load: %v", name, err)
			continue
		}
		out["scenario/"+name] = renderIOS(cfg)
	}
	diffTextsMu.Lock()
	diffTexts = out
	diffTextsMu.Unlock()
	return out
}

var trailingComment = regexp.MustCompile(`\s+!.*$`)

// docExamples are the configuration examples of the documentation that are complete
// enough to load (many are syntax summaries with placeholders, which are not). They
// run through the same differential tests, so an example that the CLI cannot enter,
// remove or enter in another order fails here.
func docExamples(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	files, _ := filepath.Glob("docs/*.md")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n```")
		for i := 1; i < len(parts); i += 2 {
			lang, body, ok := strings.Cut(parts[i], "\n")
			if !ok || strings.TrimSpace(lang) != "" && strings.TrimSpace(lang) != "text" {
				continue
			}
			var lines []string
			for _, l := range strings.Split(body, "\n") {
				lines = append(lines, trailingComment.ReplaceAllString(l, ""))
			}
			text := strings.Join(lines, "\n") + "\n"
			if !strings.Contains(text, "router-id ") {
				text = "router-id 10.255.255.1\n" + text
			}
			cfg, err := parseIOS(text)
			if err != nil || len(parseCfgTree(text)) < 2 {
				continue
			}
			out[fmt.Sprintf("%s#%d", filepath.ToSlash(f), i/2+1)] = renderIOS(cfg)
		}
	}
	return out
}

// enterBlocks types the blocks into the rig, one session each. A block that is refused
// (it names something a later block defines) is tried again after the others, as an
// operator would; it returns the blocks that were never accepted, with the reason.
func enterBlocks(t *testing.T, g *modelRig, blocks []*cfgLine) (left map[string]string) {
	t.Helper()
	todo := blocks
	for round := 0; len(todo) > 0; round++ {
		var again []*cfgLine
		left = map[string]string{}
		for _, b := range todo {
			if bad := refusals(g.session(t, blockSession(b)...)); len(bad) > 0 {
				again = append(again, b)
				left[b.text] = strings.Join(bad, "; ")
			}
		}
		if len(again) == len(todo) {
			return left
		}
		todo = again
	}
	return nil
}

// TestDiffIncrementalEqualsFresh: every lab configuration typed into an empty router,
// block by block in file order, gives the router that was started on it.
func TestDiffIncrementalEqualsFresh(t *testing.T) {
	cfgs := repoConfigs(t)
	for _, name := range slices.Sorted(maps.Keys(cfgs)) {
		if !diffPick("IncrementalEqualsFresh", name) {
			continue
		}
		text := cfgs[name]
		t.Run(name, func(t *testing.T) {
			ports := portsOf(text)
			want := freshState(t, text, ports...)
			g := newModelRig(t, baseOf(text), ports...)
			if left := enterBlocks(t, g, typable(parseCfgTree(text))); len(left) > 0 {
				for b, why := range left {
					diffFinding(t, "block %q is refused by the CLI but loads from a file: %s", b, why)
				}
			}
			if d := want.diff(g.state()); d != "" {
				diffFinding(t, "typed in differs from started on the configuration (- started, + typed):\n%s", d)
			}
		})
	}
}

// TestDiffSavedConfigReloads: what "write memory" stores starts a router equal to the
// one that wrote it.
func TestDiffSavedConfigReloads(t *testing.T) {
	cfgs := repoConfigs(t)
	for _, name := range slices.Sorted(maps.Keys(cfgs)) {
		if !diffPick("SavedConfigReloads", name) {
			continue
		}
		text := cfgs[name]
		t.Run(name, func(t *testing.T) {
			ports := portsOf(text)
			g := newModelRig(t, baseOf(text), ports...)
			enterBlocks(t, g, typable(parseCfgTree(text)))
			out := cliRun(t, g.c, g.out, "write memory")
			if !strings.Contains(out, "[OK]") {
				t.Fatalf("write memory: %s", out)
			}
			saved, err := os.ReadFile(g.path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := configFromBytes(saved)
			if err != nil {
				t.Fatalf("the saved configuration does not load: %v\n%s", err, saved)
			}
			if d := g.state().diff(freshState(t, renderIOS(cfg), ports...)); d != "" {
				t.Errorf("a router started on the saved file differs (- running, + restarted):\n%s", d)
			}
			// and the JSON form of the same configuration
			js, _ := json.Marshal(g.r.config())
			back, err := parseConfig(js)
			if err != nil {
				t.Fatalf("the JSON form does not load: %v", err)
			}
			if d := textDiff(renderIOS(canonicalConfig(g.r.config())), renderIOS(canonicalConfig(back))); d != "" {
				t.Errorf("the JSON form reads back differently:\n%s", d)
			}
		})
	}
}

// scenarioConfigs are complete routers written for these tests; see cfgscenario_test.go.
var scenarioConfigs = map[string]string{}

func TestDiffAddressSelectorCannotBeCreated(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\nrouter ospf 1\n")
	before := g.state()
	out := g.session(t, "interface 10.0.0.1", "ip ospf 1 area 0.0.0.0", "end")
	if len(refusals(out)) == 0 {
		t.Fatalf("the CLI now takes an address as an interface name: drop untypable() and let the differential tests type these blocks\n%s", out)
	}
	if d := before.diff(g.state()); d != "" {
		t.Errorf("a refused block changed the router:\n%s", d)
	}
	// one that the file brought can be edited
	g = newModelRig(t, "router-id 1.1.1.1\ninterface 10.0.0.1\n ip ospf 1 area 0.0.0.0\n!\nrouter ospf 1\n")
	g.mustApply(t, "interface 10.0.0.1", "ip ospf cost 5", "end")
	wantLines(t, g.state().running, "interface 10.0.0.1\n ip ospf 1 area 0.0.0.0\n ip ospf cost 5")
}

// diffSeeds are the block orders tried by the order tests: fixed, so that a failure is
// reproducible, plus LAB_SEED when a run asks for another.
func diffSeeds() []int64 {
	seeds := []int64{1, 2, 3}
	if v := os.Getenv("LAB_SEED"); v != "" {
		var n int64
		if _, err := fmt.Sscan(v, &n); err == nil {
			seeds = append(seeds, n)
		}
	}
	return seeds
}

// diffKnown: deviations that are understood. match is compared with "TEST/CONFIG: message",
// and the configuration has to contain has: documentation examples are numbered, and the
// numbers change when one is added.
// In a full run (LAB_FULL=1) a rule that matches nothing fails the test: the bug is fixed,
// and the rule must go so that it stays fixed.
var diffKnown = []struct{ match, has, why string }{
	// Every line is applied as it is typed, and refused when the configuration would be
	// invalid. A block that is valid only once two or three of its lines are there can
	// therefore not be entered at all, except pasted or from a file.
	{`docs/ha\.md#\d+.*: (block "redundancy"|order of|typed in differs|configured, removed)`, "conntrack sync key", "bug: conntrack sync cannot be typed line by line (key, interface and peer need each other)"},
	{`docs/multi-wan\.md#\d+.*: (block "(wan uplink|interface eth[12])|order of|typed in differs|configured, removed)`, "wan uplink", "bug: a second WAN interface cannot be typed: each half of \"wan uplink\" needs the other"},
	{`docs/tunnels\.md#\d+.*: (block "interface geneve7"|order of|typed in differs|configured, removed)`, "interface geneve7", "bug: \"interface geneveN\" cannot be created from the CLI"},
	{`docs/configuration\.md#\d+.*: (block "port-channel 2|"port-channel 2|"interface eth5 / channel-group|order of|typed in differs|configured, removed|removing everything)`, "port-channel 2 link-monitor arp", "bug: ARP monitoring of a port-channel needs its interval and its target at once, to add and to remove"},
	{`docs/configuration\.md#\d+.*: (block "router bgp|order of|typed in differs|configured, removed)`, "bgp rpki reject-invalid", "bug: \"bgp rpki reject-invalid\" is refused before the cache line"},
	{`docs/configuration\.md#\d+.*: |lab/mpls-bgp/gw\.cfg.*: (block "interface loop0"|interface loop0 /|order of|typed in differs|configured, removed)`, "interface loop0", "the interface loop0 of the original Linux naming is made outside the router"},
	{`docs/dhcp\.md#\d+.*: (block "ipv6 dhcp pool|order of|typed in differs)`, "link-address", "bug: a DHCPv6 pool with a link-address needs its range first"},
	{`docs/interas\.md#\d+.*: (block "|order of|typed in differs)`, "vrf definition", "bug: \"vrf definition\" with an rd needs router bgp, and its address family needs the VRF: only one order works"},
	{`(docs/mvpn\.md#\d+|lab/mvpnrtr/pe\.cfg)(/\w+)?: (block "|order of|typed in differs|configured, removed)`, "ip multicast-routing vrf", "\"ip pim\" on an interface of a VRF that has no instance yet turns the default one on (docs/routing.md, Multicast in VRFs), and \"rd\" needs router bgp: enter \"ip multicast-routing vrf\" and \"router bgp\" first"},
	{`key chain \S+ / key \d+: removed and typed again`, "", "bug: a key used by an interface cannot be typed again line by line"},
	{`/ vrrp \d+ address-family ipv[46]: removed and typed again`, "", "bug: a VRRP group is refused until it has its address, so lines before that are lost"},
	{`interface \d+\.\d+\.\d+\.\d+ / `, "", "an interface named by its address, from old JSON files, cannot be typed (TestDiffAddressSelectorCannotBeCreated)"},
	{`docs/configuration\.md#\d+: .*ipv6 dhcp client pd: removed and typed again`, "ipv6 dhcp client pd", "\"no ipv6 dhcp client pd\" takes the \"ipv6 address autoconfig\" that it implied"},
	{`docs/firewall\.md#\d+: (order of|typed in differs)`, "zone-pair", "the zones come back in the order they were typed: the same firewall"},
}

var diffKnownUsed = map[int]bool{}

// diffTexts are the configurations by test name, for the rules above.
var (
	diffTextsMu sync.Mutex
	diffTexts   map[string]string
)

// diffFinding reports a deviation, unless it is a known one.
func diffFinding(t *testing.T, format string, a ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, a...)
	_, name, _ := strings.Cut(t.Name(), "/")
	diffTextsMu.Lock()
	text, ok := diffTexts[name]
	for i := strings.LastIndex(name, "/"); !ok && i > 0; i = strings.LastIndex(name, "/") { // CONFIG/seed1
		name = name[:i]
		text, ok = diffTexts[name]
	}
	diffTextsMu.Unlock()
	for i, k := range diffKnown {
		if strings.Contains(text, k.has) && regexp.MustCompile(k.match).MatchString(t.Name()+": "+msg) {
			diffKnownUsed[i] = true
			t.Logf("known: %s", k.why)
			return
		}
	}
	t.Error(msg)
}

// diffPick chooses the configurations a test takes: every one with LAB_FULL=1 (the
// "config" suite of lab/test.sh), otherwise a sixth, another sixth for each test.
func diffPick(test, name string) bool {
	if os.Getenv("LAB_FULL") != "" {
		return true
	}
	h := fnv.New32a()
	h.Write([]byte(test + name))
	return h.Sum32()%6 == 0
}

// TestDiffAnyOrder: the blocks of a configuration typed in any order give the same
// router. A block that needs another is refused until that one exists; nothing typed
// earlier may change what a later block means.
func TestDiffAnyOrder(t *testing.T) {
	cfgs := repoConfigs(t)
	for _, name := range slices.Sorted(maps.Keys(cfgs)) {
		if !diffPick("AnyOrder", name) {
			continue
		}
		text := cfgs[name]
		ports := portsOf(text)
		want := freshState(t, text, ports...)
		for _, seed := range diffSeeds() {
			t.Run(fmt.Sprintf("%s/seed%d", name, seed), func(t *testing.T) {
				blocks := typable(parseCfgTree(text))
				rand.New(rand.NewSource(seed)).Shuffle(len(blocks), func(i, j int) { blocks[i], blocks[j] = blocks[j], blocks[i] })
				g := newModelRig(t, baseOf(text), ports...)
				for b, why := range enterBlocks(t, g, blocks) {
					diffFinding(t, "block %q is never accepted: %s", b, why)
				}
				var order []string
				for _, b := range blocks {
					order = append(order, b.text)
				}
				got := g.state()
				if d := want.unordered().diff(got.unordered()); d != "" {
					diffFinding(t, "order of entry changes the result (- started on the file, + typed):\n%s  order: %s", d, strings.Join(order, " | "))
				}
				// and a restart on what this router would save changes nothing at all
				if d := got.diff(freshState(t, renderIOS(g.r.config()), ports...)); d != "" {
					diffFinding(t, "a restart on the saved configuration changes the router (- running, + restarted):\n%s  order: %s", d, strings.Join(order, " | "))
				}
			})
		}
	}
}

// removeBlocks removes the blocks the way an operator must: "no HEADER", and for a
// physical interface, which cannot be removed, "no" for each of its lines. What is
// refused (something else still refers to it) is tried again after the rest. It returns
// what could not be removed.
func removeBlocks(t *testing.T, g *modelRig, blocks []*cfgLine) (left map[string]string) {
	t.Helper()
	type item struct{ block, line string }
	var todo []item
	for _, b := range blocks {
		todo = append(todo, item{b.text, ""})
	}
	for len(todo) > 0 {
		var again []item
		left = map[string]string{}
		progress := false
		for _, it := range todo {
			var out string
			if it.line == "" {
				out = g.session(t, negated(it.block), "end")
			} else {
				no := negated(it.line)
				if strings.TrimPrefix(it.line, "no ") == "cdp enable" {
					no = "default cdp enable" // both forms are settings
				}
				out = g.session(t, it.block, no, "end")
			}
			bad := refusals(out)
			switch {
			case len(bad) == 0:
				progress = true
			case it.line == "" && strings.Contains(out, "Cannot remove physical interface"):
				// its lines instead, last first
				for _, b := range blocks {
					if b.text == it.block {
						for k := len(b.children) - 1; k >= 0; k-- {
							again = append(again, item{b.text, b.children[k].text})
						}
					}
				}
				progress = true
			case strings.Contains(out, "Nothing to remove"):
				progress = true // went with another line ("no vrf forwarding" takes the addresses)
			default:
				again = append(again, it)
				left[strings.TrimSpace(it.block+" / "+it.line)] = strings.Join(bad, "; ")
			}
		}
		if !progress {
			// Blocks that need each other (a VRF with an address family in BGP, BGP
			// needed by the VRF's route distinguisher): an operator breaks the circle
			// by removing lines inside them.
			var deeper []item
			for _, it := range again {
				if it.line != "" {
					deeper = append(deeper, it)
					continue
				}
				for _, b := range blocks {
					if b.text == it.block {
						for k := len(b.children) - 1; k >= 0; k-- {
							deeper = append(deeper, item{b.text, b.children[k].text})
						}
					}
				}
				deeper = append(deeper, it)
			}
			if len(deeper) == len(again) {
				return left
			}
			again = deeper
		}
		todo = again
	}
	return nil
}

// TestDiffTeardown: "no" in front of every top-level line of a configuration leaves the
// router that never had it, with no unit still running and nothing left in the
// configuration; typing it all again gives the first router back.
func TestDiffTeardown(t *testing.T) {
	cfgs := repoConfigs(t)
	for _, name := range slices.Sorted(maps.Keys(cfgs)) {
		if !diffPick("Teardown", name) {
			continue
		}
		text := cfgs[name]
		t.Run(name, func(t *testing.T) {
			ports := portsOf(text)
			// without the blocks that cannot be typed: they could not be entered again
			blocks := typable(parseCfgTree(text))
			base := strings.SplitAfter(baseOf(text), "\n")[0]
			text := base + renderCfgTree(blocks)
			full := freshState(t, text, ports...)
			empty := freshState(t, base, ports...)
			g := newModelRig(t, text, ports...)
			back := slices.Clone(blocks)
			slices.Reverse(back)
			for b, why := range removeBlocks(t, g, back) {
				diffFinding(t, "%q cannot be removed: %s", b, why)
			}
			if d := empty.diff(g.state()); d != "" {
				diffFinding(t, "removing everything leaves something behind (- never configured, + after removal):\n%s", d)
			}
			for b, why := range enterBlocks(t, g, blocks) {
				diffFinding(t, "block %q is refused when entered again: %s", b, why)
			}
			if d := full.unordered().diff(g.state().unordered()); d != "" {
				diffFinding(t, "configured, removed and configured again differs from configured once (- once, + again):\n%s", d)
			}
		})
	}
}

// goesWith reports whether "no LINE" also removes the sibling: the CLI removes every
// line that starts with the words given ("no ipv6 nd ra" takes "ipv6 nd ra interval 5"),
// and, as IOS does, leaving a VRF drops the interface's addresses.
func goesWith(line, sibling string) bool {
	if tokensHavePrefix(sibling, strings.Fields(line)) {
		return true
	}
	if nb := wholeNeighbor(line); nb != nil {
		if f := strings.Fields(line); f[2] == "peer-group" && strings.HasSuffix(sibling, " peer-group "+nb[1]) && !strings.Contains(sibling, " interface ") {
			return true // the members and listen ranges of a group go with it
		}
		return tokensHavePrefix(strings.TrimPrefix(sibling, "no "), nb)
	}
	if tokensHavePrefix(line, []string{"ip", "router", "isis"}) && strings.HasPrefix(sibling, "isis ") {
		return true // these lines put the interface into IS-IS by themselves (negateCascade)
	}
	return strings.HasPrefix(line, "vrf forwarding ") && (strings.HasPrefix(sibling, "ip address ") || strings.HasPrefix(sibling, "ipv6 address "))
}

// wholeNeighbor: "no neighbor A.B.C.D remote-as N" (or "no neighbor eth0 interface ...")
// removes the neighbor, as on IOS:
// every line about it, in the address families too. It returns the words those lines
// start with.
func wholeNeighbor(line string) []string {
	f := strings.Fields(line)
	if len(f) >= 3 && f[0] == "neighbor" && f[2] == "remote-as" {
		if _, err := netip.ParseAddr(f[1]); err == nil {
			return f[:2]
		}
	}
	if len(f) >= 3 && f[0] == "neighbor" && (f[2] == "interface" || len(f) == 3 && f[2] == "peer-group") { // unnumbered, or a whole group
		return f[:2]
	}
	return nil
}

// ownNo: lines whose "no" is a setting of its own, shown in the configuration, and not
// just the absence of the line. OSPF, RIP, EIGRP and Babel keep "no passive-interface X", which means
// something under "passive-interface default".
func ownNo(b *cfgLine, line string) bool {
	return line == "bgp default ipv4-unicast" || strings.TrimPrefix(line, "no ") == "cdp enable" || line != "passive-interface default" && regexp.MustCompile(`router (ospf|rip|eigrp|babel)`).MatchString(b.text) &&
		strings.HasPrefix(strings.TrimPrefix(line, "no "), "passive-interface ")
}

// areaOptionsRE: "no" with the options of a stub area or NSSA removes the options and
// keeps the area's type, as on IOS (negateAreaOptions).
var areaOptionsRE = regexp.MustCompile(`^(area \S+ (?:stub|nssa)) (?:no-|default-|metric)`)

// without returns the configuration text with one line of a block gone, together with
// the lines that go with it, and those lines.
func without(blocks []*cfgLine, bi, li int) (text string, gone []*cfgLine) {
	var out []*cfgLine
	for i, b := range blocks {
		if i != bi {
			out = append(out, b)
			continue
		}
		nb := &cfgLine{text: b.text}
		nbr := wholeNeighbor(b.children[li].text)
		for _, c := range b.children {
			switch {
			case c == b.children[li] && ownNo(b, c.text):
				gone = append(gone, c)
				nb.children = append(nb.children, &cfgLine{text: negated(c.text)})
			case c == b.children[li] && strings.Contains(b.text, "router ospf") && areaOptionsRE.MatchString(c.text):
				gone = append(gone, c)
				nb.children = append(nb.children, &cfgLine{text: areaOptionsRE.FindStringSubmatch(c.text)[1]})
			case goesWith(b.children[li].text, c.text), strings.HasPrefix(b.children[li].text, "vrf forwarding ") && isMulticastLine(c) &&
				multicastOn(blocks, strings.Fields(b.children[li].text)[2]) && !multicastOn(blocks, ""):
				gone = append(gone, c)
			case nbr != nil && strings.HasPrefix(c.text, "address-family ") && !strings.Contains(c.text, " vrf "):
				af := &cfgLine{text: c.text}
				for _, g := range c.children {
					if !tokensHavePrefix(strings.TrimPrefix(g.text, "no "), nbr) {
						af.children = append(af.children, g)
					}
				}
				nb.children = append(nb.children, af)
			case nbr != nil && strings.HasSuffix(b.children[li].text, " peer-group") && strings.HasSuffix(c.text, " peer-group "+nbr[1]):
				// an interface neighbor stays one, without the group
				nb.children = append(nb.children, &cfgLine{text: strings.TrimSuffix(c.text, " peer-group "+nbr[1])})
			default:
				nb.children = append(nb.children, c)
			}
		}
		out = append(out, nb)
	}
	return renderCfgTree(out), gone
}

// TestDiffNegateEachLine: for every line inside every block of every lab configuration,
// "no LINE" must do exactly what deleting the line from the file does. Where the file
// without the line is not a valid configuration, the CLI must refuse and change nothing.
// Typing the line again must give the original router back (lists may come back in
// another order).
func TestDiffNegateEachLine(t *testing.T) {
	cfgs := repoConfigs(t)
	lines := 0
	for _, name := range slices.Sorted(maps.Keys(cfgs)) {
		if !diffPick("NegateEachLine", name) {
			continue
		}
		text := cfgs[name]
		t.Run(name, func(t *testing.T) {
			ports := portsOf(text)
			blocks := parseCfgTree(text)
			full := freshState(t, text, ports...)
			g := newModelRig(t, text, ports...)
			for bi, b := range blocks {
				if strings.HasPrefix(b.text, macroHead) {
					continue // text, not settings: "no X" in a macro is one more of its lines (climacro.go)
				}
				for li, l := range b.children {
					lines++
					where := b.text + " / " + l.text
					out := g.session(t, b.text, negated(l.text), "end")
					got := g.state()
					wantText, gone := without(blocks, bi, li)
					if _, err := parseIOS(wantText); err != nil {
						// the rest needs this line: the CLI must say no and keep everything
						if len(refusals(out)) == 0 {
							diffFinding(t, "%s: the configuration without this line is invalid (%v), but the CLI did not say so", where, err)
						}
						if d := full.unordered().diff(got.unordered()); d != "" {
							diffFinding(t, "%s: the configuration without this line is invalid (%v), but \"no\" changed the router:\n%s", where, err, d)
						}
					} else if d := freshState(t, wantText, ports...).unordered().diff(got.unordered()); d != "" {
						diffFinding(t, "%s: \"no %s\" differs from deleting the line (- line deleted from the file, + after \"no\"):\n%s  CLI said: %s",
							where, l.text, d, strings.Join(refusals(out), "; "))
					}
					// put it back
					again := append([]string{b.text}, typed(gone, 1)...)
					out = g.session(t, append(again, "end")...)
					if readdDiffers(b.text, l.text) {
						g = newModelRig(t, text, ports...)
						continue
					}
					if d := full.unordered().diff(g.state().unordered()); d != "" {
						diffFinding(t, "%s: removed and typed again differs from the original (- original, + now):\n%s  CLI said: %s", where, d, strings.Join(refusals(out), "; "))
						g = newModelRig(t, text, ports...) // start the next line from the original
					}
				}
			}
		})
	}
	if lines < 20 || lines < 200 && os.Getenv("LAB_FULL") != "" {
		t.Errorf("only %d lines were negated: the lab configurations are not being read", lines)
	}
}

// readdDiffers: removing a BGP address family leaves its neighbors with none, which
// means IPv4 unicast (as "bgp default ipv4-unicast" on IOS); activating them in the
// family again does not take IPv4 unicast away. The original, where the neighbor was
// in that one family only, is reached by a fresh "neighbor" line, not by undoing "no".
func readdDiffers(block, line string) bool {
	switch {
	case strings.Contains(block, " access-list ") && !regexp.MustCompile(`^\d`).MatchString(line),
		strings.HasPrefix(block, "class-map "), strings.HasPrefix(block, "policy-map ") && strings.HasPrefix(line, "class "):
		return true // an ordered list without numbers: what is typed again comes last
	case strings.HasPrefix(line, "ip ospf message-digest-key "):
		return true // the key typed last is the youngest, which signs what is sent, as on IOS
	case line == "bgp default ipv4-unicast":
		return true // "no neighbor X activate" says nothing while it is off, so it is not kept
	}
	if wholeNeighbor(line) != nil {
		return true // its address-family lines went with it and are not typed again here
	}
	return strings.HasPrefix(block, "router bgp ") && strings.HasPrefix(line, "address-family ") && !strings.Contains(line, " vrf ")
}

// TestDiffKnownStillThere comes last: with everything run, each known deviation must have
// been seen.
func TestDiffKnownStillThere(t *testing.T) {
	if os.Getenv("LAB_FULL") == "" || len(diffKnownUsed) == 0 {
		t.Skip("only after a full run: LAB_FULL=1 go test -run TestDiff .")
	}
	for i, k := range diffKnown {
		if !diffKnownUsed[i] {
			t.Errorf("no longer there: %s\n  delete the rule %q", k.why, k.match)
		}
	}
}

// TestDocsCodeFences: every code block of the documentation is closed. After a lost fence,
// text and examples change places: docExamples would skip every example that follows,
// without a word.
func TestDocsCodeFences(t *testing.T) {
	needDocs(t)
	files, _ := filepath.Glob("docs/*.md")
	for _, f := range append(files, "README.md", "AGENTS.md") {
		b, err := os.ReadFile(f)
		if err != nil {
			continue // not in every build context
		}
		open := 0
		for i, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
			switch {
			case strings.HasPrefix(l, "```") && open == 0:
				open = i + 1
			case strings.HasPrefix(l, "```"):
				if l != "```" {
					t.Errorf("%s:%d: a code block starts inside the one of line %d", f, i+1, open)
				}
				open = 0
			case open > 0 && strings.HasPrefix(l, "| `"):
				t.Errorf("%s:%d: a table inside the code block of line %d: is its end missing?", f, i+1, open)
				open = 0
			}
		}
		if open > 0 {
			t.Errorf("%s:%d: the code block has no end", f, open)
		}
	}
}
