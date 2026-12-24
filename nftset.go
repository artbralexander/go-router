package main

// ============================================================================
// The nftables sets of object groups that hold an address list (addrlist.go).
//
// Such a set can have several hundred thousand elements. Written into the ruleset text it
// would cost nft about 1.5 KB of memory and 30 microseconds per element, at every load of
// the ruleset, and reading the ruleset back (counters, "show firewall") is quadratic in
// the kernel. So:
//
//   - The ruleset text declares the set empty, with a line that says what belongs into it
//     (listSetMark and a listSetMembers as JSON). The configuration can be compiled and
//     compared without touching the lists.
//   - applyFirewall, the one place where rulesets are loaded, finds those lines and hands
//     the text to listSets.load. The table is not deleted and written again then: its
//     rules, chains and other sets are replaced in the same transaction, and the sets with
//     lists stay as they are. A set that does not exist yet is created and filled first.
//     Rules therefore never see an empty set, unless the kernel refuses this and the table
//     is written from nothing: then the sets are filled right after the load.
//   - Elements are written with netlink messages (nftset_msg.go), and only the difference
//     to what the set holds. listSets remembers that, by the handle of the set.
//   - Everything that lists tables asks nft for terse output while such sets exist, and
//     no script given to nft has commands that make it read all sets (nftset_script.go).
//
// A set belongs to a table; a group used by the firewall, NAT and policy routing has one
// in each.
// ============================================================================

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// listSetMark starts the line that names a set's members; to nft it is a comment.
	listSetMark = "# members "
	// listSetComment is the comment of the set itself, which marks it in the kernel.
	listSetComment = "address-list"
)

// listSetMembers says what belongs into a set.
type listSetMembers struct {
	Lists  []string  `json:"lists"`
	Static []string  `json:"static,omitempty"` // prefixes and ranges of the configuration
	FQDNs  []fqdnRef `json:"fqdns,omitempty"`
}

func (g *ogNetwork) listMembers(v6 bool) listSetMembers {
	ps, rs := g.Prefixes4, g.Ranges4
	if v6 {
		ps, rs = g.Prefixes6, g.Ranges6
	}
	m := listSetMembers{Lists: g.Lists}
	for _, p := range ps {
		m.Static = append(m.Static, p.String())
	}
	for _, r := range rs {
		m.Static = append(m.Static, r.Lo.String()+"-"+r.Hi.String())
	}
	for _, f := range g.FQDNs {
		if v6 && f.V6 || !v6 && f.V4 {
			m.FQDNs = append(m.FQDNs, f)
		}
	}
	return m
}

// spans are the members now, merged. withLists false leaves the lists out.
func (m *listSetMembers) spans(v6, withLists bool) []ipSpan {
	if withLists && len(m.Lists) == 1 && len(m.Static)+len(m.FQDNs) == 0 {
		return addrLists.get(m.Lists[0]).spans(v6) // merged already; shared, not copied
	}
	var out []ipSpan
	if withLists {
		for _, l := range m.Lists {
			out = append(out, addrLists.get(l).spans(v6)...)
		}
	}
	for _, s := range m.Static {
		if sp, _, ok := parseEntry(s); ok {
			out = append(out, sp)
		}
	}
	for _, f := range m.FQDNs {
		for _, a := range fqdnCache.addrs(f.Name, v6) {
			out = append(out, prefixSpan(netip.PrefixFrom(a, a.BitLen())))
		}
	}
	return mergeSpans(out, v6)
}

func (m *listSetMembers) elements(v6, withLists bool) string {
	var e []string
	for _, s := range m.spans(v6, withLists) {
		e = append(e, s.text(v6))
	}
	return strings.Join(e, ", ")
}

// nftListSetDecl writes the declaration of a group's set.
func (g *ogNetwork) nftListSetDecl(w func(string, ...any), id string, v6 bool) {
	w("  set %s {", id)
	w("    type %s;", nftAddrType(v6))
	w("    flags interval;")
	w("    comment %s;", nftQuote(listSetComment))
	w("    %s%s", listSetMark, jsonOf(g.listMembers(v6)))
	w("  }")
}

func nftAddrType(v6 bool) string {
	if v6 {
		return "ipv6_addr"
	}
	return "ipv4_addr"
}

// kernelListSet is a set in the kernel.
type kernelListSet struct {
	family, table, name string
	v6                  bool
	members             listSetMembers
	handle              int      // of the set when it was filled; 0: contents not known
	cur                 []ipSpan // what it holds
}

func (s *kernelListSet) key() string  { return s.family + " " + s.table + " " + s.name }
func (s *kernelListSet) tkey() string { return s.family + " " + s.table }
func (s *kernelListSet) op() nftSetOp {
	return nftSetOp{Family: s.family, Table: s.table, Set: s.name, V6: s.v6}
}
func (s *kernelListSet) uses(l string) bool { return slices.Contains(s.members.Lists, l) }

// listSetBackend is what listSets needs of the system; tests replace it.
type listSetBackend struct {
	run   func(script string) error            // nft -f
	json  func(args ...string) ([]byte, error) // nft -j -t ARGS
	apply func(ops []nftSetOp) error
}

type listSetKeeper struct {
	mu   sync.Mutex
	sets map[string]*kernelListSet
	b    listSetBackend
}

var listSets = &listSetKeeper{sets: map[string]*kernelListSet{}, b: listSetBackend{
	run: nftRun,
	json: func(args ...string) ([]byte, error) {
		out, err := exec.Command("nft", append([]string{"-j", "-t"}, args...)...).Output()
		if err != nil {
			return nil, fmt.Errorf("nft %s: %w", strings.Join(args, " "), err)
		}
		return out, nil
	},
	apply: nftSetApply,
}}

// active tells whether any set with a list is loaded.
func (k *listSetKeeper) active() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.sets) > 0
}

// nftListArgs are the arguments of an nft command that lists a table: without the
// elements of the sets while there are large ones.
func nftListArgs(args ...string) []string {
	if listSets.active() {
		return append([]string{"-t"}, args...)
	}
	return args
}

// wantedListSets finds the marked sets of a ruleset.
func wantedListSets(script string) ([]*kernelListSet, error) {
	var out []*kernelListSet
	var family, table, set string
	v6 := false
	for line := range strings.Lines(script) {
		f := strings.Fields(line)
		switch {
		case len(f) == 4 && f[0] == "table" && f[3] == "{":
			family, table = f[1], f[2]
		case len(f) == 3 && f[0] == "set" && f[2] == "{":
			set = f[1]
		case len(f) == 2 && f[0] == "type" && f[1] == "ipv4_addr;":
			v6 = false
		case len(f) == 2 && f[0] == "type" && f[1] == "ipv6_addr;":
			v6 = true
		default:
			t := strings.TrimSpace(line)
			m, ok := strings.CutPrefix(t, listSetMark)
			if !ok {
				continue
			}
			s := &kernelListSet{family: family, table: table, name: set, v6: v6}
			if err := json.Unmarshal([]byte(m), &s.members); err != nil || table == "" || set == "" {
				return nil, fmt.Errorf("address list set %s: bad member line", set)
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// nftObject is what nft -j lists of a table.
type nftObject struct {
	Kind    string
	Family  string `json:"family"`
	Table   string `json:"table"`
	Name    string `json:"name"`
	Handle  int    `json:"handle"`
	Comment string `json:"comment"`
}

func parseNftObjects(data []byte) ([]nftObject, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []nftObject
	for _, item := range doc.Nftables {
		for kind, raw := range item {
			if kind == "metainfo" || kind == "rule" || kind == "table" {
				continue
			}
			o := nftObject{}
			if err := json.Unmarshal(raw, &o); err != nil {
				return nil, fmt.Errorf("nft %s: %w", kind, err)
			}
			o.Kind = kind
			out = append(out, o)
		}
	}
	return out, nil
}

// nftDropKinds are the things in a table that a new ruleset replaces, in the order they
// can be deleted once the rules are gone: maps refer to chains.
var nftDropKinds = []string{"map", "set", "chain", "flowtable", "ct helper", "ct timeout", "ct expectation", "counter", "quota", "limit", "secmark", "synproxy"}

// emptyTable is the script that removes everything from a table but the sets to keep.
func emptyTable(family, table string, objs []nftObject, keep func(name string) bool) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "flush table %s %s\n", family, table)
	n := 0
	for _, kind := range nftDropKinds {
		for _, o := range objs {
			if o.Kind != kind || o.Family != family || o.Table != table {
				continue
			}
			n++
			if (kind == "set" || kind == "map") && keep(o.Name) {
				continue
			}
			fmt.Fprintf(&b, "delete %s %s %s %s\n", kind, family, table, o.Name)
		}
	}
	for _, o := range objs {
		if o.Family == family && o.Table == table && !slices.Contains(nftDropKinds, o.Kind) {
			return "", fmt.Errorf("the table holds a %s", o.Kind)
		}
	}
	return b.String(), nil
}

// load loads a ruleset that has marked sets.
func (k *listSetKeeper) load(script string) error {
	want, err := wantedListSets(script)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	kept, prepared, created, err := k.prepare(script, want)
	if err == nil {
		if err = k.b.run(inlineElements(prepared)); err == nil {
			k.fill(script, want, kept)
			return nil
		}
	}
	for _, t := range created { // before the script a table that did not exist
		_ = k.b.run("delete table " + t + "\n")
		k.forget(t)
	}
	// from nothing: the configured members are in the text, the lists follow at once
	full := expandListSets(script, func(m *listSetMembers, v6 bool) string { return m.elements(v6, false) })
	if err2 := k.b.run(inlineElements(full)); err2 != nil {
		return err2
	}
	slog.Warn("nftables: the address list sets could not be kept while the ruleset was replaced; they were empty for a moment", "err", err)
	for _, t := range deletedTables(script) {
		k.forget(t)
	}
	k.fill(script, want, nil)
	return nil
}

func (k *listSetKeeper) forget(tkey string) {
	for key, s := range k.sets {
		if s.tkey() == tkey {
			delete(k.sets, key)
		}
	}
}

// prepare creates and fills the sets that are missing, and rewrites the script so that it
// keeps them. kept are the sets that stay; created the tables it had to make.
func (k *listSetKeeper) prepare(script string, want []*kernelListSet) (kept map[string]bool, out string, created []string, err error) {
	kept = map[string]bool{}
	out = script
	objs := map[string][]nftObject{}
	for _, s := range want {
		if _, seen := objs[s.tkey()]; seen {
			continue
		}
		data, err := k.b.json("list", "table", s.family, s.table)
		if err != nil { // no such table
			objs[s.tkey()] = nil
			created = append(created, s.tkey())
			continue
		}
		if objs[s.tkey()], err = parseNftObjects(data); err != nil {
			return kept, out, nil, err
		}
	}
	var decl strings.Builder
	var ops []nftSetOp
	for _, s := range want {
		i := slices.IndexFunc(objs[s.tkey()], func(o nftObject) bool { return o.Name == s.name && (o.Kind == "set" || o.Kind == "map") })
		switch {
		case i < 0:
			fmt.Fprintf(&decl, "table %s %s {\n  set %s {\n    type %s;\n    flags interval;\n    comment %s;\n  }\n}\n",
				s.family, s.table, s.name, nftAddrType(s.v6), nftQuote(listSetComment))
			op := s.op()
			op.Add = s.members.spans(s.v6, true)
			ops = append(ops, op)
			kept[s.key()] = true
		case objs[s.tkey()][i].Comment == listSetComment:
			kept[s.key()] = true
		}
		// any other set had no list so far: it is written again, with the configured
		// members, and the list follows
	}
	if decl.Len() > 0 {
		if err := k.b.run(decl.String()); err != nil {
			return kept, out, nil, err
		}
		if err := k.b.apply(ops); err != nil {
			return kept, out, created, err
		}
		if err := k.know(want, ops); err != nil {
			return kept, out, created, err
		}
	}
	for tkey, os := range objs {
		f := strings.Fields(tkey)
		drop, err := emptyTable(f[0], f[1], os, func(name string) bool { return kept[tkey+" "+name] })
		if err != nil {
			return kept, out, created, err
		}
		// "delete table F T" becomes the removal of what is in it
		var b strings.Builder
		for line := range strings.Lines(out) {
			if strings.TrimSpace(line) == "delete table "+tkey {
				b.WriteString(drop)
			} else {
				b.WriteString(line)
			}
		}
		out = b.String()
	}
	i := 0
	out = expandListSets(out, func(m *listSetMembers, v6 bool) string {
		s := want[i]
		i++
		if kept[s.key()] {
			return ""
		}
		return m.elements(v6, false)
	})
	return kept, out, created, nil
}

// expandListSets replaces each member line with the elements that members returns.
func expandListSets(script string, members func(m *listSetMembers, v6 bool) string) string {
	var b strings.Builder
	v6 := false
	for line := range strings.Lines(script) {
		t := strings.TrimSpace(line)
		switch {
		case t == "type ipv4_addr;":
			v6 = false
		case t == "type ipv6_addr;":
			v6 = true
		case strings.HasPrefix(t, listSetMark):
			var m listSetMembers
			_ = json.Unmarshal([]byte(t[len(listSetMark):]), &m)
			if e := members(&m, v6); e != "" {
				b.WriteString("    elements = { " + e + " }\n")
			}
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

// deletedTables are the tables ("family name") a script writes again.
func deletedTables(script string) []string {
	var out []string
	for line := range strings.Lines(script) {
		if t, ok := strings.CutPrefix(strings.TrimSpace(line), "delete table "); ok {
			out = append(out, t)
		}
	}
	return out
}

// know records what was just written into new sets.
func (k *listSetKeeper) know(want []*kernelListSet, ops []nftSetOp) error {
	data, err := k.b.json("list", "sets")
	if err != nil {
		return err
	}
	objs, err := parseNftObjects(data)
	if err != nil {
		return err
	}
	for _, op := range ops {
		for _, s := range want {
			if s.op().same(op) {
				n := *s
				n.handle, n.cur = setHandle(objs, s), op.Add
				k.sets[s.key()] = &n
			}
		}
	}
	return nil
}

func (o nftSetOp) same(p nftSetOp) bool {
	return o.Family == p.Family && o.Table == p.Table && o.Set == p.Set
}

// setHandle is the handle of a set in the kernel, 0 when it is not there.
func setHandle(objs []nftObject, s *kernelListSet) int {
	for _, o := range objs {
		if o.Kind == "set" && o.Family == s.family && o.Table == s.table && o.Name == s.name {
			return o.Handle
		}
	}
	return 0
}

// fill makes the wanted sets of a loaded script known, forgets the others of its tables,
// and gives the sets the members of now.
func (k *listSetKeeper) fill(script string, want []*kernelListSet, kept map[string]bool) {
	replaced := deletedTables(script)
	for key, s := range k.sets {
		if slices.Contains(replaced, s.tkey()) && !slices.ContainsFunc(want, func(w *kernelListSet) bool { return w.key() == key }) {
			delete(k.sets, key)
		}
	}
	for _, s := range want {
		if old := k.sets[s.key()]; old != nil && kept[s.key()] {
			s.handle, s.cur = old.handle, old.cur
		}
		k.sets[s.key()] = s
	}
	// the ruleset is loaded: a failure here must not undo it
	if _, err := k.sync(func(*kernelListSet) bool { return true }); err != nil {
		if _, err = k.sync(func(*kernelListSet) bool { return true }); err != nil {
			slog.Error("the address lists are not in the ruleset", "err", err)
		}
	}
}

// sync brings the chosen sets in line with the lists. It reports whether a set of the
// firewall's own table changed.
func (k *listSetKeeper) sync(which func(*kernelListSet) bool) (changed bool, err error) {
	var chosen []*kernelListSet
	for _, s := range k.sets {
		if which(s) {
			chosen = append(chosen, s)
		}
	}
	if len(chosen) == 0 {
		return false, nil
	}
	data, err := k.b.json("list", "sets")
	if err != nil {
		return false, err
	}
	objs, err := parseNftObjects(data)
	if err != nil {
		return false, err
	}
	start := time.Now()
	var ops []nftSetOp
	type done struct {
		s      *kernelListSet
		handle int
		cur    []ipSpan
	}
	var ds []done
	n := 0
	for _, s := range chosen {
		handle := setHandle(objs, s)
		if handle == 0 { // somebody removed the table
			delete(k.sets, s.key())
			continue
		}
		op, cur := s.op(), s.members.spans(s.v6, true)
		if s.handle != 0 && s.handle == handle {
			op.Del, op.Add = diffSpans(s.cur, cur)
		} else {
			op.Flush, op.Add = true, cur
		}
		ds = append(ds, done{s, handle, cur})
		if op.Flush || len(op.Del)+len(op.Add) > 0 {
			ops = append(ops, op)
			n += len(op.Del) + len(op.Add)
			changed = changed || s.table == "bgprouter" && s.handle != 0
		}
	}
	if len(ops) > 0 {
		if err := k.b.apply(ops); err != nil {
			// what the sets hold is not certain any more: the next change writes them whole
			for _, d := range ds {
				d.s.handle, d.s.cur = 0, nil
			}
			return false, fmt.Errorf("address list sets: %w", err)
		}
		slog.Debug("address list sets written", "sets", len(ops), "elements", n, "took", time.Since(start).Round(time.Millisecond))
	}
	for _, d := range ds {
		d.s.handle, d.s.cur = d.handle, d.cur
	}
	return changed, nil
}

// update brings the sets in line after a change of the lists or the DNS names.
func (k *listSetKeeper) update(which func(*kernelListSet) bool) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	changed, err := k.sync(which)
	if err != nil { // once more, whole
		changed, err = k.sync(which)
	}
	return changed, err
}

// repair writes the sets again that could not be written.
func (k *listSetKeeper) repair() {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	broken := func(s *kernelListSet) bool { return s.handle == 0 }
	for _, s := range k.sets {
		if broken(s) {
			n++
		}
	}
	if n == 0 {
		return
	}
	if _, err := k.sync(broken); err != nil {
		slog.Debug("address list sets: still not written", "sets", n, "err", err)
		return
	}
	slog.Info("address list sets written after an earlier failure", "sets", n)
}

// listSetsChanged writes a list that changed into the sets that use it.
func listSetsChanged(list string) {
	changed, err := listSets.update(func(s *kernelListSet) bool { return s.uses(list) })
	if err != nil {
		slog.Error("address list: the nftables sets were not updated; the old members stay in force until a retry in a minute succeeds", "name", list, "err", err)
		return
	}
	if changed && fwAccel.flowtable() {
		// connections in the flowtable are not checked against the rules: loading the
		// ruleset again brings them back to it
		fwAccel.resync()
	}
}

// loadRuleset is applyFirewall for a script that may have marked sets.
func (k *listSetKeeper) loadRuleset(script string) error {
	if strings.Contains(script, listSetMark) {
		return k.load(script)
	}
	if k.active() {
		if ops, ok := elementOps(script, k.b.json); ok {
			return k.b.apply(ops)
		}
		script = inlineElements(script)
	}
	err := k.b.run(script)
	if err == nil {
		k.mu.Lock()
		for _, t := range deletedTables(script) {
			k.forget(t)
		}
		k.mu.Unlock()
	}
	return err
}

// withDynamicSets adds the elements of the dynamic object groups' sets to a terse listing
// of table inet bgprouter.
func withDynamicSets(data []byte) []byte {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Name  string          `json:"name"`
				Flags json.RawMessage `json:"flags"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	for _, x := range doc.Nftables {
		if x.Set == nil || !strings.HasPrefix(x.Set.Name, "og") || !strings.Contains(string(x.Set.Flags), `"dynamic"`) {
			continue
		}
		if out, err := exec.Command("nft", "-j", "list", "set", "inet", "bgprouter", x.Set.Name).Output(); err == nil {
			data = mergeNftJSON(data, out)
		}
	}
	return data
}

// flowtable tells whether connections are offloaded now.
func (rt *fwAccelRT) flowtable() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.ftDevs) > 0
}
