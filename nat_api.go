package main

// The NAT and connection tracking API: "show ip nat translations", "show ip nat
// statistics", "show conntrack" and their clear commands. Translations are read
// from the kernel's connection table (ct_msg.go); the statistics count, per NAT
// statement, the translations its rules made since the ruleset was loaded or the
// counters were cleared.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// NATTranslation is one line of "show ip nat translations".
type NATTranslation struct {
	Proto         string   `json:"proto"` // tcp, udp, icmp, ... or "---" for a static one-to-one
	InsideGlobal  string   `json:"inside_global"`
	InsideLocal   string   `json:"inside_local"`
	OutsideLocal  string   `json:"outside_local"`
	OutsideGlobal string   `json:"outside_global"`
	Static        bool     `json:"static,omitempty"` // configured, not a connection
	Timeout       uint32   `json:"timeout,omitempty"`
	State         string   `json:"state,omitempty"`
	Flags         []string `json:"flags,omitempty"`
	Packets       uint64   `json:"packets,omitempty"`
	Bytes         uint64   `json:"bytes,omitempty"`
	Zone          uint16   `json:"zone,omitempty"`
	VRF           string   `json:"vrf,omitempty"` // of the inside addresses
	ID            uint32   `json:"id,omitempty"`
}

// natTranslation turns a translated connection into IOS's four addresses. The outside
// ones differ where "ip nat outside source" translates (v, nil without).
func natTranslation(e *CTEntry, v *natOutView) (NATTranslation, bool) {
	il, ig, out, og, ok := e.natAddrsOut(v)
	if !ok {
		return NATTranslation{}, false
	}
	ep := func(a netip.AddrPort) string {
		if a.Port() == 0 && e.ProtoNum != 1 && e.ProtoNum != 58 {
			return a.Addr().String()
		}
		return a.String()
	}
	return NATTranslation{Proto: e.Proto, InsideGlobal: ep(ig), InsideLocal: ep(il), OutsideLocal: ep(out), OutsideGlobal: ep(og),
		Timeout: e.Timeout, State: e.State, Flags: e.Flags, Packets: e.OrigPackets + e.ReplyPackets, Bytes: e.OrigBytes + e.ReplyBytes,
		Zone: e.zoneID(), VRF: e.VRF, ID: e.ID}, true
}

// staticTranslations are the configured static translations, as IOS lists them
// before the dynamic ones. addrOf finds an outside interface's IPv4 address.
func staticTranslations(f *FirewallConfig, vrf string, addrOf func(string) string) []NATTranslation {
	var out []NATTranslation
	if f == nil {
		return out
	}
	for _, s := range f.PortForwards {
		if vrf != "" && s.VRF != vrf && !(vrf == "default" && s.VRF == "") {
			continue
		}
		t := NATTranslation{Proto: "---", OutsideLocal: "---", OutsideGlobal: "---", Static: true, VRF: s.VRF}
		if s.Proto == "" {
			t.InsideGlobal, t.InsideLocal = s.Glob, s.To
			out = append(out, t)
			continue
		}
		to, err := netip.ParseAddrPort(s.To)
		if err != nil {
			continue
		}
		global := s.Glob
		if s.In != "" {
			global = addrOf(s.In)
		}
		t.Proto = s.Proto
		t.InsideGlobal = global + ":" + s.ports(s.DPort)
		t.InsideLocal = to.Addr().String() + ":" + s.ports(int(to.Port()))
		out = append(out, t)
	}
	return out
}

// ifaceIPv4 is the first IPv4 address of an interface, or "interface NAME"
// when it has none (yet).
func ifaceIPv4(name string) string {
	if ifc, err := net.InterfaceByName(name); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
					return n.IP.String()
				}
			}
		}
	}
	return "interface " + name
}

// natTranslations lists the translations of one family the filter selects:
// static ones first (IPv4 only, and only without a connection filter), then
// the connections. Connections of NAT64's internal range are left to "show
// nat64 translations".
func natTranslations(f *FirewallConfig, es []CTEntry, flt CTFilter, addrOf func(string) string) []NATTranslation {
	out := []NATTranslation{}
	flt.outside = natOutViewOf(f)
	if flt.Family == "ipv4" && flt.Proto == 0 && !flt.InsideLocal.IsValid() && !flt.InsideGlobal.IsValid() {
		for _, t := range flt.outside.translations(flt.VRF) {
			if flt.Outside.IsValid() && !natOutNames(t, flt.Outside) {
				continue
			}
			out = append(out, t)
		}
	}
	if flt.Family == "ipv4" && flt.Proto == 0 && !flt.InsideLocal.IsValid() && !flt.InsideGlobal.IsValid() && !flt.Outside.IsValid() {
		out = append(out, staticTranslations(f, flt.VRF, addrOf)...)
	}
	flt.NAT = "nat"
	if flt.Family == "ipv4" {
		flt.NotSrc = nat64Range
	}
	for i := range es {
		e := &es[i]
		if !flt.Match(e) {
			continue
		}
		if t, ok := natTranslation(e, flt.outside); ok {
			out = append(out, t)
		}
	}
	return out
}

// ---------------------------------------------------------------- statistics

// NATStatementStats counts what one statement translated.
type NATStatementStats struct {
	ID        string `json:"id"` // "static 2", "list 1", "nat66 1", "hairpin", "nat64"
	Statement string `json:"statement"`
	In        uint64 `json:"inbound"`  // connections from the outside translated
	Out       uint64 `json:"outbound"` // connections to the outside translated
	Hairpin   uint64 `json:"hairpin,omitempty"`
	Exempt    uint64 `json:"exempt,omitempty"` // matched a deny line: not translated
}

// NATPoolStats is the use of one pool.
type NATPoolStats struct {
	Name      string `json:"name"`
	Start     string `json:"start"`
	End       string `json:"end"`
	Addresses int    `json:"addresses"`
	InUse     int    `json:"in_use"` // addresses with a translation now
	// one-to-one pools (without overload, nat_pool11.go)
	Type      string       `json:"type,omitempty"` // "one-to-one", or "outside" (nat_outside_run.go)
	Allocated int          `json:"allocated,omitempty"`
	Misses    uint64       `json:"misses,omitempty"` // hosts refused: no address free
	Bindings  []NATBinding `json:"bindings,omitempty"`
}

// NATStatistics is "show ip nat statistics".
type NATStatistics struct {
	Active       int                 `json:"active"` // translated connections now
	Static       int                 `json:"static"` // configured static translations
	Dynamic      int                 `json:"dynamic"`
	Inside       []string            `json:"inside"`
	Outside      []string            `json:"outside"`
	NAT66Inside  []string            `json:"nat66_inside,omitempty"`
	NAT66Outside []string            `json:"nat66_outside,omitempty"`
	Hairpin      bool                `json:"hairpin"`
	Statements   []NATStatementStats `json:"statements"`
	Pools        []NATPoolStats      `json:"pools"`
	Conntrack    int                 `json:"conntrack_entries"`
	ConntrackMax int                 `json:"conntrack_max"`
	Warnings     []string            `json:"warnings,omitempty"` // statements that cannot work (nat_check.go)
	Error        string              `json:"error,omitempty"`
}

// natStatementText is the statement an id stands for, as the running
// configuration spells it.
func natStatementText(f *FirewallConfig, id string) string {
	kind, n, _ := strings.Cut(id, " ")
	i, _ := strconv.Atoi(n)
	i--
	var lines []string
	w := func(_ int, format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	switch {
	case kind == "static" && i >= 0 && i < len(f.PortForwards):
		renderNAT(&FirewallConfig{PortForwards: f.PortForwards[i : i+1]}, w, func() {})
	case kind == "list" && i >= 0 && i < len(f.SourceNAT):
		renderNAT(&FirewallConfig{SourceNAT: f.SourceNAT[i : i+1]}, w, func() {})
	case kind == "det" && f.CGN != nil && i >= 0 && i < len(f.CGN.Deterministic):
		return f.CGN.Deterministic[i].line()
	case kind == "rule": // nat_rule.go: the block's first line and its translation
		for _, r := range f.NATSourceRules {
			if r.Rule == i+1 {
				t := "translation address " + r.Translation
				switch {
				case r.Exclude:
					t = "exclude"
				case r.Disable:
					t += ", disabled"
				case r.Translation == "":
					t = "inactive: no translation address or exclude"
				}
				return fmt.Sprintf("nat source rule %d (%s)", r.Rule, t)
			}
		}
	case kind == "nat66" && i >= 0 && i < len(f.NAT66):
		renderNAT(&FirewallConfig{NAT66: f.NAT66[i : i+1]}, w, func() {})
	case kind == "outside" && i >= 0 && i < len(f.OutsideNAT):
		return natOutsideLine(f.OutsideNAT[i])
	case id == "hairpin":
		return "ip nat hairpin"
	case id == "nat64":
		return "nat64"
	}
	if len(lines) == 0 {
		return id
	}
	return lines[0]
}

// parseNftCounters adds up, per rule comment, the counters in "nft -j list
// table" output. Rules without a comment or a counter are skipped.
func parseNftCounters(b []byte, into map[string]uint64) error {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("nft json: %w", err)
	}
	for _, o := range doc.Nftables {
		if o.Rule == nil || o.Rule.Comment == "" {
			continue
		}
		for _, x := range o.Rule.Expr {
			var e struct {
				Counter *struct {
					Packets uint64 `json:"packets"`
				} `json:"counter"`
			}
			if json.Unmarshal(x, &e) == nil && e.Counter != nil {
				into[o.Rule.Comment] += e.Counter.Packets
			}
		}
	}
	return nil
}

// natCountersFn reads the NAT rules' counters; tests replace it.
var natCountersFn = func() (map[string]uint64, error) {
	out := map[string]uint64{}
	found := false
	var lastErr error
	for _, fam := range []string{"ip", "ip6"} {
		b, err := exec.Command("nft", nftListArgs("-j", "list", "table", fam, "bgprouter_nat")...).Output()
		if err != nil {
			lastErr = err // the table exists only while something is translated
			continue
		}
		found = true
		if err := parseNftCounters(b, out); err != nil {
			return nil, err
		}
	}
	if err := cgnCountersFn(out); err != nil { // carrier-grade NAT statements (cli_cgnat.go)
		return nil, err
	}
	nptCounters(out) // checksum-neutral NAT66 counts in eBPF (npt.go)
	// the NAT64 masquerade rules live in the ip table too, under "nat64"
	if !found && lastErr != nil {
		if _, err := exec.LookPath("nft"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// natBaseline holds the counters at the last "clear ip nat statistics". A
// counter below its baseline was reset by a reload of the ruleset.
var (
	natBaselineMu sync.Mutex
	natBaseline   = map[string]uint64{}
)

func natCountersSinceClear() (map[string]uint64, error) {
	cur, err := natCountersFn()
	if err != nil {
		return nil, err
	}
	natBaselineMu.Lock()
	defer natBaselineMu.Unlock()
	out := map[string]uint64{}
	for k, v := range cur {
		if b := natBaseline[k]; b <= v {
			v -= b
		} else {
			delete(natBaseline, k)
		}
		out[k] = v
	}
	return out, nil
}

func natClearCounters() error {
	cur, err := natCountersFn()
	if err != nil {
		return err
	}
	natBaselineMu.Lock()
	natBaseline = cur
	natBaselineMu.Unlock()
	return nil
}

// natStatistics builds "show ip nat statistics" from the configuration, the
// rule counters and the connections now translated.
func natStatistics(c *Config, counters map[string]uint64, es []CTEntry) NATStatistics {
	st := NATStatistics{Statements: []NATStatementStats{}, Pools: []NATPoolStats{}, Inside: []string{}, Outside: []string{}}
	f := c.Firewall
	if f == nil {
		return st
	}
	st.Inside, st.Outside = append(st.Inside, f.LAN...), append(st.Outside, f.WAN...)
	st.NAT66Inside, st.NAT66Outside, st.Hairpin = f.NAT66Inside, f.NAT66Outside, f.NATHairpin
	st.Static = len(f.PortForwards)
	view := natOutViewOf(f)
	if view != nil {
		for _, e := range view.ents {
			if e.Static {
				st.Static++
			} else {
				st.Active++
				st.Dynamic++
			}
		}
	}
	var ids []string
	for i := range f.PortForwards {
		ids = append(ids, fmt.Sprintf("static %d", i+1))
	}
	for i := range f.SourceNAT {
		ids = append(ids, fmt.Sprintf("list %d", i+1))
	}
	if f.CGN != nil {
		for i := range f.CGN.Deterministic {
			ids = append(ids, fmt.Sprintf("det %d", i+1))
		}
	}
	for _, r := range f.NATSourceRules { // nat_rule.go
		ids = append(ids, fmt.Sprintf("rule %d", r.Rule))
	}
	for i := range f.NAT66 {
		ids = append(ids, fmt.Sprintf("nat66 %d", i+1))
	}
	for i := range f.OutsideNAT { // nat_outside.go
		ids = append(ids, fmt.Sprintf("outside %d", i+1))
	}
	if f.NATHairpin {
		ids = append(ids, "hairpin")
	}
	if f.NAT64 != nil {
		ids = append(ids, "nat64")
	}
	byID := map[string]int{}
	for i, id := range ids {
		st.Statements = append(st.Statements, NATStatementStats{ID: id, Statement: natStatementText(f, id)})
		byID[id] = i
	}
	for k, v := range counters {
		id, dir := k, ""
		if i := strings.LastIndexByte(k, ' '); i > 0 && slices.Contains([]string{"in", "out", "hairpin", "exempt"}, k[i+1:]) {
			id, dir = k[:i], k[i+1:]
		}
		i, ok := byID[id]
		if !ok {
			continue
		}
		s := &st.Statements[i]
		switch dir {
		case "in":
			s.In += v
		case "hairpin":
			s.Hairpin += v
		case "exempt":
			s.Exempt += v
		default:
			s.Out += v
		}
	}
	pools := map[string]*NATPoolStats{}
	for _, p := range f.NATPools {
		a, err := poolAddrs(p)
		if err != nil {
			continue
		}
		st.Pools = append(st.Pools, NATPoolStats{Name: p.Name, Start: p.Start, End: p.End, Addresses: len(a)})
	}
	for i := range st.Pools {
		pools[st.Pools[i].Name] = &st.Pools[i]
	}
	used := map[string]map[netip.Addr]bool{}
	for i := range es {
		e := &es[i]
		if e.Family != "ipv4" || nat64Range.Contains(e.Original.Src) {
			continue
		}
		_, ig, _, _, ok := e.natAddrsOut(view)
		if !ok {
			continue
		}
		st.Active++
		if e.SNAT() {
			st.Dynamic++
		}
		for _, p := range f.NATPools {
			start, _ := netip.ParseAddr(p.Start)
			end, _ := netip.ParseAddr(p.End)
			if a := ig.Addr(); start.IsValid() && end.IsValid() && !a.Less(start) && !end.Less(a) {
				if used[p.Name] == nil {
					used[p.Name] = map[netip.Addr]bool{}
				}
				used[p.Name][a] = true
			}
		}
	}
	for name, m := range used {
		if p := pools[name]; p != nil {
			p.InUse = len(m)
		}
	}
	natBind.stats(st.Pools)
	natOut.stats(st.Pools)
	return st
}

// ---------------------------------------------------------------- handlers

// The kernel side, replaced by tests.
var (
	ctDumpFn   = conntrackDump
	ctDeleteFn = conntrackDelete
	ctLimitsFn = conntrackLimits
	natAddrFn  = ifaceIPv4
)

func apiJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// GET /api/conntrack?filters
func (r *Router) apiConntrack(w http.ResponseWriter, req *http.Request) {
	f, err := r.ctFilter(req.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	es, err := ctDumpFn(f.Family)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	natVRFNames(r.config(), es)
	es = ctFilterEntries(es, f)
	if es == nil {
		es = []CTEntry{}
	}
	apiJSON(w, es)
}

// ConntrackStatistics is "show conntrack statistics".
type ConntrackStatistics struct {
	ConntrackStatus
	Settings []ConntrackSetting `json:"settings"`
}

// GET /api/conntrack/statistics
func (r *Router) apiConntrackStats(w http.ResponseWriter, _ *http.Request) {
	es, err := ctDumpFn("")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	st := ConntrackStatistics{ConntrackStatus: ctStats(es), Settings: ctSettingsStatus(r.config().Conntrack)}
	if n, limit := ctLimitsFn(); limit > 0 {
		st.Count, st.Max = max(n, st.Count), limit
	}
	apiJSON(w, st)
}

// ctClearResult is what a clear command deleted.
type ctClearResult struct {
	Deleted int `json:"deleted"`
}

// POST /api/conntrack/clear?filters (or all=1)
func (r *Router) apiConntrackClear(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	q := req.URL.Query()
	all := q.Get("all") != ""
	q.Del("all")
	if len(q) == 0 && !all {
		http.Error(w, "give a filter, or all=1 to clear the whole table", 400)
		return
	}
	f, err := r.ctFilter(q)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	n, err := ctDeleteFn(f)
	if err != nil && n == 0 {
		http.Error(w, err.Error(), 500)
		return
	}
	if f.Family != "ipv6" {
		natBind.expire(true) // one-to-one bindings without connections now (nat_pool11.go)
	}
	apiJSON(w, ctClearResult{n})
}

// natFamily is the family a NAT endpoint lists: IPv4 unless ?family=ipv6 (NAT66).
func natFamily(q map[string][]string) string {
	if v := q["family"]; len(v) > 0 && v[0] == "ipv6" {
		return "ipv6"
	}
	return "ipv4"
}

// GET /api/nat/translations?filters
func (r *Router) apiNATTranslations(w http.ResponseWriter, req *http.Request) {
	f, err := r.ctFilter(req.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f.Family = natFamily(req.URL.Query())
	es, err := ctDumpFn(f.Family)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	natVRFNames(r.config(), es)
	apiJSON(w, natTranslations(r.config().Firewall, es, f, natAddrFn))
}

// GET /api/nat/statistics
func (r *Router) apiNATStatistics(w http.ResponseWriter, _ *http.Request) {
	var msgs []string
	counters, err := natCountersSinceClear()
	if err != nil {
		msgs = append(msgs, "rule counters: "+err.Error())
	}
	es, err := ctDumpFn("")
	if err != nil {
		msgs = append(msgs, "connections: "+err.Error())
	}
	st := natStatistics(r.config(), counters, es)
	st.Conntrack, st.ConntrackMax = ctLimitsFn()
	st.Warnings = natProblems(r.config(), r.ribOf, linkIndex)
	st.Error = strings.Join(msgs, "; ")
	apiJSON(w, st)
}

// POST /api/nat/clear?all=1 or filters: deletes translated connections
func (r *Router) apiNATClear(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	q := req.URL.Query()
	all := q.Get("all") != ""
	q.Del("all")
	if len(q) == 0 && !all {
		http.Error(w, "give the translation to clear, or all=1", 400)
		return
	}
	f, err := r.ctFilter(q)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f.Family = natFamily(req.URL.Query())
	if f.NAT == "" {
		f.NAT = "nat"
	}
	if f.Family == "ipv4" {
		f.NotSrc = nat64Range // NAT64's connections: "clear nat64 translations"
	}
	n, err := ctDeleteFn(f)
	if err != nil && n == 0 {
		http.Error(w, err.Error(), 500)
		return
	}
	if f.Family == "ipv4" {
		natBind.expire(true) // one-to-one bindings without connections now (nat_pool11.go)
		if !f.InsideLocal.IsValid() && !f.InsideGlobal.IsValid() {
			n += natOut.expire(true, func(vrf string, b *natOutBinding) bool {
				return (f.VRF == "" || f.VRF == vrf || f.VRF == "default" && vrf == "") &&
					(!f.Outside.IsValid() || f.Outside == b.ol || f.Outside == b.og) && (!f.OutsideGlobal.IsValid() || f.OutsideGlobal == b.og)
			})
		}
	}
	apiJSON(w, ctClearResult{n})
}

// POST /api/nat/statistics/clear
func (r *Router) apiNATStatsClear(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	if err := natClearCounters(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	apiJSON(w, "ok")
}
