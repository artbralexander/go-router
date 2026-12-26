package main

// More than one RPKI cache (RFC 8210 section 10, RFC 6810 section 10): each
// configured cache runs its own RTR session and keeps its own table. The
// validated payload BGP uses is the union of the tables of every synchronized
// cache that shares the best (lowest) preference. When every cache of that
// preference is down, the next preference takes over; when none is connected,
// the data of the caches that have not expired yet is still used, as RFC 8210
// allows until the Expire Interval.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

// RPKIServer is one "bgp rpki server tcp ADDR port PORT [preference N]".
type RPKIServer struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	Preference int    `json:"preference,omitempty"` // 1-255, lower is preferred; 0 means 1
}

type rpkiCacheCfg struct {
	addr string
	pref int
}

// rpkiCaches lists the configured caches: the legacy "bgp rpki cache IP:port"
// is a cache of preference 1.
func rpkiCaches(bg *BGPConfig) []rpkiCacheCfg {
	var out []rpkiCacheCfg
	if bg.RPKICache != "" {
		out = append(out, rpkiCacheCfg{bg.RPKICache, 1})
	}
	for _, s := range bg.RPKIServers {
		p := s.Preference
		if p == 0 {
			p = 1
		}
		a, _ := netip.ParseAddr(s.Address)
		out = append(out, rpkiCacheCfg{netip.AddrPortFrom(a, uint16(s.Port)).String(), p})
	}
	return out
}

func rpkiConfigured(bg *BGPConfig) bool { return bg.RPKICache != "" || len(bg.RPKIServers) > 0 }

func (bg *BGPConfig) validateRPKIServers() error {
	seen := map[string]bool{}
	for _, s := range bg.RPKIServers {
		a, e := netip.ParseAddr(s.Address)
		if e != nil || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("rpki server %q: needs a unicast IP address", s.Address)
		}
		if s.Port < 1 || s.Port > 65535 {
			return fmt.Errorf("rpki server %s: port %d out of range 1-65535", s.Address, s.Port)
		}
		if s.Preference < 0 || s.Preference > 255 {
			return fmt.Errorf("rpki server %s: preference %d out of range 1-255", s.Address, s.Preference)
		}
		k := netip.AddrPortFrom(a.Unmap(), uint16(s.Port)).String()
		if seen[k] {
			return fmt.Errorf("rpki server %s configured twice", k)
		}
		seen[k] = true
	}
	if bg.RPKICache != "" {
		if ap, e := netip.ParseAddrPort(bg.RPKICache); e == nil && seen[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()] {
			return fmt.Errorf("rpki cache %s is also an rpki server", bg.RPKICache)
		}
	}
	return nil
}

func rpkiServerGrammar() *cliNode {
	set := func(b *iosB, t []string) error {
		port, _ := strconv.Atoi(t[6])
		s := RPKIServer{Address: t[4], Port: port}
		if len(t) > 8 {
			s.Preference, _ = strconv.Atoi(t[8])
		}
		b.c.BGP.RPKIServers = slices.DeleteFunc(b.c.BGP.RPKIServers, func(o RPKIServer) bool { return o.Address == s.Address && o.Port == s.Port })
		b.c.BGP.RPKIServers = append(b.c.BGP.RPKIServers, s)
		return nil
	}
	addr := func(word string) *cliNode {
		return param(word, "Cache address",
			kw("port", "RTR port", param("<1-65535>", "TCP port",
				kw("preference", "Preference among caches (lower is preferred)", param("<1-255>", "Preference").set(set))).set(set)))
	}
	return kw("server", "RPKI cache (RTR over TCP)", kw("tcp", "Plain TCP transport", addr("A.B.C.D"), addr("X:X::X")))
}

func renderRPKIServers(bg *BGPConfig) []string {
	var out []string
	for _, s := range bg.RPKIServers {
		l := fmt.Sprintf("bgp rpki server tcp %s port %d", s.Address, s.Port)
		if s.Preference != 0 {
			l += fmt.Sprintf(" preference %d", s.Preference)
		}
		out = append(out, l)
	}
	return out
}

// ---- runtime

type rpkiCacheRun struct {
	addr     string
	pref     int
	cancel   func()
	up       bool // synchronized and the session is open
	table    roaTable
	session  uint16
	serial   uint32
	count    int
	synced   time.Time
	expires  time.Time
	err      string
	inactive bool
	// aspa and the data's version and generation (rpki_rtr.go); max is the RTR version
	// the session asks for
	aspa     aspaTable
	provs    int
	ver, max byte
	gen      uint64
}

// state is what a new session of the same cache starts from.
func (r *rpkiCacheRun) state() rtrState {
	return rtrState{table: r.table, aspa: r.aspa, session: r.session, serial: r.serial, count: r.count,
		providers: r.provs, expires: r.expires, ver: r.ver, gen: r.gen}
}

type rpkiMgr struct {
	cfg    sync.Mutex // serializes syncRPKI
	pub    sync.Mutex // serializes publish, so tables reach BGP in order
	mu     sync.Mutex
	caches map[string]*rpkiCacheRun
	active []string
	used   string // which data BGP has: cache addresses and generations
}

// syncRPKI starts the sessions of new caches, stops those of removed ones and
// publishes the result. A cache whose preference changes keeps its session.
func (b *BGP) syncRPKI(ctx context.Context, bg *BGPConfig) {
	m := b.rpki
	m.cfg.Lock()
	defer m.cfg.Unlock()
	m.mu.Lock()
	want := map[string]int{}
	for _, c := range rpkiCaches(bg) {
		want[c.addr] = c.pref
	}
	maxVer := byte(1)
	if bg.aspaOn() { // ASPA records need version 2 (rpki_rtr.go)
		maxVer = 2
	}
	var stops []func()
	again := map[string]bool{} // caches whose session starts over in another version
	for addr, r := range m.caches {
		if _, ok := want[addr]; ok && r.max != maxVer {
			stops = append(stops, r.cancel)
			again[addr] = true
		}
		if _, ok := want[addr]; !ok {
			stops = append(stops, r.cancel)
			delete(m.caches, addr)
			b.log.Info("RPKI cache removed", "cache", addr)
		}
	}
	m.mu.Unlock()
	for _, stop := range stops { // outside m.mu: a stopping session may be reporting
		stop()
	}
	m.mu.Lock()
	for addr, pref := range want {
		r := m.caches[addr]
		if r != nil && !again[addr] {
			r.pref = pref
			continue
		}
		if r == nil {
			r = &rpkiCacheRun{addr: addr}
			m.caches[addr] = r
		}
		r.pref, r.max, r.up = pref, maxVer, false // its data, if any, stays in use
		from := r.state()
		r.cancel = newSupervisor(false).start(ctx, "rpki "+addr, func(c context.Context) error { b.runRTR(c, addr, from, maxVer); return nil })
	}
	m.mu.Unlock()
	b.publishRPKI()
}

// rpkiSynced records a cache's state after a sync (s.table set), a failure
// (err set) or expiry (s.table nil), and publishes the result.
func (b *BGP) rpkiSynced(addr string, s *rtrState, err error) {
	m := b.rpki
	if m == nil {
		b.installRPKI(s.table, s.aspa)
		return
	}
	m.mu.Lock()
	r := m.caches[addr]
	if r == nil { // removed meanwhile
		m.mu.Unlock()
		return
	}
	r.up = err == nil && s.table != nil
	r.table, r.session, r.serial, r.count, r.expires = s.table, s.session, s.serial, s.count, s.expires
	r.aspa, r.provs, r.ver, r.gen = s.aspa, s.providers, s.ver, s.gen
	if err != nil {
		r.err = err.Error()
	} else {
		r.err = ""
		if s.table != nil {
			r.synced = time.Now()
		}
	}
	m.mu.Unlock()
	b.publishRPKI()
}

// rpkiSelect picks the caches whose tables BGP uses.
func rpkiSelect(caches map[string]*rpkiCacheRun, now time.Time) []*rpkiCacheRun {
	best := func(ok func(*rpkiCacheRun) bool) []*rpkiCacheRun {
		var out []*rpkiCacheRun
		for _, r := range caches {
			if !ok(r) {
				continue
			}
			if len(out) > 0 && r.pref < out[0].pref {
				out = out[:0]
			}
			if len(out) == 0 || r.pref == out[0].pref {
				out = append(out, r)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].addr < out[j].addr })
		return out
	}
	if up := best(func(r *rpkiCacheRun) bool { return r.up && r.table != nil }); len(up) > 0 {
		return up
	}
	return best(func(r *rpkiCacheRun) bool { return r.table != nil && now.Before(r.expires) })
}

// rpkiUnion merges VRP tables; a single table is used as it is.
func rpkiUnion(tables []roaTable) roaTable {
	switch len(tables) {
	case 0:
		return nil
	case 1:
		return tables[0]
	}
	out := roaTable{}
	for _, t := range tables {
		for p, vs := range t {
			for _, v := range vs {
				if !slices.Contains(out[p], v) {
					out[p] = append(out[p], v)
				}
			}
		}
	}
	return out
}

func (b *BGP) publishRPKI() {
	m := b.rpki
	m.pub.Lock()
	defer m.pub.Unlock()
	m.mu.Lock()
	sel := rpkiSelect(m.caches, time.Now())
	var tables []roaTable
	var aspas []aspaTable
	var active []string
	used := "aspa "
	for _, r := range m.caches {
		r.inactive = true
	}
	for _, r := range sel {
		r.inactive = false
		tables = append(tables, r.table)
		if r.aspa != nil {
			aspas = append(aspas, r.aspa)
		}
		used += fmt.Sprintf("%s#%x ", r.addr, r.gen)
		active = append(active, r.addr)
	}
	changed := !slices.Equal(active, m.active)
	m.active = active
	same := m.used == used
	m.used = used
	m.mu.Unlock()
	if changed {
		b.log.Info("RPKI caches in use", "caches", active)
	}
	if !same { // a refresh without news needs no walk over the routes
		b.installRPKI(rpkiUnion(tables), aspaUnion(aspas))
	}
}

// RPKIServerStatus is one cache in GET /api/bgp/rpki.
type RPKIServerStatus struct {
	Address    string `json:"address"`
	Preference int    `json:"preference"`
	State      string `json:"state"` // synchronized, connecting, stale (down, data kept), expired
	InUse      bool   `json:"in_use"`
	Session    uint16 `json:"session_id"`
	Serial     uint32 `json:"serial"`
	Records    int    `json:"records"`
	Version    int    `json:"rtr_version"`  // of the data; meaningful once synchronized
	ASPA       int    `json:"aspa_records"` // customer ASes with an ASPA record
	LastSync   string `json:"last_sync,omitempty"`
	Expires    string `json:"expires,omitempty"`
	Error      string `json:"error,omitempty"`
}

// RPKIStatus is GET /api/bgp/rpki.
type RPKIStatus struct {
	Servers []RPKIServerStatus `json:"servers"`
	VRPs    int                `json:"vrps"` // records BGP validates against
	// ASPA records in use, and whether BGP validates paths with them (aspa.go)
	ASPA        int  `json:"aspa_records"`
	ASPAEnabled bool `json:"aspa_enabled"`
}

func (b *BGP) RPKIStatus() RPKIStatus {
	st := RPKIStatus{Servers: []RPKIServerStatus{}}
	b.pmu.Lock()
	m := b.rpki
	b.pmu.Unlock()
	if m != nil {
		now := time.Now()
		m.mu.Lock()
		for _, r := range m.caches {
			s := RPKIServerStatus{Address: r.addr, Preference: r.pref, InUse: !r.inactive && r.table != nil,
				Session: r.session, Serial: r.serial, Records: r.count, Error: r.err, Version: int(r.ver), ASPA: len(r.aspa)}
			switch {
			case r.up:
				s.State = "synchronized"
			case r.table != nil && now.Before(r.expires):
				s.State = "stale"
			case r.synced.IsZero():
				s.State = "connecting"
			default:
				s.State = "expired"
			}
			if !r.synced.IsZero() {
				s.LastSync = r.synced.UTC().Format(time.RFC3339)
			}
			if r.table != nil {
				s.Expires = r.expires.UTC().Format(time.RFC3339)
			}
			st.Servers = append(st.Servers, s)
		}
		m.mu.Unlock()
		sort.Slice(st.Servers, func(i, j int) bool {
			a, c := st.Servers[i], st.Servers[j]
			if a.Preference != c.Preference {
				return a.Preference < c.Preference
			}
			return a.Address < c.Address
		})
	}
	b.mu.Lock()
	for _, vs := range b.roas {
		st.VRPs += len(vs)
	}
	st.ASPA, st.ASPAEnabled = len(b.aspas), b.cfg.aspaOn()
	b.mu.Unlock()
	return st
}

func rpkiShowNode() *cliNode {
	return kw("rpki", "RPKI origin and path validation", aspaShowNode(), kw("servers", "RPKI caches and their state").do(func(c *cliCtx, _ []string) error {
		var st RPKIStatus
		if err := c.get("/api/bgp/rpki", &st); err != nil {
			return err
		}
		if len(st.Servers) == 0 {
			fmt.Fprintln(c.out, "% No RPKI cache configured")
			return nil
		}
		fmt.Fprintf(c.out, "%-28s %4s %-12s %-5s %10s %8s  %s\n", "Cache", "Pref", "State", "InUse", "Serial", "Records", "Last sync")
		for _, s := range st.Servers {
			use := "no"
			if s.InUse {
				use = "yes"
			}
			last := s.LastSync
			if last == "" {
				last = "never"
			}
			fmt.Fprintf(c.out, "%-28s %4d %-12s %-5s %10d %8d  %s\n", s.Address, s.Preference, s.State, use, s.Serial, s.Records, last)
			if st.ASPAEnabled && s.LastSync != "" && s.State != "expired" { // without data there is no version
				fmt.Fprintf(c.out, "  RTR version %d, %d ASPA records", s.Version, s.ASPA)
				if s.Version < 2 {
					fmt.Fprint(c.out, " (ASPA needs version 2)")
				}
				fmt.Fprintln(c.out)
			}
			if s.Error != "" {
				fmt.Fprintf(c.out, "  last error: %s\n", s.Error)
			}
		}
		fmt.Fprintf(c.out, "VRPs in use: %d\n", st.VRPs)
		if st.ASPAEnabled {
			fmt.Fprintf(c.out, "ASPA records in use: %d\n", st.ASPA)
		}
		return nil
	}))
}
