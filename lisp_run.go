package main

// LISP in the router: the control socket, the unit and the API. The protocol is in
// lisp.go and lisp_ms.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"
)

// lispNonceFile keeps the last nonce of each router that registers with a site that has
// "nonce-check strict".
var lispNonceFile = "/var/lib/bgprouter/lisp-nonces.json"

type lispRunner struct {
	eng    *lispEngine
	dp     *lispDP // nil: this system has none
	vrf    string
	binder *vrfBinder

	// The clock waits for neither the kernel nor the disk (late.go): registrations would
	// expire at the map servers, and requests would not be repeated.
	addrs func(vrf string) (map[string][]lispIfAddr, bool)
	asked late[string, lispAddrs]
	write func(path string, b []byte) error
	files lateWriter[string]

	mu    sync.Mutex
	conns [2]net.PacketConn // by family
	ran   time.Time         // when the nonces were saved
}

type lispAddrs struct {
	m  map[string][]lispIfAddr
	ok bool
}

func newLISPRunner(p *lispPlan) *lispRunner {
	s := &lispRunner{vrf: p.LocatorVRF, addrs: lispKernelAddrs, write: writeFileAtomic}
	s.files.after = func(_ string, _ bool, err error) { lispSaveFailed(err) }
	s.eng = newLISPEngine(lispEnv{send: s.send,
		changed: func() {
			if s.dp != nil {
				s.dp.changed()
			}
		},
		release: func(k lispKey, ps [][]byte) {
			if s.dp != nil {
				s.dp.release(k, ps)
			}
		},
		source: func(to netip.Addr) netip.Addr { return routeSource(to, p.LocatorVRF) }})
	s.binder = newVRFBinder("lisp", svcVRFs{orStr(p.LocatorVRF, svcVRFDefault)}, udpOpener(s.listen, s.serve))
	return s
}

func (s *lispRunner) listen(dev string) ([]net.PacketConn, error) {
	conns, err := listenSvc(dev, fmt.Sprintf(":%d", lispControlPort))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns = [2]net.PacketConn{}
	for _, c := range conns {
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			s.conns[lispFam(a.IP.To4() == nil)] = c
		}
	}
	return conns, nil
}

func (s *lispRunner) serve(c net.PacketConn) error {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		a, ok := from.(*svcAddr)
		if !ok || a.vrf != s.vrf { // an unbound socket can hear other tables
			continue
		}
		s.eng.input(buf[:n], a.UDPAddr.AddrPort(), a.local.Unmap())
	}
}

func (s *lispRunner) send(q []lispSend) {
	s.mu.Lock()
	conns := s.conns
	s.mu.Unlock()
	for _, m := range q {
		c := conns[lispFam(m.To.Addr().Is6())]
		if c == nil {
			continue
		}
		if _, err := c.WriteTo(m.Data, &svcAddr{UDPAddr: net.UDPAddrFromAddrPort(m.To), local: m.Local}); err != nil {
			slog.Debug("lisp: cannot send", "to", m.To, "err", err)
		}
	}
}

// Run is the clock, and follows the addresses of the locator interfaces.
func (s *lispRunner) Run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		if i%2 == 0 {
			s.look()
		}
		s.eng.tick()
		s.save(false)
		select {
		case <-ctx.Done():
			s.save(true)
			s.files.flush()
			return nil
		case <-t.C:
		}
	}
}

// look gives the engine the addresses of the locator interfaces: those of the last time while
// the kernel does not answer.
func (s *lispRunner) look() {
	a, known := s.asked.ask(s.vrf, func() (a lispAddrs) {
		a.m, a.ok = s.addrs(s.vrf)
		return a
	})
	if known && a.ok {
		s.eng.setAddrs(a.m)
	}
}

// load and save keep the nonces of routers that must increase them.
func (s *lispRunner) load() {
	b, err := os.ReadFile(lispNonceFile)
	if err != nil {
		return
	}
	m := map[string]uint64{}
	if err := json.Unmarshal(b, &m); err != nil {
		slog.Warn("lisp: cannot read the saved nonces", "file", lispNonceFile, "err", err)
		return
	}
	s.eng.mu.Lock()
	s.eng.ms.last = m
	s.eng.mu.Unlock()
}

func (s *lispRunner) save(now bool) {
	s.eng.mu.Lock()
	if !s.eng.ms.unsaved || !now && time.Since(s.ran) < 5*time.Second {
		s.eng.mu.Unlock()
		return
	}
	b, err := json.Marshal(s.eng.ms.last)
	s.eng.ms.unsaved = false
	s.eng.mu.Unlock()
	s.ran = time.Now()
	if err == nil {
		file := lispNonceFile
		err = s.files.do(file, true, func() error { return s.write(file, b) })
	}
	lispSaveFailed(err)
}

func lispSaveFailed(err error) {
	if err != nil {
		slog.Warn("lisp: cannot save the nonces of registrations", "err", err)
	}
}

// ---------------------------------------------------------------- the unit

func (r *Router) lispUnit() *unit {
	on := func(c *Config) *LISPConfig {
		if c.LISP == nil || c.LISP.Shutdown {
			return nil
		}
		return c.LISP
	}
	return &unit{name: "lisp", class: classProtocol,
		spec: func(c *Config) any {
			if l := on(c); l != nil {
				return struct {
					L *LISPConfig
					T map[string]uint32
				}{l, lispTables(c, r.st)}
			}
			return nil
		},
		start: func(c *Config) error {
			p := planLISP(on(c))
			s := newLISPRunner(p)
			if ops := newLISPOps(); ops != nil {
				t := lispTables(c, r.st)
				s.dp = newLISPDP(s.eng, ops, r.ribOf, func(v string) uint32 { return t[v] })
			}
			s.load()
			s.look()
			r.setService(func() { r.lisp = s })
			if err := r.startBinder("lisp", s.binder); err != nil {
				return err
			}
			r.onStop("lisp", func() {
				r.setService(func() { r.lisp = nil })
				if r.target != nil { // over a restart of the daemon the registrations stay
					s.eng.stop()
				}
			})
			s.eng.configure(p)
			r.launch("lisp", "lisp", s.Run)
			if s.dp != nil {
				r.launch("lisp", "lisp data plane", s.dp.Run)
			}
			return nil
		},
		restart: func(old, new *Config) string {
			if old.LISP.LocatorVRF != new.LISP.LocatorVRF {
				return "the locator table changed"
			}
			if !maps.Equal(lispTables(old, r.st), lispTables(new, r.st)) {
				return "a VRF's table changed"
			}
			return ""
		},
		update: func(_, c *Config) error {
			if r.lisp != nil {
				r.lisp.eng.configure(planLISP(c.LISP))
			}
			return nil
		}}
}

// lispCoPPPeers are the routers whose control messages are not policed: map servers and
// resolvers. Anybody may send the others, so they go through the policy.
func lispCoPPPeers(r *Router) (out []coppPeer) {
	r.svcMu.Lock()
	s := r.lisp
	r.svcMu.Unlock()
	if s == nil {
		return nil
	}
	s.eng.mu.Lock()
	defer s.eng.mu.Unlock()
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, coppPeer{addr: a, port: lispControlPort})
		}
	}
	for _, in := range s.eng.insts {
		for a := range in.regs {
			add(a)
		}
		for _, a := range in.plan.Resolvers {
			add(a)
		}
	}
	for _, m := range s.eng.ms.regs.m {
		for _, g := range m {
			add(g.ETR)
		}
	}
	return out
}

func init() { coppPeerSources = append(coppPeerSources, lispCoPPPeers) }

// lisp accepts control messages, and packets when this router takes them out of the
// tunnels.
func (a *allowList) lisp() {
	p := planLISP(a.c.LISP)
	if p == nil {
		return
	}
	data := false
	for _, in := range p.Insts {
		data = data || in.Table != "" && (in.S.ETR || in.S.PETR)
	}
	for _, m := range a.boundMatches(svcVRFs{orStr(p.LocatorVRF, svcVRFDefault)}) {
		a.add("lisp control", "%sudp dport %d", m, lispControlPort)
		if data {
			a.add("lisp data", "%sudp dport %d", m, lispDataPort)
		}
	}
}

// ---------------------------------------------------------------- the API

type LISPStatus struct {
	Enabled    bool                 `json:"enabled"`
	LocatorVRF string               `json:"locator_vrf,omitempty"`
	Listening  string               `json:"listening,omitempty"`
	XTRID      string               `json:"xtr_id,omitempty"`
	Probing    bool                 `json:"rloc_probing,omitempty"`
	Instances  []LISPInstanceStatus `json:"instances"`
	Locators   []LISPLocatorStatus  `json:"remote_locators"` // the probed ones
	Pending    int                  `json:"pending_requests"`
	Counters   lispStats            `json:"counters"`
	Forwarding LISPForwarding       `json:"forwarding"`
}

type LISPInstanceStatus struct {
	Instance    uint32               `json:"instance"`
	Family      string               `json:"family"`
	Table       string               `json:"eid_table,omitempty"`
	ITR         bool                 `json:"itr"`
	ETR         bool                 `json:"etr"`
	PITR        []string             `json:"proxy_itr,omitempty"`
	PETR        bool                 `json:"proxy_etr"`
	MapServer   bool                 `json:"map_server"`
	MapResolver bool                 `json:"map_resolver"`
	Resolvers   []string             `json:"map_resolvers,omitempty"`
	Servers     []LISPServerStatus   `json:"map_servers,omitempty"`
	UsePETR     []LISPLocator        `json:"use_petr,omitempty"`
	Database    []LISPDatabaseStatus `json:"database"`
	Entries     int                  `json:"map_cache_entries"`
	Limit       int                  `json:"map_cache_limit"`
}

type LISPServerStatus struct {
	Address    string    `json:"address"`
	State      string    `json:"state"` // registered, no answer, no key, starting
	ProxyReply bool      `json:"proxy_reply,omitempty"`
	LastSent   time.Time `json:"last_sent"`
	LastAck    time.Time `json:"last_acknowledged"`
}

type LISPDatabaseStatus struct {
	Prefix     string              `json:"prefix"`
	LocatorSet string              `json:"locator_set,omitempty"`
	Locators   []LISPLocatorStatus `json:"locators"`
}

type LISPLocatorStatus struct {
	Address  string    `json:"address"`
	Priority uint8     `json:"priority"`
	Weight   uint8     `json:"weight"`
	State    string    `json:"state"` // up, down, no-route, self, other text for what is not an address
	Local    bool      `json:"local,omitempty"`
	Since    time.Time `json:"since"`
	RTT      float64   `json:"rtt_ms,omitempty"`
}

type LISPCacheTable struct {
	Instance uint32           `json:"instance"`
	Family   string           `json:"family"`
	Table    string           `json:"eid_table,omitempty"`
	Entries  []LISPCacheEntry `json:"entries"`
}

type LISPCacheEntry struct {
	Prefix   string              `json:"prefix"`
	Via      string              `json:"via"` // map-reply, static-map-request, static
	Action   string              `json:"action,omitempty"`
	Created  time.Time           `json:"created"`
	Expires  time.Time           `json:"expires"` // zero: never
	Used     time.Time           `json:"used"`
	Packets  uint64              `json:"encapsulated_packets"`
	Bytes    uint64              `json:"encapsulated_bytes"`
	Locators []LISPLocatorStatus `json:"locators"`
}

type LISPSiteStatus struct {
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	Records     []LISPSiteEIDState `json:"eid_records"`
}

// LISPSiteEIDState is a prefix of a site: configured, or registered inside one that is.
type LISPSiteEIDState struct {
	Instance      uint32            `json:"instance"`
	Prefix        string            `json:"prefix"`
	Configured    bool              `json:"configured"`
	MoreSpecifics bool              `json:"accept_more_specifics,omitempty"`
	Registrations []LISPRegisterRow `json:"registrations"`
}

type LISPRegisterRow struct {
	ETR        string              `json:"etr"`
	XTRID      string              `json:"xtr_id,omitempty"`
	Algorithm  string              `json:"algorithm"`
	ProxyReply bool                `json:"proxy_reply,omitempty"`
	Since      time.Time           `json:"since"`
	Last       time.Time           `json:"last"`
	Expires    time.Time           `json:"expires"`
	TTL        uint32              `json:"ttl"` // minutes
	Locators   []LISPLocatorStatus `json:"locators"`
}

type LISPLigResult struct {
	EID    string         `json:"eid"`
	Answer LISPCacheEntry `json:"answer"`
	From   string         `json:"from"`
	RTT    float64        `json:"rtt_ms"`
}

func lispActionText(act uint8) string {
	return [...]string{"no-action", "natively-forward", "send-map-request", "drop", "drop-policy-denied", "drop-authentication-failure"}[min(act, 5)]
}

func addrTexts(as []netip.Addr) (out []string) {
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

func (e *lispEngine) locatorStatus(ls []lispLocator, created time.Time) []LISPLocatorStatus {
	out := []LISPLocatorStatus{}
	for _, l := range ls {
		s := LISPLocatorStatus{Address: l.Other, Priority: l.Priority, Weight: l.Weight, State: "up", Local: l.Local, Since: created}
		if l.Addr.IsValid() {
			s.Address = l.Addr.String()
		}
		switch p := e.paths[l.Addr]; {
		case !l.Addr.IsValid():
			s.State = "unusable"
		case p != nil:
			if !p.Up {
				s.State = "down"
			}
			if p.Since.After(created) {
				s.Since = p.Since
			}
			s.RTT = float64(p.RTT.Microseconds()) / 1000
		case !l.Reach:
			s.State = "down"
		}
		out = append(out, s)
	}
	return out
}

func (e *lispEngine) entryStatus(x *lispEntry) LISPCacheEntry {
	c := LISPCacheEntry{Prefix: x.EID.Prefix.String(), Via: "map-reply", Created: x.Created, Expires: x.Expires, Used: x.Used, Locators: e.locatorStatus(x.Locs, x.Created)}
	if x.Static {
		c.Via = "static"
	}
	if len(x.Locs) == 0 {
		c.Action = lispActionText(x.Act)
	}
	return c
}

func (e *lispEngine) keys() []lispKey {
	ks := make([]lispKey, 0, len(e.insts))
	for k := range e.insts {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b lispKey) int {
		if a.IID != b.IID {
			return int(a.IID) - int(b.IID)
		}
		return lispFam(a.V6) - lispFam(b.V6)
	})
	return ks
}

func (e *lispEngine) status() LISPStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := LISPStatus{Instances: []LISPInstanceStatus{}, Locators: []LISPLocatorStatus{}, Counters: e.stats, Pending: len(e.pend)}
	if e.plan == nil {
		return st
	}
	st.Enabled, st.LocatorVRF, st.Probing, st.XTRID = true, e.plan.LocatorVRF, e.plan.Probing, fmt.Sprintf("%x", e.xtrID)
	for _, k := range e.keys() {
		in := e.insts[k]
		s := in.plan.S
		i := LISPInstanceStatus{Instance: k.IID, Family: k.family(), Table: in.plan.Table, ITR: s.ITR, ETR: s.ETR, PITR: s.PITR, PETR: s.PETR,
			MapServer: e.plan.MapServer[lispFam(k.V6)], MapResolver: e.plan.MapResolver[lispFam(k.V6)], Resolvers: s.Resolvers, UsePETR: s.UsePETR,
			Database: []LISPDatabaseStatus{}, Entries: e.counts[k], Limit: lispDefaultCacheLimit}
		if s.CacheLimit != 0 {
			i.Limit = s.CacheLimit
		}
		for _, m := range s.Servers {
			v := LISPServerStatus{Address: m.Address, State: "no key", ProxyReply: m.ProxyReply}
			a, _ := netip.ParseAddr(m.Address)
			if r := in.regs[a]; r != nil {
				v.LastSent, v.LastAck = r.sent, r.acked
				switch {
				case r.lastErr != "":
					v.State = "no answer"
				case !r.acked.IsZero():
					v.State = "registered"
				default:
					v.State = "starting"
				}
			} else if !s.ETR {
				v.State = "etr is off"
			}
			i.Servers = append(i.Servers, v)
		}
		for _, m := range in.mappings {
			i.Database = append(i.Database, LISPDatabaseStatus{m.Prefix.String(), m.Set, e.locatorStatus(m.Locs, e.started)})
		}
		st.Instances = append(st.Instances, i)
	}
	for a, p := range e.paths {
		l := LISPLocatorStatus{Address: a.String(), State: "up", Since: p.Since, RTT: float64(p.RTT.Microseconds()) / 1000}
		if !p.Up {
			l.State = "down"
		}
		st.Locators = append(st.Locators, l)
	}
	slices.SortFunc(st.Locators, func(a, b LISPLocatorStatus) int {
		x, _ := netip.ParseAddr(a.Address)
		y, _ := netip.ParseAddr(b.Address)
		return x.Compare(y)
	})
	return st
}

func (e *lispEngine) cacheStatus(counts map[lispEID][2]uint64) []LISPCacheTable {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []LISPCacheTable{}
	at := map[lispKey]int{}
	for _, k := range e.keys() {
		if in := e.insts[k]; in.plan.itr() {
			at[k] = len(out)
			out = append(out, LISPCacheTable{Instance: k.IID, Family: k.family(), Table: in.plan.Table, Entries: []LISPCacheEntry{}})
		}
	}
	for _, eid := range e.cache.keys() {
		x, _ := e.cache.get(eid)
		if i, ok := at[lispKeyOf(eid)]; ok {
			c := e.entryStatus(x)
			c.Packets, c.Bytes = counts[eid][0], counts[eid][1]
			out[i].Entries = append(out[i].Entries, c)
		}
	}
	return out
}

func (e *lispEngine) siteStatus() []LISPSiteStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []LISPSiteStatus{}
	if e.plan == nil {
		return out
	}
	at := map[string]int{}
	eids := e.ms.recs.keys()
	for _, eid := range e.ms.regs.keys() {
		if _, ok := e.ms.recs.get(eid); !ok {
			eids = append(eids, eid)
		}
	}
	slices.SortFunc(eids, lispEIDCmp)
	for _, s := range e.plan.Sites {
		at[s.Name] = len(out)
		out = append(out, LISPSiteStatus{Name: s.Name, Description: s.Description, Records: []LISPSiteEIDState{}})
	}
	for _, eid := range eids {
		_, rec, ok := e.ms.recs.covering(eid)
		if !ok {
			continue
		}
		_, conf := e.ms.recs.get(eid)
		r := LISPSiteEIDState{Instance: eid.IID, Prefix: eid.Prefix.String(), Configured: conf, MoreSpecifics: conf && rec.more, Registrations: []LISPRegisterRow{}}
		regs, _ := e.ms.regs.get(eid)
		for who, g := range regs {
			w := LISPRegisterRow{ETR: g.ETR.String(), Algorithm: map[uint8]string{lispAlgSHA1: "sha1", lispAlgSHA256: "sha2", lispAlgHKDF: "hkdf"}[g.Alg],
				ProxyReply: g.Proxy, Since: g.Since, Last: g.Last, Expires: g.Expires, TTL: g.Record.TTL, Locators: []LISPLocatorStatus{}}
			if who != w.ETR {
				w.XTRID = who
			}
			for _, l := range g.Record.Locators {
				s := LISPLocatorStatus{Address: l.Other, Priority: l.Priority, Weight: l.Weight, State: "up", Local: l.Local, Since: g.Since}
				if l.Addr.IsValid() {
					s.Address = l.Addr.String()
				}
				if !l.Reach {
					s.State = "down"
				}
				w.Locators = append(w.Locators, s)
			}
			r.Registrations = append(r.Registrations, w)
		}
		slices.SortFunc(r.Registrations, func(a, b LISPRegisterRow) int { return a.Since.Compare(b.Since) })
		i := at[rec.site.Name]
		out[i].Records = append(out[i].Records, r)
	}
	return out
}

// clearCache forgets learned mappings: of one instance and family, or all of them.
func (e *lispEngine) clearCache(match func(lispEID) bool) (n int) {
	e.mu.Lock()
	defer e.flush()
	for _, eid := range e.cache.keys() {
		if x, _ := e.cache.get(eid); !x.Static && match(eid) {
			e.drop(eid)
			n++
		}
	}
	for nonce, p := range e.pend {
		if p.dead && match(p.eid) {
			e.forget(nonce, p)
		}
	}
	e.staticEntries(e.now())
	return n
}

// clearSites forgets registrations: of one site, or all of them.
func (e *lispEngine) clearSites(name string) (n int) {
	e.mu.Lock()
	defer e.flush()
	for _, eid := range e.ms.regs.keys() {
		if s := e.ms.site(eid); name == "" || s != nil && s.Name == name {
			m, _ := e.ms.regs.get(eid)
			n += len(m)
			e.ms.count -= len(m)
			e.ms.regs.del(eid)
		}
	}
	return n
}

// lispQueryKey reads instance= and family= of a request; all is true without them.
func lispQueryKey(q map[string][]string) (k lispKey, all bool, err error) {
	get := func(n string) string {
		if v := q[n]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	iid, fam := get("instance"), get("family")
	if iid == "" && fam == "" {
		return k, true, nil
	}
	if iid != "" {
		n := atoi(iid)
		if n < 0 || n > lispMaxIID || fmt.Sprint(n) != iid {
			return k, false, fmt.Errorf("instance %q", iid)
		}
		k.IID = uint32(n)
	}
	switch fam {
	case "ipv4", "":
	case "ipv6":
		k.V6 = true
	default:
		return k, false, fmt.Errorf("family %q", fam)
	}
	return k, false, nil
}

func (r *Router) lispEngine() *lispEngine {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	if r.lisp == nil {
		return nil
	}
	return r.lisp.eng
}

func (r *Router) lispDP() *lispDP {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	if r.lisp == nil {
		return nil
	}
	return r.lisp.dp
}

func (r *Router) lispAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/lisp", func(w http.ResponseWriter, _ *http.Request) {
		r.svcMu.Lock()
		s := r.lisp
		r.svcMu.Unlock()
		if s == nil {
			js(w, LISPStatus{Instances: []LISPInstanceStatus{}, Locators: []LISPLocatorStatus{}, Forwarding: LISPForwarding{State: "off", Interfaces: []LISPInterface{}}})
			return
		}
		st := s.eng.status()
		st.Listening = s.binder.listeners(svcVRFs{orStr(s.vrf, svcVRFDefault)})[0].State
		st.Forwarding = LISPForwarding{State: "unavailable", Problem: "no data plane on this system", Interfaces: []LISPInterface{}}
		if s.dp != nil {
			st.Forwarding, _ = s.dp.status()
		}
		js(w, st)
	})
	mux.HandleFunc("/api/lisp/map-cache", func(w http.ResponseWriter, _ *http.Request) {
		if e := r.lispEngine(); e != nil {
			var n map[lispEID][2]uint64
			if d := r.lispDP(); d != nil {
				_, n = d.status()
			}
			js(w, e.cacheStatus(n))
			return
		}
		js(w, []LISPCacheTable{})
	})
	mux.HandleFunc("/api/lisp/sites", func(w http.ResponseWriter, _ *http.Request) {
		if e := r.lispEngine(); e != nil {
			js(w, e.siteStatus())
			return
		}
		js(w, []LISPSiteStatus{})
	})
	clear := func(path string, f func(e *lispEngine, req *http.Request) (int, error)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodPost {
				http.Error(w, "POST only", 405)
				return
			}
			e := r.lispEngine()
			if e == nil {
				http.Error(w, "LISP is not running", 409)
				return
			}
			n, err := f(e, req)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			js(w, ctClearResult{n})
		})
	}
	clear("/api/lisp/map-cache/clear", func(e *lispEngine, req *http.Request) (int, error) {
		k, all, err := lispQueryKey(req.URL.Query())
		if err != nil {
			return 0, err
		}
		match := func(eid lispEID) bool { return all || lispKeyOf(eid) == k }
		if s := req.URL.Query().Get("prefix"); s != "" {
			p, err := lispPrefix(s)
			if err != nil {
				return 0, err
			}
			match = func(eid lispEID) bool { return eid == lispEID{k.IID, p} }
		}
		return e.clearCache(match), nil
	})
	clear("/api/lisp/sites/clear", func(e *lispEngine, req *http.Request) (int, error) {
		return e.clearSites(req.URL.Query().Get("site")), nil
	})
	// local socket only: it sends a request and waits for the answer
	mux.Handle("/api/lisp/lig", unlockedAPI{localOnly(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 405)
			return
		}
		res, err := r.lispLig(req)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js(w, res)
	}))})
}

func (r *Router) lispLig(req *http.Request) (*LISPLigResult, error) {
	e := r.lispEngine()
	if e == nil {
		return nil, errors.New("LISP is not running")
	}
	q := req.URL.Query()
	k, _, err := lispQueryKey(q)
	if err != nil {
		return nil, err
	}
	var a, via netip.Addr
	if q.Get("self") != "" {
		e.mu.Lock()
		if in := e.insts[k]; in != nil && len(in.mappings) > 0 {
			a = in.mappings[0].Prefix.Addr()
		}
		e.mu.Unlock()
		if !a.IsValid() {
			return nil, fmt.Errorf("instance %d has no %s database-mapping", k.IID, k.family())
		}
	} else if a, err = netip.ParseAddr(q.Get("eid")); err != nil {
		return nil, fmt.Errorf("eid %q is not an address", q.Get("eid"))
	}
	k.V6 = a.Is6()
	if s := q.Get("resolver"); s != "" {
		if via, err = lispRLOCOf(s); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	res := e.lig(ctx, k, a, via)
	if res.Err != nil {
		return nil, fmt.Errorf("%s: %w", a, res.Err)
	}
	now := time.Now()
	x := &lispEntry{EID: res.Record.EID, Act: res.Record.Act, Locs: res.Record.Locators, Created: now, Expires: now.Add(time.Duration(min(res.Record.TTL, 1<<20)) * time.Minute)}
	e.mu.Lock()
	out := &LISPLigResult{EID: a.String(), Answer: e.entryStatus(x), From: res.From.String(), RTT: float64(res.RTT.Microseconds()) / 1000}
	e.mu.Unlock()
	return out, nil
}

// lispTables are the kernel tables of the VRFs LISP uses. A VRF keeps the number it got when
// another one before it is removed (unitState.slot).
func lispTables(c *Config, st *unitState) map[string]uint32 {
	m := map[string]uint32{}
	if c.LISP == nil {
		return m
	}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		used := c.LISP.LocatorVRF == v.Name
		for _, in := range c.LISP.Instances {
			for _, s := range []*LISPService{in.IPv4, in.IPv6} {
				used = used || s != nil && s.Table == v.Name
			}
		}
		if used {
			m[v.Name] = v.tableID(st.slot(v.Name, i)) // Table is 0 when the configuration leaves it to us
		}
	}
	return m
}
