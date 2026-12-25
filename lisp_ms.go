package main

// The map server and map resolver (RFC 9301 sections 8.3 and 8.4). The two run in one
// router: the resolver answers from the sites registered here. A resolver that has to
// find other map servers would need LISP-DDT (RFC 8111) or LISP-ALT, which are not
// implemented.

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

const (
	lispRegisterHold = 3 * time.Minute
	lispMaxRegs      = 20000 // registered prefixes, counted for each router
	lispMaxNonces    = 200000
	lispNonceKeep    = 24 * time.Hour
	lispHoleTTL      = 15 // minutes: not a LISP address
	lispUnregTTL     = 1  // minutes: a LISP address whose site is away
)

// lispRegd is what one router of a site registered for a prefix.
type lispRegd struct {
	Record  lispRecord
	ETR     netip.Addr // where the registration came from
	Who     string
	Proxy   bool
	Merge   bool
	Since   time.Time
	Last    time.Time
	Expires time.Time
	Alg     uint8
}

type lispSiteRec struct {
	site *LISPSite
	more bool
}

type lispNonceKey struct {
	site  string
	nonce uint64
}

// lispSender is what is known of the nonces of one message of a router (its first prefix
// tells its messages apart). lispers.net numbers them from the same constant every time:
// while a router has never sent another nonce, the same one is no sign of a replay.
type lispSender struct {
	nonce   uint64
	changed bool
	warned  bool
	at      time.Time
}

type lispMS struct {
	on    [2]bool
	recs  lispTable[lispSiteRec]
	regs  lispTable[map[string]*lispRegd]
	count int
	// seen holds the nonces of accepted registrations, so that a recorded one is not
	// taken again; last the highest of each router, for sites with "nonce-check strict"
	seen    map[lispNonceKey]time.Time
	last    map[string]uint64
	senders map[string]*lispSender
	warn    time.Time
	unsaved bool // last changed
}

func (ms *lispMS) init() {
	ms.seen, ms.last = map[lispNonceKey]time.Time{}, map[string]uint64{}
	ms.senders = map[string]*lispSender{}
}

func (ms *lispMS) configure(p *lispPlan, now time.Time) {
	ms.on, ms.recs = p.MapServer, lispTable[lispSiteRec]{}
	for i := range p.Sites {
		s := &p.Sites[i]
		for _, r := range s.Records {
			if pf, err := lispPrefix(r.Prefix); err == nil && ms.on[lispFam(pf.Addr().Is6())] {
				ms.recs.set(lispEID{uint32(r.Instance), pf}, lispSiteRec{s, r.MoreSpecifics})
			}
		}
	}
	for _, eid := range ms.regs.keys() { // what no site may register any more
		if ms.site(eid) == nil {
			m, _ := ms.regs.get(eid)
			ms.count -= len(m)
			ms.regs.del(eid)
		}
	}
}

// site finds the site that may register a prefix.
func (ms *lispMS) site(eid lispEID) *LISPSite {
	at, r, ok := ms.recs.covering(eid)
	if !ok || at != eid && !r.more {
		return nil
	}
	return r.site
}

func (ms *lispMS) remove(eid lispEID, who string) {
	m, _ := ms.regs.get(eid)
	if m[who] == nil {
		return
	}
	delete(m, who)
	ms.count--
	if len(m) == 0 {
		ms.regs.del(eid)
	}
}

func (ms *lispMS) tick(_ *lispEngine, now time.Time) {
	for eid, m := range ms.regs.m {
		for who, r := range m {
			if !now.Before(r.Expires) {
				slog.Info("lisp: registration ended", "eid", eid, "etr", r.ETR)
				ms.remove(eid, who)
			}
		}
	}
	for k, t := range ms.seen {
		if now.Sub(t) > lispNonceKeep {
			delete(ms.seen, k)
		}
	}
	for k, x := range ms.senders {
		if now.Sub(x.at) > lispNonceKeep {
			delete(ms.senders, k)
		}
	}
}

// replayed tells whether a registration was seen before. RFC 9301 wants nonces that only
// increase; many ETRs send random ones, so by default a nonce is only refused the second
// time, unless the router never sends another. fixed is the router's identity as far as the authentication covers it.
func (ms *lispMS) replayed(s *LISPSite, m *lispRegister, fixed string, now time.Time) bool {
	if s.StrictNonce {
		k := s.Name + " " + fixed
		if m.Nonce <= ms.last[k] {
			return true
		}
		ms.last[k], ms.unsaved = m.Nonce, true
	}
	k := lispNonceKey{s.Name + " " + fixed, m.Nonce}
	id := k.site + " " + m.Records[0].EID.String()
	x := ms.senders[id]
	if _, ok := ms.seen[k]; ok {
		if x == nil || x.changed || x.nonce != m.Nonce {
			return true
		}
		if ms.seen[k], x.at = now, now; !x.warned {
			x.warned = true
			slog.Warn("lisp: this router always sends the same nonce, so its registrations can be replayed", "site", s.Name, "router", fixed)
		}
		return false
	}
	if x == nil && len(ms.senders) < lispMaxRegs {
		x = &lispSender{nonce: m.Nonce}
		ms.senders[id] = x
	}
	if x != nil {
		x.changed, x.at = x.changed || x.nonce != m.Nonce, now
	}
	if len(ms.seen) >= lispMaxNonces { // about 140 routers for a day: the oldest hour goes
		for c, t := range ms.seen {
			if now.Sub(t) > time.Hour {
				delete(ms.seen, c)
			}
		}
	}
	ms.seen[k] = now
	return false
}

func (ms *lispMS) complain(now time.Time, msg string, args ...any) {
	if now.Sub(ms.warn) > 10*time.Second {
		ms.warn = now
		slog.Warn(msg, args...)
	}
}

func (ms *lispMS) register(e *lispEngine, m *lispRegister, from, local netip.Addr, now time.Time) {
	e.stats.RegistersIn++
	if !ms.on[0] && !ms.on[1] || len(m.Records) == 0 {
		return
	}
	if m.Alg == lispAlgNone {
		e.stats.AuthFailures++
		return
	}
	// the key of the first prefix's site must have made the message, and it is only good
	// for the prefixes of sites with this key
	var first *LISPSite
	for _, r := range m.Records {
		if r.Other == "" {
			if first = ms.site(r.EID); first != nil {
				break
			}
		}
	}
	if first == nil {
		e.stats.Refused++
		ms.complain(now, "lisp: registration of a prefix no site may register", "from", from, "eid", m.Records[0].EID)
		return
	}
	ok, withID := m.check(first.Key)
	if !ok || first.Hash != "" && lispHashes[first.Hash] != m.Alg {
		e.stats.AuthFailures++
		ms.complain(now, "lisp: registration with a wrong key or algorithm", "from", from, "site", first.Name)
		return
	}
	who, fixed := from.String(), m.Records[0].EID.String()
	if m.HasID && withID {
		who = hex.EncodeToString(m.XTRID[:])
		fixed = fmt.Sprintf("%s-%x", who, m.SiteID)
	}
	if ms.replayed(first, m, fixed, now) {
		e.stats.Replays++
		ms.complain(now, "lisp: registration was seen before, perhaps a replay", "from", from, "site", first.Name)
		return
	}
	var taken []lispRecord
	for _, r := range m.Records {
		if r.Other != "" {
			continue
		}
		s := ms.site(r.EID)
		if s == nil || s.Key != first.Key || s.Hash != "" && lispHashes[s.Hash] != m.Alg {
			e.stats.Refused++
			ms.complain(now, "lisp: registration of a prefix the site does not have", "from", from, "site", first.Name, "eid", r.EID)
			continue
		}
		taken = append(taken, r)
		ttl := r.TTL
		if r.TTL == 0 || len(r.Locators) == 0 {
			if have, _ := ms.regs.get(r.EID); have[who] != nil {
				slog.Info("lisp: registration withdrawn", "eid", r.EID, "etr", from)
			}
			ms.remove(r.EID, who)
			continue
		}
		have, _ := ms.regs.get(r.EID)
		if have == nil {
			have = map[string]*lispRegd{}
		}
		g := have[who]
		if g == nil {
			if ms.count >= lispMaxRegs {
				e.stats.Refused++
				ms.complain(now, "lisp: too many registrations", "limit", lispMaxRegs)
				taken = taken[:len(taken)-1]
				continue
			}
			g = &lispRegd{Who: who, Since: now}
			have[who] = g
			ms.count++
			ms.regs.set(r.EID, have)
			slog.Info("lisp: prefix registered", "eid", r.EID, "etr", from, "site", s.Name)
		}
		g.Record, g.ETR, g.Proxy, g.Merge, g.Last, g.Alg = r, from, m.ProxyReply, m.Merge, now, m.Alg
		if g.Expires = now.Add(lispRegisterHold); m.UseTTL {
			g.Expires = now.Add(min(time.Duration(min(ttl, 1<<20))*time.Minute, lispMaxTTL))
		}
	}
	if m.WantNotify && len(taken) > 0 {
		n := &lispRegister{Type: lispMapNotify, Nonce: m.Nonce, KeyID: m.KeyID, Alg: m.Alg, Records: taken}
		_, short := lispHash(m.Alg)
		e.stats.NotifiesOut++
		e.emit(local, from, lispControlPort, n.encode(first.Key, m.authLen != short))
	}
}

// request is an encapsulated Map-Request.
func (ms *lispMS) request(e *lispEngine, x *lispEncap, m *lispMapReq, local netip.Addr, now time.Time) {
	eid := m.EIDs[0]
	port := x.Src.Port()
	negative := func(p lispEID, ttl uint32) {
		r := lispRecord{TTL: ttl, Act: lispActNative, EID: p}
		e.answer(e.insts[lispKeyOf(eid)], &lispReply{Nonce: m.Nonce, Records: []lispRecord{r}}, m.ITRs, port, local, now)
	}
	at, regs, ok := ms.regs.covering(eid)
	rat, _, known := ms.recs.covering(eid)
	if !ok || known && rat.Prefix.Bits() > at.Prefix.Bits() { // a more specific site that is away
		overlaps := func(p lispEID) bool { return len(ms.regs.inside(p)) > 0 || len(ms.recs.inside(p)) > 0 }
		if !known {
			negative(lispHole(eid, 0, overlaps), lispHoleTTL)
		} else {
			negative(lispHole(eid, rat.Prefix.Bits(), overlaps), lispUnregTTL)
		}
		return
	}
	var newest *lispRegd
	proxy := false
	for _, r := range regs {
		proxy = proxy || r.Proxy
		if newest == nil || r.Last.After(newest.Last) || r.Last.Equal(newest.Last) && r.Who < newest.Who {
			newest = r
		}
	}
	if proxy {
		recs := []lispRecord{ms.proxyRecord(at, regs, newest)}
		in := ms.regs.inside(at)
		if len(in) < lispMaxRecords {
			for _, p := range in {
				more, _ := ms.regs.get(p)
				var n *lispRegd
				for _, r := range more {
					if n == nil || r.Last.After(n.Last) {
						n = r
					}
				}
				r := ms.proxyRecord(p, more, n)
				r.TTL = recs[0].TTL
				recs = append(recs, r)
			}
		} else {
			recs[0].EID = lispHole(eid, at.Prefix.Bits()+1, func(p lispEID) bool { return len(ms.regs.inside(p)) > 0 })
		}
		e.answer(e.insts[lispKeyOf(eid)], &lispReply{Nonce: m.Nonce, Records: recs}, m.ITRs, port, local, now)
		return
	}
	// to one of the routers, at a locator of its own if it says which. The hop count
	// stops a request that two misconfigured map servers send to each other
	if x.Hops = min(x.Hops, 5); x.Hops <= 1 || !e.answers.take(now) {
		e.stats.RateLimited++
		return
	}
	x.Hops--
	to := newest.ETR
	var best *lispLocator
	for i := range newest.Record.Locators {
		l := &newest.Record.Locators[i]
		if l.Addr.IsValid() && lispUsableRLOC(l.Addr) && l.Local && l.Reach && e.source(nil, l.Addr).IsValid() && (best == nil || l.Priority < best.Priority) {
			best = l
		}
	}
	if best != nil {
		to = best.Addr
	}
	src := local
	if src.Is4() != to.Is4() || !src.IsValid() {
		src = e.source(nil, to)
	}
	e.stats.Forwarded++
	e.emit(src, to, lispControlPort, x.encode())
}

// proxyRecord is a registration as the map server answers it for the site: not
// authoritative, and no locator is the sender's own.
func (ms *lispMS) proxyRecord(at lispEID, regs map[string]*lispRegd, newest *lispRegd) lispRecord {
	r := newest.Record
	r.EID, r.Auth, r.Act = at, false, 0
	r.Locators = nil
	add := func(ls []lispLocator) {
		for _, l := range ls {
			l.Local, l.Probed = false, false
			if l.Addr.IsValid() && !slices.ContainsFunc(r.Locators, func(o lispLocator) bool { return o.Addr == l.Addr }) {
				r.Locators = append(r.Locators, l)
			}
		}
	}
	add(newest.Record.Locators)
	if newest.Merge {
		for _, o := range regs {
			if o.Merge {
				add(o.Record.Locators)
			}
		}
	}
	r.Locators = r.Locators[:min(len(r.Locators), 32)]
	slices.SortFunc(r.Locators, func(a, b lispLocator) int { return a.Addr.Compare(b.Addr) })
	return r
}
