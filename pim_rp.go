package main

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Which rendezvous point serves a group: static ones, those learned from the bootstrap
// router (pim_bsr.go) and Auto-RP (pim_autorp.go), and anycast RPs (RFC 4610).

// PIMRange is one line of a group list.
type PIMRange struct {
	Prefix netip.Prefix `json:"prefix"`
	Deny   bool         `json:"deny,omitempty"`
}

// PIMGroups says which groups an RP serves: Group is a prefix, List an access list whose
// sources (a standard list) or destinations (extended, IPv6) are groups. Neither means all.
type PIMGroups struct {
	Group string `json:"group,omitempty"`
	List  string `json:"group_list,omitempty"`
	// lines is List as configured, filled in by Config.pimResolved.
	lines []PIMRange
}

func (g *PIMGroups) ranges(v6 bool) []PIMRange {
	switch {
	case g.List != "":
		return g.lines
	case g.Group != "":
		if p, err := netip.ParsePrefix(g.Group); err == nil {
			return []PIMRange{{Prefix: p.Masked()}}
		}
		return nil
	}
	return []PIMRange{{Prefix: (*PIMConfig)(nil).allGroups(v6)}}
}

func (g *PIMGroups) validate(v6 bool) error {
	if g.Group == "" {
		return nil
	}
	if g.List != "" {
		return fmt.Errorf("a group range and a group list exclude each other")
	}
	if p, err := netip.ParsePrefix(g.Group); err != nil || p.Addr().Is6() != v6 || !p.Addr().IsMulticast() {
		return fmt.Errorf("bad group range %q", g.Group)
	}
	return nil
}

// match is the length of the range that decides about a group; ok false: not served.
func matchRanges(rs []PIMRange, g netip.Addr) (bits int, ok bool) {
	for _, r := range rs {
		if r.Prefix.Contains(g) {
			return r.Prefix.Bits(), !r.Deny
		}
	}
	return 0, false
}

// PIMBSRConf is "ip pim bsr-candidate".
type PIMBSRConf struct {
	Interface string `json:"interface,omitempty"`
	Address   string `json:"address,omitempty"`          // IPv6: the address itself
	HashLen   *int   `json:"hash_mask_length,omitempty"` // default 0, IPv6 126
	Priority  int    `json:"priority,omitempty"`
}

// PIMRPCandConf is "ip pim rp-candidate" and, with TTL, "ip pim send-rp-announce".
type PIMRPCandConf struct {
	Interface string `json:"interface,omitempty"`
	Address   string `json:"address,omitempty"`
	PIMGroups
	Bidir    bool `json:"bidir,omitempty"`
	TTL      int  `json:"ttl,omitempty"`
	Interval int  `json:"interval,omitempty"` // seconds, default 60
	Priority *int `json:"priority,omitempty"` // default 0, IPv6 192
}

func (c *PIMRPCandConf) priority(v6 bool) int {
	switch {
	case c.Priority != nil:
		return *c.Priority
	case v6:
		return 192
	}
	return 0
}

type PIMAutoRPConf struct {
	Listener  bool            `json:"listener,omitempty"`
	Announce  []PIMRPCandConf `json:"announce,omitempty"`
	Discovery *PIMDiscConf    `json:"discovery,omitempty"`
}

// PIMDiscConf is "ip pim send-rp-discovery": this router is a mapping agent.
type PIMDiscConf struct {
	Interface string `json:"interface,omitempty"`
	TTL       int    `json:"ttl"`
	Interval  int    `json:"interval,omitempty"`
}

// PIMAnycastConf is one member of the set of routers that share an RP address.
type PIMAnycastConf struct {
	RP   string `json:"rp"`
	Peer string `json:"peer"`
}

func (c *PIMConfig) validateRPs(v6 bool) error {
	addr := func(what, s string) error {
		if a, err := netip.ParseAddr(s); err != nil || a.Is6() != v6 || a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("pim %s: bad address %q", what, s)
		}
		return nil
	}
	cand := func(what string, x *PIMRPCandConf) error {
		if (x.Interface == "") == (x.Address == "") {
			return fmt.Errorf("pim %s needs an interface or an address", what)
		}
		if x.Address != "" {
			if err := addr(what, x.Address); err != nil {
				return err
			}
		}
		if x.Interval < 0 || x.Interval > 16383 || x.priority(v6) < 0 || x.priority(v6) > 255 {
			return fmt.Errorf("pim %s: interval 1-16383 seconds, priority 0-255", what)
		}
		if err := x.validate(v6); err != nil {
			return fmt.Errorf("pim %s: %w", what, err)
		}
		return nil
	}
	if b := c.BSRCandidate; b != nil {
		if (b.Interface == "") == (b.Address == "") {
			return fmt.Errorf("pim bsr-candidate needs an interface or an address")
		}
		if b.Address != "" {
			if err := addr("bsr-candidate", b.Address); err != nil {
				return err
			}
		}
		if n := b.hashLen(v6); n < 0 || n > 32 && !v6 || n > 128 || b.Priority < 0 || b.Priority > 255 {
			return fmt.Errorf("pim bsr-candidate: bad hash mask length or priority")
		}
	}
	for k := range c.RPCandidates {
		if err := cand("rp-candidate", &c.RPCandidates[k]); err != nil {
			return err
		}
	}
	if a := c.AutoRP; a != nil {
		if v6 {
			return fmt.Errorf("Auto-RP is IPv4 only")
		}
		for k := range a.Announce {
			if err := cand("send-rp-announce", &a.Announce[k]); err != nil {
				return err
			}
			if t := a.Announce[k].TTL; t < 1 || t > 255 {
				return fmt.Errorf("pim send-rp-announce: scope must be 1-255")
			}
		}
		if d := a.Discovery; d != nil && (d.TTL < 1 || d.TTL > 255 || d.Interval < 0 || d.Interval > 16383) {
			return fmt.Errorf("pim send-rp-discovery: scope 1-255, interval 1-16383 seconds")
		}
	}
	for _, a := range c.AnycastRP {
		if err := addr("anycast-rp", a.RP); err != nil {
			return err
		}
		if err := addr("anycast-rp", a.Peer); err != nil {
			return err
		}
		if a.RP == a.Peer {
			return fmt.Errorf("pim anycast-rp %s: a member needs an address of its own", a.RP)
		}
	}
	return nil
}

// ---- lookup

type pimRP struct {
	addr   netip.Addr
	bidir  bool
	ranges []PIMRange
}

func (c *PIMConfig) allGroups(v6 bool) netip.Prefix {
	if v6 {
		return netip.MustParsePrefix("ff00::/8")
	}
	return netip.MustParsePrefix("224.0.0.0/4")
}

func (c *PIMConfig) staticRPs(v6 bool) []pimRP {
	var out []pimRP
	for k := range c.RPs {
		r := &c.RPs[k]
		out = append(out, pimRP{addr: netip.MustParseAddr(r.Address), bidir: r.Bidir, ranges: r.ranges(v6)})
	}
	return out
}

// staticRP is the configured RP with the longest matching group range.
func (p *PIM) staticRP(g netip.Addr) (rpUse, int, bool) {
	best, bits := rpUse{}, -1
	for _, r := range p.rps {
		if r.bidir && !p.bidirOn() {
			continue
		}
		if n, ok := matchRanges(r.ranges, g); ok && n > bits {
			best, bits = rpUse{r.addr, "static", r.bidir}, n
		}
	}
	return best, bits, bits >= 0
}

// rpFor returns the RP for a group. A configured RP comes before a learned one: a
// router set up with static RPs must not follow whoever claims to be a bootstrap router.
func (p *PIM) rpFor(g netip.Addr) (netip.Addr, bool) {
	a, _, ok := p.rpAndSource(g)
	return a, ok
}

// rpAndSource also says where the RP comes from.
func (p *PIM) rpAndSource(g netip.Addr) (netip.Addr, string, bool) {
	r, ok := p.rpChoice(g)
	return r.addr, r.from, ok
}

// rpUse is the RP chosen for a group.
type rpUse struct {
	addr  netip.Addr
	from  string // static, embedded, auto-rp, bootstrap
	bidir bool   // the group's tree is bidirectional
}

// rpChoice picks the RP of a group. An RP embedded in the group address gives way to a
// static one only when that is configured for these very groups.
func (p *PIM) rpChoice(g netip.Addr) (rpUse, bool) {
	static, bits, ok := p.staticRP(g)
	if e, emb := p.embedded(g); emb && (!ok || bits < 12) {
		return rpUse{e, "embedded", false}, true
	}
	if ok {
		return static, true
	}
	if a, bidir, ok := p.autoRP(g); ok {
		return rpUse{a, "auto-rp", bidir}, true
	}
	a, bidir, ok := p.bsr.set.pick(g, p.bsr.hash, p.bidirOn())
	return rpUse{a, "bootstrap", bidir}, ok
}

// PIMGroupRP is the answer of "show ip pim rp-hash".
type PIMGroupRP struct {
	RP      string `json:"rp,omitempty"`
	Source  string `json:"source,omitempty"` // static, embedded, auto-rp, bootstrap
	From    string `json:"from,omitempty"`
	Bidir   bool   `json:"bidir,omitempty"`
	HashLen int    `json:"hash_mask_length,omitempty"`
	Hash    uint32 `json:"hash,omitempty"`
}

func (p *PIM) groupRP(g netip.Addr) (a PIMGroupRP) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.rpChoice(g)
	if !ok {
		return a
	}
	rp, from := r.addr, r.from
	a.Bidir = r.bidir
	a.RP, a.Source = rp.String(), from
	if from == "bootstrap" {
		a.HashLen, a.Hash = p.bsr.hash, rpHash(g, p.bsr.hash, rp)
		if p.bsr.addr.IsValid() {
			a.From = p.bsr.addr.String()
		}
	}
	return a
}

// ---- anycast RP (RFC 4610)

func (p *PIM) anycastPeers(rp netip.Addr) (peers []netip.Addr, own netip.Addr) {
	for _, a := range p.cfg.AnycastRP {
		if x, err := netip.ParseAddr(a.RP); err != nil || x != rp {
			continue
		}
		if m, err := netip.ParseAddr(a.Peer); err == nil {
			if p.isLocal(m) {
				own = m
			} else {
				peers = append(peers, m)
			}
		}
	}
	return peers, own
}

// anycastRegister passes a first-hop router's Register on to the other routers with
// this RP address. True: the Register came from one of them, and goes no further.
func (p *PIM) anycastRegister(rp, src netip.Addr, m *pimRegisterMsg) bool {
	peers, own := p.anycastPeers(rp)
	if slices.Contains(peers, src) {
		return true
	}
	data := m.encode()
	for _, a := range peers {
		p.sendUni(own, a, data)
		p.regTx++
	}
	return false
}

// anycastLocal tells the other members about a source attached to this RP: no Register
// arrives for it. A null register makes them join the source's tree if they have receivers.
func (p *PIM) anycastLocal(sg *pimSG, now time.Time) {
	if len(p.cfg.AnycastRP) == 0 || !sg.local || !sg.data || sg.rpf.ifc == nil || !sg.rpf.ifc.isDR() || now.Before(sg.nextAny) {
		return
	}
	rp, ok := p.rpFor(sg.g)
	if !ok || !p.isLocal(rp) || p.isSSM(sg.g) || sg.bidir {
		return
	}
	sg.nextAny = now.Add(pimRegSuppress)
	p.anycastRegister(rp, netip.Addr{}, &pimRegisterMsg{Null: true, Packet: nullRegisterPacket(sg.s, sg.g)})
}

// ---- status

type PIMRPStatus struct {
	RP       string `json:"rp"`
	Group    string `json:"group"`
	Deny     bool   `json:"deny,omitempty"`
	Source   string `json:"source,omitempty"` // static, bootstrap, auto-rp
	From     string `json:"from,omitempty"`   // the BSR or mapping agent
	Priority *int   `json:"priority,omitempty"`
	Uptime   string `json:"uptime,omitempty"`
	Expires  string `json:"expires,omitempty"`
	Holdtime int    `json:"holdtime,omitempty"`
	Self     bool   `json:"self,omitempty"`
	Bidir    bool   `json:"bidir,omitempty"`
}

func (p *PIM) rpStatus(now time.Time) (out []PIMRPStatus) {
	for _, r := range p.rps {
		for _, g := range r.ranges {
			out = append(out, PIMRPStatus{RP: r.addr.String(), Group: g.Prefix.String(), Deny: g.Deny, Source: "static", Self: p.isLocal(r.addr), Bidir: r.bidir})
		}
	}
	n := len(out)
	for g, m := range p.auto.set {
		out = append(out, PIMRPStatus{RP: m.rp.String(), Group: g.Prefix.String(), Deny: g.Deny, Source: "auto-rp", From: m.from.String(), Self: p.isLocal(m.rp), Bidir: g.Bidir,
			Uptime: now.Sub(m.since).Round(time.Second).String(), Expires: m.exp.Sub(now).Round(time.Second).String()})
	}
	for g, set := range p.bsr.set {
		for a, r := range set {
			prio := int(r.prio)
			out = append(out, PIMRPStatus{RP: a.String(), Group: g.String(), Source: "bootstrap", From: p.bsr.addr.String(), Priority: &prio, Holdtime: int(r.hold),
				Self: p.isLocal(a), Bidir: g.Bidir, Uptime: now.Sub(r.since).Round(time.Second).String(), Expires: r.exp.Sub(now).Round(time.Second).String()})
		}
	}
	sort.Slice(out[n:], func(a, b int) bool {
		x, y := out[n+a], out[n+b]
		if x.Group != y.Group {
			return x.Group < y.Group
		}
		return x.RP < y.RP
	})
	return out
}
