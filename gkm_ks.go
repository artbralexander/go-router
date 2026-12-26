package main

// The key server: groups, their policy and keys, who may have them, and the rekeying
// (docs/getvpn.md, "Key server"). Everything runs with the engine's lock held.
//
// Keys come in generations. The server makes the next one well before the current one ends
// and sends it to each member through that member's IKE SA (GSA_INBAND_REKEY), which
// acknowledges it; what is not acknowledged is sent again, and a member that never answers
// loses its IKE SA and has to register again. All members accept a new key at once and use
// it for sending only after the activation delay, by when every member that can be reached
// has it. The old key stays valid until its lifetime ends.

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

const (
	gkmRevokeWait = 5 * time.Second // after the activation of the key that replaces a revoked one
	gkmDeactivate = 5 * time.Second // GWP_DTD: a deleted key is still accepted for this long
)

type gkmNetRule struct {
	Permit bool
	Net    netip.Prefix
}

type gkmServerConf struct {
	Name  string // of the group
	ID    ikeID
	VRF   string
	Local netip.Addr

	SAs   []cmapBox // one group SA for each
	Steps []gkmStep // the ordered policy, with what stays in clear
	Suite ikeSuite
	Life  time.Duration

	Retry time.Duration // between transmissions of a rekey
	Tries int

	IDs  []ikeIDMatch // who may be a member, by authenticated identity; nil: whom the profile accepts
	Nets []gkmNetRule // and from which addresses; nil: any
	Max  int
}

func (c gkmServerConf) policyKey() string {
	return fmt.Sprintf("%v|%v|%v|%v", c.SAs, c.Steps, c.Suite, c.Life)
}

type gkmTEKKey struct {
	SPI uint32
	Key secretBytes
}

// gkmGen is one generation of a group's keys: one for each group SA.
type gkmGen struct {
	seq     uint64
	conf    gkmServerConf // the policy it was made for
	keys    []gkmTEKKey
	created time.Time
	active  time.Time
	expires time.Time
	revokes bool // replaces keys that somebody has who must not
}

// gkmReg is a member of a group, by one IKE SA.
type gkmReg struct {
	since    time.Time
	told     uint64 // the last generation the member has acknowledged
	deleted  uint64 // the last generation whose predecessors it was told to delete
	rekeys   int
	ackAt    time.Time
	needsAck bool
}

type gkmServer struct {
	e       *ikeEngine
	conf    gkmServerConf
	seq     uint64
	gens    []*gkmGen // the last is the newest
	revoked []uint32  // SPIs that must go, once the newest generation is in use
	stats   struct{ registrations, refused, rekeys, acks, lost uint64 }
	lastErr string
}

// lead is how long before the end of a key the next one is sent out, atd how long after
// that members begin to use it.
func (c gkmServerConf) lead() time.Duration {
	return min(max(c.Life/10, time.Minute), c.Life/2)
}

func (c gkmServerConf) atd() time.Duration { return c.lead() * 2 / 3 }

func (s *gkmServer) log() *slog.Logger { return s.e.env.Log.With("group", s.conf.Name) }

func (s *gkmServer) newest() *gkmGen {
	if len(s.gens) == 0 {
		return nil
	}
	return s.gens[len(s.gens)-1]
}

// current is the generation in use.
func (s *gkmServer) current(now time.Time) *gkmGen {
	for i := len(s.gens) - 1; i >= 0; i-- {
		if !now.Before(s.gens[i].active) || i == 0 {
			return s.gens[i]
		}
	}
	return nil
}

func (s *gkmServer) newGen(now time.Time, atd time.Duration, revokes bool) *gkmGen {
	s.seq++
	g := &gkmGen{seq: s.seq, conf: s.conf, created: now, active: now.Add(atd), expires: now.Add(atd + s.conf.Life), revokes: revokes}
	for range s.conf.SAs {
		var spi uint32
		for spi < 256 || s.hasSPI(spi) || slices.ContainsFunc(g.keys, func(k gkmTEKKey) bool { return k.SPI == spi }) {
			spi = binary.BigEndian.Uint32(s.e.random(4))
		}
		g.keys = append(g.keys, gkmTEKKey{spi, s.e.random(s.conf.Suite.Encr.keyLen() + integKeyLen(s.conf.Suite.Integ))})
	}
	s.gens = append(s.gens, g)
	return g
}

func (s *gkmServer) hasSPI(spi uint32) bool {
	return slices.ContainsFunc(s.gens, func(g *gkmGen) bool {
		return slices.ContainsFunc(g.keys, func(k gkmTEKKey) bool { return k.SPI == spi })
	})
}

func (g *gkmGen) wipe() {
	for _, k := range g.keys {
		clear(k.Key)
	}
}

func (s *gkmServer) stop() {
	for _, g := range s.gens {
		g.wipe()
	}
	s.gens = nil
	s.eachMember(func(sa *ikeSA, _ *gkmReg) { sa.gkmForget(s.conf.Name, "the group was removed") })
}

func (s *gkmServer) eachMember(f func(*ikeSA, *gkmReg)) {
	for _, sa := range s.e.allSAs() {
		if sa.state == saUp && sa.gkm != nil {
			if r := sa.gkm.regs[s.conf.Name]; r != nil {
				f(sa, r)
			}
		}
	}
}

// gkmForget ends a membership, and the IKE SA with the last one.
func (sa *ikeSA) gkmForget(group, why string) {
	delete(sa.gkm.regs, group)
	if len(sa.gkm.regs) == 0 {
		sa.close(why)
	}
}

// allowed says why a peer may not be a member, or "".
func (c *gkmServerConf) allowed(id ikeID, from netip.Addr) string {
	if c.IDs != nil && !slices.ContainsFunc(c.IDs, func(m ikeIDMatch) bool { return m.match(id) }) {
		return "its identity is not authorized"
	}
	if c.Nets != nil {
		i := slices.IndexFunc(c.Nets, func(r gkmNetRule) bool { return r.Net.Contains(from) })
		if i < 0 || !c.Nets[i].Permit {
			return "its address is not authorized"
		}
	}
	return ""
}

func (s *gkmServer) reconfigure(c gkmServerConf, now time.Time) {
	old := s.conf
	s.conf = c
	if len(s.gens) == 0 {
		return
	}
	if old.Local != c.Local || old.VRF != c.VRF || old.ID != c.ID {
		s.conf.Name = old.Name
		s.stop() // the members come again to where the group is now
		return
	}
	if gone := s.evict(func(sa *ikeSA) string { return c.allowed(sa.peerID, sa.remote.Addr()) }); gone > 0 {
		s.revoke(now)
	} else if old.policyKey() != c.policyKey() {
		s.rekey(now, false)
	}
}

// evict ends the membership of those for whom why has a reason.
func (s *gkmServer) evict(why func(*ikeSA) string) (n int) {
	s.eachMember(func(sa *ikeSA, _ *gkmReg) {
		if w := why(sa); w != "" {
			n++
			s.log().Info("getvpn member removed", "member", sa.peerID.String(), "address", sa.remote.Addr().String(), "reason", w)
			sa.gkmForget(s.conf.Name, w)
		}
	})
	return n
}

// revoke replaces the keys because somebody has them who is no member any more: the others
// get new ones and are told to delete the old as soon as the new ones are in use.
func (s *gkmServer) revoke(now time.Time) {
	for _, g := range s.gens {
		for _, k := range g.keys {
			if !slices.Contains(s.revoked, k.SPI) {
				s.revoked = append(s.revoked, k.SPI)
			}
		}
	}
	s.rekey(now, true)
}

func (s *gkmServer) rekey(now time.Time, revokes bool) {
	if len(s.gens) == 0 {
		return // the first member that registers makes the first keys
	}
	atd := s.conf.atd()
	if w := time.Duration(s.conf.Tries)*s.conf.Retry + gkmRevokeWait; revokes && w > gkmRevokeWait {
		atd = min(atd, w) // somebody still has the old key: no longer than the others may need to hear of it
	}
	if left := s.current(now).expires.Sub(now) * 2 / 3; left < atd {
		atd = max(left, 0)
	}
	g := s.newGen(now, atd, revokes || s.newest().revokes && now.Before(s.newest().active))
	s.stats.rekeys++
	n := 0
	s.eachMember(func(sa *ikeSA, r *gkmReg) {
		n++
		sa.addGKMTask(s.conf.Name)
		sa.pump(now)
	})
	s.log().Info("getvpn rekey", "members", n, "keys", len(g.keys), "active_in", atd, "lifetime", s.conf.Life)
}

func (s *gkmServer) tick(now time.Time) {
	for len(s.gens) > 0 && now.After(s.gens[0].expires) {
		for _, k := range s.gens[0].keys {
			s.revoked = slices.DeleteFunc(s.revoked, func(spi uint32) bool { return spi == k.SPI })
		}
		s.gens[0].wipe()
		s.gens = s.gens[1:]
	}
	g := s.newest()
	if g == nil {
		return
	}
	if now.After(g.expires.Add(-s.conf.lead())) {
		members := 0
		s.eachMember(func(*ikeSA, *gkmReg) { members++ })
		if members > 0 { // else the next to register begins anew
			s.rekey(now, false)
		}
		return
	}
	if len(s.revoked) > 0 && now.After(g.active.Add(gkmRevokeWait)) {
		s.eachMember(func(sa *ikeSA, r *gkmReg) {
			if r.told == g.seq && r.deleted < g.seq {
				sa.addGKMTask(s.conf.Name)
				sa.pump(now)
			}
		})
	}
}

func (g *gkmGen) policy(now time.Time) gkmPolicy {
	p := gkmPolicy{ATD: max(g.active.Sub(now), 0), DTD: gkmDeactivate}
	for i, b := range g.conf.SAs {
		src, dst := b.ts()
		p.SAs = append(p.SAs, gkmPolicySA{SPI: g.keys[i].SPI, Suite: g.conf.Suite, Src: src, Dst: dst, Key: g.keys[i].Key, Life: g.expires.Sub(now)})
	}
	return p
}

func (g *gkmGen) payloads(sa *ikeSA, now time.Time) ([]ikePayload, error) {
	wrap := sa.gkmWrap()
	defer clear(wrap)
	ps, err := encodeGKM(g.policy(now), wrap)
	if err == nil {
		ps = append(ps, ikeNotify{Type: ikeNBgprouterExceptions, Data: encodeGKMSteps(g.conf.Steps)}.payload())
	}
	return ps, err
}

// push sends a member what it does not have: the newest keys, or the order to delete.
func (s *gkmServer) push(sa *ikeSA, ask askFunc) {
	r, g, now := sa.gkm.regs[s.conf.Name], s.newest(), s.e.env.Now()
	if r == nil || g == nil {
		return
	}
	var ps []ikePayload
	done := func() {}
	switch {
	case r.told < g.seq:
		if why := s.conf.allowed(sa.peerID, sa.remote.Addr()); why != "" {
			sa.gkmForget(s.conf.Name, why)
			return
		}
		var err error
		if ps, err = g.payloads(sa, now); err != nil {
			s.log().Error("getvpn rekey not sent", "err", err)
			return
		}
		done = func() {
			r.told, r.ackAt, r.needsAck = g.seq, s.e.env.Now(), false
			r.rekeys++
			s.stats.acks++
		}
		r.needsAck = true
	case len(s.revoked) > 0 && r.deleted < g.seq && now.After(g.active.Add(gkmRevokeWait)):
		ps = []ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: slices.Clone(s.revoked)}.payload()}
		done = func() { r.deleted = g.seq }
	default:
		return
	}
	ask(gsaInbandRekey, ps, func([]ikePayload, ikeNotifies) {
		done()
		if n := s.newest(); n != nil && n.seq > r.told {
			sa.addGKMTask(s.conf.Name)
		}
	})
	if sa.pending != nil && s.conf.Tries > 0 {
		sa.pending.every, sa.pending.max = s.conf.Retry, s.conf.Tries+1
		sa.pending.at = now.Add(s.conf.Retry)
	}
}

// gkmRegister answers GSA_AUTH, of which front is the authentication, and GSA_REGISTRATION.
func (sa *ikeSA) gkmRegister(ps []ikePayload, ns ikeNotifies, front []ikePayload, reply func([]ikePayload), now time.Time) {
	if !sa.gkmInUse() {
		return
	}
	if sa.gkm == nil {
		sa.gkm = &gkmSA{regs: map[string]*gkmReg{}}
	}
	from := sa.remote.Addr().String()
	refuse := func(s *gkmServer, typ uint16, why string) {
		reply(append(front, ikeNotify{Type: typ}.payload()))
		if s != nil {
			s.stats.refused++
			s.lastErr = fmt.Sprintf("%s at %s: %s", sa.peerID, from, why)
		}
		sa.e.log(sa.conn).Warn("getvpn registration refused", "member", sa.peerID.String(), "address", from, "err", why)
		if len(sa.gkm.regs) == 0 {
			sa.unusedAt = now.Add(gkmIdleClose)
		}
	}
	body, err := onePayload(ps, ikePIDg, "IDg")
	var id ikeID
	if err == nil {
		id, err = parseIKEID(body)
	}
	if err != nil {
		refuse(nil, ikeNInvalidSyntax, err.Error())
		return
	}
	var s *gkmServer
	for _, x := range sa.e.gkm.servers {
		if x.conf.ID == id && x.conf.VRF == sa.conn.conf.VRF && x.conf.Local == sa.local.Addr() {
			s = x
		}
	}
	if s == nil {
		refuse(nil, ikeNInvalidGroupID, "there is no such group here")
		return
	}
	if f, bad := ns.failure(); bad { // it leaves, or cannot use the policy
		reply(front)
		s.lastErr = fmt.Sprintf("%s at %s left: %s", sa.peerID, from, ikeNotifyName(f.Type))
		s.log().Warn("getvpn member left", "member", sa.peerID.String(), "address", from, "reason", ikeNotifyName(f.Type))
		if sa.gkm.regs[s.conf.Name] != nil || len(sa.gkm.regs) == 0 {
			sa.gkmForget(s.conf.Name, "the member left the group")
		}
		return
	}
	if why := s.conf.allowed(sa.peerID, sa.remote.Addr()); why != "" {
		refuse(s, ikeNGroupUnauthorized, why)
		return
	}
	if !s.conf.offered(ps) {
		refuse(s, ikeNNoProposal, "it does not support the group's algorithms")
		return
	}
	// the same member again, whose old IKE SA it has lost
	var stale []*ikeSA
	n := 0
	s.eachMember(func(o *ikeSA, _ *gkmReg) {
		if o != sa && o.peerID == sa.peerID && o.remote.Addr() == sa.remote.Addr() {
			stale = append(stale, o)
		} else if o != sa {
			n++
		}
	})
	if s.conf.Max > 0 && n >= s.conf.Max {
		refuse(s, ikeNRegistrationFailed, fmt.Sprintf("the group has its %d members", s.conf.Max))
		return
	}
	if len(s.gens) == 0 {
		s.newGen(now, 0, false)
	}
	g := s.current(now)
	out, err := g.payloads(sa, now)
	if err != nil {
		refuse(s, ikeNRegistrationFailed, err.Error())
		return
	}
	reply(append(front, out...))
	for _, o := range stale {
		delete(o.gkm.regs, s.conf.Name)
		if len(o.gkm.regs) == 0 {
			o.kill("the member registered again")
		}
	}
	sa.gkm.regs[s.conf.Name] = &gkmReg{since: now, told: g.seq, ackAt: now}
	sa.unusedAt = time.Time{}
	s.stats.registrations++
	s.log().Info("getvpn member registered", "member", sa.peerID.String(), "address", from, "members", n+1)
	if g != s.newest() || len(s.revoked) > 0 {
		sa.addGKMTask(s.conf.Name) // the next keys, which the others have, or what they have deleted
	}
}

// offered says whether a member that lists what it supports (SAg) has the group's suite.
func (c *gkmServerConf) offered(ps []ikePayload) bool {
	b := findPayload(ps, ikePSA)
	if b == nil {
		return true
	}
	props, err := parseIKESA(b)
	if err != nil {
		return false
	}
	esp := false
	for _, p := range props {
		if p.Proto != ikeProtoESP {
			continue
		}
		esp = true
		if p.offers(ikeTEncr, c.Suite.Encr.ID, c.Suite.Encr.Bits) && p.offers(ikeTInteg, c.Suite.Integ, 0) && p.offers(ikeTESN, espSN32Unspecified, 0) {
			return true
		}
	}
	return !esp
}

// ClearGKMServer removes the members of a key server's groups, which register again with
// new keys, or (rekeyOnly) sends new keys now.
func (e *ikeEngine) ClearGKMServer(group string, rekeyOnly bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now, found := e.env.Now(), false
	for _, s := range e.gkm.servers {
		if group != "" && s.conf.Name != group {
			continue
		}
		found = true
		if !rekeyOnly {
			s.evict(func(*ikeSA) string { return "cleared" })
		}
		s.revoke(now)
	}
	if !found {
		return errors.New("no such group on this key server")
	}
	return nil
}

// ---------------------------------------------------------------- status

type gkmMemberStatus struct {
	Identity     string `json:"identity"`
	Address      string `json:"address"`
	Since        int    `json:"registered_seconds"`
	Rekeys       int    `json:"rekeys_acknowledged"`
	LastAck      int    `json:"last_acknowledged_seconds"`
	AwaitingAck  bool   `json:"awaiting_acknowledgment,omitempty"`
	HasNewestKey bool   `json:"has_newest_key"`
}

type gkmKeyStatus struct {
	SPI     string `json:"spi"`
	Traffic string `json:"traffic"`
	State   string `json:"state"`
	Suite   string `json:"algorithms"`
	Active  int    `json:"active_in_seconds,omitempty"`
	Expires int    `json:"expires_in_seconds"`
}

type gkmServerStatus struct {
	Group         string            `json:"group"`
	Identity      string            `json:"identity"`
	Address       string            `json:"address,omitempty"`
	VRF           string            `json:"vrf,omitempty"`
	Problem       string            `json:"problem,omitempty"`
	Lifetime      int               `json:"key_lifetime_seconds,omitempty"`
	Rekey         int               `json:"next_rekey_seconds,omitempty"`
	Members       []gkmMemberStatus `json:"members"`
	Keys          []gkmKeyStatus    `json:"keys"`
	Policy        []string          `json:"policy"`
	Registrations uint64            `json:"registrations"`
	Refused       uint64            `json:"refused"`
	Rekeys        uint64            `json:"rekeys"`
	Acks          uint64            `json:"rekeys_acknowledged"`
	LastError     string            `json:"last_error,omitempty"`
}

func gkmPolicyText(steps []gkmStep) (out []string) {
	for _, s := range steps {
		out = append(out, map[bool]string{true: "encrypt ", false: "clear   "}[s.SA >= 0]+s.Box.String())
	}
	return out
}

func gkmSecs(d time.Duration) int { return int(max(d, 0).Round(time.Second) / time.Second) }

func (s *gkmServer) status(now time.Time) gkmServerStatus {
	c := s.conf
	st := gkmServerStatus{Group: c.Name, Identity: gkmIDText(c.ID), Address: c.Local.String(), VRF: c.VRF, Lifetime: gkmSecs(c.Life), Policy: gkmPolicyText(c.Steps),
		Registrations: s.stats.registrations, Refused: s.stats.refused, Rekeys: s.stats.rekeys, Acks: s.stats.acks, LastError: s.lastErr,
		Members: []gkmMemberStatus{}, Keys: []gkmKeyStatus{}}
	g := s.newest()
	if g != nil {
		st.Rekey = gkmSecs(g.expires.Add(-c.lead()).Sub(now))
	}
	s.eachMember(func(sa *ikeSA, r *gkmReg) {
		st.Members = append(st.Members, gkmMemberStatus{Identity: sa.peerID.String(), Address: sa.remote.Addr().String(), Since: gkmSecs(now.Sub(r.since)),
			Rekeys: r.rekeys, LastAck: gkmSecs(now.Sub(r.ackAt)), AwaitingAck: r.needsAck, HasNewestKey: g != nil && r.told == g.seq})
	})
	slices.SortFunc(st.Members, func(a, b gkmMemberStatus) int {
		return cmp.Or(cmp.Compare(a.Identity, b.Identity), cmp.Compare(a.Address, b.Address))
	})
	cur := s.current(now)
	for _, x := range s.gens {
		state := "old"
		if x == cur {
			state = "in use"
		} else if x.active.After(now) {
			state = "next"
		}
		for i, k := range x.keys {
			if slices.Contains(s.revoked, k.SPI) {
				state = "revoked"
			}
			st.Keys = append(st.Keys, gkmKeyStatus{SPI: fmt.Sprintf("%08X", k.SPI), Traffic: x.conf.SAs[i].String(), State: state, Suite: x.conf.Suite.String(),
				Active: gkmSecs(x.active.Sub(now)), Expires: gkmSecs(x.expires.Sub(now))})
		}
	}
	return st
}

// gkmIDText is a group's identity as the configuration has it.
func gkmIDText(id ikeID) string {
	if id.Type == ikeIDKeyID && len(id.Data) == 4 {
		return fmt.Sprintf("number %d", binary.BigEndian.Uint32([]byte(id.Data)))
	}
	return "address " + id.String()
}

func gkmNumberID(n uint32) ikeID {
	return ikeID{Type: ikeIDKeyID, Data: string(binary.BigEndian.AppendUint32(nil, n))}
}
