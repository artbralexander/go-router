package main

// The group member: registration at one of the key servers, the keys it was given and
// which of them is used now (docs/getvpn.md, "Group member"). Everything runs with the
// engine's lock held; the data path (gkm_run.go, gkm_dp.go) reads a copy with GKMPort.
//
// A new key is accepted as soon as it arrives. It is used for sending after the delay the
// key server names. After a registration there is no such delay in the protocol: if this
// member still has a key that works, it goes on with that for a while, because the other
// members may not have the new one yet (the key server was started again, or is another).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	gkmSettle    = 90 * time.Second // see above
	gkmLate      = time.Minute      // how much later a known key may seem to end
	gkmDefLife   = 24 * time.Hour   // of a key whose server names no lifetime
	gkmMaxGens   = 8
	gkmMemberTry = 15 * time.Second // between attempts to get the next key
)

type gkmMemberConf struct {
	Name    string
	ID      ikeID
	Servers []netip.Addr
}

type gkmMemberGen struct {
	seq      int
	policy   gkmPolicy
	steps    []gkmStep
	received time.Time
	active   time.Time
	expires  time.Time
}

type gkmMember struct {
	e      *ikeEngine
	conf   gkmMemberConf
	server int // index in conf.Servers
	seq    int
	gens   []*gkmMemberGen
	dtd    time.Duration
	next   time.Time // the next attempt to get newer keys
	jitter time.Duration
	sig    string
	stats  struct{ registrations, rekeys, refused uint64 }
	since  time.Time
	// lastErr is about the policy; the connection has its own
	lastErr string
	kek     bool
	steps   []gkmStep // the policy in force, also when its keys have ended
}

func (m *gkmMember) log() *slog.Logger { return m.e.env.Log.With("group", m.conf.Name) }

func gkmMemberConnName(group string) string { return "gkm " + group }

func (m *gkmMember) drop() {
	for _, g := range m.gens {
		g.policy.wipe()
	}
	m.gens = nil
	m.changed()
}

// changed tells the data path when the keys, or the one in use, are others than before.
func (m *gkmMember) changed() {
	var b strings.Builder
	if a := m.sending(m.e.env.Now()); a != nil {
		m.steps = a.steps
		fmt.Fprintf(&b, "%d:", a.seq)
	}
	for _, g := range m.gens {
		fmt.Fprintf(&b, " %d/%d/%d", g.seq, len(g.policy.SAs), g.expires.Unix())
	}
	if s := b.String(); s != m.sig {
		m.sig = s
		if m.e.env.Changed != nil {
			m.e.env.Changed(m.conf.Name)
		}
	}
}

// sending is the generation that is used for sending: the newest that is active.
func (m *gkmMember) sending(now time.Time) *gkmMemberGen {
	for _, g := range slices.Backward(m.gens) {
		if !now.Before(g.active) && now.Before(g.expires) {
			return g
		}
	}
	return nil
}

func (m *gkmMember) newest() *gkmMemberGen {
	if len(m.gens) == 0 {
		return nil
	}
	return m.gens[len(m.gens)-1]
}

// margin is how long before the last key ends the member asks for the next by itself: the
// key server sends it earlier.
func (g *gkmMemberGen) margin() time.Duration {
	return min(max(g.expires.Sub(g.received)/20, 15*time.Second), 5*time.Minute)
}

func (m *gkmMember) tick(now time.Time) {
	n := len(m.gens)
	m.gens = slices.DeleteFunc(m.gens, func(g *gkmMemberGen) bool {
		if now.Before(g.expires) {
			return false
		}
		g.policy.wipe()
		return true
	})
	if n > 0 && len(m.gens) == 0 {
		m.log().Error("getvpn: the group's last key has expired, its traffic stops until a key server answers")
	}
	g := m.newest()
	if (g == nil || now.After(g.expires.Add(-g.margin()-m.jitter))) && !now.Before(m.next) {
		m.next = now.Add(gkmMemberTry)
		if c := m.conn(); c != nil {
			for _, sa := range c.sas {
				if sa.state == saUp {
					sa.addGKMTask(m.conf.Name)
					sa.pump(now)
				}
			}
		}
	}
	m.changed()
}

func (m *gkmMember) conn() *ikeConn { return m.e.conns[gkmMemberConnName(m.conf.Name)] }

// take accepts keys. asked says that they answer a registration.
func (m *gkmMember) take(p gkmPolicy, steps []gkmStep, asked bool, now time.Time) {
	life := gkmDefLife
	for _, s := range p.SAs {
		if s.Life > 0 {
			life = min(life, s.Life)
		}
	}
	m.kek, m.dtd, m.lastErr = p.KEK, p.DTD, ""
	m.next, m.jitter = now.Add(gkmMemberTry), 0
	// known already, not always the newest: a rekey may overtake the answer to the
	// registration. What is new is how long it is good for
	if i := slices.IndexFunc(m.gens, func(g *gkmMemberGen) bool {
		return slices.EqualFunc(g.policy.SAs, p.SAs, func(a, b gkmPolicySA) bool { return a.SPI == b.SPI && string(a.Key) == string(b.Key) })
	}); i >= 0 {
		g := m.gens[i]
		g.policy.wipe()
		g.policy, g.steps = p, steps
		// A key ends when it ends. That it seems to end a little later comes from the time
		// the message took, and is no reason to change the kernel's SA
		if e := now.Add(life); e.Before(g.expires) || e.Sub(g.expires) > gkmLate {
			g.expires = e
		}
		m.changed()
		return
	}
	g := &gkmMemberGen{policy: p, steps: steps, received: now, active: now.Add(p.ATD), expires: now.Add(life)}
	if old := m.sending(now); old != nil && asked && p.ATD == 0 {
		g.active = now.Add(min(gkmSettle, old.expires.Sub(now)*4/5))
	}
	// the same SPI with another key is a server that forgot what it did: the new one counts
	m.remove(func(spi uint32) bool {
		return slices.ContainsFunc(p.SAs, func(s gkmPolicySA) bool { return s.SPI == spi })
	})
	m.seq++
	g.seq = m.seq
	m.jitter = time.Duration(uint64(g.margin()) / 2 * uint64(binary.BigEndian.Uint16(m.e.random(2))) / 65536)
	if m.gens = append(m.gens, g); len(m.gens) > gkmMaxGens {
		m.gens[0].policy.wipe()
		m.gens = m.gens[1:]
	}
	m.changed()
}

// remove forgets the generations that have an SPI.
func (m *gkmMember) remove(gone func(uint32) bool) {
	m.gens = slices.DeleteFunc(m.gens, func(g *gkmMemberGen) bool {
		if !slices.ContainsFunc(g.policy.SAs, func(s gkmPolicySA) bool { return gone(s.SPI) }) {
			return false
		}
		g.policy.wipe()
		return true
	})
}

// gkmRead reads the policy and keys of a message.
func (sa *ikeSA) gkmRead(ps []ikePayload, ns ikeNotifies) (gkmPolicy, []gkmStep, error) {
	wrap := sa.gkmWrap()
	defer clear(wrap)
	if _, ok := ns.get(ikeNTransport); ok {
		return gkmPolicy{}, nil, errGKMPolicy("transport mode")
	}
	p, err := parseGKM(ps, wrap)
	if err != nil {
		return p, nil, err
	}
	steps, err := p.steps(ns)
	if err != nil {
		p.wipe()
	}
	return p, steps, err
}

// steps is the ordered policy: as this router's key server tells it, or else the group's
// SAs in their order.
func (p *gkmPolicy) steps(ns ikeNotifies) ([]gkmStep, error) {
	boxes := make([][]cmapBox, len(p.SAs))
	var out []gkmStep
	for i, s := range p.SAs {
		var err error
		if boxes[i], err = gkmBoxes(s.Src, s.Dst); err != nil {
			return nil, err
		}
		for _, b := range boxes[i] {
			out = append(out, gkmStep{b, i})
		}
	}
	if len(out) > gkmMaxItems {
		return nil, errGKMPolicy("it has too many networks")
	}
	n, ok := ns.get(ikeNBgprouterExceptions)
	if !ok {
		return out, nil
	}
	told, err := parseGKMSteps(n.Data)
	if err != nil {
		return nil, err
	}
	for _, s := range told {
		if s.SA >= 0 && (s.SA >= len(boxes) || !slices.ContainsFunc(boxes[s.SA], func(b cmapBox) bool { return b.holds(s.Box) })) {
			return nil, errGKMPolicy("its exceptions do not fit its SAs")
		}
	}
	return told, nil
}

// gkmAuth is the group's part of the GSA_AUTH request.
func (sa *ikeSA) gkmAuth() ([]ikePayload, bool) {
	m := sa.e.gkm.members[sa.conn.conf.GKM.Member]
	if m == nil {
		return nil, false
	}
	return []ikePayload{{Type: ikePIDg, Body: m.conf.ID.body()}}, true
}

// gkmRegistered handles the answer to GSA_AUTH, once the key server has authenticated.
func (sa *ikeSA) gkmRegistered(ps []ikePayload, ns ikeNotifies, now time.Time) {
	m := sa.e.gkm.members[sa.conn.conf.GKM.Member]
	if m == nil {
		sa.close("the group was removed")
		return
	}
	if err := m.registered(sa, ps, ns, now); err != nil {
		sa.conn.retry(sa.e, err.Error())
		if !sa.leaving { // else it goes when the server knows why
			sa.close("not registered")
		}
	}
}

func (m *gkmMember) registered(sa *ikeSA, ps []ikePayload, ns ikeNotifies, now time.Time) error {
	if f, bad := ns.failure(); bad {
		m.stats.refused++
		return fmt.Errorf("the key server refused the registration: %s", ikeNotifyName(f.Type))
	}
	p, steps, err := sa.gkmRead(ps, ns)
	if err != nil {
		m.stats.refused++
		m.lastErr = err.Error()
		typ := uint16(ikeNRegistrationFailed)
		var unfit errGKMPolicy
		if errors.As(err, &unfit) {
			typ = ikeNNoProposal
		}
		sa.leaving = true
		sa.tasks = append(sa.tasks, &ikeTask{kind: taskLeaveGroup, gkm: m.conf.Name, group: typ})
		return err
	}
	m.stats.registrations++
	m.since = now
	sa.conn.fails, sa.conn.lastErr = 0, ""
	m.log().Info("getvpn registered", "server", sa.remote.Addr().String(), "keys", len(p.SAs))
	m.take(p, steps, true, now)
	return nil
}

// register asks for the group's keys on an IKE SA that is up.
func (m *gkmMember) register(sa *ikeSA, ask askFunc) {
	ask(gsaRegistration, []ikePayload{{Type: ikePIDg, Body: m.conf.ID.body()}}, func(ps []ikePayload, ns ikeNotifies) {
		if sa.state != saUp || sa.e.gkm.members[m.conf.Name] != m {
			return
		}
		if err := m.registered(sa, ps, ns, sa.e.env.Now()); err != nil {
			sa.conn.retry(sa.e, err.Error())
			if !sa.leaving {
				sa.close("not registered")
			}
		}
	})
}

// runLeave tells the key server that this member cannot follow the policy.
func (sa *ikeSA) runLeave(t *ikeTask, ask askFunc) {
	m := sa.e.gkm.members[t.gkm]
	if m == nil {
		sa.close("the group was removed")
		return
	}
	ask(gsaRegistration, []ikePayload{{Type: ikePIDg, Body: m.conf.ID.body()}, ikeNotify{Type: t.group}.payload()},
		func([]ikePayload, ikeNotifies) { sa.close("not registered") })
}

// gkmRekeyed answers GSA_INBAND_REKEY: new keys, or the end of old ones.
func (sa *ikeSA) gkmRekeyed(ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	if !sa.authed {
		return
	}
	m := sa.e.gkm.members[sa.conn.conf.GKM.Member]
	if m == nil || !sa.gkmInUse() || sa.leaving { // the next registration brings what is in force then
		reply(nil)
		return
	}
	again := func(why string) {
		m.lastErr = why
		m.log().Warn("getvpn rekey", "err", why)
		m.next = now // register again
	}
	if findPayload(ps, ikePGSA) != nil || findPayload(ps, ikePKD) != nil {
		p, steps, err := sa.gkmRead(ps, ns)
		reply(nil)
		if err != nil {
			m.stats.refused++
			again(err.Error())
			return
		}
		m.stats.rekeys++
		m.log().Info("getvpn rekey", "server", sa.remote.Addr().String(), "keys", len(p.SAs), "active_in", p.ATD)
		m.take(p, steps, false, now)
		return
	}
	reply(nil)
	for _, x := range ps {
		if x.Type != ikePDelete || len(x.Body) < 4 {
			continue
		}
		if x.Body[0] == ikeProtoESP {
			if d, err := parseIKEDelete(x.Body); err == nil && !slices.Contains(d.SPIs, 0) {
				// not this moment: packets of members that were slower are on their way
				for _, g := range m.gens {
					if slices.ContainsFunc(g.policy.SAs, func(s gkmPolicySA) bool { return slices.Contains(d.SPIs, s.SPI) }) {
						g.expires = minTime(g.expires, now.Add(m.dtd))
					}
				}
				m.changed()
				continue
			}
		}
		// all of the group's SAs, or this member excluded (RFC 9838, section 2.4.3)
		m.drop()
		again("the key server ended the group's keys")
		m.next = now.Add(time.Duration(m.e.random(1)[0]) * 20 * time.Millisecond)
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// gkmFailed goes on with the next key server after a failure of this one.
func (e *ikeEngine) gkmFailed(c *ikeConn) {
	m := e.gkm.members[c.conf.GKM.Member]
	if m == nil || len(m.conf.Servers) < 2 {
		return
	}
	m.server = (m.server + 1) % len(m.conf.Servers)
	c.conf.Remote = m.conf.Servers[m.server]
	if m.server != 0 { // the first is asked again only after the usual wait
		c.next = e.env.Now()
	}
}

// ---------------------------------------------------------------- for the data path

// gkmKeys is a copy of what a member has.
type gkmKeys struct {
	Known bool // a policy is known, though its keys may have expired
	Items []gkmItem
	Keys  []gkmTEK
	Flows []gkmFlow
}

func (s gkmPolicySA) tek(expires time.Time) gkmTEK {
	n := s.Suite.Encr.keyLen()
	return gkmTEK{SPI: s.SPI, Suite: s.Suite, Encr: slices.Clone(s.Key[:n]), Integ: slices.Clone(s.Key[n:]), Expires: expires}
}

// GKMPort is what the interfaces of a group should do now.
func (e *ikeEngine) GKMPort(group string) (k gkmKeys) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.gkm.members[group]
	if m == nil {
		return k
	}
	for _, g := range m.gens {
		for _, s := range g.policy.SAs {
			k.Keys = append(k.Keys, s.tek(g.expires))
		}
	}
	g := m.sending(e.env.Now())
	if g != nil {
		m.steps = g.steps // it may have become active since the last tick
	}
	k.Known = m.steps != nil
	for _, s := range m.steps {
		if s.SA < 0 {
			k.Items = append(k.Items, gkmItem{Box: s.Box, Act: gkmPass})
			continue
		}
		k.Items = append(k.Items, gkmItem{Box: s.Box, Act: gkmEncrypt})
		if g == nil {
			continue // protected, and there is no key
		}
		k.Flows = append(k.Flows, gkmFlow{s.Box, g.policy.SAs[s.SA].SPI})
	}
	return k
}

// ClearGKMMember forgets a member's registration, or all, and registers again. The keys
// stay until then.
func (e *ikeEngine) ClearGKMMember(group string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for name, m := range e.gkm.members {
		if group != "" && name != group {
			continue
		}
		found = true
		if c := m.conn(); c != nil {
			c.fails, c.next = 0, e.env.Now().Add(time.Second)
			for _, sa := range slices.Clone(c.sas) {
				sa.close(ikeWhyCleared)
			}
		}
	}
	if !found {
		return errors.New("this router is no member of such a group")
	}
	return nil
}

// ---------------------------------------------------------------- status

type gkmMembershipStatus struct {
	Group         string         `json:"group"`
	Identity      string         `json:"identity"`
	Problem       string         `json:"problem,omitempty"`
	State         string         `json:"state"`
	Servers       []string       `json:"key_servers"`
	Server        string         `json:"key_server,omitempty"`
	ServerID      string         `json:"key_server_identity,omitempty"`
	Since         int            `json:"registered_seconds,omitempty"`
	Keys          []gkmKeyStatus `json:"keys"`
	Policy        []string       `json:"policy"`
	Registrations uint64         `json:"registrations"`
	Rekeys        uint64         `json:"rekeys_received"`
	Refused       uint64         `json:"refused"`
	Multicast     bool           `json:"server_has_multicast_rekey,omitempty"`
	LastError     string         `json:"last_error,omitempty"`

	Interfaces []gkmInterfaceStatus `json:"interfaces"`
}

func (m *gkmMember) status(now time.Time) gkmMembershipStatus {
	st := gkmMembershipStatus{Group: m.conf.Name, Identity: gkmIDText(m.conf.ID), State: "registering", Registrations: m.stats.registrations,
		Rekeys: m.stats.rekeys, Refused: m.stats.refused, LastError: m.lastErr, Multicast: m.kek,
		Keys: []gkmKeyStatus{}, Policy: []string{}, Interfaces: []gkmInterfaceStatus{}}
	for _, a := range m.conf.Servers {
		st.Servers = append(st.Servers, a.String())
	}
	if c := m.conn(); c != nil {
		if st.LastError == "" {
			st.LastError = c.lastErr
		}
		if c.localErr != "" {
			st.LastError = c.localErr
		}
		for _, sa := range c.sas {
			if sa.state == saUp && len(m.gens) > 0 {
				st.State, st.Server, st.ServerID, st.Since = "registered", sa.remote.Addr().String(), sa.peerID.String(), gkmSecs(now.Sub(m.since))
			}
		}
	}
	if st.State == "registering" && len(m.gens) > 0 {
		st.State = "key server lost" // the keys still work
	}
	cur := m.sending(now)
	for _, g := range m.gens {
		state := "old"
		if g == cur {
			state = "in use"
		} else if g.active.After(now) {
			state = "next"
		}
		for _, s := range g.policy.SAs {
			b := cmapBox{}
			for _, x := range g.steps {
				if x.SA >= 0 && g.policy.SAs[x.SA].SPI == s.SPI {
					b = x.Box
					break
				}
			}
			t := s.Src.String() + " to " + s.Dst.String()
			if b.valid() {
				t = b.String()
			}
			st.Keys = append(st.Keys, gkmKeyStatus{SPI: fmt.Sprintf("%08X", s.SPI), Traffic: t, State: state, Suite: s.Suite.String(),
				Active: gkmSecs(g.active.Sub(now)), Expires: gkmSecs(g.expires.Sub(now))})
		}
	}
	if cur != nil {
		st.Policy = gkmPolicyText(cur.steps)
	}
	return st
}

type gkmInterfaceStatus struct {
	Interface string       `json:"interface"`
	Map       string       `json:"crypto_map,omitempty"`
	Device    string       `json:"device,omitempty"`
	FailOpen  bool         `json:"fail_open,omitempty"`
	Exempt    string       `json:"left_in_clear,omitempty"`
	Problem   string       `json:"problem,omitempty"`
	Counters  *GKMCounters `json:"counters,omitempty"`
}

// GKMStatus is the state of every group.
func (e *ikeEngine) GKMStatus() (servers []gkmServerStatus, members []gkmMembershipStatus) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.env.Now()
	for _, s := range e.gkm.servers {
		servers = append(servers, s.status(now))
	}
	for _, m := range e.gkm.members {
		members = append(members, m.status(now))
	}
	slices.SortFunc(servers, func(a, b gkmServerStatus) int { return strings.Compare(a.Group, b.Group) })
	slices.SortFunc(members, func(a, b gkmMembershipStatus) int { return strings.Compare(a.Group, b.Group) })
	return servers, members
}
