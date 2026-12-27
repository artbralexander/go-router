package main

// GETVPN in the IKE engine (docs/getvpn.md): what a key server and a member have in
// common. An engine of its own runs it, on UDP port 848; ike_sa.go has a few hooks that lead
// here for connections with a GKM part. All of this runs with the engine's lock held.
//
// The key server's side is in gkm_ks.go, the member's in gkm_gm.go.

import (
	"net/netip"
	"slices"
	"time"
)

const (
	gkmUDPPort   = 848              // RFC 9838, section 2.3
	gkmIdleClose = 10 * time.Second // an IKE SA without a group
)

// gkmConn is the GKM part of a connection.
type gkmConn struct {
	Server  bool         // a key server's template
	Member  string       // the group this connection is a member of
	Servers []netip.Addr // of a member, in order
}

func (g gkmConn) on() bool { return g.Server || g.Member != "" }

// gkmSA is what an IKE SA carries for groups. It moves to the SA that replaces this one.
type gkmSA struct {
	regs map[string]*gkmReg // key server: the groups the peer is a member of
}

// gkmInUse says whether keys and registrations may go over this SA: the peer has
// authenticated, and the SA is not being deleted. One that was replaced counts, for a
// message that was on its way.
func (sa *ikeSA) gkmInUse() bool {
	return sa.authed && (sa.state == saUp || sa.state == saReplaced)
}

// gkmState is the engine's part.
type gkmState struct {
	servers map[string]*gkmServer
	members map[string]*gkmMember
}

func (c *ikeConnConf) port() uint16 {
	if c.GKM.on() {
		return gkmUDPPort
	}
	return ikePort
}

func (c *ikeConnConf) authExchange() uint8 {
	if c.GKM.on() {
		return gsaAuth
	}
	return ikeAuth
}

// ConfigureGKM takes over the groups. Call it before Configure, which makes the connections.
func (e *ikeEngine) ConfigureGKM(servers []gkmServerConf, members []gkmMemberConf) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.env.Now()
	if e.gkm.servers == nil {
		e.gkm = gkmState{map[string]*gkmServer{}, map[string]*gkmMember{}}
	}
	want := map[string]bool{}
	for _, c := range servers {
		want[c.Name] = true
		if s := e.gkm.servers[c.Name]; s != nil {
			s.reconfigure(c, now)
		} else {
			e.gkm.servers[c.Name] = &gkmServer{e: e, conf: c}
		}
	}
	for name, s := range e.gkm.servers {
		if !want[name] {
			s.stop()
			delete(e.gkm.servers, name)
		}
	}
	clear(want)
	for _, c := range members {
		want[c.Name] = true
		m := e.gkm.members[c.Name]
		if m != nil && m.conf.ID == c.ID {
			m.conf = c
			m.server = 0
			continue
		}
		if m != nil {
			m.drop()
		}
		e.gkm.members[c.Name] = &gkmMember{e: e, conf: c}
	}
	for name, m := range e.gkm.members {
		if !want[name] {
			m.drop()
			delete(e.gkm.members, name)
		}
	}
}

func (e *ikeEngine) tickGKM(now time.Time) {
	for _, s := range e.gkm.servers {
		s.tick(now)
	}
	for _, m := range e.gkm.members {
		m.tick(now)
	}
}

// gkmRequest answers the group exchanges on an SA that is up.
func (sa *ikeSA) gkmRequest(exchange uint8, ps []ikePayload, ns ikeNotifies, reply func([]ikePayload), now time.Time) {
	switch {
	case exchange == gsaRegistration && sa.conn.conf.GKM.Server:
		sa.gkmRegister(ps, ns, nil, reply, now)
	case exchange == gsaInbandRekey && sa.conn.conf.GKM.Member != "":
		sa.gkmRekeyed(ps, ns, reply, now)
	default:
		reply([]ikePayload{ikeNotify{Type: ikeNInvalidSyntax}.payload()})
	}
}

// runGKM sends the request of a taskGroup.
func (sa *ikeSA) runGKM(t *ikeTask, ask askFunc) {
	switch {
	case sa.state != saUp:
	case sa.conn.conf.GKM.Server:
		if s := sa.e.gkm.servers[t.gkm]; s != nil && sa.gkm != nil {
			s.push(sa, ask)
		}
	default:
		if m := sa.e.gkm.members[t.gkm]; m != nil {
			m.register(sa, ask)
		}
	}
}

func (sa *ikeSA) addGKMTask(group string) {
	if sa.state != saUp || sa.doing != nil && sa.doing.gkm == group ||
		slices.ContainsFunc(sa.tasks, func(t *ikeTask) bool { return t.gkm == group }) {
		return
	}
	sa.tasks = append(sa.tasks, &ikeTask{kind: taskGroup, gkm: group})
}

func (sa *ikeSA) gkmWrap() secretBytes { return gkmWrapKey(sa.suite, sa.keys.D) }
