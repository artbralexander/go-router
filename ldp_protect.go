package main

// LDP session protection (as IOS "mpls ldp session protection"; the targeted hellos of
// RFC 5036 2.4.2 used to keep a session over another path, the idea of RFC 7552's
// discussion of link failures):
//
//   mpls ldp session protection [for ACL] [duration SECONDS|infinite]
//
// For every neighbor with a link adjacency (whose LSR ID the standard access list permits,
// every neighbor without one), LDP also sends targeted hellos to the neighbor's transport
// address, asking for replies, and accepts the neighbor's targeted hellos. The session then
// has a second adjacency that does not depend on the link: when the link fails, the session
// and the labels learned over it stay while the IGP reroutes to the transport address, so
// the labels are there at once when the link comes back. The targeted adjacency is kept for
// the duration (default: as long as the session lasts) after the last link adjacency went;
// then it is dropped, and with it the session. The neighbor must answer targeted hellos:
// session protection there too, or "discovery targeted-hello accept" (FRR) /
// "mpls ldp discovery targeted-hello accept" (IOS, here).

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// LDPSessionProtection is "mpls ldp session protection".
type LDPSessionProtection struct {
	ACL      string `json:"acl,omitempty"`      // standard access list of neighbor LSR IDs; "" = every neighbor
	Duration int    `json:"duration,omitempty"` // seconds after the last link adjacency; 0 = infinite
}

const ldpProtMinDuration, ldpProtMaxDuration = 30, 2147483 // IOS

func (p *LDPSessionProtection) validate(c *Config) error {
	if p == nil {
		return nil
	}
	if p.Duration != 0 && (p.Duration < ldpProtMinDuration || p.Duration > ldpProtMaxDuration) {
		return fmt.Errorf("mpls ldp session protection duration must be %d-%d seconds", ldpProtMinDuration, ldpProtMaxDuration)
	}
	if p.ACL != "" {
		if _, err := compileMgmtACL(c, p.ACL, false); err != nil {
			return fmt.Errorf("mpls ldp session protection: %w", err)
		}
	}
	return nil
}

// ldpProtConf is the compiled setting LDP reads.
type ldpProtConf struct {
	acl *mgmtACL // nil: every neighbor
	dur time.Duration
}

// allows applies the access list to an LSR ID: first match wins, no match denies (not
// mgmtACL.permits, which lets loopback addresses through).
func (c *ldpProtConf) allows(lsr netip.Addr) bool {
	if c.acl == nil {
		return true
	}
	for _, r := range c.acl.rules {
		if r.any || r.p.Contains(lsr.Unmap()) {
			return r.permit
		}
	}
	return false
}

func compileLDPProt(c *Config) *ldpProtConf {
	if c.MPLS == nil || c.MPLS.SessionProtection == nil {
		return nil
	}
	p := c.MPLS.SessionProtection
	pc := &ldpProtConf{dur: time.Duration(p.Duration) * time.Second}
	if p.ACL != "" {
		pc.acl, _ = compileMgmtACL(c, p.ACL, false) // validated
	}
	return pc
}

// ldpProtSpec is the unit's slice of the configuration: the setting and its access list.
func ldpProtSpec(c *Config) any {
	if c.MPLS == nil || c.MPLS.SessionProtection == nil {
		return nil
	}
	p := *c.MPLS.SessionProtection
	var acl any
	if p.ACL != "" && c.Firewall != nil {
		i := slices.IndexFunc(c.Firewall.AccessLists, func(l AccessList) bool { return l.Name == p.ACL })
		if i >= 0 {
			acl = c.Firewall.AccessLists[i]
		}
	}
	return struct {
		P   LDPSessionProtection
		ACL any
	}{p, acl}
}

// ldpProtState is one protected neighbor.
type ldpProtState struct {
	transport netip.Addr
	since     time.Time
	lostAt    time.Time // the last link adjacency went; zero while there is one
}

// setProtection changes session protection on a running LDP, in place.
func (l *LDP) setProtection(c *ldpProtConf) {
	l.prot.Store(c)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.handing {
		return
	}
	l.protTick(time.Now())
	l.nextTgt = time.Time{} // hellos now
}

// protTick follows the link adjacencies of protected neighbors. Caller holds mu.
func (l *LDP) protTick(now time.Time) {
	conf := l.prot.Load()
	if l.protSt == nil {
		l.protSt = map[ldpID]*ldpProtState{}
	}
	link := map[ldpID]netip.Addr{}
	for k, a := range l.adjs {
		if k.iface != "" {
			link[k.peer] = a.transport
		}
	}
	for id, tr := range link {
		if conf == nil || !conf.allows(id.LSR) {
			continue
		}
		st := l.protSt[id]
		if st == nil {
			st = &ldpProtState{since: now}
			l.protSt[id] = st
			l.log.Info("session protection: targeted hellos to the neighbor", "neighbor", id, "transport", tr)
		} else if !st.lostAt.IsZero() {
			l.log.Info("session protection: link adjacency back", "neighbor", id, "after", now.Sub(st.lostAt).Round(time.Second))
		}
		st.transport, st.lostAt = tr, time.Time{}
	}
	for id, st := range l.protSt {
		if _, ok := link[id]; ok && conf != nil && conf.allows(id.LSR) {
			continue
		}
		tk := ldpAdjKey{"", id}
		if conf == nil || !conf.allows(id.LSR) {
			delete(l.protSt, id) // not protected any more: the targeted adjacency ages out
			continue
		}
		if st.lostAt.IsZero() {
			st.lostAt = now
			if l.adjs[tk] != nil {
				l.log.Warn("session protection: no link adjacency left, keeping the session over the targeted adjacency", "neighbor", id, "duration", protDurText(conf.dur))
			}
		}
		if l.adjs[tk] == nil && l.sessions[id] == nil {
			delete(l.protSt, id) // nothing left to protect
			continue
		}
		if conf.dur > 0 && now.Sub(st.lostAt) >= conf.dur {
			delete(l.protSt, id)
			if l.adjs[tk] != nil && !l.targetedWanted(id, st.transport) {
				l.dropAdj(tk, "session protection duration expired")
			}
		}
	}
}

func protDurText(d time.Duration) string {
	if d == 0 {
		return "infinite"
	}
	return d.String()
}

// targetedWanted reports whether a targeted adjacency with id exists for another reason.
func (l *LDP) targetedWanted(id ldpID, tr netip.Addr) bool {
	for _, a := range []netip.Addr{tr, id.LSR} {
		if n := l.neighborConf(a); n != nil && n.Targeted || l.pwPeers[a] {
			return true
		}
	}
	return false
}

// protTargets adds the protected neighbors' transport addresses to the targeted hellos.
func (l *LDP) protTargets(to map[netip.Addr]bool) {
	for _, st := range l.protSt {
		if st.transport.IsValid() {
			to[st.transport] = true
		}
	}
}

// protAccepts reports whether targeted hellos from id are accepted for protection.
func (l *LDP) protAccepts(id ldpID) bool { return l.protSt[id] != nil }

// protStatus describes a neighbor's protection for show mpls ldp neighbor.
func (l *LDP) protStatus(id ldpID, now time.Time) string {
	st := l.protSt[id]
	if st == nil {
		return ""
	}
	conf := l.prot.Load()
	targeted := l.adjs[ldpAdjKey{"", id}] != nil
	switch {
	case st.lostAt.IsZero() && targeted:
		return "ready (targeted adjacency up), duration " + protDurText(conf.dur)
	case st.lostAt.IsZero():
		return "incomplete (no targeted adjacency yet: the neighbor must accept targeted hellos)"
	case conf.dur == 0:
		return "protecting: no link adjacency for " + now.Sub(st.lostAt).Round(time.Second).String()
	}
	return fmt.Sprintf("protecting: no link adjacency for %s, %s left", now.Sub(st.lostAt).Round(time.Second), (conf.dur - now.Sub(st.lostAt)).Round(time.Second))
}

// ---- grammar

// ldpProtGrammar is "session protection [for ACL] [duration N|infinite]" under "mpls ldp".
func ldpProtGrammar() *cliNode {
	f := func(b *iosB, t []string) error {
		m := b.mpls()
		p := &LDPSessionProtection{}
		for i := 4; i < len(t); i++ {
			switch t[i] {
			case "for":
				i++
				p.ACL = t[i]
			case "duration":
				i++
				if t[i] != "infinite" {
					n, err := strconv.Atoi(t[i])
					if err != nil {
						return fmt.Errorf("bad duration %q", t[i])
					}
					p.Duration = n
				}
			}
		}
		m.SessionProtection = p
		return nil
	}
	durVal := []*cliNode{param("<30-2147483>", "Seconds to keep the session after the link goes").set(f).key(4),
		kw("infinite", "Keep the session as long as the targeted adjacency lasts").set(f).key(4)}
	dur := kw("duration", "How long to protect the session after the link adjacency went", durVal...)
	acl := param("WORD", "Standard access list of neighbor LSR IDs", dur).set(f).key(4)
	return kw("session", "Session parameters",
		kw("protection", "Keep sessions over targeted hellos when the link fails",
			kw("for", "Protect the neighbors an access list permits", acl), dur).set(f).key(4))
}

func renderLDPProt(line func(f string, a ...any), m *MPLSConfig) {
	p := m.SessionProtection
	if p == nil {
		return
	}
	l := "mpls ldp session protection"
	if p.ACL != "" {
		l += " for " + p.ACL
	}
	if p.Duration > 0 {
		l += fmt.Sprintf(" duration %d", p.Duration)
	}
	line("%s", l)
}
