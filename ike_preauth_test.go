package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Before the peer has authenticated, anybody on the way can be the other end of an IKE SA:
// he answers IKE_SA_INIT himself. These tests play him.

// preAuthSend gives to a request that the other end of its SA, from, seals.
func preAuthSend(t testing.TB, from, to *ikeSA, exchange uint8, ps []ikePayload) {
	t.Helper()
	h := ikeHeader{SPIi: from.spiI, SPIr: from.spiR, Exchange: exchange, ID: to.nextIn}
	if from.initiator {
		h.Flags = ikeFlagInitiator
	}
	msgs, err := sealIKE(from.out, h, ps, 0, from.e.env.Rand)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range msgs {
		to.e.Input(ikePacket{VRF: to.conn.conf.VRF, Local: to.local, Remote: to.remote, Data: d})
	}
}

// preAuthState is all that an engine has and that a message could change.
func preAuthState(e *ikeEngine) string {
	var l []string
	for name, c := range e.conns {
		l = append(l, fmt.Sprintf("conn %s remote %v local %v fails %d next %v error %q peer %v tentative %v up %d", name, c.conf.Remote, c.local, c.fails, c.next, c.lastErr, c.peer, c.tentative, c.upCount))
		for _, sa := range c.sas {
			s := fmt.Sprintf("sa %v %v state %s authed %v in %d out %d %v>%v nat %v %v mobike %v %v pending %v tasks %d frags %v successor %v replaces %v peer %v heard %v",
				sa.spiI, sa.spiR, saStateNames[sa.state], sa.authed, sa.nextIn, sa.nextOut, sa.local, sa.remote, sa.natLocal, sa.natRemote, sa.mobike, sa.trying, sa.pending != nil,
				len(sa.tasks), sa.frags != nil, sa.successor != nil, sa.replaces != nil, sa.peerID, sa.heard)
			for _, ch := range sa.children {
				s += fmt.Sprintf(" child %08x %08x %v %v %v %v", ch.spiIn, ch.spiOut, ch.hasIn, ch.hasOut, ch.replaced, ch.closing)
			}
			if sa.gkm != nil {
				for g, r := range sa.gkm.regs {
					s += fmt.Sprintf(" member of %s %+v", g, *r)
				}
			}
			l = append(l, s)
		}
	}
	for _, s := range e.gkm.servers {
		l = append(l, fmt.Sprintf("server %s seq %d gens %d revoked %x stats %+v error %q", s.conf.Name, s.seq, len(s.gens), s.revoked, s.stats, s.lastErr))
	}
	for _, m := range e.gkm.members {
		s := fmt.Sprintf("member %s steps %v sig %q next %v error %q stats %+v server %d", m.conf.Name, m.steps, m.sig, m.next, m.lastErr, m.stats, m.server)
		for _, g := range m.gens {
			s += fmt.Sprintf(" gen %d %v %v", g.seq, g.active, g.expires)
		}
		l = append(l, s)
	}
	if k, ok := e.env.Kernel.(*fakeXFRM); ok {
		l = append(l, fmt.Sprintf("kernel %v %v", slices.Sorted(maps.Keys(k.sas)), slices.Sorted(maps.Keys(k.policies))))
	}
	slices.Sort(l)
	return strings.Join(l, "\n")
}

// preAuthPayloads are the bodies that would do something in one exchange or another.
func preAuthPayloads(t testing.TB, from *ikeSA, spis []uint32) map[string][]ikePayload {
	wrap := from.gkmWrap()
	if len(wrap) == 0 { // a tunnel has no use for it
		wrap = make([]byte, 32)
	}
	p := testGKMPolicy()
	p.ATD = 0
	keys, err := encodeGKM(p, wrap)
	if err != nil {
		t.Fatal(err)
	}
	clear4 := ikeNotify{Type: ikeNBgprouterExceptions, Data: encodeGKMSteps([]gkmStep{{cmapBox{Local: any4, Remote: any4}, -1}})}.payload()
	n := func(typ uint16, data []byte) ikePayload { return ikeNotify{Type: typ, Data: data}.payload() }
	group := ikePayload{Type: ikePIDg, Body: gkmNumberID(1234).body()}
	return map[string][]ikePayload{
		"nothing":         nil,
		"delete IKE":      {ikeDelete{Proto: ikeProtoIKE}.payload()},
		"delete ESP":      {ikeDelete{Proto: ikeProtoESP, SPIs: spis}.payload()},
		"delete all keys": {ikeDelete{Proto: ikeProtoESP, SPIs: []uint32{0}}.payload()},
		"not authentic":   {n(ikeNAuthFailed, nil)},
		"syntax":          {n(ikeNInvalidSyntax, nil)},
		"moved":           {n(ikeNMobike, nil), n(ikeNUpdateSA, nil), n(ikeNCookie2, make([]byte, 16)), n(ikeNNATSource, make([]byte, 20)), n(ikeNNATDest, make([]byte, 20))},
		"malformed":       {{Type: ikePDelete, Body: []byte{3}}},
		"keys":            keys,
		"clear policy":    append(slices.Clone(keys), clear4),
		"registration":    {group},
		"leaves":          {group, n(ikeNNoProposal, nil)},
	}
}

// preAuthTable sends to all exchanges there are, and some that there are not (yet).
func preAuthTable(t *testing.T, name string, from, to *ikeSA, spis []uint32, but uint8, kernel func() string) {
	t.Helper()
	if to.authed {
		t.Fatalf("%s: authenticated already", name)
	}
	was := preAuthState(to.e) + kernel()
	bodies := preAuthPayloads(t, from, spis)
	for x := range 256 {
		if uint8(x) == but {
			continue
		}
		for _, what := range slices.Sorted(maps.Keys(bodies)) {
			preAuthSend(t, from, to, uint8(x), bodies[what])
			if is := preAuthState(to.e) + kernel(); is != was {
				t.Fatalf("%s: exchange %d (%s) with %q changed\n%s\nto\n%s", name, x, ikeExchangeNames[uint8(x)], what, was, is)
			}
		}
	}
}

func preAuthFind(t testing.TB, e *ikeEngine, state int) *ikeSA {
	t.Helper()
	l := e.allSAs()
	i := slices.IndexFunc(l, func(sa *ikeSA) bool { return sa.state == state })
	if i < 0 {
		t.Fatalf("no SA in state %s", saStateNames[state])
	}
	return l[i]
}

// A tunnel is up, and a second IKE SA is being set up beside it. No request on the second
// changes anything, there or in the first; and the attempt itself is not harmed.
func TestIKEPreAuthRequests(t *testing.T) {
	n := newIKEPair(t, 1, nil)
	a, b := n.ends[0], n.ends[1]
	n.until(20*time.Second, "up", func() bool {
		x, ok := a.outbound()
		y, ok2 := b.outbound()
		return ok && ok2 && x.SPI != 0 && y.SPI != 0
	})
	n.run(time.Second)
	n.drop = func(int, ikePacket) bool { return true } // all of it
	a.e.initiate(a.conn(), n.now)
	first := preAuthFind(t, a.e, saInitSent)
	spis := func(e *ikeEngine) (l []uint32) {
		for _, sa := range e.allSAs() {
			for _, ch := range sa.children {
				l = append(l, ch.spiIn, ch.spiOut)
			}
		}
		return l
	}
	if len(spis(a.e)) == 0 {
		t.Fatal("no ESP SAs")
	}
	none := func() string { return "" }
	up := preAuthFind(t, b.e, saUp) // has some key; there is none yet that fits
	preAuthTable(t, "INIT-SENT", &ikeSA{e: b.e, conn: up.conn, spiI: first.spiI, spiR: first.spiR, suite: up.suite, keys: up.keys, out: up.out}, first, spis(a.e), ikeSAInit, none)

	n.drop = func(_ int, p ikePacket) bool { // IKE_SA_INIT gets through, IKE_AUTH does not
		m, err := parseIKE(p.Data)
		return err != nil || m.Exchange != ikeSAInit
	}
	first.kill("test") // a repeated IKE_SA_INIT is not sent when another SA is up
	a.e.initiate(a.conn(), n.now)
	n.run(500 * time.Millisecond)
	asks, waits := preAuthFind(t, a.e, saAuthSent), preAuthFind(t, b.e, saAuthWait)
	esp := len(a.k.sas)
	preAuthSend(t, waits, asks, ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: spis(a.e)}.payload()})
	if len(a.k.sas) != esp {
		t.Errorf("%d of %d ESP SAs of the IKE SA that is up were deleted", esp-len(a.k.sas), esp)
	}
	preAuthTable(t, "AUTH-SENT", waits, asks, spis(a.e), 0, none)
	preAuthTable(t, "AUTH-WAIT", asks, waits, spis(b.e), ikeAuth, none)
	waits.parked = func(time.Time) {} // the check of a certificate is not done
	preAuthTable(t, "AUTH-WAIT, checking", asks, waits, spis(b.e), 0, none)
	waits.parked = nil

	n.drop = nil
	n.until(10*time.Second, "the second is up", func() bool {
		return strings.Count(a.log.String(), "ike sa up") == 2 && strings.Count(b.log.String(), "ike sa up") == 2
	})
	n.run(time.Minute)
	if _, ok := a.outbound(); !ok || len(a.conn().sas) != 1 {
		t.Errorf("A: %s", a.state())
	}
}

// The same with a member that has keys and registers again.
func TestGKMPreAuthRequests(t *testing.T) {
	n, ks, ms := newGKMGroup(t, 1, 2, testGKMServer(time.Hour))
	m := ms[0]
	n.run(time.Second)
	n.drop = func(from, to *gkmNode, h gkmHead) bool { return h.exchange != ikeSAInit }
	m.e.initiate(m.mem().conn(), n.now)
	n.run(500 * time.Millisecond)
	asks, waits := preAuthFind(t, m.e, saAuthSent), preAuthFind(t, ks.e, saAuthWait)
	spis := []uint32{m.sends()}
	port := func() string { return fmt.Sprintf("%+v changed %d", m.e.GKMPort("G"), m.changed) }
	preAuthTable(t, "AUTH-SENT", waits, asks, spis, 0, port)
	preAuthTable(t, "AUTH-WAIT", asks, waits, spis, gsaAuth, port)

	// what the group's own functions do if a message gets that far
	was := preAuthState(m.e) + preAuthState(ks.e) + port()
	for what, ps := range preAuthPayloads(t, waits, spis) {
		ns, err := parseIKENotifies(ps)
		if err != nil {
			t.Fatal(err)
		}
		reply := func([]ikePayload) { t.Errorf("%s: an answer", what) }
		asks.gkmRekeyed(ps, ns, reply, n.now)
		waits.gkmRegister(ps, ns, nil, reply, n.now)
		if preAuthState(m.e)+preAuthState(ks.e)+port() != was {
			t.Fatalf("%s: changed something", what)
		}
	}
	// and on one that is being deleted
	up := preAuthFind(t, m.e, saUp)
	other := preAuthFind(t, ks.e, saUp)
	up.close("test")
	was = preAuthState(m.e) + port()
	for _, ps := range preAuthPayloads(t, other, spis) {
		ns, _ := parseIKENotifies(ps)
		up.gkmRekeyed(ps, ns, func([]ikePayload) {}, n.now)
	}
	if preAuthState(m.e)+port() != was {
		t.Error("keys were taken on an IKE SA that is being deleted")
	}

	n.drop = nil
	n.until(10*time.Second, "registered again", func() bool { return m.mem().stats.registrations == 2 })
	n.run(3*time.Hour, n.agree(ms, 0))
}

// gkmImpostor is an attacker at the key server's address, who takes part in IKE_SA_INIT.
func gkmImpostor(n *gkmSim, ks *gkmNode) *gkmNode {
	d := n.add("impostor", "192.0.2.66")
	d.addr = ks.addr
	d.serve(testGKMServer(time.Hour))
	i := slices.Index(n.nodes, d)
	n.nodes = slices.Insert(slices.Delete(n.nodes, i, i+1), 0, d) // what goes to the address goes to him
	return d
}

// An attacker answers IKE_SA_INIT in the key server's place and pushes a policy, with his
// keys or with everything in clear, before he would have to prove who he is. The member
// takes neither, whether it has had keys before or not, and uses the real server after him.
func TestGKMImpostor(t *testing.T) {
	for _, what := range []string{"keys", "clear policy", "delete all keys", "delete ESP"} {
		for _, had := range []bool{false, true} {
			t.Run(fmt.Sprint(what, had), func(t *testing.T) {
				t.Parallel()
				n := newGKMSim(t, 1)
				ks, m := n.add("ks", "192.0.2.100"), n.add("m1", "192.0.2.1")
				ks.serve(testGKMServer(3 * time.Hour))
				if had {
					m.join(ks)
					n.until(time.Minute, "a key", func() bool { return m.sends() != 0 })
				}
				bad := gkmImpostor(n, ks)
				ks.cut = true
				n.drop = func(_, to *gkmNode, h gkmHead) bool { return to == bad && h.exchange == gsaAuth } // he has no answer to that
				if had {
					if err := m.e.ClearGKMMember("G"); err != nil {
						t.Fatal(err)
					}
				} else {
					m.join(ks)
				}
				closed := fmt.Sprintf("%+v", (gkmPlanPort{}).conf(gkmKeys{}, nil)) // only the router's own protocols pass
				was, spi := fmt.Sprintf("%+v", m.e.GKMPort("G").Items), m.sends()
				check := func() {
					k := m.e.GKMPort("G")
					if k.Known != had || m.sends() != spi || fmt.Sprintf("%+v", k.Items) != was || len(m.mem().gens) != map[bool]int{true: 1}[had] {
						t.Fatalf("the member took it: %+v\n%s", k, m.log)
					}
					if c := (gkmPlanPort{}).conf(k, nil); !had && (c.Default != gkmDrop || fmt.Sprintf("%+v", c) != closed) {
						t.Fatalf("the interface is open: %+v", c)
					}
				}
				sent := map[*ikeSA]bool{}
				for end := n.now.Add(4 * time.Minute); n.now.Before(end); {
					n.run(gkmTestStep, check)
					for _, sa := range m.e.allSAs() {
						i := slices.IndexFunc(bad.e.allSAs(), func(x *ikeSA) bool { return x.spiI == sa.spiI && x.state == saAuthWait })
						if i < 0 || sa.state != saAuthSent || sent[sa] {
							continue
						}
						sent[sa] = true
						his := bad.e.allSAs()[i]
						preAuthSend(t, his, sa, gsaInbandRekey, preAuthPayloads(t, his, []uint32{spi})[what])
						preAuthSend(t, his, sa, ikeInfo, preAuthPayloads(t, his, []uint32{spi})[what])
						check()
					}
				}
				if len(sent) < 2 {
					t.Fatalf("he tried it %d times", len(sent))
				}
				bad.addr = netip.MustParseAddr("192.0.2.66") // he is gone
				bad.cut, ks.cut, n.drop = true, false, nil
				n.until(3*time.Minute, "registered at the real key server", func() bool {
					_, st := m.e.GKMStatus()
					return st[0].State == "registered" && len(ks.srv().status(n.now).Members) == 1 && m.sends() == ks.srv().newest().keys[0].SPI
				})
			})
		}
	}
}

// Whoever calls a member, also from the key server's address and with a key that is good, is
// not answered: then he would be the one who authenticates first, as a member does.
func TestGKMMemberIsNotCalled(t *testing.T) {
	n := newGKMSim(t, 1)
	m := n.add("m1", "192.0.2.1")
	ks := n.add("ks", "192.0.2.100")
	ks.cut = true
	ks.serve(testGKMServer(time.Hour))
	m.join(ks)
	caller := n.add("m1", "192.0.2.66") // the same name: he has the member's key
	caller.addr = ks.addr
	caller.join(m)
	n.nodes = []*gkmNode{caller, m}
	n.drop = func(_, to *gkmNode, h gkmHead) bool { return to == caller && !h.answer } // he only calls
	n.run(time.Minute)
	for _, sa := range m.e.allSAs() {
		if !sa.initiator {
			t.Errorf("an IKE SA that the member did not ask for, %s", saStateNames[sa.state])
		}
	}
	if m.e.stats.Unknown < 3 || strings.Contains(caller.log.String(), "ike sa up") {
		t.Errorf("%d calls were not answered\n%s", m.e.stats.Unknown, caller.log)
	}
}
