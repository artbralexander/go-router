package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// Two engines on a network that loses, repeats and reorders packets, with simulated time.

type l2tp2Net struct {
	now   time.Time
	rnd   *rand.Rand
	loss  float64
	queue []l2tp2Packet
	later []l2tp2Later
	nodes map[netip.Addr]*l2tp2Node
	sent  int
}

type l2tp2Packet struct {
	at       time.Time
	from, to netip.AddrPort
	b        []byte
}

// l2tp2Later is work of a node's operating system, which takes its time.
type l2tp2Later struct {
	at time.Time
	do func()
}

type l2tp2Node struct {
	net     *l2tp2Net
	e       *l2tp2Engine
	tunnels map[uint16]l2tp2TunInfo
	want    map[l2tp2ID]uint64 // Gen of the sessions ordered and not taken back
	sess    map[l2tp2ID]l2tp2SessInfo
	down    []string
	fail    error // of SessionUp
	failTun error // of TunnelUp
}

func (n *l2tp2Node) Send(p l2tp2Path, b []byte) {
	w := n.net
	w.sent++
	for range 1 + w.rnd.Intn(2)*w.rnd.Intn(2) {
		if w.rnd.Float64() >= w.loss {
			d := time.Duration(1+w.rnd.Intn(300)) * time.Millisecond
			w.queue = append(w.queue, l2tp2Packet{w.now.Add(d), netip.AddrPortFrom(p.Local, l2tpPort), p.Remote, bytes.Clone(b)})
		}
	}
}
func (n *l2tp2Node) work(f func()) {
	n.net.later = append(n.net.later, l2tp2Later{n.net.now.Add(time.Duration(n.net.rnd.Intn(900)) * time.Millisecond), f})
}
func (n *l2tp2Node) TunnelUp(t l2tp2TunInfo) {
	if _, ok := n.tunnels[t.ID]; ok || t.PeerID == 0 {
		panic("tunnel up twice")
	}
	n.tunnels[t.ID] = t
	if n.failTun != nil {
		n.work(func() { n.e.TunnelFailed(t, n.failTun.Error(), n.net.now) })
	}
}
func (n *l2tp2Node) TunnelDown(id uint16) { delete(n.tunnels, id) }
func (n *l2tp2Node) SessionUp(s l2tp2SessInfo) {
	n.want[s.l2tp2ID] = s.Gen
	n.work(func() { // the answers come also when the session has gone
		if n.fail != nil {
			n.e.SessionEnd(s, n.fail.Error(), n.net.now)
			return
		}
		if n.want[s.l2tp2ID] == s.Gen {
			n.sess[s.l2tp2ID] = s
		}
		n.e.SessionStarted(s, n.net.now)
	})
}
func (n *l2tp2Node) SessionDown(s l2tp2SessInfo, why string) {
	delete(n.want, s.l2tp2ID)
	delete(n.sess, s.l2tp2ID)
	n.down = append(n.down, why)
}

func newL2TP2Net(seed int64, loss float64) *l2tp2Net {
	return &l2tp2Net{now: time.Unix(1700000000, 0), rnd: rand.New(rand.NewSource(seed)), loss: loss, nodes: map[netip.Addr]*l2tp2Node{}}
}

func (w *l2tp2Net) node(addr string, groups ...l2tp2Group) *l2tp2Node {
	n := &l2tp2Node{net: w, tunnels: map[uint16]l2tp2TunInfo{}, sess: map[l2tp2ID]l2tp2SessInfo{}, want: map[l2tp2ID]uint64{}}
	n.e = newL2TP2Engine(n, slog.New(slog.DiscardHandler))
	n.e.SetGroups(groups, w.now)
	w.nodes[netip.MustParseAddr(addr)] = n
	return n
}

func (w *l2tp2Net) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(100 * time.Millisecond)
		slices.SortStableFunc(w.queue, func(a, b l2tp2Packet) int { return a.at.Compare(b.at) })
		for len(w.queue) > 0 && !w.queue[0].at.After(w.now) {
			p := w.queue[0]
			w.queue = w.queue[1:]
			if n := w.nodes[p.to.Addr()]; n != nil {
				n.e.Input(l2tp2Path{Local: p.to.Addr(), Remote: p.from}, p.b, w.now)
			}
		}
		todo := w.later
		w.later = nil
		for _, l := range todo {
			if l.at.After(w.now) {
				w.later = append(w.later, l)
			} else {
				l.do()
			}
		}
		for _, n := range w.nodes {
			n.e.Tick(w.now)
		}
	}
}

func (n *l2tp2Node) open(t *testing.T, group string) l2tp2ID {
	t.Helper()
	id, err := n.e.Open(group, "02:00:00:00:00:01", "token", func(l2tp2Group, netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.1"), nil }, n.net.now)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func l2tp2TestLNS(f func(*l2tp2Group)) l2tp2Group {
	g := l2tp2Group{Name: "VPN", Accept: true, Host: "lns", Hello: time.Minute, Window: 8, Secret: "tunnel-secret", Auth: true}
	if f != nil {
		f(&g)
	}
	return g
}

func l2tp2TestLAC(f func(*l2tp2Group)) l2tp2Group {
	g := l2tp2Group{Name: "ISP", Host: "lac", To: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, Hello: time.Minute, Window: 8, Secret: "tunnel-secret", Auth: true}
	if f != nil {
		f(&g)
	}
	return g
}

func TestL2TP2Engine(t *testing.T) {
	for seed := range int64(30) {
		for _, hidden := range []bool{false, true} {
			w := newL2TP2Net(seed, 0.15)
			lac := w.node("192.0.2.1", l2tp2TestLAC(func(g *l2tp2Group) { g.Hidden = hidden }))
			lns := w.node("192.0.2.2", l2tp2TestLNS(func(g *l2tp2Group) { g.Hidden = hidden }))
			var ids []l2tp2ID
			for range 5 {
				ids = append(ids, lac.open(t, "ISP"))
			}
			w.run(60 * time.Second)
			if len(lac.sess) != 5 || len(lns.sess) != 5 || len(lac.tunnels) != 1 || len(lns.tunnels) != 1 {
				t.Fatalf("seed %d hidden %v: %d/%d sessions, %d/%d tunnels; lac %q lns %q", seed, hidden, len(lac.sess), len(lns.sess), len(lac.tunnels), len(lns.tunnels), lac.down, lns.down)
			}
			for id, s := range lac.sess {
				p, ok := lns.sess[l2tp2ID{s.PeerTunnel, s.PeerSession}]
				if !ok || p.PeerTunnel != id.Tunnel || p.PeerSession != id.Session || p.Calling != "02:00:00:00:00:01" || s.Token != "token" {
					t.Fatalf("seed %d: the ends disagree: %+v %+v", seed, s, p)
				}
			}
			w.run(5 * time.Minute) // hellos keep it
			if len(lns.sess) != 5 {
				t.Fatalf("seed %d: sessions lost: %q", seed, lns.down)
			}
			if !lac.e.Hangup(ids[0], "the link is gone", w.now) {
				t.Fatal("no such session")
			}
			w.run(20 * time.Second)
			if len(lns.sess) != 4 || len(lac.sess) != 4 {
				t.Fatalf("seed %d: %d/%d sessions after a hang-up", seed, len(lac.sess), len(lns.sess))
			}
			lns.e.Stop(0, "test", w.now)
			w.run(60 * time.Second)
			if len(lac.sess)+len(lns.sess)+len(lac.tunnels)+len(lns.tunnels)+len(lac.e.tunnels)+len(lns.e.tunnels) != 0 {
				t.Fatalf("seed %d: something is left after the tunnel closed", seed)
			}
		}
	}
}

func TestL2TP2PeerGone(t *testing.T) {
	w := newL2TP2Net(1, 0)
	lac := w.node("192.0.2.1", l2tp2TestLAC(func(g *l2tp2Group) { g.To = append(g.To, netip.MustParseAddr("192.0.2.3")) }))
	lns := w.node("192.0.2.2", l2tp2TestLNS(nil))
	lac.open(t, "ISP")
	w.run(5 * time.Second)
	if len(lac.sess) != 1 || len(lns.sess) != 1 {
		t.Fatal("not up")
	}
	delete(w.nodes, netip.MustParseAddr("192.0.2.2"))
	w.run(2 * time.Minute)
	if len(lac.sess)+len(lac.tunnels) != 0 || !slices.Contains(lac.down, "the peer does not answer") {
		t.Fatalf("dead peer not noticed: %q", lac.down)
	}
	// the next attempt fails too, and the one after goes to the second server
	lac.open(t, "ISP")
	w.run(time.Minute)
	w.node("192.0.2.3", l2tp2TestLNS(nil))
	lac.open(t, "ISP")
	w.run(5 * time.Second)
	if len(lac.sess) != 1 {
		t.Fatalf("the second server was not tried: %q", lac.down)
	}
}

func TestL2TP2Refusals(t *testing.T) {
	for _, c := range []struct {
		name     string
		lac, lns func(*l2tp2Group)
		fail     error
		want     string
	}{
		{"other password", func(g *l2tp2Group) { g.Secret = "wrong" }, nil, nil, "does not know the tunnel password"},
		{"no password at the LAC", func(g *l2tp2Group) { g.Secret, g.Auth = "", false }, nil, nil, "the group has no password"},
		{"no password at the LNS", nil, func(g *l2tp2Group) { g.Secret, g.Auth = "", false }, nil, "not authorized"},
		{"LNS does not check, LAC does", func(g *l2tp2Group) { g.Secret = "wrong" }, func(g *l2tp2Group) { g.Auth = false }, nil, "does not know the tunnel password"},
		{"other host name", nil, func(g *l2tp2Group) { g.From = "somebody" }, nil, "not authorized"},
		{"no address left", nil, nil, errors.New("pool empty"), "no facilities (temporary)"},
		{"session limit", nil, func(g *l2tp2Group) { g.Sessions = 1 }, nil, "no facilities (temporary)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newL2TP2Net(1, 0)
			lac, lns := w.node("192.0.2.1", l2tp2TestLAC(c.lac)), w.node("192.0.2.2", l2tp2TestLNS(c.lns))
			lns.fail = c.fail
			lac.open(t, "ISP")
			if c.name == "session limit" {
				lac.open(t, "ISP")
			}
			w.run(10 * time.Second)
			if !strings.Contains(strings.Join(lac.down, "|"), c.want) {
				t.Fatalf("LAC says %q, want %q", lac.down, c.want)
			}
			if c.name != "session limit" && len(lac.sess)+len(lns.sess) != 0 {
				t.Fatal("a session is up")
			}
		})
	}
}

// The operating system's answers count only for the tunnel or session they are about.
func TestL2TP2LateAnswers(t *testing.T) {
	w := newL2TP2Net(1, 0)
	lac, lns := w.node("192.0.2.1", l2tp2TestLAC(nil)), w.node("192.0.2.2", l2tp2TestLNS(nil))
	id := lac.open(t, "ISP")
	for len(lac.want) == 0 {
		w.run(100 * time.Millisecond)
	}
	state := func() l2tp2State { return lac.e.tunnels[id.Tunnel].sess[id.Session].state }
	if s := state(); s != l2tp2Connecting {
		t.Fatalf("%s before PPP runs", s)
	}
	w.run(5 * time.Second)
	if s := state(); s != l2tp2Up || len(lns.sess) != 1 {
		t.Fatalf("%s", s)
	}
	old := lac.sess[id]
	old.Gen--
	lac.e.SessionEnd(old, "another session", w.now)
	lac.e.TunnelFailed(l2tp2TunInfo{ID: id.Tunnel, Gen: lac.e.tunnels[id.Tunnel].gen + 100}, "another tunnel", w.now)
	if w.run(5 * time.Second); len(lac.sess) != 1 || len(lns.sess) != 1 {
		t.Fatalf("a late answer ended a session: %q", lac.down)
	}
	lac.e.SessionEnd(lac.sess[id], "PPP ended", w.now)
	lac.e.SessionStarted(old, w.now)
	if w.run(5 * time.Second); len(lac.sess)+len(lns.sess) != 0 {
		t.Fatal("the session stays")
	}
	// a kernel that takes no tunnel: both ends clear up
	lns.failTun = errors.New("no module")
	lns.e.Stop(0, "test", w.now)
	w.run(time.Second)
	lac.open(t, "ISP")
	w.run(40 * time.Second)
	if n := len(lac.sess) + len(lns.sess) + len(lac.tunnels) + len(lns.tunnels); n != 0 {
		t.Fatalf("%d things are left", n)
	}
}

// A flood of requests from invented addresses costs a bounded number of tunnels, no
// kernel state and few answers, and a real client still gets in.
func TestL2TP2Flood(t *testing.T) {
	w := newL2TP2Net(1, 0)
	lac, lns := w.node("192.0.2.1", l2tp2TestLAC(nil)), w.node("192.0.2.2", l2tp2TestLNS(nil))
	req := func(tid uint16) []byte {
		return l2tp2Msg(l2tpSCCRQ).addU16(avpProtoVersion, true, 0x0100).addU32(avpFramingCaps, true, 3).add(avpHostName, true, []byte("x")).
			addU16(avpAssignedTunnel, true, tid).encode()
	}
	n, bytesIn := 0, 0
	flood := func(d time.Duration, perStep int) {
		for end := w.now.Add(d); w.now.Before(end); w.run(100 * time.Millisecond) {
			for range perStep {
				n++
				b := req(uint16(n%65535 + 1))
				bytesIn += len(b)
				from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}), 1701)
				lns.e.Input(l2tp2Path{Local: netip.MustParseAddr("192.0.2.2"), Remote: from}, b, w.now)
			}
		}
	}
	flood(10*time.Second, 500)
	if len(lns.e.tunnels) > l2tp2MaxHalf || len(lns.tunnels) != 0 {
		t.Fatalf("%d half-open tunnels, %d in the kernel", len(lns.e.tunnels), len(lns.tunnels))
	}
	if w.sent > 3*(2*l2tp2Rate+10*l2tp2Rate) {
		t.Fatalf("%d answers to %d requests", w.sent, n)
	}
	// one address alone gets only a few
	w.run(30 * time.Second)
	for i := range 100 {
		lns.e.Input(l2tp2Path{Local: netip.MustParseAddr("192.0.2.2"), Remote: netip.MustParseAddrPort("198.51.100.1:1701")}, req(uint16(i+1)), w.now)
	}
	if len(lns.e.tunnels) > l2tp2MaxHalfPeer {
		t.Fatalf("%d tunnels of one address", len(lns.e.tunnels))
	}
	// under a flood below the rate limit the real client is served
	lac.open(t, "ISP")
	flood(5*time.Second, 5)
	if len(lac.sess) != 1 {
		t.Fatalf("the real client did not get in: %q %+v", lac.down, lns.e.stats)
	}
}

func TestL2TP2ForgedPackets(t *testing.T) {
	w := newL2TP2Net(1, 0)
	lac, lns := w.node("192.0.2.1", l2tp2TestLAC(nil)), w.node("192.0.2.2", l2tp2TestLNS(nil))
	id := lac.open(t, "ISP")
	w.run(5 * time.Second)
	s := lac.sess[id]
	stop := l2tp2Msg(l2tpStopCCN).addU16(avpAssignedTunnel, true, id.Tunnel).add(avpResultCode, true, l2tpResult(1, 0, ""))
	stop.ID, stop.Ns, stop.Nr = uint32(s.PeerTunnel), 3, 2
	for _, p := range []l2tp2Path{
		{Local: netip.MustParseAddr("192.0.2.2"), Remote: netip.MustParseAddrPort("198.51.100.1:1701")},
		{Local: netip.MustParseAddr("192.0.2.2"), Remote: netip.MustParseAddrPort("192.0.2.1:1702")},
		{Local: netip.MustParseAddr("192.0.2.9"), Remote: netip.MustParseAddrPort("192.0.2.1:1701")},
		{VRF: "red", Local: netip.MustParseAddr("192.0.2.2"), Remote: netip.MustParseAddrPort("192.0.2.1:1701")},
	} {
		lns.e.Input(p, stop.encode(), w.now)
		if len(lns.sess) != 1 {
			t.Fatalf("%+v closed the tunnel", p)
		}
	}
	// random and damaged messages from the right address neither panic nor confuse it
	path := l2tp2Path{Local: netip.MustParseAddr("192.0.2.2"), Remote: netip.MustParseAddrPort("192.0.2.1:1701")}
	for i := range 20000 {
		b := stop.encode()
		if i%2 == 0 {
			m := l2tp2Msg(uint16(w.rnd.Intn(22))).addU16(avpAssignedSession, true, uint16(w.rnd.Intn(4)))
			m.ID, m.SID, m.Ns, m.Nr = uint32(s.PeerTunnel), uint16(w.rnd.Intn(3)), uint16(w.rnd.Intn(8)), uint16(w.rnd.Intn(8))
			b = m.encode()
		}
		b[w.rnd.Intn(len(b))] ^= byte(1 << w.rnd.Intn(8))
		lns.e.Input(path, b, w.now)
	}
}

// A new configuration ends only the tunnels of the groups that changed.
func TestL2TP2Groups(t *testing.T) {
	w := newL2TP2Net(1, 0)
	lac := w.node("192.0.2.1", l2tp2TestLAC(nil), l2tp2TestLAC(func(g *l2tp2Group) { g.Name, g.Host = "TWO", "lac2" }))
	any, named := l2tp2TestLNS(nil), l2tp2TestLNS(func(g *l2tp2Group) { g.Name, g.From = "NAMED", "LAC2" })
	lns := w.node("192.0.2.2", any, named)
	lac.open(t, "ISP")
	lac.open(t, "TWO")
	w.run(5 * time.Second)
	got := []string{}
	for _, s := range lns.sess {
		got = append(got, s.Group)
	}
	slices.Sort(got)
	if fmt.Sprint(got) != "[NAMED VPN]" {
		t.Fatalf("groups %v", got)
	}
	// a new password and hello interval are for the next tunnels
	any.Hello++
	any.Secret, any.Sessions = "another", 1
	lns.e.SetGroups([]l2tp2Group{any, named}, w.now)
	w.run(200 * time.Second)
	if len(lns.sess) != 2 || len(lac.sess) != 2 {
		t.Fatalf("%d sessions left, want both", len(lns.sess))
	}
	any.Key = "other PPP settings"
	lns.e.SetGroups([]l2tp2Group{any, named}, w.now)
	w.run(5 * time.Second)
	if len(lns.sess) != 1 || len(lac.sess) != 1 {
		t.Fatalf("%d sessions left, want one", len(lns.sess))
	}
	st, _ := lns.e.Status()
	if len(st) != 1 || st[0].Group != "NAMED" || st[0].PeerName != "lac2" || !st[0].Auth || len(st[0].Sessions) != 1 {
		t.Fatalf("status %+v", st)
	}
}
