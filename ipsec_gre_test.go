package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	mrand "math/rand"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// Protected GRE tunnels: the engine with many peers, NHRP on top of it, and the
// configuration.

func greEdit(f func(int, *ikeConnConf)) func(int, *ikeConnConf) {
	return func(i int, c *ikeConnConf) {
		c.GRE, c.Transport, c.V4, c.V6, c.IfID, c.Keys = true, true, true, false, 0, []uint32{42}
		if f != nil {
			f(i, c)
		}
	}
}

func (n *ikeNet) grePolicy(i int) ipsecPolicies {
	for _, p := range n.ends[i].k.policies {
		return p
	}
	return ipsecPolicies{}
}

func TestIKEPointToPointGRE(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nat       string
		edit      func(int, *ikeConnConf)
		transport bool
		refused   string // by end 1
	}{
		{"transport", "", nil, true, ""},
		{"tunnel", "", func(_ int, c *ikeConnConf) { c.Transport = false }, false, ""},
		{"one end wants tunnel mode", "", func(i int, c *ikeConnConf) { c.Transport = i == 0 }, false, ""},
		{"the other end wants tunnel mode", "", func(i int, c *ikeConnConf) { c.Transport = i == 1 }, false, ""},
		{"transport behind a NAT", "203.0.113.7", nil, true, ""},
		{"transport, forced encapsulation", "", func(i int, c *ikeConnConf) { c.ForceEncap = true }, true, ""},
		{"transport is required", "", func(i int, c *ikeConnConf) { c.Transport, c.NeedTransport = i == 1, i == 1 }, false, "requires transport mode"},
		{"tunnel behind a NAT", "203.0.113.7", func(_ int, c *ikeConnConf) { c.Transport = false }, false, "needs transport mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edit := greEdit(func(i int, c *ikeConnConf) {
				c.Passive = i == 1
				c.Life.Child, c.Life.IKE = 3*time.Minute, 10*time.Minute
				if tc.edit != nil {
					tc.edit(i, c)
				}
			})
			n := newIKEPair(t, 7, func(_ int, c *ikeConnConf) { c.Disabled = true })
			if tc.nat != "" {
				n.nat = netip.MustParseAddr(tc.nat)
			}
			n.ends[0].configure(edit)
			n.ends[1].configure(edit)
			if tc.refused != "" {
				n.run(30 * time.Second)
				if e := n.ends[1].conn().lastErr; !strings.Contains(e, tc.refused) || len(n.ends[1].k.sas) != 0 {
					t.Fatal(e)
				}
				return
			}
			n.until(20*time.Second, "one SA and traffic", n.settled)
			n.ends[0].k.gaps, n.ends[1].k.gaps = 0, 0
			for range 1800 {
				n.run(time.Second)
				if !n.works() {
					t.Fatalf("interrupted\n%s", n.ends[0].log)
				}
			}
			if n.ends[0].k.gaps+n.ends[1].k.gaps != 0 {
				t.Error("moments without an outbound SA")
			}
			for i := range n.ends {
				p, s := n.grePolicy(i), espSA{}
				if s, _ = n.ends[i].outbound(); s.Reqid == 0 || s.IfID != 0 || s.Transport != tc.transport {
					t.Errorf("end %d: %+v", i, s)
				}
				remote := n.ends0(1 - i)
				if p.Reqid != s.Reqid || p.Transport != tc.transport || p.Host != remote || s.SelSrc != n.ends[i].addr || s.SelDst != remote || !slices.Equal(p.Keys, []uint32{42}) {
					t.Errorf("end %d: policy %+v for SA %+v", i, p, s)
				}
			}
			n.ends[0].e.Shutdown()
			n.run(ikeOldInbound + ikeOldOutbound) // the peer may just have replaced an SA
			if len(n.ends[0].k.policies)+len(n.ends[0].k.sas)+len(n.ends[1].k.policies)+len(n.ends[1].k.sas) != 0 {
				t.Errorf("left in the kernel after a shutdown: %d SAs, %v; %d SAs, %v %v\nlog 1:\n%s", len(n.ends[0].k.sas), n.ends[0].k.policies, len(n.ends[1].k.sas), n.ends[1].k.policies, n.ends[1].conn().sas, n.ends[1].log)
			}
		})
	}
}

// ---------------------------------------------------------------- a DMVPN

// dmNet is a network of routers with IKE, NHRP and a kernel that carries GRE only as
// xfrm_gre.go sets it up.
type dmNet struct {
	steps int
	t     testing.TB
	now   time.Time
	rnd   *mrand.Rand
	nodes []*dmNode
	queue []dmFlight
	loss  float64
	clear int // GRE packets that the shields stopped
}

type dmFlight struct {
	at  time.Time
	to  *dmNode
	ike ikePacket
	gre *dmGRE
}

type dmGRE struct {
	from  *dmNode
	sa    espSA
	inner netip.Addr // tunnel mode: the destination inside
	nhrp  []byte
}

type dmNode struct {
	slow      int // ticks only every so many steps
	*nhrpNode     // neighbours, routes; its nbma is the router's own address
	net       *dmNet
	name      string
	pub       netip.Addr // of the NAT it is behind
	ports     map[uint16]uint16
	ike       *ikeEngine
	k         *fakeXFRM
	conf      ikeConnConf
	log       *bytes.Buffer
	off       bool
	blocked   map[netip.Addr]bool // no IKE and ESP to these
}

func (d *dmNode) send(pkt []byte, nbma netip.Addr) error {
	d.net.gre(d, nbma, pkt)
	return nil
}

func (d *dmNode) seen() netip.Addr {
	if d.pub.IsValid() {
		return d.pub
	}
	return d.nbma
}

// reach finds who gets a datagram, and with which ports.
func (n *dmNet) reach(from *dmNode, src, dst netip.AddrPort) (to *dmNode, asSrc, asDst netip.AddrPort) {
	asSrc, asDst = src, dst
	if from.pub.IsValid() {
		if from.ports[src.Port()] == 0 {
			from.ports[src.Port()] = uint16(20000 + n.rnd.Intn(20000))
		}
		asSrc = netip.AddrPortFrom(from.pub, from.ports[src.Port()])
	}
	if from.blocked[dst.Addr()] {
		return nil, src, dst
	}
	for _, d := range n.nodes {
		if !d.pub.IsValid() && d.nbma == dst.Addr() {
			return d, asSrc, asDst
		}
		for in, out := range d.ports {
			if d.pub == dst.Addr() && out == dst.Port() {
				return d, asSrc, netip.AddrPortFrom(d.nbma, in)
			}
		}
	}
	return nil, asSrc, asDst
}

func (n *dmNet) later(f dmFlight) {
	if n.rnd.Float64() >= n.loss {
		f.at = n.now.Add(time.Duration(5+n.rnd.Intn(20)) * time.Millisecond)
		n.queue = append(n.queue, f)
	}
}

// gre is the sending kernel: the protect policy of the peer, or the shield.
func (n *dmNet) gre(from *dmNode, nbma netip.Addr, nhrp []byte) bool {
	p, ok := from.k.policies["Tunnel0|"+nbma.String()]
	if !ok {
		n.clear++
		return false
	}
	var best *espSA
	for id, s := range from.k.sas {
		if !s.In && s.Reqid == p.Reqid && (best == nil || from.k.born[id].After(from.k.born[xkey(best.Dst, best.SPI)])) {
			best = &s
		}
	}
	if best == nil {
		n.clear++
		return false
	}
	if best.SelDst != nbma || best.SelSrc != from.nbma || best.Transport != p.Transport {
		n.t.Fatalf("%s: SA %+v does not fit policy %+v", from.name, best, p)
	}
	sp, dp := best.SPort, best.DPort
	if !best.Encap {
		sp, dp = 50, 50
	}
	to, _, _ := n.reach(from, netip.AddrPortFrom(from.nbma, sp), netip.AddrPortFrom(best.Dst, dp))
	from.k.use[xkey(best.Dst, best.SPI)].Packets++
	if to == nil {
		return false
	}
	g := dmFlight{to: to, gre: &dmGRE{from: from, sa: *best, inner: nbma, nhrp: bytes.Clone(nhrp)}}
	if nhrp == nil { // data: at once
		return n.arrive(g).IsValid()
	}
	n.later(g)
	return true
}

// arrive is the receiving kernel; it returns the address the packet comes from.
func (n *dmNet) arrive(f dmFlight) netip.Addr {
	g, d := f.gre, f.to
	in, ok := d.k.sas[xkey(d.nbma, g.sa.SPI)]
	if !ok || !bytes.Equal(in.Encr, g.sa.Encr) || d.off {
		return netip.Addr{}
	}
	src, dst := g.from.seen(), d.nbma
	if !in.Transport {
		src, dst = g.from.nbma, g.inner
	}
	if in.SelSrc != src || in.SelDst != dst {
		return netip.Addr{} // XfrmInStateMismatch
	}
	p, ok := d.k.policies["Tunnel0|"+src.String()]
	if !ok || p.Reqid != in.Reqid || p.Transport != in.Transport {
		return netip.Addr{} // XfrmInTmplMismatch
	}
	d.k.use[xkey(d.nbma, g.sa.SPI)].Packets++
	return src
}

func (n *dmNet) run(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); {
		next := n.now.Add(100 * time.Millisecond)
		for {
			sort.SliceStable(n.queue, func(a, b int) bool { return n.queue[a].at.Before(n.queue[b].at) })
			if len(n.queue) == 0 || n.queue[0].at.After(next) {
				break
			}
			f := n.queue[0]
			n.queue = n.queue[1:]
			n.now = f.at
			switch {
			case f.to.off:
			case f.gre == nil:
				f.to.ike.Input(f.ike)
			default:
				if src := n.arrive(f); src.IsValid() {
					f.to.e.handle(f.gre.nhrp, src, n.now)
				}
			}
		}
		n.now = next
		for _, d := range n.nodes {
			if n.steps++; !d.off && (d.slow == 0 || n.steps/len(n.nodes)%d.slow == 0) {
				d.ike.Tick()
				d.e.tick(n.now) // every second in the router, and at once when an SA changes
			}
		}
	}
}

func (n *dmNet) until(d time.Duration, what string, ok func() bool) {
	n.t.Helper()
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	if !ok() {
		s := ""
		for _, d := range n.nodes {
			s += fmt.Sprintf("%s: neigh %v routes %v waits %d\npolicies %v\n%s\n", d.name, d.neigh, d.routes, len(d.e.waits), d.k.policies, d.log)
		}
		n.t.Fatalf("not within %v: %s\n%s", d, what, s)
	}
}

// path sends a packet for an address behind some node and says who carries it.
func (n *dmNet) path(from *dmNode, to string) string {
	a := netip.MustParseAddr(to)
	out, at := []string{from.name}, from
	var came netip.Addr
	for range 5 {
		best, nh, via := netip.Prefix{}, netip.Addr{}, false
		for p, r := range at.rib {
			if p.Contains(a) && (!best.IsValid() || p.Bits() > best.Bits()) {
				best, via = p, r[1].(bool)
				nh, _ = r[0].(netip.Addr)
			}
		}
		for p, r := range at.routes {
			if p.Contains(a) && p.Bits() >= best.Bits() {
				best, nh, via = p, r, true
			}
		}
		if !via {
			return strings.Join(out, " ")
		}
		if came.IsValid() {
			pkt := make([]byte, 28)
			pkt[0] = 0x45
			copy(pkt[12:], from.lan().AsSlice())
			copy(pkt[16:], a.AsSlice())
			at.e.forwarded(pkt, came, n.now)
		}
		if !nh.IsValid() {
			nh = a
		}
		nbma, ok := at.neigh[nh]
		if !ok {
			at.missing = append(at.missing, nh)
			return strings.Join(append(out, "unresolved"), " ")
		}
		if !n.gre(at, nbma, nil) {
			return strings.Join(append(out, "dropped"), " ")
		}
		for _, d := range n.nodes {
			if _, ok := at.k.policies["Tunnel0|"+nbma.String()]; ok && (d.seen() == nbma || d.nbma == nbma) {
				came = at.seen()
				if !d.k.sas[xkey(d.nbma, 0)].In && len(d.neigh) > 0 {
					for _, x := range d.neigh {
						if x == at.nbma {
							came = x
						}
					}
				}
				at = d
				break
			}
		}
		out = append(out, at.name)
	}
	return strings.Join(out, " ") + " ..."
}

func (d *dmNode) lan() netip.Addr {
	for p, r := range d.rib {
		if !r[1].(bool) {
			return p.Addr().Next()
		}
	}
	return netip.Addr{}
}

const dmPSK = "one key for the whole network"

// newDM is a hub (192.0.2.1) and spokes; nat gives some spokes the address of a NAT.
func newDM(t testing.TB, seed int64, spokes int, phase3, transport bool, nat map[int]string) *dmNet {
	n := &dmNet{t: t, now: time.Unix(1800000000, 0), rnd: mrand.New(mrand.NewSource(seed))}
	a, pf := netip.MustParseAddr, netip.MustParsePrefix
	hubRIB := map[netip.Prefix][2]any{}
	for i := 1; i <= spokes; i++ {
		hubRIB[pf(fmt.Sprintf("10.%d.0.0/24", i))] = [2]any{a(fmt.Sprintf("10.255.0.%d", i+1)), true}
	}
	for i := 0; i <= spokes; i++ {
		d := &dmNode{net: n, name: fmt.Sprintf("s%d", i), ports: map[uint16]uint16{}, log: &bytes.Buffer{}, blocked: map[netip.Addr]bool{},
			nhrpNode: &nhrpNode{nbma: a(fmt.Sprintf("192.0.2.%d", i+1)), neigh: map[netip.Addr]netip.Addr{}, routes: map[netip.Prefix]netip.Addr{}}}
		cfg := NHRPConfig{NetworkID: 1, Holdtime: 120, Shortcut: phase3, NHS: []NHRPServer{{"10.255.0.1", "192.0.2.1"}}}
		if i == 0 {
			d.name, d.rib, cfg = "hub", hubRIB, NHRPConfig{NetworkID: 1, Holdtime: 120, Redirect: phase3}
		} else {
			d.rib = map[netip.Prefix][2]any{pf(fmt.Sprintf("10.%d.0.0/24", i)): {netip.Addr{}, false}}
			for j := 1; j <= spokes; j++ {
				if j == i {
					continue
				}
				if phase3 {
					d.rib[pf("10.0.0.0/8")] = [2]any{a("10.255.0.1"), true}
				} else { // the routing protocol gives the other spoke as next hop
					d.rib[pf(fmt.Sprintf("10.%d.0.0/24", j))] = [2]any{a(fmt.Sprintf("10.255.0.%d", j+1)), true}
				}
			}
		}
		d.rib[pf("10.255.0.0/24")] = [2]any{netip.Addr{}, true}
		if s := nat[i]; s != "" {
			d.pub, d.nbma = a(s), a(fmt.Sprintf("192.168.%d.2", i))
		}
		d.k = &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{},
			born: map[string]time.Time{}, now: func() time.Time { return n.now }, t: t}
		d.ike = newIKEEngine(ikeEnv{Now: func() time.Time { return n.now }, Rand: n.rnd, Kernel: d.k,
			Local: func(*ikeConnConf) (netip.Addr, error) { return d.nbma, nil },
			Send: func(p ikePacket) {
				if p.Keepalive {
					return
				}
				if to, src, dst := n.reach(d, p.Local, p.Remote); to != nil {
					n.later(dmFlight{to: to, ike: ikePacket{Local: dst, Remote: src, Data: bytes.Clone(p.Data)}})
				}
			},
			Log: slog.New(slog.NewTextHandler(d.log, nil))})
		c := testIKEConf()
		c.Name, c.IfID, c.V6, c.GRE, c.Dynamic, c.Transport, c.Keys = "Tunnel0", 0, false, true, true, transport, []uint32{7}
		c.PSKLocal, c.PSKRemote = nil, nil
		c.LocalID = ikeID{ikeIDFQDN, d.name + ".example.com"}
		c.RemoteIDs = []ikeIDMatch{{Dom: "example.com"}}
		c.Ring = []ikeRingKey{{Name: "all", Net: pf("0.0.0.0/0"), Local: secretBytes(dmPSK), Remote: secretBytes(dmPSK)}}
		d.conf = c
		d.start(cfg, i)
		n.nodes = append(n.nodes, d)
	}
	return n
}

func (d *dmNode) start(cfg NHRPConfig, i int) {
	c := d.conf
	c.Ring = slices.Clone(c.Ring)
	for j := range c.Ring {
		c.Ring[j].Local, c.Ring[j].Remote = slices.Clone(c.Ring[j].Local), slices.Clone(c.Ring[j].Remote)
	}
	d.ike.Configure([]ikeConnConf{c}, d.ike.glob)
	if i >= 0 {
		d.e = newNHRPEngine("Tunnel0", cfg, netip.PrefixFrom(netip.MustParseAddr(fmt.Sprintf("10.255.0.%d", i+1)), 24), d.nbma, true, netip.Addr{}, d, d.net.now)
		d.e.sec = nhrpIPsec{func() *ikeEngine { return d.ike }, "Tunnel0"}
	}
}

func (n *dmNet) registered() bool {
	for _, d := range n.nodes[1:] {
		if !d.e.nhs[0].up || len(n.nodes[0].neigh) < len(n.nodes)-1 {
			return false
		}
	}
	return true
}

// follow sends traffic every second until it takes a path.
func (n *dmNet) follow(from *dmNode, to, want string, d time.Duration) (drops int) {
	n.t.Helper()
	got := ""
	n.until(d, from.name+" to "+to+" by "+want, func() bool {
		got = n.path(from, to)
		if strings.Contains(got, "dropped") {
			drops++
		}
		return got == want
	})
	return drops
}

func TestDMVPNProtected(t *testing.T) {
	for _, tc := range []struct {
		name              string
		phase3, transport bool
		nat               map[int]string
		direct            bool
	}{
		{"phase 2, transport", false, true, nil, true},
		{"phase 2, tunnel", false, false, nil, true},
		{"phase 3, transport", true, true, nil, true},
		{"phase 3, tunnel", true, false, nil, true},
		{"phase 3, transport, one spoke behind a NAT", true, true, map[int]string{1: "203.0.113.1"}, true},
		{"phase 3, transport, the other behind a NAT", true, true, map[int]string{2: "203.0.113.2"}, true},
		{"phase 3, tunnel, one spoke behind a NAT", true, false, map[int]string{1: "203.0.113.1"}, true},
		{"phase 3, tunnel, the other behind a NAT", true, false, map[int]string{2: "203.0.113.2"}, true},
		{"phase 2, transport, one spoke behind a NAT", false, true, map[int]string{1: "203.0.113.1"}, true},
		{"phase 3, transport, both behind NATs", true, true, map[int]string{1: "203.0.113.1", 2: "203.0.113.2"}, false},
		{"phase 3, tunnel, both behind one NAT", true, false, map[int]string{1: "203.0.113.1", 2: "203.0.113.1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for seed := range int64(5) {
				n := newDM(t, seed, 2, tc.phase3, tc.transport, tc.nat)
				s1, s2 := n.nodes[1], n.nodes[2]
				n.until(30*time.Second, "registration", n.registered)
				if n.clear != 0 {
					t.Errorf("%d GRE packets sent before there was an SA", n.clear)
				}
				if !tc.direct {
					for range 100 {
						if p := n.path(s1, "10.2.0.9"); p != "s1 hub s2" {
							t.Fatal(p)
						}
						n.run(time.Second)
					}
					continue
				}
				n.until(5*time.Second, "a way", func() bool { return !strings.Contains(n.path(s1, "10.2.0.9"), "unresolved") })
				if d := n.follow(s1, "10.2.0.9", "s1 s2", 20*time.Second); d != 0 {
					t.Errorf("seed %d: %d packets dropped until the spokes had an SA", seed, d)
				}
				n.follow(s2, "10.1.0.9", "s2 s1", 20*time.Second)
				// one IKE SA between them, whoever began
				n.run(10 * time.Second)
				count := 0
				for _, c := range s1.ike.conns {
					if c.peer.Data == "s2.example.com" {
						count += len(c.sas)
					}
				}
				if count != 1 {
					t.Errorf("seed %d: %d IKE SAs between the spokes\n%s", seed, count, s1.log)
				}
				// without traffic the mapping expires, and the SA goes
				n.run(5 * time.Minute)
				for _, d := range []*dmNode{s1, s2} {
					if len(d.k.policies) != 1 || len(d.k.sas) != 2 || len(d.routes) != 0 || len(d.ike.conns) != 2 {
						t.Errorf("%s keeps %v, %d SAs, %v, %d connections", d.name, d.k.policies, len(d.k.sas), d.routes, len(d.ike.conns))
					}
				}
				if !n.registered() {
					t.Error("the hub went as well")
				}
			}
		})
	}
}

// A spoke that cannot reach another keeps using the hub, and tries again later.
func TestDMVPNSpokeWithoutSA(t *testing.T) {
	for _, phase3 := range []bool{false, true} {
		n := newDM(t, 3, 2, phase3, true, nil)
		s1, s2 := n.nodes[1], n.nodes[2]
		n.until(30*time.Second, "registration", n.registered)
		s1.blocked[s2.nbma], s2.blocked[s1.nbma] = true, true
		n.path(s1, "10.2.0.9")
		n.run(3 * time.Second)
		tries := 0
		for i := range 600 {
			if p := n.path(s1, "10.2.0.9"); p != "s1 hub s2" && i > 0 && p != "s1 unresolved" {
				t.Fatalf("after %d s: %s", i, p)
			}
			n.run(time.Second)
			tries = int(s1.e.stats["peers without an SA"])
		}
		if tries < 2 || tries > 6 {
			t.Errorf("phase 3 %v: %d attempts in 10 minutes", phase3, tries)
		}
		s1.blocked, s2.blocked = nil, nil
		n.follow(s1, "10.2.0.9", "s1 s2", 4*time.Minute)
	}
}

// The spokes find their way back after a hub that restarts, and drop a spoke that went.
func TestDMVPNRestarts(t *testing.T) {
	n := newDM(t, 4, 3, true, true, map[int]string{3: "203.0.113.3"})
	hub, s1, s2 := n.nodes[0], n.nodes[1], n.nodes[2]
	n.until(30*time.Second, "registration", n.registered)
	n.path(s1, "10.2.0.9")
	n.follow(s1, "10.2.0.9", "s1 s2", 20*time.Second)
	hub.off = true
	n.run(2 * time.Minute)
	if s1.e.nhs[0].up {
		t.Error("a dead hub is still up")
	}
	hub.k.sas, hub.k.policies, hub.neigh = map[string]espSA{}, map[string]ipsecPolicies{}, map[netip.Addr]netip.Addr{}
	hub.ike = newIKEEngine(hub.ike.env)
	hub.off = false
	hub.start(hub.e.cfg, 0)
	n.until(3*time.Minute, "back after the hub's restart", n.registered)
	n.follow(s1, "10.2.0.9", "s1 s2", 30*time.Second)
	s2.off = true
	n.until(80*time.Second, "the shortcut gone with its SA", func() bool { return len(s1.routes) == 0 })
	if _, ok := s1.neigh[netip.MustParseAddr("10.255.0.3")]; ok && s1.neigh[netip.MustParseAddr("10.255.0.3")] == s2.nbma {
		t.Error("the neighbour of a dead spoke stays")
	}
}

// A spoke that registers late, as FRR does when its tunnel comes up after the SA: the hub
// ends the SA nobody uses, and gives each later one the same time.
func TestDMVPNLateRegistration(t *testing.T) {
	n := newDM(t, 12, 2, true, true, nil)
	hub, late := n.nodes[0], n.nodes[1]
	hub.e.cfg.Auth, n.nodes[2].e.cfg.Auth = "k", "k"
	n.run(5 * time.Minute)
	if n.registered() || len(hub.neigh) != 1 {
		t.Fatal("this test registers nothing late")
	}
	if ups := strings.Count(hub.log.String(), "msg=\"ike sa up\""); ups < 3 || ups > 8 {
		t.Errorf("%d IKE SAs in 5 minutes", ups)
	}
	start, before := n.now, strings.Count(hub.log.String(), "msg=\"ike sa up\"")
	// strongSwan connects again at once, while the hub still waits for the answer to its Delete
	hub.slow = 5
	eager := func() {
		for _, c := range late.ike.conns {
			if len(c.sas) == 0 {
				c.next = time.Time{}
			}
		}
	}
	for ups := 0; ups < 3; ups = strings.Count(hub.log.String(), "msg=\"ike sa up\"") - before {
		eager()
		n.run(100 * time.Millisecond)
		if n.now.Sub(start) > 5*time.Minute {
			break
		}
	}
	if d := n.now.Sub(start); d < 90*time.Second {
		t.Errorf("3 more IKE SAs in %s: the later ones do not get their time", d)
	}
	late.e.cfg.Auth = "k"
	n.until(90*time.Second, "registration", n.registered)
}

// Whatever happens in the network, everything comes back and nothing is left over.
func TestDMVPNRandomEvents(t *testing.T) {
	for seed := range int64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			n := newDM(t, seed, 4, seed%2 == 0, seed%3 != 0, map[int]string{4: "203.0.113.4"})
			n.until(30*time.Second, "registration", n.registered)
			for range 150 {
				i, j := 1+n.rnd.Intn(4), 1+n.rnd.Intn(4)
				d := n.nodes[i]
				switch n.rnd.Intn(7) {
				case 0:
					d.ike.Clear("Tunnel0", n.rnd.Intn(2) == 0)
				case 1:
					n.loss = float64(n.rnd.Intn(3)) / 5
				case 2:
					o := n.nodes[j]
					d.blocked[o.seen()] = !d.blocked[o.seen()]
				case 3:
					d.off = !d.off
				default:
					if !d.off && i != j {
						n.path(d, fmt.Sprintf("10.%d.0.9", j))
					}
				}
				n.run(time.Duration(n.rnd.Intn(8000)) * time.Millisecond)
			}
			n.loss = 0
			for _, d := range n.nodes {
				d.off, d.blocked = false, map[netip.Addr]bool{}
			}
			n.until(6*time.Minute, "back", n.registered)
			n.run(6 * time.Minute)
			for _, d := range n.nodes {
				want := 1
				if d.name == "hub" {
					want = 4
				}
				if len(d.k.policies) != want || len(d.k.sas) != 2*want || len(d.ike.conns) != want+1 || len(d.e.waits) != 0 {
					t.Errorf("%s: %d policies, %d SAs, %d connections, %d waiting; %d wanted\n%s", d.name, len(d.k.policies), len(d.k.sas), len(d.ike.conns), len(d.e.waits), want, d.log)
				}
			}
		})
	}
}

// Who may connect: the identity must match the profile and prove its key.
func TestDMVPNKeys(t *testing.T) {
	a, pf := netip.MustParseAddr, netip.MustParsePrefix
	fqdn := func(s string) ikeID { return ikeID{ikeIDFQDN, s} }
	ring := []ikeRingKey{{Name: "all", Net: pf("0.0.0.0/0")}, {Name: "net", Net: pf("192.0.2.0/24")}, {Name: "s2", ID: ikeIDMatch{ID: fqdn("s2.example.com")}}, {Name: "host", Net: pf("192.0.2.9/32")}}
	id := fqdn("s2.example.com")
	for _, x := range []struct {
		addr, want string
		id         *ikeID
	}{{"192.0.2.3", "s2", &id}, {"192.0.2.9", "host", &id}, {"192.0.2.3", "net", nil}, {"198.51.100.1", "all", nil}, {"198.51.100.1", "s2", &id}} {
		if k := pickKey(ring, a(x.addr), x.id, nil); k == nil || k.Name != x.want {
			t.Errorf("%s %v: %+v, want %s", x.addr, x.id, k, x.want)
		}
	}
	if k := pickKey(ring[2:3], a("192.0.2.3"), nil, []ikeIDMatch{{Any: true}}); k != nil {
		t.Error("a key for an identity that the profile does not name")
	}
	for name, edit := range map[string]func(c *ikeConnConf){
		"another key":      func(c *ikeConnConf) { c.Ring[0].Local = secretBytes("something else entirely") },
		"another identity": func(c *ikeConnConf) { c.LocalID = fqdn("s1.example.org") },
	} {
		n := newDM(t, 5, 2, true, true, nil)
		edit(&n.nodes[1].conf)
		n.nodes[1].start(NHRPConfig{}, -1)
		n.run(time.Minute)
		if len(n.nodes[1].k.sas) != 0 || len(n.nodes[0].k.sas) != 2 || !n.nodes[2].e.nhs[0].up {
			t.Errorf("%s: %d SAs at the spoke, %d at the hub", name, len(n.nodes[1].k.sas), len(n.nodes[0].k.sas))
		}
		if st, stats := n.nodes[0].ike.Status(); stats.AuthFailed == 0 || !slices.ContainsFunc(st, func(s IPsecTunnelStatus) bool { return s.State == "LISTENING" && s.Error != "" }) {
			t.Errorf("%s: the hub does not say: %+v", name, st)
		}
	}
	// a keyring without a key for the peer refuses it, also a peer with an empty key
	n := newDM(t, 6, 1, true, true, nil)
	n.nodes[0].conf.Ring = []ikeRingKey{{Name: "other", Net: pf("203.0.113.0/24"), Local: secretBytes("x"), Remote: secretBytes("x")}}
	n.nodes[0].start(NHRPConfig{}, -1)
	n.nodes[1].conf.Ring[0].Local = secretBytes{}
	n.nodes[1].start(NHRPConfig{}, -1)
	n.run(30 * time.Second)
	if len(n.nodes[0].k.sas) != 0 {
		t.Error("a peer without a key was accepted")
	}
}

// Behind a NAT with tunnel mode a spoke says which address its GRE has; it cannot say
// that of another peer.
func TestDMVPNClaimedAddress(t *testing.T) {
	n := newDM(t, 8, 3, true, false, map[int]string{2: "203.0.113.2", 3: "203.0.113.2"})
	n.nodes[3].off = true
	n.until(30*time.Second, "two spokes", func() bool { return len(n.nodes[0].neigh) == 2 })
	n.run(5 * time.Second)
	thief := n.nodes[3]
	for _, claim := range []netip.Addr{n.nodes[1].nbma, n.nodes[2].nbma} {
		thief.off, thief.nbma = false, claim
		thief.ike = newIKEEngine(thief.ike.env)
		thief.k.sas, thief.k.policies = map[string]espSA{}, map[string]ipsecPolicies{}
		thief.start(NHRPConfig{}, -1)
		n.run(20 * time.Second)
		if len(thief.k.sas) != 0 || n.nodes[0].k.policies["Tunnel0|"+claim.String()].Reqid == 0 {
			t.Errorf("%s was taken over: %d SAs", claim, len(thief.k.sas))
		}
		for _, c := range n.nodes[0].ike.conns {
			if c.host == claim && c.peer.Data == "s3.example.com" {
				t.Errorf("%s belongs to %s", claim, c.peer)
			}
		}
	}
}

func TestIKETemplateFlood(t *testing.T) {
	n := newDM(t, 9, 1, true, true, nil)
	n.until(20*time.Second, "registration", n.registered)
	hub := n.nodes[0]
	first := ikeDHOffer(t, n.nodes[1].ike)
	for i := range 2000 {
		m := bytes.Clone(first)
		binary.BigEndian.PutUint64(m, uint64(i+1))
		hub.ike.Input(ikePacket{Local: netip.AddrPortFrom(hub.nbma, 500), Remote: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 500), Data: m})
	}
	if len(hub.ike.sas) > ikeCookieAt+2 || hub.ike.stats.Cookies == 0 {
		t.Fatalf("%d SAs, %d cookies", len(hub.ike.sas), hub.ike.stats.Cookies)
	}
	n.run(time.Minute)
	if len(hub.ike.conns) != 2 || !n.registered() {
		t.Errorf("%d connections stay", len(hub.ike.conns))
	}
}

// ikeDHOffer is a valid first message.
func ikeDHOffer(t *testing.T, e *ikeEngine) []byte {
	var out []byte
	env := e.env
	env.Send = func(p ikePacket) { out = p.Data }
	x := newIKEEngine(env)
	c := testIKEConf()
	c.Remote = netip.MustParseAddr("192.0.2.1")
	x.Configure([]ikeConnConf{c}, x.glob)
	for range 20 {
		x.Tick()
		x.conns["Tunnel1"].next = time.Time{}
	}
	if out == nil {
		t.Fatal("no message")
	}
	return out
}
