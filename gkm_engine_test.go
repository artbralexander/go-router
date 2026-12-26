package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log/slog"
	mrand "math/rand"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// gkmSim is a simulated network of key servers and members, with a clock. It loses,
// delays, reorders and repeats datagrams, and can cut a router off.
type gkmSim struct {
	t     testing.TB
	now   time.Time
	seed  int64
	rnd   *mrand.Rand // the network's
	nodes []*gkmNode
	queue []gkmFlight
	loss  float64
	dup   float64
	delay time.Duration
	seen  func(from, to *gkmNode, p ikePacket)
	drop  func(from, to *gkmNode, m gkmHead) bool
	// fair: the network loses datagrams at random, but never so many of one exchange that
	// the sender's tries run out. What then ends an IKE SA is not the network.
	fair map[gkmHead]int
}

// gkmHead is what a message's header says; as a key it stands for the whole exchange.
type gkmHead struct {
	i, r     ikeSPI
	id       uint32
	exchange uint8
	answer   bool
	byInit   bool // the request came from the initiator of the IKE SA
}

func gkmHeadOf(p ikePacket) gkmHead {
	m, err := parseIKE(p.Data)
	if err != nil {
		return gkmHead{}
	}
	return gkmHead{m.SPIi, m.SPIr, m.ID, m.Exchange, m.response(), (m.Flags&ikeFlagInitiator != 0) != m.response()}
}

// loses says whether this datagram gets lost. A lost datagram costs its sender one try.
func (n *gkmSim) loses(m gkmHead) bool {
	if n.rnd.Float64() >= n.loss {
		return false
	}
	if n.fair == nil {
		return true
	}
	most := ikeTries - 1
	if m.exchange == ikeInfo {
		most = ikeDPDTries - 1
	}
	m.answer = false
	if m.exchange == ikeSAInit {
		m.r = ikeSPI{}
	}
	if n.fair[m] >= most {
		return false
	}
	n.fair[m]++
	return true
}

// gkmRand gives a node its own random numbers, so that they do not depend on what the
// network and the others drew. crypto/ecdh reads one octet more or not, by chance, to keep
// callers from relying on its use of the reader: reading one octet changes nothing here.
type gkmRand struct {
	r    *mrand.Rand
	last byte
}

func (g *gkmRand) Read(p []byte) (int, error) {
	if len(p) == 1 {
		p[0] = g.last
		return 1, nil
	}
	n, err := g.r.Read(p)
	if n > 0 {
		g.last = p[n-1]
	}
	return n, err
}

type gkmFlight struct {
	at time.Time
	to *gkmNode
	p  ikePacket
}

type gkmNode struct {
	n       *gkmSim
	name    string
	addr    netip.Addr
	e       *ikeEngine
	rnd     *gkmRand
	log     *bytes.Buffer
	cut     bool
	back    time.Time // when it could last not be reached
	servers []gkmServerConf
	member  *gkmMemberConf
	life    ikeLife
	psk     map[netip.Addr]string // key server: the members' keys
	changed int
}

// gkmSeed0 is added to every seed: LAB_SEED=N runs the tests with other timings. With the
// seeds as they are, a test repeated a hundred times is the same run a hundred times.
var gkmSeed0, _ = strconv.ParseInt(os.Getenv("LAB_SEED"), 10, 64)

func newGKMSim(t testing.TB, seed int64) *gkmSim {
	seed += gkmSeed0 * 1000
	return &gkmSim{t: t, seed: seed, now: time.Unix(1800000000, 0), rnd: mrand.New(mrand.NewSource(seed)), delay: 40 * time.Millisecond}
}

func gkmTestLife() ikeLife {
	return ikeLife{IKE: 24 * time.Hour, Child: time.Hour, DPD: 30 * time.Second, DPDTry: 5 * time.Second}
}

func (n *gkmSim) add(name, addr string) *gkmNode {
	d := &gkmNode{n: n, name: name, addr: netip.MustParseAddr(addr), log: &bytes.Buffer{}, life: gkmTestLife(),
		rnd: &gkmRand{r: mrand.New(mrand.NewSource(n.seed<<8 + int64(len(n.nodes)) + 1))}}
	n.nodes = append(n.nodes, d)
	d.boot()
	return d
}

// boot starts the router's engine with nothing in it.
func (d *gkmNode) boot() {
	n := d.n
	d.e = newIKEEngine(ikeEnv{Now: func() time.Time { return n.now }, Rand: d.rnd, Ordered: true,
		Kernel:  gkmNoKernel{},
		Local:   func(*ikeConnConf) (netip.Addr, error) { return d.addr, nil },
		Send:    func(p ikePacket) { n.send(d, p) },
		Changed: func(string) { d.changed++ },
		Log: slog.New(slog.NewTextHandler(d.log, &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.String("t", n.now.Sub(time.Unix(1800000000, 0)).Truncate(time.Millisecond).String())
			}
			return a
		}}))})
	d.configure()
}

func (d *gkmNode) configure() {
	base := testIKEConf()
	base.IKE = []ikePropConf{base.IKE[0]}
	base.IKE[0].KeyWrap = []uint16{kw5649_256}
	base.ESP, base.Life = nil, d.life
	var conns []ikeConnConf
	var members []gkmMemberConf
	if d.servers != nil {
		c := base
		c.Name, c.Dynamic, c.GKM = "gkm key server", true, gkmConn{Server: true}
		c.PSKLocal, c.PSKRemote = nil, nil
		for a, k := range d.psk {
			c.Ring = append(c.Ring, ikeRingKey{Name: a.String(), Net: netip.PrefixFrom(a, 32), Local: secretBytes(k), Remote: secretBytes(k)})
		}
		slices.SortFunc(c.Ring, func(a, b ikeRingKey) int { return strings.Compare(a.Name, b.Name) })
		conns = append(conns, c)
	}
	if d.member != nil {
		c := base
		c.Name, c.Remote = gkmMemberConnName(d.member.Name), d.member.Servers[0]
		c.GKM = gkmConn{Member: d.member.Name, Servers: d.member.Servers}
		c.PSKLocal, c.PSKRemote = secretBytes("key of "+d.name), secretBytes("key of "+d.name)
		conns, members = append(conns, c), []gkmMemberConf{*d.member}
	}
	d.e.ConfigureGKM(d.servers, members)
	d.e.Configure(conns, d.e.glob)
}

func (n *gkmSim) send(from *gkmNode, p ikePacket) {
	if p.Keepalive || from.cut {
		return
	}
	if p.Local.Port() != gkmUDPPort || p.Remote.Port() != gkmUDPPort {
		n.t.Errorf("G-IKEv2 from %s to %s", p.Local, p.Remote)
	}
	i := slices.IndexFunc(n.nodes, func(d *gkmNode) bool { return d.addr == p.Remote.Addr() })
	if i < 0 {
		return
	}
	if n.seen != nil {
		n.seen(from, n.nodes[i], p)
	}
	head := gkmHeadOf(p)
	if n.drop != nil && n.drop(from, n.nodes[i], head) {
		return
	}
	q := ikePacket{Local: p.Remote, Remote: p.Local, Data: bytes.Clone(p.Data)}
	for {
		if !n.loses(head) {
			n.queue = append(n.queue, gkmFlight{n.now.Add(time.Duration(n.rnd.Int63n(int64(n.delay) + 1))), n.nodes[i], q})
		}
		if n.rnd.Float64() >= n.dup {
			return
		}
	}
}

const gkmTestStep = 100 * time.Millisecond

func (n *gkmSim) step() {
	next := n.now.Add(gkmTestStep)
	for {
		sort.SliceStable(n.queue, func(a, b int) bool { return n.queue[a].at.Before(n.queue[b].at) })
		if len(n.queue) == 0 || n.queue[0].at.After(next) {
			break
		}
		f := n.queue[0]
		n.queue = n.queue[1:]
		n.now = f.at
		if !f.to.cut {
			f.to.e.Input(f.p)
		}
	}
	n.now = next
	for _, d := range n.nodes {
		if d.cut {
			d.back = n.now
		}
		d.e.Tick()
	}
}

func (n *gkmSim) run(d time.Duration, each ...func()) {
	n.t.Helper()
	for end := n.now.Add(d); n.now.Before(end) && !n.t.Failed(); {
		n.step()
		for _, f := range each {
			f()
		}
	}
}

func (n *gkmSim) until(d time.Duration, what string, ok func() bool) {
	n.t.Helper()
	for end := n.now.Add(d); n.now.Before(end) && !ok(); {
		n.step()
	}
	if !ok() {
		n.t.Fatalf("not within %v: %s\n%s", d, what, n.logs())
	}
}

func (n *gkmSim) logs() string {
	var b strings.Builder
	for _, d := range n.nodes {
		fmt.Fprintf(&b, "--- %s\n%s", d.name, d.log)
	}
	return b.String()
}

func (d *gkmNode) mem() *gkmMember {
	if d.member == nil {
		return nil
	}
	return d.e.gkm.members[d.member.Name]
}

func (d *gkmNode) sends() uint32 {
	if g := d.mem().sending(d.n.now); g != nil {
		return g.policy.SAs[0].SPI
	}
	return 0
}

func (d *gkmNode) accepts(spi uint32) bool {
	return slices.ContainsFunc(d.mem().gens, func(g *gkmMemberGen) bool {
		return slices.ContainsFunc(g.policy.SAs, func(s gkmPolicySA) bool { return s.SPI == spi })
	})
}

// agree checks what the whole scheme is for: whatever a member sends now, every other
// member can decrypt, except one that could not be reached for a while.
func (n *gkmSim) agree(members []*gkmNode, grace time.Duration) func() {
	return func() {
		n.t.Helper()
		for _, a := range members {
			spi := a.sends()
			if spi == 0 {
				n.t.Fatalf("%v: %s has no key\n%s", n.now.Sub(time.Unix(1800000000, 0)), a.name, n.logs())
			}
			if a.cut || n.now.Sub(a.back) < grace {
				continue
			}
			for _, b := range members {
				if !b.cut && n.now.Sub(b.back) >= grace && !b.accepts(spi) {
					n.t.Fatalf("%v: %s sends with %08x, which %s does not have\n%s", n.now.Sub(time.Unix(1800000000, 0)), a.name, spi, b.name, n.logs())
				}
			}
		}
	}
}

var (
	gkmTestNets  = cmapBox{Local: netip.MustParsePrefix("10.0.0.0/8"), Remote: netip.MustParsePrefix("10.0.0.0/8")}
	gkmTestSSH   = cmapBox{Local: any4, Remote: any4, Proto: protoTCP, RPort: 22}
	gkmTestSuite = ikeSuite{Encr: ikeEncr{encrAESCBC, 256}, Integ: integSHA256}
)

func testGKMServer(life time.Duration) gkmServerConf {
	return gkmServerConf{Name: "G", ID: gkmNumberID(1234), SAs: []cmapBox{gkmTestNets}, Steps: []gkmStep{{gkmTestSSH, -1}, {gkmTestNets, 0}},
		Suite: gkmTestSuite, Life: life, Retry: 3 * time.Second, Tries: 10}
}

func (d *gkmNode) serve(c gkmServerConf) {
	c.Local = d.addr
	d.servers = []gkmServerConf{c}
	d.psk = map[netip.Addr]string{}
	for _, o := range d.n.nodes {
		if o != d {
			d.psk[o.addr] = "key of " + o.name
		}
	}
	d.configure()
}

func (d *gkmNode) join(servers ...*gkmNode) {
	d.member = &gkmMemberConf{Name: "G", ID: gkmNumberID(1234)}
	for _, s := range servers {
		d.member.Servers = append(d.member.Servers, s.addr)
	}
	d.configure()
}

// newGKMGroup is one key server with n members that have registered.
func newGKMGroup(t testing.TB, seed int64, members int, conf gkmServerConf) (*gkmSim, *gkmNode, []*gkmNode) {
	n := newGKMSim(t, seed)
	ks := n.add("ks", "192.0.2.100")
	var ms []*gkmNode
	for i := range members {
		ms = append(ms, n.add(fmt.Sprintf("m%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)))
	}
	ks.serve(conf)
	for _, m := range ms {
		m.join(ks)
	}
	n.until(2*time.Minute, "all members have a key", func() bool { return allHaveKeys(ms) })
	return n, ks, ms
}

func allHaveKeys(ms []*gkmNode) bool {
	return !slices.ContainsFunc(ms, func(m *gkmNode) bool { return m.sends() == 0 })
}

func (d *gkmNode) srv() *gkmServer { return d.e.gkm.servers["G"] }

func TestGKMRegister(t *testing.T) {
	n, ks, ms := newGKMGroup(t, 1, 3, testGKMServer(time.Hour))
	n.agree(ms, 0)()
	servers, _ := ks.e.GKMStatus()
	if len(servers) != 1 || len(servers[0].Members) != 3 || servers[0].Registrations != 3 || len(servers[0].Keys) != 1 {
		t.Fatalf("key server: %+v", servers)
	}
	k := ms[0].e.GKMPort("G")
	if !k.Known || len(k.Keys) != 1 || len(k.Flows) != 1 || k.Flows[0].Box != gkmTestNets || len(k.Items) != 2 || k.Items[0].Act != gkmPass || k.Items[0].Box != gkmTestSSH {
		t.Fatalf("policy of the member: %+v", k)
	}
	if other := ms[1].e.GKMPort("G"); !bytes.Equal(other.Keys[0].Encr, k.Keys[0].Encr) || !bytes.Equal(other.Keys[0].Integ, k.Keys[0].Integ) || len(k.Keys[0].Encr) != 32 {
		t.Error("the members have different keys")
	}
	_, st := ms[0].e.GKMStatus()
	if len(st) != 1 || st[0].State != "registered" || st[0].Server != "192.0.2.100" || len(st[0].Policy) != 2 {
		t.Errorf("member: %+v", st)
	}
	// no key in a log or in what is shown
	secret := func(where, text string) {
		for _, g := range ks.srv().gens {
			for _, k := range g.keys {
				for _, half := range [][]byte{k.Key[:16], k.Key[32:48]} {
					for _, form := range []string{string(half), hex.EncodeToString(half), strings.ToUpper(hex.EncodeToString(half)), fmt.Sprint(half)} {
						if strings.Contains(text, form) {
							t.Errorf("%s has a key", where)
						}
					}
				}
			}
		}
	}
	secret("a log", n.logs())
	secret("the status", fmt.Sprintf("%+v %+v", servers, st))
	secret("a printed key", fmt.Sprintf("%v %+v %#v %v", k.Keys, k.Keys, k, ks.srv().gens[0]))
}

// The heart of it: over hours, with a quarter of all datagrams lost, no member ever sends
// with a key that another does not have, and none is without a key.
func TestGKMRekeyLossy(t *testing.T) {
	for seed := range int64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			n, ks, ms := newGKMGroup(t, seed, 5, testGKMServer(time.Hour))
			n.loss, n.dup, n.delay = 0.25, 0.1, 900*time.Millisecond
			keys := map[uint32]bool{}
			n.run(8*time.Hour, n.agree(ms, 0), func() { keys[ms[0].sends()] = true })
			if len(keys) < 8 {
				t.Errorf("only %d keys were used in 8 hours", len(keys))
			}
			if s := ks.srv(); s.stats.acks < 5*8 {
				t.Errorf("%d rekeys acknowledged", s.stats.acks)
			}
		})
	}
}

// A member that is cut off at a rekey comes back after the others have moved on.
func TestGKMRekeyUnreachableMember(t *testing.T) {
	for _, gone := range []time.Duration{20 * time.Second, 4 * time.Minute, 20 * time.Minute, 3 * time.Hour} {
		t.Run(gone.String(), func(t *testing.T) {
			t.Parallel()
			n, ks, ms := newGKMGroup(t, 7, 4, testGKMServer(time.Hour))
			n.loss = 0.1
			lost := ms[3]
			seq := ks.srv().seq
			n.until(2*time.Hour, "the next rekey is near", func() bool { return n.now.After(ks.srv().newest().expires.Add(-ks.srv().conf.lead() - time.Second)) })
			lost.cut = true
			rest := n.agree(ms[:3], 0)
			n.run(gone, rest)
			if ks.srv().seq == seq && gone > time.Minute {
				t.Fatal("no rekey happened")
			}
			lost.cut = false
			back := n.now
			for lost.mem().newest() == nil || lost.mem().newest().policy.SAs[0].SPI != ks.srv().newest().keys[0].SPI {
				n.run(gkmTestStep, rest)
				if n.now.Sub(back) > 3*time.Minute {
					t.Fatalf("it has no new key after 3 minutes\n%s", n.logs())
				}
			}
			t.Logf("back after %v", n.now.Sub(back))
			n.run(3*time.Hour, n.agree(ms, 3*time.Minute))
		})
	}
}

// While the key server is away the group goes on until its keys end, and stops then.
func TestGKMServerLost(t *testing.T) {
	n, ks, ms := newGKMGroup(t, 3, 3, testGKMServer(time.Hour))
	ends := ks.srv().newest().expires
	ks.cut = true
	n.run(ends.Sub(n.now)-2*time.Second, n.agree(ms, 0)) // lifetimes are told in whole seconds
	n.run(5 * time.Second)
	for _, m := range ms {
		if k := m.e.GKMPort("G"); !k.Known || len(k.Items) != 2 || len(k.Keys) != 0 || len(k.Flows) != 0 {
			t.Fatalf("%s still has %+v", m.name, k)
		}
	}
	if _, st := ms[0].e.GKMStatus(); st[0].State != "registering" || st[0].LastError == "" {
		t.Errorf("status %+v", st)
	}
	ks.cut = false
	n.until(2*time.Minute, "keys again", func() bool { return allHaveKeys(ms) })
	n.run(time.Minute, n.agree(ms, 0))
}

// A key server that restarts has forgotten keys and members. They find out one by one and
// get new keys at different times, and must be able to talk to each other all the while.
func TestGKMServerRestart(t *testing.T) {
	for seed := range int64(5) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			n, ks, ms := newGKMGroup(t, seed, 5, testGKMServer(time.Hour))
			// a member whose liveness check loses every try is away for a moment, which may be
			// when the members are counted
			n.loss, n.fair = 0.1, map[gkmHead]int{}
			n.run(time.Duration(n.rnd.Intn(3500))*time.Second, n.agree(ms, 0))
			old := ms[0].sends()
			ks.boot()
			n.run(10*time.Minute, n.agree(ms, 0))
			if ms[0].sends() == old || len(ks.srv().status(n.now).Members) != 5 {
				t.Errorf("the members did not register again\n%s", n.logs())
			}
			n.run(3*time.Hour, n.agree(ms, 0))
		})
	}
}

func TestGKMServersInTurn(t *testing.T) {
	n := newGKMSim(t, 5)
	k1, k2 := n.add("ks1", "192.0.2.100"), n.add("ks2", "192.0.2.101")
	m := n.add("m1", "192.0.2.1")
	k1.serve(testGKMServer(time.Hour))
	k2.serve(testGKMServer(time.Hour))
	k1.cut = true
	m.join(k1, k2)
	n.until(time.Minute, "a key from the second", func() bool { return m.sends() != 0 })
	if _, st := m.e.GKMStatus(); st[0].Server != "192.0.2.101" {
		t.Errorf("registered at %s", st[0].Server)
	}
	k1.cut, k2.cut = false, true
	n.until(5*time.Minute, "registered at the first", func() bool {
		_, st := m.e.GKMStatus()
		return st[0].State == "registered" && st[0].Server == "192.0.2.100"
	})
	if m.sends() == 0 {
		t.Error("no key")
	}
}

func TestGKMAuthorization(t *testing.T) {
	conf := testGKMServer(time.Hour)
	conf.IDs = []ikeIDMatch{{ID: ikeAddrID(netip.MustParseAddr("192.0.2.1"))}, {ID: ikeAddrID(netip.MustParseAddr("192.0.2.2"))}, {ID: ikeAddrID(netip.MustParseAddr("192.0.2.4"))}}
	conf.Nets = []gkmNetRule{{false, netip.MustParsePrefix("192.0.2.2/32")}, {true, netip.MustParsePrefix("192.0.2.0/24")}}
	n := newGKMSim(t, 1)
	ks := n.add("ks", "192.0.2.100")
	ok, addr, id, wrong := n.add("m1", "192.0.2.1"), n.add("m2", "192.0.2.2"), n.add("m3", "192.0.2.3"), n.add("m4", "192.0.2.4")
	ks.serve(conf)
	ks.psk[wrong.addr] = "another key"
	ks.configure()
	for _, m := range []*gkmNode{ok, addr, id, wrong} {
		m.join(ks)
	}
	n.run(3 * time.Minute)
	if ok.sends() == 0 {
		t.Fatalf("the member that may has no key\n%s", n.logs())
	}
	for _, m := range []*gkmNode{addr, id, wrong} {
		if m.sends() != 0 {
			t.Errorf("%s has a key", m.name)
		}
		if _, st := m.e.GKMStatus(); st[0].LastError == "" {
			t.Errorf("%s does not say why", m.name)
		}
	}
	// each asks at 0, 1, 3, 7, 15, 31, 63 seconds and then once a minute, up to a fifth earlier
	if st := ks.srv().status(n.now); st.Refused < 2 || st.Refused > 2*10 || len(st.Members) != 1 || !strings.Contains(st.LastError, "not authorized") {
		t.Errorf("%+v", st)
	}
}

func TestGKMMemberLimit(t *testing.T) {
	conf := testGKMServer(time.Hour)
	conf.Max = 2
	n, ks, ms := newGKMGroup(t, 2, 2, conf)
	x := n.add("m9", "192.0.2.9")
	ks.serve(conf)
	n.until(time.Minute, "members after the change", func() bool { return len(ks.srv().status(n.now).Members) == 2 })
	x.join(ks)
	n.run(2 * time.Minute)
	if x.sends() != 0 {
		t.Error("a third member of a group of two")
	}
	// one that comes back is not counted twice
	ms[0].boot()
	n.until(2*time.Minute, "back", func() bool { return ms[0].sends() != 0 })
	if len(ks.srv().status(n.now).Members) != 2 {
		t.Error("not two members")
	}
}

// Who is no member any more does not get the next key, which comes at once; the others
// lose nothing, and refuse the old key soon after.
func TestGKMRevoke(t *testing.T) {
	conf := testGKMServer(time.Hour)
	n, ks, ms := newGKMGroup(t, 4, 4, conf)
	n.loss = 0.15
	n.run(5*time.Minute, n.agree(ms, 0))
	bad, rest := ms[3], ms[:3]
	old := rest[0].sends()
	conf.Nets = []gkmNetRule{{false, netip.PrefixFrom(bad.addr, 32)}, {true, any4}}
	conf.Local = ks.addr
	ks.servers = []gkmServerConf{conf}
	ks.configure()
	n.run(conf.atd()+time.Minute, n.agree(rest, 0))
	for _, m := range rest {
		if m.sends() == old || m.accepts(old) {
			t.Errorf("%s still uses or accepts the key that %s has\n%s", m.name, bad.name, m.log)
		}
	}
	for _, g := range bad.mem().gens {
		if g.policy.SAs[0].SPI != old {
			t.Error("it got the next key")
		}
	}
	n.run(4*time.Hour, n.agree(rest, 0))
	if bad.sends() != 0 {
		t.Error("it has a key after hours")
	}
}

func TestGKMPolicyChange(t *testing.T) {
	conf := testGKMServer(time.Hour)
	n, ks, ms := newGKMGroup(t, 6, 3, conf)
	n.run(time.Minute, n.agree(ms, 0))
	conf.Local = ks.addr
	two := cmapBox{Local: netip.MustParsePrefix("172.16.0.0/12"), Remote: netip.MustParsePrefix("172.16.0.0/12")}
	conf.SAs = append(conf.SAs, two)
	conf.Steps = append(slices.Clone(conf.Steps), gkmStep{two, 1})
	ks.servers = []gkmServerConf{conf}
	ks.configure()
	n.run(conf.lead(), n.agree(ms, 0))
	for _, m := range ms {
		if k := m.e.GKMPort("G"); len(k.Flows) != 2 || k.Flows[1].Box != two || k.Flows[0].SPI == k.Flows[1].SPI {
			t.Errorf("%s: %+v", m.name, k.Flows)
		}
	}
}

func TestGKMClear(t *testing.T) {
	n, ks, ms := newGKMGroup(t, 8, 3, testGKMServer(time.Hour))
	old := ms[0].sends()
	if err := ks.e.ClearGKMServer("G", true); err != nil {
		t.Fatal(err)
	}
	n.run(6*time.Minute, n.agree(ms, 0))
	if ms[0].sends() == old || ms[0].accepts(old) {
		t.Error("clear ... rekey: still the old key")
	}
	if err := ms[1].e.ClearGKMMember("G"); err != nil {
		t.Fatal(err)
	}
	n.run(time.Minute, n.agree(ms, 0))
	if ms[1].mem().stats.registrations != 2 {
		t.Errorf("%d registrations", ms[1].mem().stats.registrations)
	}
	if ks.e.ClearGKMServer("X", false) == nil || ms[0].e.ClearGKMMember("X") == nil {
		t.Error("cleared a group that does not exist")
	}
	if err := ks.e.ClearGKMServer("", false); err != nil {
		t.Fatal(err)
	}
	n.run(10 * time.Minute)
	n.run(2*time.Hour, n.agree(ms, 0))
}

// gkmIKEGroup is a group whose IKE SAs live ten minutes.
func gkmIKEGroup(t testing.TB, seed int64) (*gkmSim, *gkmNode, []*gkmNode) {
	n := newGKMSim(t, seed)
	ks, m1, m2 := n.add("ks", "192.0.2.100"), n.add("m1", "192.0.2.1"), n.add("m2", "192.0.2.2")
	for _, d := range n.nodes {
		d.life.IKE = 10 * time.Minute
	}
	ks.serve(testGKMServer(time.Hour))
	m1.join(ks)
	m2.join(ks)
	ms := []*gkmNode{m1, m2}
	n.until(time.Minute, "keys", func() bool { return allHaveKeys(ms) })
	return n, ks, ms
}

// The IKE SA of a membership is rekeyed, and the membership goes along: however often a
// message has to be repeated, as long as one of the tries gets through. (A liveness check
// whose five tries are all lost does end an SA, which with this much loss happens every few
// hours: TestGKMMemberLosesIKESA has that.)
func TestGKMIKERekey(t *testing.T) {
	seeds := int64(4)
	if os.Getenv("LAB_FULL") != "" {
		seeds = 200
	}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			n, ks, ms := gkmIKEGroup(t, seed)
			n.loss, n.fair = 0.3, map[gkmHead]int{}
			n.run(6*time.Hour, n.agree(ms, 0))
			for _, m := range ms {
				if r := m.mem().stats.registrations; r != 1 {
					t.Errorf("%s: %d registrations: the membership was lost with an IKE SA\n%s", m.name, r, n.logs())
				}
				if k := strings.Count(m.log.String(), "ike sa rekeyed"); k < 30 {
					t.Errorf("%s: only %d rekeyings", m.name, k)
				}
			}
			if r := ks.srv().stats.registrations; r != 2 {
				t.Errorf("key server: %d registrations", r)
			}
		})
	}
}

// One end has rekeyed the IKE SA, and the one that asked for it hears so only with one of
// its last tries. Until then it knows only the old SA: that must not be taken away, and
// nothing may be asked on the new one.
func TestGKMIKERekeyLateAnswer(t *testing.T) {
	for _, late := range []time.Duration{8 * time.Second, 20 * time.Second, 35 * time.Second, 50 * time.Second} {
		for i := range 4 {
			push, asks := i&1 != 0, i&2 != 0 // new keys meanwhile; the key server asks
			t.Run(fmt.Sprint(late, " push ", push, " server asks ", asks), func(t *testing.T) {
				t.Parallel()
				n, ks, ms := gkmIKEGroup(t, 1)
				asker, other := ms[0], ks
				if asks {
					asker, other = ks, ms[0]
				}
				i := slices.IndexFunc(asker.e.allSAs(), func(sa *ikeSA) bool { return sa.remote.Addr() == other.addr })
				sa := asker.e.allSAs()[i]
				var first time.Time
				n.drop = func(from, to *gkmNode, m gkmHead) bool {
					if from != other || to != asker || m.i != sa.spiI || m.exchange != ikeCreateChild || !m.answer {
						return false
					}
					if first.IsZero() {
						first = n.now
					}
					return n.now.Sub(first) < late
				}
				sa.addTask(&ikeTask{kind: taskRekeyIKE})
				n.until(10*time.Second, "the request", func() bool { return !first.IsZero() })
				if push {
					// as at the end of a key: a rekey after "clear" takes the old keys away within
					// 40 seconds, whether everybody can be told or not
					ks.e.mu.Lock()
					ks.srv().rekey(n.now, false)
					ks.e.mu.Unlock()
				}
				n.run(6*time.Minute, n.agree(ms, 0))
				if g := ks.srv().newest(); ms[0].sends() != g.keys[0].SPI || ms[1].sends() != g.keys[0].SPI {
					t.Error("the members do not use the newest key")
				}
				if a, b := ms[0].mem().stats.registrations, ks.srv().stats.registrations; a != 1 || b != 2 {
					t.Errorf("registered %d times, the key server counts %d\n%s", a, b, n.logs())
				}
				if !strings.Contains(ms[0].log.String(), "ike sa rekeyed") {
					t.Error("not rekeyed")
				}
				if l := len(ks.e.allSAs()); l != 2 {
					t.Errorf("%d IKE SAs left on the key server", l)
				}
			})
		}
	}
}

// The key server and a member rekey their IKE SA at once. One is done and deletes the old
// SA, and the other hears of neither: the membership goes on with the SA of the first.
func TestGKMSimultaneousIKERekey(t *testing.T) {
	for i := range 8 {
		server, late, seed := i&1 != 0, i&2 != 0, int64(i/4)
		t.Run(fmt.Sprint("server unanswered ", server, " late ", late, " seed ", seed), func(t *testing.T) {
			t.Parallel()
			n, ks, ms := gkmIKEGroup(t, seed)
			x, y := ms[0], ks // x has no answer
			if server {
				x, y = ks, ms[0]
			}
			find := func(d, peer *gkmNode) *ikeSA {
				l := d.e.allSAs()
				return l[slices.IndexFunc(l, func(sa *ikeSA) bool { return sa.remote.Addr() == peer.addr })]
			}
			a, b, start := find(x, y), find(y, x), n.now
			n.drop = func(from, to *gkmNode, m gkmHead) bool {
				if m.i != a.spiI {
					return false
				}
				if late { // y has the request, but its answer and its delete do not get through for a while
					return from == y && n.now.Sub(start) < 40*time.Second && (m.exchange == ikeInfo || m.answer)
				}
				return from == x && m.exchange == ikeCreateChild && !m.answer || from == y && m.exchange == ikeInfo
			}
			a.addTask(&ikeTask{kind: taskRekeyIKE})
			b.addTask(&ikeTask{kind: taskRekeyIKE})
			n.run(5*time.Minute, n.agree(ms, 0))
			if r, all := ms[0].mem().stats.registrations, ks.srv().stats.registrations; r != 1 || all != 2 {
				t.Errorf("registered %d times, the key server counts %d\n%s", r, all, n.logs())
			}
			if c := find(x, y); c.spiI == a.spiI || len(x.e.allSAs()) != 3-len(y.e.allSAs()) {
				t.Errorf("not rekeyed, or SAs left: %d and %d", len(x.e.allSAs()), len(y.e.allSAs()))
			}
		})
	}
}

// A member whose IKE SA does end, because one side gets no answer to its liveness check,
// registers again. All the while it has the policy and working keys: nothing leaves in
// clear and nothing stops.
func TestGKMMemberLosesIKESA(t *testing.T) {
	for _, who := range []string{"m1", "ks", "both"} {
		for seed := range int64(3) {
			t.Run(fmt.Sprint(who, seed), func(t *testing.T) {
				t.Parallel()
				n, ks, ms := gkmIKEGroup(t, seed)
				m := ms[0]
				lost := func() bool {
					return who == "ks" && strings.Contains(ks.log.String(), "does not answer") ||
						who != "ks" && strings.Contains(m.log.String(), "does not answer")
				}
				n.drop = func(from, to *gkmNode, h gkmHead) bool {
					if from != m && to != m || h.exchange != ikeInfo || lost() {
						return false
					}
					asker := from
					if h.answer {
						asker = to
					}
					return who == "both" || asker.name == who
				}
				want := m.e.GKMPort("G")
				check := func() {
					p := m.e.GKMPort("G")
					if !p.Known || len(p.Keys) == 0 || !reflect.DeepEqual(p.Items, want.Items) || len(p.Flows) == 0 || p.Flows[0].Box != want.Flows[0].Box {
						t.Fatalf("%v: the member's policy is %+v\n%s", n.now.Sub(time.Unix(1800000000, 0)), p, n.logs())
					}
				}
				for end := n.now.Add(5 * time.Minute); n.now.Before(end) && !lost(); {
					n.run(gkmTestStep, n.agree(ms, 0), check)
				}
				if !lost() {
					t.Fatal("nobody gave up")
				}
				at := n.now
				for m.mem().stats.registrations < 2 {
					n.run(gkmTestStep, n.agree(ms, 0), check)
					if n.now.Sub(at) > 2*time.Minute {
						t.Fatalf("not registered again after 2 minutes\n%s", n.logs())
					}
				}
				t.Logf("registered again after %v", n.now.Sub(at))
				n.run(3*time.Hour, n.agree(ms, 0), check) // and gets the next keys
				if r := m.mem().stats.registrations; r != 2 || ms[1].mem().stats.registrations != 1 {
					t.Errorf("%d registrations, %d of the other", r, ms[1].mem().stats.registrations)
				}
				if st := ks.srv().status(n.now); len(st.Members) != 2 {
					t.Errorf("members %+v", st.Members)
				}
			})
		}
	}
}

// A failure can be looked at again: the same seed gives the same run.
func TestGKMSimRepeats(t *testing.T) {
	run := func(seed int64) string {
		n, ks, ms := gkmIKEGroup(t, seed)
		n.loss, n.dup, n.delay = 0.3, 0.1, 900*time.Millisecond
		n.run(time.Hour)
		if err := ks.e.ClearGKMServer("", false); err != nil {
			t.Fatal(err)
		}
		n.run(time.Hour)
		return fmt.Sprint(n.logs(), ms[0].sends(), ms[1].sends())
	}
	first := run(1)
	for range 4 {
		if again := run(1); again != first {
			a, b := strings.Split(first, "\n"), strings.Split(again, "\n")
			for i := range min(len(a), len(b)) {
				if a[i] != b[i] {
					t.Fatalf("line %d differs:\n%s\n%s", i+1, a[i], b[i])
				}
			}
			t.Fatal("the runs differ")
		}
	}
	if run(2) == first {
		t.Error("another seed gives the same run")
	}
}

// A member that cannot use the policy leaves, and asks again less and less often. The key
// server cannot know before the member has told it: until then it lists it.
func TestGKMUnusablePolicy(t *testing.T) {
	for seed := range int64(10) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			conf := testGKMServer(time.Hour)
			conf.Suite = ikeSuite{Encr: ikeEncr{encrAESGCM, 256}}
			n := newGKMSim(t, seed)
			ks, m := n.add("ks", "192.0.2.100"), n.add("m1", "192.0.2.1")
			ks.serve(conf)
			m.join(ks)
			told := 0
			check := func() {
				if m.sends() != 0 || len(m.mem().gens) != 0 {
					t.Fatal("a member took AES-GCM")
				}
				if len(n.queue) > 0 {
					return // what it says may be on the way
				}
				st := ks.srv().status(n.now)
				if len(st.Members) != 0 {
					t.Fatalf("%v: still a member: %+v\n%s", n.now.Sub(time.Unix(1800000000, 0)), st, n.logs())
				}
				if st.Registrations > 0 {
					told++
					if _, ms := m.e.GKMStatus(); !strings.Contains(ms[0].LastError, "AES-GCM") || !strings.Contains(st.LastError, "left") {
						t.Fatalf("%+v %+v", ms, st)
					}
				}
			}
			// at 0, 1, 3, 7, 15, 31 and 63 seconds and then once a minute, up to a fifth earlier
			n.run(time.Minute, check)
			if r := ks.srv().stats.registrations; r < 6 || r > 7 {
				t.Errorf("it registered %d times in the first minute", r)
			}
			n.run(29*time.Minute, check)
			if r := ks.srv().stats.registrations; r < 30 || r > 45 || told == 0 {
				t.Errorf("it registered %d times in half an hour, looked at %d times", r, told)
			}
			// it is not given up: a policy that it can use reaches it within a minute of the time
			// it is in force
			ks.serve(testGKMServer(time.Hour))
			n.until(conf.atd()+65*time.Second, "a key", func() bool { return m.sends() != 0 })
			n.run(time.Second)
			if _, st := m.e.GKMStatus(); st[0].State != "registered" || st[0].LastError != "" || len(ks.srv().status(n.now).Members) != 1 {
				t.Errorf("%+v", st)
			}
		})
	}
}

// Two key servers that both refuse are asked in turn, and no more often than one.
func TestGKMServersRefuse(t *testing.T) {
	n := newGKMSim(t, 1)
	k1, k2, m := n.add("ks1", "192.0.2.100"), n.add("ks2", "192.0.2.101"), n.add("m1", "192.0.2.1")
	conf := testGKMServer(time.Hour)
	conf.Nets = []gkmNetRule{{false, any4}}
	k1.serve(conf)
	k2.serve(conf)
	m.join(k1, k2)
	n.run(30 * time.Minute)
	for _, k := range []*gkmNode{k1, k2} {
		if r := k.srv().stats.refused; r < 25 || r > 45 {
			t.Errorf("%s was asked %d times in half an hour", k.name, r)
		}
	}
}

// ---------------------------------------------------------------- messages

func TestGKMKeyWrapVectors(t *testing.T) { // RFC 5649, section 6
	kek, _ := hex.DecodeString("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
	for _, x := range [][2]string{
		{"c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
	} {
		key, _ := hex.DecodeString(x[0])
		w, err := wrapKey(kek, key)
		if err != nil || hex.EncodeToString(w) != x[1] {
			t.Errorf("wrap %s: %x %v", x[0], w, err)
		}
		if back, err := unwrapKey(kek, w); err != nil || !bytes.Equal(back, key) {
			t.Errorf("unwrap: %x %v", back, err)
		}
		for i := range w {
			bad := bytes.Clone(w)
			bad[i] ^= 0x10
			if _, err := unwrapKey(kek, bad); err == nil {
				t.Errorf("a changed octet %d was not noticed", i)
			}
		}
	}
	rnd := mrand.New(mrand.NewSource(1))
	for n := 1; n < 100; n++ {
		key := make([]byte, n)
		rnd.Read(key)
		w, err := wrapKey(kek, key)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := unwrapKey(kek, w); err != nil || !bytes.Equal(back, key) {
			t.Fatalf("%d octets: %v", n, err)
		}
	}
}

func testGKMPolicy() gkmPolicy {
	src, dst := gkmTestNets.ts()
	p := gkmPolicy{ATD: 90 * time.Second, DTD: 5 * time.Second}
	for i := range 3 {
		p.SAs = append(p.SAs, gkmPolicySA{SPI: 0x1000 + uint32(i), Suite: gkmTestSuite, Src: src, Dst: dst, Life: time.Hour, Key: bytes.Repeat([]byte{byte(i + 1)}, 64)})
	}
	return p
}

func TestGKMCodec(t *testing.T) {
	wrap := bytes.Repeat([]byte{7}, 32)
	p := testGKMPolicy()
	ps, err := encodeGKM(p, wrap)
	if err != nil {
		t.Fatal(err)
	}
	q, err := parseGKM(ps, wrap)
	if err != nil || fmt.Sprintf("%#v", q) != fmt.Sprintf("%#v", p) || !bytes.Equal(q.SAs[1].Key, p.SAs[1].Key) {
		t.Fatalf("%+v %v", q, err)
	}
	if _, err := parseGKM(ps, bytes.Repeat([]byte{8}, 32)); err == nil {
		t.Error("another key unwraps it")
	}
	if _, err := parseGKM(ps[:1], wrap); err == nil {
		t.Error("policy without keys")
	}
	steps := []gkmStep{{gkmTestSSH, -1}, {gkmTestNets, 2}}
	if got, err := parseGKMSteps(encodeGKMSteps(steps)); err != nil || !slices.Equal(got, steps) {
		t.Errorf("%v %v", got, err)
	}
	// a policy whose exceptions name an SA for other traffic than the SA's
	bad := ikeNotifies{{Type: ikeNBgprouterExceptions, Data: encodeGKMSteps([]gkmStep{{gkmTestSSH, 0}})}}
	if _, err := q.steps(bad); err == nil {
		t.Error("a step outside its SA")
	}
	for _, x := range []struct {
		what string
		edit func(*gkmPolicy)
	}{
		{"SPI twice", func(p *gkmPolicy) { p.SAs[1].SPI = p.SAs[0].SPI }},
		{"reserved SPI", func(p *gkmPolicy) { p.SAs[1].SPI = 5 }},
		{"short key", func(p *gkmPolicy) { p.SAs[1].Key = p.SAs[1].Key[:40] }},
		{"no SA", func(p *gkmPolicy) { p.SAs = nil }},
	} {
		p := testGKMPolicy()
		x.edit(&p)
		ps, err := encodeGKM(p, wrap)
		if err == nil {
			_, err = parseGKM(ps, wrap)
		}
		if err == nil {
			t.Errorf("%s: accepted", x.what)
		}
	}
}

// gkmSeed is a payload for the tests of the parsers.
func gkmSeed(typ uint8) []byte {
	ps, err := encodeGKM(testGKMPolicy(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		panic(err)
	}
	return ps[slices.IndexFunc(ps, func(p ikePayload) bool { return p.Type == typ })].Body
}

func gkmFuzz(ps ...ikePayload) {
	if p, err := parseGKM(ps, bytes.Repeat([]byte{7}, 32)); err == nil {
		p.steps(nil)
	}
}
