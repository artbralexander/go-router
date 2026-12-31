package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Whole routers behind NATs (wgmesh_world_test.go with the NATs of wgmesh_punch_test.go):
// what the configuration alone makes of relay and hole punching.

const natPktLen = 96

// natPkt is a packet of WireGuard's between two devices: what it does, who sends it to whom,
// and when the handshake was that it belongs to.
func natPkt(kind byte, from, to [32]byte, at time.Time) []byte {
	b := make([]byte, natPktLen)
	b[0], b[4] = 4, kind
	copy(b[8:], from[:])
	copy(b[40:], to[:])
	binary.BigEndian.PutUint64(b[72:], uint64(at.UnixNano()))
	return b
}

const (
	natInit = iota
	natResp
	natData
)

type natFlow struct {
	last, called time.Time
	gap          time.Duration
}

func hiddenText() string { return strings.Replace(meshSpokeText, "ipv4 dynamic", "ipv4 nat", 1) }

// useNAT puts the sites that have "endpoint advertise ipv4 nat" behind NATs of that kind.
func (w *meshWorld) useNAT(kind simNATKind) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.net, w.natKind = newNATSim(1), kind
	w.net.now, w.net.delay = time.Now(), 5*time.Millisecond
}

// joinNet connects a router that has started; w.mu is held.
func (x *meshNode) joinNet() {
	n := x.w.net
	x.flows, x.relay, x.relayOf = map[string]*natFlow{}, nil, nil
	if !x.nat {
		n.public[x.wan] = func(p simPkt) {
			if c := x.relayOf; x.up && x.relay != nil && p.dst.Port() >= c.FirstPort && int(p.dst.Port()) < int(c.FirstPort)+c.Ports {
				if out, to, ok := x.relay.input(p.dst.Port(), p.src, p.b, n.now); ok {
					n.send(simPkt{netip.AddrPortFrom(x.wan, out), to, p.b})
				}
			}
		}
		return
	}
	if x.box == nil {
		x.box = newSimNAT(n, x.w.natKind, x.wan.String(), nil)
	}
	in := ip(fmt.Sprintf("192.168.%d.10", x.id.As4()[3]))
	x.inside = in
	x.box.inside[in] = x.fromNAT
	x.m.nat.e.send = func(port uint16, to netip.AddrPort, b []byte) {
		x.box.send(simPkt{netip.AddrPortFrom(in, port), to, slices.Clone(b)})
	}
}

func (x *meshNode) fromNAT(p simPkt) {
	if !x.up {
		return
	}
	if mnKind(p.b) != 0 {
		x.m.nat.e.input(p.dst.Port(), p.src, p.b, x.w.net.now)
		return
	}
	if len(p.b) != natPktLen {
		return
	}
	for dev, d := range x.k.devs {
		q := x.peerOf(dev, [32]byte(p.b[8:40]))
		if d.ListenPort != int(p.dst.Port()) || d.PublicKey != [32]byte(p.b[40:72]) || q == nil {
			continue
		}
		at := time.Unix(0, int64(binary.BigEndian.Uint64(p.b[72:])))
		if p.b[4] == natData && q.LastHandshake.IsZero() {
			return // no session
		}
		q.Endpoint = p.src
		q.RxBytes += natPktLen
		if at.After(q.LastHandshake) {
			q.LastHandshake = at
		}
		if p.b[4] == natInit {
			x.box.send(simPkt{netip.AddrPortFrom(x.inside, p.dst.Port()), p.src, natPkt(natResp, d.PublicKey, q.PublicKey, at)})
		}
		if f := x.flow(dev, q.PublicKey); p.b[4] == natData {
			if !f.last.IsZero() {
				f.gap = max(f.gap, x.w.net.now.Sub(f.last))
			}
			f.last = x.w.net.now
		}
		return
	}
}

func (x *meshNode) flow(dev string, peer [32]byte) *natFlow {
	k := dev + string(peer[:])
	if x.flows[k] == nil {
		x.flows[k] = &natFlow{}
	}
	return x.flows[k]
}

// stepNet moves the Internet to now; w.mu is held.
func (w *meshWorld) stepNet(now time.Time) {
	n := w.net
	for _, x := range w.nodes {
		if !x.up {
			continue
		}
		if !x.nat {
			c := x.m.relayConf.Load()
			if c == nil {
				x.relay = nil
				x.m.relayRun.Store(nil)
			} else if c != x.relayOf || x.relay == nil {
				if x.relay == nil {
					x.relay = newMNRelay(func(port uint16, to netip.AddrPort, b []byte) {
						n.send(simPkt{netip.AddrPortFrom(x.wan, port), to, b})
					})
					x.m.relayRun.Store(&relayRunner{srv: &mnRelayServer{r: x.relay}})
				}
				x.relay.configure(c)
			}
			if x.relayOf = c; c != nil {
				x.relay.tick(now)
			}
			continue
		}
		x.m.nat.e.tick(now)
		for dev, d := range x.k.devs {
			for i := range d.Peers {
				p := &d.Peers[i]
				if !d.up || !p.Endpoint.IsValid() || !w.behindNAT(dev, p.PublicKey) {
					continue
				}
				kind, at, f := byte(natData), p.LastHandshake, x.flow(dev, p.PublicKey)
				if at.IsZero() {
					if now.Sub(f.called) < 500*time.Millisecond {
						continue
					}
					kind, at, f.called = natInit, now, now
				}
				p.TxBytes += natPktLen
				x.box.send(simPkt{netip.AddrPortFrom(x.inside, uint16(d.ListenPort)), p.Endpoint, natPkt(kind, d.PublicKey, p.PublicKey, at)})
			}
		}
	}
	n.run(max(0, now.Sub(n.now)))
}

// behindNAT: the device with this key is at a site behind NAT.
func (w *meshWorld) behindNAT(dev string, key [32]byte) bool {
	for _, y := range w.nodes {
		if d := y.k; y.up && y.nat && d != nil && d.devs[dev] != nil && y.key(dev) == key {
			return true
		}
	}
	return false
}

// natPath is how x reaches y with a device: the state, and what show has.
func (x *meshNode) natPath(y *meshNode, dev string) (string, *punchStatus) {
	for _, p := range x.m.view.Load().paths {
		if p.Site == y.name && p.Device == dev {
			if p.NAT != nil {
				return p.NAT.Path, p.NAT
			}
			return p.State, nil
		}
	}
	return "", nil
}

// worstGap is the longest time that y's traffic in wg-red was missing at x since the last call.
func (x *meshNode) worstGap(y *meshNode) time.Duration {
	x.w.mu.Lock()
	defer x.w.mu.Unlock()
	f := x.flow("wg-red", y.key("wg-red"))
	g := max(f.gap, x.w.net.now.Sub(f.last))
	f.gap = 0
	return g
}

func bothOn(x, y *meshNode, path string) func() bool {
	return func() bool {
		p, _ := x.natPath(y, "wg-red")
		q, _ := y.natPath(x, "wg-red")
		return p == path && q == path
	}
}

func (x *meshNode) change(from, to string) {
	x.text = strings.Replace(x.text, from, to, 1)
	x.m.reconfigure(x.config(), x.keys)
}

// direct lets packets pass directly between two sites, or not.
func (w *meshWorld) direct(x, y *meshNode, pass bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.net.block = func(p simPkt) bool {
		return !pass && (p.src.Addr() == x.wan && p.dst.Addr() == y.wan || p.src.Addr() == y.wan && p.dst.Addr() == x.wan)
	}
}

func natMesh(t *testing.T, kind simNATKind, anchors int) (w *meshWorld, as []*meshNode, x, y *meshNode) {
	w = newMeshWorld(t)
	w.useNAT(kind)
	var lines []string
	for i := range anchors {
		a := w.node(byte(i+1), meshAnchorText, "relay").boot()
		as, lines = append(as, a), append(lines, a.anchorLine())
	}
	x, y = w.node(3, hiddenText(), lines...).boot(), w.node(4, hiddenText(), lines...).boot()
	x.lan("10.44.3.0/24")
	y.lan("10.44.4.0/24")
	return
}

func passes(x, y *meshNode) func() bool {
	return func() bool { return x.forwards("10.44.4.0/24", y) && y.forwards("10.44.3.0/24", x) }
}

// Two sites behind NAT with nothing but "relay" at the anchor: traffic over the relay, then
// directly, and back when the direct path dies.
func TestWGMeshNATRelayAndPunch(t *testing.T) {
	t.Parallel()
	steady(t, time.Second, 300*time.Millisecond, func() error { return natRelayAndPunch(t) })
}

func natRelayAndPunch(t *testing.T) error {
	w, as, x, y := natMesh(t, simEIM, 1)
	w.direct(x, y, false)
	w.wait("the relay", bothOn(x, y, "relay"))
	w.wait("traffic over the relay", passes(x, y))
	x.worstGap(y)
	y.worstGap(x)
	if s, _ := x.natPath(y, "wg-ctl"); s != wgNoNeed {
		t.Errorf("wg-ctl: %q", s)
	}
	_, st := x.natPath(y, "wg-red")
	var out strings.Builder
	c := &cliCtx{out: &out}
	c.showNATPath(st, time.Now())
	if !strings.Contains(out.String(), "Relayed by anchor 10.255.0.1 since") || !strings.Contains(out.String(), "its operator sees how much is sent and when, not what") {
		t.Errorf("show: %s", out.String())
	}
	// a new attempt comes with the next change of the public address, or after a minute
	w.mu.Lock()
	for _, n := range []*meshNode{x, y} {
		e := n.m.nat.e
		e.mu.Lock()
		for _, p := range e.pairs {
			p.att, p.asked, p.next = nil, false, time.Now().Add(relaySpacing+2*time.Second)
		}
		e.mu.Unlock()
	}
	w.mu.Unlock()
	w.direct(x, y, true)
	w.wait("the direct path", bothOn(x, y, "punched"))
	time.Sleep(4 * time.Second)
	if g := max(x.worstGap(y), y.worstGap(x)); g > 500*time.Millisecond || !passes(x, y)() {
		return fmt.Errorf("relay to direct: %v without traffic", g)
	} else {
		t.Logf("relay to direct: %v without traffic", g)
	}
	r, _ := as[0].m.relayStatus()
	if r == nil || len(r.Pairs) != 1 || r.Pairs[0].State != "direct" {
		t.Errorf("the relay: %+v", r)
	}
	w.direct(x, y, false)
	w.wait("the way back", bothOn(x, y, "relay"))
	time.Sleep(time.Second)
	g := max(x.worstGap(y), y.worstGap(x))
	if g > 5*time.Second || !passes(x, y)() {
		return fmt.Errorf("direct to relay: %v without traffic", g)
	}
	t.Logf("direct to relay, without BFD: %v without traffic", g)
	var b strings.Builder
	x.m.natMetrics(&b, func(string, string, string) {}, time.Now())
	as[0].m.natMetrics(&b, func(string, string, string) {}, time.Now())
	for _, want := range []string{`bgprouter_wg_nat_path{device="wg-red",site="10.255.0.4",path="relay"} 1`, `bgprouter_wg_punch_total{result="successes"} 1`, `bgprouter_wg_punch_total{result="lost"} 1`, `bgprouter_wg_relay_pairs{state="relaying"} 1`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no metric %s in\n%s", want, b.String())
		}
	}
	return nil
}

// Two relays: both sites use the same one; when it dies the pair moves to the other while it
// is relayed, and nothing happens to a direct path.
func TestWGMeshNATTwoAnchors(t *testing.T) {
	t.Parallel()
	for _, kind := range []simNATKind{simSym, simEIM} {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			if kind.perDest {
				steady(t, 12*time.Second, 3*time.Second, func() error { return natAnchorDies(t, kind, "relay", 12*time.Second) })
			} else {
				steady(t, time.Second, 300*time.Millisecond, func() error { return natAnchorDies(t, kind, "punched", 500*time.Millisecond) })
			}
		})
	}
}

func natAnchorDies(t *testing.T, kind simNATKind, path string, limit time.Duration) error {
	w, as, x, y := natMesh(t, kind, 2)
	w.wait("the path", bothOn(x, y, path))
	w.wait("traffic", passes(x, y))
	w.wait("the same relay", func() bool {
		_, p := x.natPath(y, "wg-red")
		_, q := y.natPath(x, "wg-red")
		if p != nil && q != nil && p.Anchor == q.Anchor && p.Anchor.IsValid() {
			if p.Anchor != as[0].id { // it was there sooner
				as[0], as[1] = as[1], as[0]
			}
			return true
		}
		return false
	})
	time.Sleep(4 * time.Second)
	x.worstGap(y)
	y.worstGap(x)
	as[0].halt(false)
	if path == "relay" {
		w.wait("the other relay", func() bool {
			_, p := x.natPath(y, "wg-red")
			_, q := y.natPath(x, "wg-red")
			return p != nil && q != nil && p.Path == path && p.Anchor == as[1].id && q.Path == path && q.Anchor == as[1].id
		})
	}
	time.Sleep(5 * time.Second)
	g := max(x.worstGap(y), y.worstGap(x))
	t.Logf("%s, its anchor died: %v without traffic", path, g)
	if g > limit {
		return fmt.Errorf("%s, its anchor died: %v without traffic, more than %v", path, g, limit)
	}
	w.wait("traffic", passes(x, y))
	if !bothOn(x, y, path)() {
		return errors.New("the path has changed")
	}
	return nil
}

// The end of an anchor's session is not the end of its relay: that ends when the anchor says so.
func TestWGMeshNATAnchorWithoutSession(t *testing.T) {
	t.Parallel()
	w, as, x, y := natMesh(t, simSym, 1)
	w.wait("the relay", bothOn(x, y, "relay"))
	w.mu.Lock()
	defer w.mu.Unlock()
	wk, id, now := x.wk, as[0].id, time.Now()
	local, _, err := wk.advert(filepath.Join(t.TempDir(), "state.json"), now)
	if err != nil {
		t.Fatal(err)
	}
	anchors := func(change func(sites map[netip.Addr]*wgLearned)) int {
		v := *wk.view.Load()
		v.sites = maps.Clone(v.sites)
		change(v.sites)
		wk.natPass(wk.plans(local, v.sites, wk.enrolled), &v, local, now)
		return len(wk.offers)
	}
	without := func(epoch uint32) func(map[netip.Addr]*wgLearned) {
		return func(sites map[netip.Addr]*wgLearned) {
			r, s := *sites[id], *sites[id].site
			s.Epoch, s.Relay = epoch, nil
			r.site, sites[id] = &s, &r
		}
	}
	for _, tc := range []struct {
		name   string
		change func(map[netip.Addr]*wgLearned)
		want   int
	}{
		{"with its session", func(map[netip.Addr]*wgLearned) {}, 1},
		{"not in the view", func(sites map[netip.Addr]*wgLearned) { delete(sites, id) }, 1},
		{"enrolled only", without(0), 1},
		{"it offers none", without(9), 0},
		{"enrolled only after that", without(0), 0},
	} {
		if n := anchors(tc.change); n != tc.want {
			t.Errorf("%s: %d anchors, not %d", tc.name, n, tc.want)
		}
	}
}

// Only sites that are enrolled with a valid certificate are relayed. A site that the anchor
// does not trust any more is cut off; an anchor that stops relaying leaves a direct path alone.
func TestWGMeshNATRevoked(t *testing.T) {
	t.Parallel()
	w, as, x, y := natMesh(t, simSym, 1)
	a := as[0]
	w.wait("the relay", bothOn(x, y, "relay"))
	if c := a.m.relayConf.Load(); c == nil || len(c.Sites) != 2 {
		t.Fatalf("the relay's sites: %+v", c)
	}
	a.change(" trust root-key", " trust revoke serial 3\n trust root-key")
	w.wait("the end of relaying", func() bool {
		r, _ := a.m.relayStatus()
		return r != nil && len(r.Pairs) == 0 && r.Sites == 1 && bothOn(x, y, "down")()
	})
	_, st := y.natPath(x, "wg-red")
	if st == nil || !strings.Contains(st.Result, "not enrolled") {
		t.Errorf("the reason: %+v", st)
	}
}

func TestWGMeshNATCertificateExpires(t *testing.T) {
	t.Parallel()
	w, as, x, y := natMesh(t, simSym, 1)
	w.wait("the relay", bothOn(x, y, "relay"))
	w.mu.Lock()
	defer w.mu.Unlock()
	a := as[0].wk
	v := a.view.Load()
	local, _, err := a.advert(filepath.Join(t.TempDir(), "state.json"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Duration
		want int
	}{{0, 2}, {25 * time.Hour, 0}} {
		a.relayPass(v, local, time.Now().Add(tc.at))
		if c := a.relayConf.Load(); c == nil || len(c.Sites) != tc.want {
			t.Errorf("in %v: %+v", tc.at, c)
		}
	}
}

func TestWGMeshNATOffAndRelayOnly(t *testing.T) {
	t.Parallel()
	w, as, x, y := natMesh(t, simEIM, 1)
	w.wait("the direct path", bothOn(x, y, "punched"))
	x.change(" trust root-key", " nat-traversal relay-only\n trust root-key")
	w.wait("the relay", bothOn(x, y, "relay"))
	w.wait("both to say why", func() bool {
		_, p := x.natPath(y, "wg-red")
		_, q := y.natPath(x, "wg-red")
		return p != nil && q != nil && strings.Contains(p.Result, "this site has") && strings.Contains(q.Result, "the other site has")
	})
	w.wait("traffic", passes(x, y))
	x.change(" nat-traversal relay-only", " no nat-traversal")
	w.wait("the reason", func() bool { s, _ := x.natPath(y, "wg-red"); return s == wgNATOff })
	x.change(" no nat-traversal\n", "")
	w.wait("the direct path again", bothOn(x, y, "punched"))
	w.wait("traffic again", passes(x, y))
	// the anchor stops: the path does not need it
	as[0].change(" relay\n", "")
	w.wait("no relay", func() bool {
		return as[0].m.relayConf.Load() == nil && x.m.view.Load().sites[as[0].id].site.Relay == nil
	})
	time.Sleep(3 * time.Second)
	if !bothOn(x, y, "punched")() || !passes(x, y)() {
		s, p := x.natPath(y, "wg-red")
		t.Errorf("the direct path ended with the relay: %s %v", s, p)
	}
	x.change(" trust root-key", " nat-traversal relay-only\n trust root-key")
	w.wait("the reason", func() bool { s, _ := x.natPath(y, "wg-red"); return s == wgNoOffer })
}

// A site behind NAT gets a new key: the path stays, and WireGuard makes a new session on it.
func TestWGMeshNATKeyRotation(t *testing.T) {
	t.Parallel()
	w, _, x, y := natMesh(t, simEIM, 1)
	w.wait("the direct path", bothOn(x, y, "punched"))
	w.wait("traffic", passes(x, y))
	priv, pub := enKey(63)
	cert := testCert(x.name, pub, testKey(103), certRoleSpoke, "65000:100")
	cert.Serial, cert.ASN = 63, 4200000003
	cert.NotBefore, cert.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	_ = x.keys.write("WG2", keyKindWireGuard, priv[:])
	_ = x.keys.write("SITE2", keyKindCert, issueCert(cert, testKey(10)))
	was := x.m.nat.e.results()
	x.change(" certificate SITE\n", " certificate SITE\n next-identity key WG2\n next-certificate SITE2\n rotation-delay 3\n")
	w.wait("the new key", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return x.key("wg-red") == pub && y.peerOf("wg-red", pub) != nil
	})
	w.wait("traffic with the new key", passes(x, y))
	time.Sleep(3 * time.Second)
	if now := x.m.nat.e.results(); now["lost"] != was["lost"] || !bothOn(x, y, "punched")() || !passes(x, y)() {
		t.Errorf("the path did not survive: before %v, now %v", was, now)
	}
}

// ---------------------------------------------------------------- configuration

const relayAnchorConfig = "router-id 10.255.255.1\nwireguard mesh\n local-identity key A\n site-id 10.255.255.1\n role anchor\n endpoint advertise ipv4 static 203.0.113.115\n"

func TestWGMeshNATConfig(t *testing.T) {
	spoke := "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n endpoint advertise ipv4 nat\n anchor 192.0.2.1 port 51820 key " + testAnchorKey + "\n"
	for name, tc := range map[string]struct {
		text string
		want []string
	}{
		"relay":           {relayAnchorConfig + " relay\n", []string{" relay\n"}},
		"rendezvous only": {relayAnchorConfig + " relay\n relay rendezvous-only\n", []string{" relay\n", " relay rendezvous-only\n"}},
		"limits": {relayAnchorConfig + " relay port 40000 count 16\n relay rate-limit total 8000\n relay rate-limit site 4000\n relay rate-limit pair 2000\n relay maximum-pairs total 100\n relay maximum-pairs site 10\n",
			[]string{" relay port 40000 count 16\n", " relay rate-limit total 8000\n", " relay rate-limit site 4000\n", " relay rate-limit pair 2000\n", " relay maximum-pairs total 100\n", " relay maximum-pairs site 10\n"}},
		"port":       {relayAnchorConfig + " relay port 40000\n", []string{" relay port 40000\n"}},
		"off":        {spoke + " no nat-traversal\n", []string{" no nat-traversal\n"}},
		"relay only": {spoke + " nat-traversal relay-only\n", []string{" nat-traversal relay-only\n"}},
		"default":    {spoke + " nat-traversal\n", nil},
	} {
		c, err := parseIOS(tc.text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		text := renderIOS(c)
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in\n%s", name, want, text)
			}
		}
		if tc.want == nil && strings.Contains(text, "nat-traversal") {
			t.Errorf("%s: %s", name, text)
		}
		again, err := parseIOS(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		a, _ := json.Marshal(c)
		if b, _ := json.Marshal(again); string(a) != string(b) {
			t.Errorf("%s: %s became %s", name, a, b)
		}
	}
	for _, bad := range []string{"relay port 65530", "relay port 40000 count 1", "relay rate-limit total 0", "relay maximum-pairs site 0"} {
		if _, err := parseIOS(relayAnchorConfig + " " + bad + "\n"); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	c, _ := parseIOS(relayAnchorConfig + " relay\n relay rate-limit pair 8000\n")
	if l := c.WGMesh.Relay.limits(); l.PairBytes != 1e6 || l.PairPackets != 1600 || l.TotalBytes != 50e6 || l.SitePairs != 256 {
		t.Errorf("limits %+v", l)
	}
	if o := c.WGMesh.relayOffer(); o == nil || *o != (wgRelay{wgRelayForwards, 52000, 52000, 64}) {
		t.Errorf("offer %+v", o)
	}
}

// What keeps the relay from running is said, and is no error; the firewall opens its ports
// only when it runs.
func TestWGMeshRelayProblem(t *testing.T) {
	vrf := "router bgp 65000\n!\nvrf definition RED\n rd 1:1\n wireguard-overlay\n  listen-port 52010\n  tunnel-address 100.64.1.1/24\n!\n"
	for _, tc := range []struct{ text, want string }{
		{relayAnchorConfig + " relay\n", ""},
		{relayAnchorConfig + " relay rate-limit total 8000\n", "the relay is off"},
		{strings.Replace(relayAnchorConfig, " role anchor\n", " anchor 192.0.2.1 port 51820 key "+testAnchorKey+"\n", 1) + " relay\n", "only an anchor"},
		{strings.Replace(relayAnchorConfig, "wireguard mesh\n", vrf+"wireguard mesh\n", 1) + " relay\n", "port 52010"},
		{relayAnchorConfig + " relay\n relay port 51820\n", "port 51820"},
	} {
		c, err := parseIOS(tc.text)
		if err != nil {
			t.Fatal(err)
		}
		c.Firewall = &FirewallConfig{InputPolicy: "drop"}
		p := c.wgRelayProblem()
		open := strings.Contains(strings.Join(controlPlaneRules(c), "\n"), "udp dport 52000-52063")
		if tc.want == "" && (p != "" || !open) || tc.want != "" && (!strings.Contains(p, tc.want) || open) {
			t.Errorf("want %q, got %q, ports open: %v", tc.want, p, open)
		}
		if p != "" && !slices.Contains(c.wgMeshWarnings(), p) {
			t.Errorf("no warning: %v", c.wgMeshWarnings())
		}
	}
}

// The offer is part of what a site signs, and one of another length is kept as it is.
func TestWGMeshRelayOffer(t *testing.T) {
	s := &wgSiteAdvert{SiteID: ip("10.255.0.1"), Port: 51820, Epoch: 1, Relay: &wgRelay{wgRelayForwards, 52000, 52000, 64}}
	got := &wgSiteAdvert{}
	if err := got.parseContainer(s.container(false, false)); err != nil || got.Relay == nil || *got.Relay != *s.Relay {
		t.Fatalf("%+v %v", got.Relay, err)
	}
	later := &wgSiteAdvert{SiteID: s.SiteID, Port: 51820, Epoch: 1, Extra: appendInner(nil, wgInRelay, make([]byte, 9))}
	raw := later.container(false, false)
	got = &wgSiteAdvert{}
	if err := got.parseContainer(raw); err != nil || got.Relay != nil || string(got.container(false, false)) != string(raw) {
		t.Fatalf("a later version's offer: %+v %v", got, err)
	}
}

func TestShowWGRelay(t *testing.T) {
	var st wgRelayStatus
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(st) }))
	defer srv.Close()
	show := func() string {
		var out strings.Builder
		c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, host: "r1"}
		if err := c.showWGRelay(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if s := show(); !strings.Contains(s, "not configured") {
		t.Error(s)
	}
	l := defaultRelayLimits()
	st = wgRelayStatus{Configured: true, Running: true, FirstPort: 52000, Ports: 64, Limits: &l, relayStatus: relayStatus{Forward: true, Sites: 2, Packets: 7, Bytes: 700, Counts: map[string]uint64{"bound": 3},
		Pairs: []relayPairStatus{{SiteA: ip("10.255.0.3"), SiteB: ip("10.255.0.4"), PortA: 51901, PortB: 51901, SeenA: mustAP("198.51.100.1:4000"), State: "waiting", Dropped: 2}}}}
	s := show()
	wantLines(t, s, "WireGuard mesh relay: running", "  UDP ports 52000-52063, the sites register at the first",
		"  Limits in kbit/s: total 400000, site 200000, pair 100000; pairs: total 4096, site 256",
		"  2 sites may use it, 1 pairs, 7 packets and 700 octets forwarded",
		"  10.255.0.3 port 51901 (198.51.100.1:4000) and 10.255.0.4 port 51901 (not registered): waiting", "  Messages: bound 3")
	st.Running, st.Problem = false, "its port 52010 is used"
	if s = show(); !strings.Contains(s, "not running") || !strings.Contains(s, "52010") {
		t.Error(s)
	}
}
