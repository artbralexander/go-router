package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	mrand "math/rand"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// A router that is replaced by "reload live" in the middle of everything: the next process
// gets nothing but the handover and the kernel's SAs, and must go on as if it were the same.

// ikeWire watches the datagrams of all routers for what may never happen: one nonce or one
// message ID for two different messages under the same keys.
type ikeWire struct {
	t    testing.TB
	iv   map[string]string
	id   map[string]string
	gcm  bool
	seen int
}

func newIKEWire(t testing.TB) *ikeWire {
	return &ikeWire{t: t, iv: map[string]string{}, id: map[string]string{}, gcm: true}
}

func (w *ikeWire) look(b []byte) {
	if len(b) < 50 || b[16] != ikePSK && b[16] != ikePSKF {
		return
	}
	body, part := b[32:], ""
	if b[16] == ikePSKF {
		part, body = string(b[32:34]), b[36:]
	}
	w.seen++
	who := string(b[:16]) + string(b[19]&ikeFlagInitiator)
	all := string(b)
	if k := who + string(body[:8]); w.gcm && w.iv[k] != "" && w.iv[k] != all {
		w.t.Errorf("nonce %x twice for different messages (message %d)", body[:8], binary.BigEndian.Uint32(b[20:]))
	} else {
		w.iv[k] = all
	}
	k := who + string(b[19]&ikeFlagResponse) + string(b[20:24]) + part
	if old := w.id[k]; old != "" && old != all {
		w.t.Errorf("message ID %d twice for different messages", binary.BigEndian.Uint32(b[20:]))
	}
	w.id[k] = all
}

// succeed is "reload live" as far as the engine is concerned; away is how long it takes.
func succeed(t testing.TB, old *ikeEngine, away func(), list []ikeConnConf, g ikeGlobals, maps []cmapConf) (*ikeEngine, *liveIKE) {
	t.Helper()
	old.mu.Lock()
	h := old.handOver()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("redacted")) {
		t.Fatal("a secret was not handed over")
	}
	if old.mu.TryLock() {
		t.Fatal("the old engine can go on")
	}
	if away != nil {
		away()
	}
	h = &liveIKE{}
	if err := json.Unmarshal(b, h); err != nil {
		t.Fatal(err)
	}
	e := newIKEEngine(old.env)
	e.certs = old.certs
	e.mu.Lock()
	e.takeOver(h, list, g, maps)
	e.mu.Unlock()
	return e, h
}

func (d *ikeEnd) succeed(edit func(int, *ikeConnConf)) {
	d.e, _ = succeed(d.n.t, d.e, nil, []ikeConnConf{d.conf(edit)}, d.e.glob, nil)
}

// Every field is either handed over, or there is a reason why not: a new one fails here.
func TestIKELiveEveryField(t *testing.T) {
	for _, x := range []struct {
		of   any
		skip string
	}{
		{ikeEngine{}, "mu env glob conns sas secret doomed reqSeq connSeq secAt outs stats certs maps reqids mapped mapsAt mapErr gkm hosts leaving contactRecent"},
		{ikeConn{}, "conf key local localErr sas policies next fails lastErr errAt upCount checked reqid host peers tmpl tentative liveUntil peer unwanted client pool cmap"},
		{ikeSA{}, "e conn initiator state spiI spiR local remote natLocal natRemote frag mobike trying moves sigHashes offer suite keys in out dh ni nr initMsg peerInit authOffer " +
			"cookie restarts peerID peerAuth certs recheck recheckAt parked parkedAt eap psk created rekeyAt expireAt heard sent pollAt outAtHeard nextOut pending tasks doing nextIn lastResp frags " +
			"children childNext childFails sentBefore replaces successor unusedAt gkm authed leaving minNonce"},
		{childSA{}, "sa spiIn spiOut suite keyIn keyOut v4 v6 hasIn hasOut replaces byPeer transport host replaced closing minNonce life created rekeyAt expireAt outNo in out flow box active lastPackets"},
		{childOffer{}, "spi offer v4 v6 ni dh old gre transport me peer port access tsi tsr flow box"},
		{ikeTask{}, "kind child group after tries spiIn report flow gkm offer rekey test"},
		{ikeRequest{}, "id exchange dgrams tries max every at done"},
		{doomedSA{}, "conn dst spi at outNo flow"},
		{ikeClient{}, "User Hosts Until bare Radius Grant Idle active peak past acct"},
		{vpnSession{}, "ID List Since Last Every"},
		{ikeAddrPool{}, "last next4 next6 named owner"},
		{cmapFlow{}, "m entry box reqid of owner want packet asked next fails"},
		{cmapState{}, "e conf flows peers current synced table"},
	} {
		known := strings.Fields(x.skip)
		for i := range reflect.TypeOf(x.of).NumField() {
			if f := reflect.TypeOf(x.of).Field(i).Name; !slices.Contains(known, f) {
				t.Errorf("%T.%s: hand it over in ike_live.go, or make sure that the next process can do without it, and add it here", x.of, f)
			}
		}
	}
}

func TestIKELiveGoesOn(t *testing.T) {
	for name, edit := range map[string]func(int, *ikeConnConf){"vti": nil, "gre": greEdit(nil), "cbc": func(_ int, c *ikeConnConf) {
		c.IKE = []ikePropConf{{Encr: []ikeEncr{{encrAESCBC, 256}}, Integ: []uint16{integSHA256}, PRF: []uint16{prfSHA256}, Groups: []uint16{19}}}
	}} {
		t.Run(name, func(t *testing.T) {
			n := newIKEPair(t, 3, edit)
			w := newIKEWire(t)
			w.gcm = name != "cbc"
			n.drop = func(_ int, p ikePacket) bool { w.look(p.Data); return false }
			n.until(20*time.Second, "tunnel", n.settled)
			d := n.ends[0]
			// two SAs, one of which went, when both ends have begun at once
			ups, lost := d.conn().upCount, func() [4]int { a, b := n.ends[0].k, n.ends[1].k; return [4]int{a.gaps, b.gaps, a.hasty, b.hasty} }
			before := lost()
			for i := range 5 {
				sas, pol, up := maps.Clone(d.k.sas), maps.Clone(d.k.policies), d.conn().upCount
				sent := n.sent
				d.succeed(edit)
				if !reflect.DeepEqual(sas, d.k.sas) || !reflect.DeepEqual(pol, d.k.policies) || n.sent != sent || d.conn().upCount != up || !n.settled() {
					t.Fatalf("%d: something changed\n%s", i, d.log)
				}
				n.run(50 * time.Second) // with liveness checks
				if !n.settled() || d.conn().upCount != up {
					t.Fatalf("%d: %s\n%s", i, d.state(), d.log)
				}
			}
			first := d.conn().sas[0].children[0].spiIn
			n.until(2*time.Hour, "rekey", func() bool { return n.settled() && d.conn().sas[0].children[0].spiIn != first })
			if d.conn().upCount != ups || lost() != before {
				t.Errorf("%d times up, before the upgrades %d; gaps and hasty ends %v, before %v\n%s", d.conn().upCount, ups, lost(), before, d.log)
			}
		})
	}
}

// At random moments, of exchanges too, over a network that loses, doubles and delays.
func TestIKELiveRandomMoments(t *testing.T) {
	for _, tc := range []struct {
		name      string
		loss, dup float64
		delay     time.Duration
		nat       bool
		edit      func(int, *ikeConnConf)
	}{{"clean", 0, 0, 300 * time.Millisecond, false, nil}, {"slow", 0, 0.1, 1500 * time.Millisecond, false, func(_ int, c *ikeConnConf) { c.PFS = 19 }},
		{"lossy", 0.2, 0.2, 800 * time.Millisecond, false, nil}, {"nat", 0.05, 0, 400 * time.Millisecond, true, nil}, {"gre", 0.05, 0.1, 400 * time.Millisecond, false, greEdit(nil)}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seeds, all := int64(12), 0
			if os.Getenv("LAB_FULL") != "" {
				seeds = 100
			}
			for seed := range seeds {
				edit := func(i int, c *ikeConnConf) {
					c.Life.IKE, c.Life.Child, c.Life.DPDTry = 5*time.Minute, 90*time.Second, 10*time.Second
					if tc.nat {
						c.Passive = i == 1
					}
					if tc.edit != nil {
						tc.edit(i, c)
					}
				}
				n := newIKEPair(t, seed, edit)
				if tc.nat {
					n.nat = netip.MustParseAddr("203.0.113.9")
					for _, d := range n.ends {
						d.configure(edit)
					}
				}
				w := newIKEWire(t)
				n.drop = func(_ int, p ikePacket) bool { w.look(p.Data); return false }
				n.loss, n.dup, n.delay = tc.loss, tc.dup, tc.delay
				busy, down, longest := 0, 0, 0
				for i := range 1500 {
					n.run(time.Duration(1+n.rnd.Intn(10)) * 100 * time.Millisecond)
					half := 0
					for _, sa := range n.ends[i%2].e.sas {
						if sa.pending != nil {
							half++
						}
					}
					if half > 0 && n.rnd.Intn(3) == 0 || n.rnd.Intn(25) == 0 {
						busy += min(half, 1)
						n.ends[i%2].succeed(edit)
					}
					if i < 100 {
						continue
					}
					if down++; n.works() {
						down = 0
					}
					longest = max(longest, down)
				}
				if limit := map[string]int{"clean": 0, "slow": 12, "nat": 30, "gre": 30, "lossy": 110}[tc.name]; longest > limit {
					t.Errorf("seed %d: no traffic for %d steps\n%s\n%s", seed, longest, n.ends[0].log, n.ends[1].log)
				}
				if h := n.ends[0].k.hasty + n.ends[1].k.hasty; h != 0 {
					t.Errorf("seed %d: %d times an outbound SA went right after a newer one came", seed, h)
				}
				if up := n.ends[0].conn().upCount; (tc.name == "clean" || tc.name == "slow") && up > 2 {
					t.Errorf("seed %d: %d IKE SAs were set up from scratch\n%s", seed, up, n.ends[0].log)
				}
				all += busy
				n.loss, n.dup, n.delay = 0, 0, 10*time.Millisecond
				n.until(8*time.Minute, "back to one SA", n.settled)
				if t.Failed() {
					return
				}
			}
			if all < 5*int(seeds) { // one seed may have few
				t.Errorf("only %d handovers in the middle of an exchange with %d seeds", all, seeds)
			}
		})
	}
}

// What is configured differently begins again, and leaves nothing of the old.
func TestIKELiveOtherConfiguration(t *testing.T) {
	for name, edit := range map[string]func(int, *ikeConnConf){
		"key":  func(_ int, c *ikeConnConf) { c.PSKLocal, c.PSKRemote = secretBytes("another"), secretBytes("another") },
		"ifid": func(i int, c *ikeConnConf) { c.IfID += uint32(1 - i) },
	} {
		t.Run(name, func(t *testing.T) {
			n := newIKEPair(t, 5, nil)
			n.until(20*time.Second, "tunnel", n.settled)
			old := maps.Clone(n.ends[0].k.sas)
			n.ends[0].succeed(edit)
			for id := range old {
				if _, ok := n.ends[0].k.sas[id]; ok {
					t.Errorf("%s is still there", id)
				}
			}
			if len(n.ends[0].k.policies) != 0 {
				t.Errorf("policies %v", n.ends[0].k.policies)
			}
			n.ends[1].configure(edit)
			n.until(time.Minute, "the new one", n.settled)
		})
	}
	n := newIKEPair(t, 6, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	n.ends[0].e, _ = succeed(t, n.ends[0].e, nil, nil, n.ends[0].e.glob, nil)
	n.run(time.Second)
	if len(n.ends[0].k.sas)+len(n.ends[0].k.policies)+len(n.ends[0].e.sas)+len(n.ends[1].k.sas) != 0 {
		t.Error("a tunnel that is gone from the configuration left something")
	}
	n = newIKEPair(t, 7, nil) // only the lifetime: the same SAs
	n.until(20*time.Second, "tunnel", n.settled)
	ups, was := n.ends[0].conn().upCount, n.ends[0].conn().sas[0].spiI
	n.ends[0].succeed(func(_ int, c *ikeConnConf) { c.Life.Child = 20 * time.Minute })
	n.run(time.Minute)
	if c := n.ends[0].conn(); !n.settled() || c.upCount != ups || c.sas[0].spiI != was {
		t.Errorf("another lifetime ended the SA\n%s\n%s", n.ends[0].state(), n.ends[0].log)
	}
}

// The kernel may have lost SAs, and the file may say anything.
func TestIKELiveLostAndDamaged(t *testing.T) {
	n := newIKEPair(t, 8, nil)
	n.until(20*time.Second, "tunnel", n.settled)
	d := n.ends[0]
	ups, was := d.conn().upCount, d.conn().sas[0].spiI
	for id, s := range d.k.sas {
		if s.In {
			delete(d.k.sas, id)
			delete(d.k.use, id)
		}
	}
	d.succeed(nil)
	n.until(time.Minute, "another child", n.settled)
	if c := d.conn(); c.upCount != ups || c.sas[0].spiI != was {
		t.Errorf("the IKE SA was not kept\n%s", d.log)
	}

	d.e.mu.Lock()
	good, _ := json.Marshal(d.e.handOver())
	rnd := mrand.New(mrand.NewSource(1))
	var tree any
	_ = json.Unmarshal(good, &tree)
	for range 3000 {
		b := bytes.Clone(good)
		for range 1 + rnd.Intn(3) {
			i := rnd.Intn(len(b))
			if c := b[i]; c >= '0' && c <= '9' {
				b[i] = '0' + byte(rnd.Intn(10))
			} else if c >= 'A' && c <= 'Z' {
				b[i] = 'A' + byte(rnd.Intn(26))
			}
		}
		h := &liveIKE{}
		if json.Unmarshal(b, h) != nil {
			continue
		}
		k := &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{}, born: map[string]time.Time{}, now: d.k.now, t: t}
		env := d.e.env
		env.Kernel, env.Send = k, func(ikePacket) {}
		e := newIKEEngine(env)
		e.mu.Lock()
		e.takeOver(h, []ikeConnConf{d.conf(nil)}, e.glob, nil)
		e.mu.Unlock()
		e.Tick()
	}
}

func TestIKELiveClock(t *testing.T) {
	at := time.Unix(1800000000, 0)
	w := liveClock{at}
	for _, gap := range []time.Duration{-time.Hour, 0, 3 * time.Second, 48 * time.Hour} {
		now := at.Add(gap)
		r := liveClockSince(at, now)
		went := min(max(gap, 0), liveIKEGapMax)
		for _, d := range []time.Duration{-time.Hour, 0, time.Minute} {
			if got := r.in(w.out(at.Add(d))).Sub(now); got < d-went-1 || got > d-went+1 {
				t.Errorf("gap %v: %v is %v", gap, d, got)
			}
		}
	}
	if !w.in(w.out(time.Time{})).IsZero() || w.in(w.out(at)).IsZero() {
		t.Error("never and now are not the same")
	}
}

// The key of a connection must not change with a setting that a later version adds and
// nobody uses, nor miss one that is used.
func TestIKELiveKey(t *testing.T) {
	type v1 struct {
		A string
		K secretBytes
		P netip.Prefix
	}
	type v2 struct {
		A   string
		New []int
		K   secretBytes
		P   netip.Prefix
	}
	p := netip.MustParsePrefix("10.0.0.0/8")
	a, b := liveKey(v1{"x", secretBytes("k"), p}), liveKey(v2{"x", nil, secretBytes("k"), p})
	if !bytes.Equal(a, b) {
		t.Error("an unused new setting changes the key")
	}
	for _, o := range []v2{{"y", nil, secretBytes("k"), p}, {"x", nil, secretBytes("l"), p}, {"x", []int{1}, secretBytes("k"), p}, {"x", nil, secretBytes("k"), netip.MustParsePrefix("10.0.0.0/9")}} {
		if bytes.Equal(a, liveKey(o)) {
			t.Errorf("%+v is not the same", o)
		}
	}
	c := testIKEConf()
	d := c
	d.Life.Child++
	if !bytes.Equal(liveConnKey(&c), liveConnKey(&d)) {
		t.Error("a lifetime can change in place")
	}
}

// ---------------------------------------------------------------- crypto maps

func (d *cmapNode) succeed(text string) *liveIKE {
	d.n.t.Helper()
	c, err := cmapParse(text)
	if err != nil {
		d.n.t.Fatal(err)
	}
	conns, err := ipsecConns(c)
	m, _, err2 := cryptoMaps(c)
	if err != nil || err2 != nil {
		d.n.t.Fatal(err, err2)
	}
	var h *liveIKE
	d.e, h = succeed(d.n.t, d.e, nil, conns, d.e.glob, m)
	return h
}

func TestCMapLive(t *testing.T) {
	for seed := range int64(20) {
		n := newCMapNet(t, seed)
		if seed%2 == 1 {
			n.loss = 0.15
		}
		text := [2]string{cmapNodeConf("192.0.2.1", siteA, mapA+" set security-association lifetime seconds 180\n"), cmapNodeConf("198.51.100.1", siteB, mapB)}
		ends := [2]*cmapNode{n.add("192.0.2.1", text[0]), n.add("198.51.100.1", text[1])}
		k := [2]cmapPkt{testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0), testPkt("10.2.1.1", "10.1.0.1", 1, 0, 0)}
		w := newIKEWire(t)
		for _, d := range ends {
			send := d.e.env.Send
			d.e.env.Send = func(p ikePacket) { w.look(p.Data); send(p) }
		}
		never := func() bool {
			a, b := ends[0].forward(k[0]), ends[1].forward(k[1])
			if a == "clear" || b == "clear" {
				t.Fatalf("seed %d: in clear", seed)
			}
			return strings.HasPrefix(a, "esp") && strings.HasPrefix(b, "esp")
		}
		for range 300 { // from the very first packet on
			n.run(time.Duration(1+n.rnd.Intn(20)) * 100 * time.Millisecond)
			never()
			if i := n.rnd.Intn(2); n.rnd.Intn(5) == 0 {
				ends[i].succeed(text[i])
				never()
			}
		}
		n.loss = 0
		n.until(2*time.Minute, "both directions", never)
		if seed%2 == 0 {
			if up := ends[0].e.conns; len(up) != 1 {
				t.Errorf("%d connections", len(up))
			}
			for _, d := range ends {
				if d.k.hasty != 0 {
					t.Errorf("seed %d: %d hasty", seed, d.k.hasty)
				}
				for _, c := range d.e.conns {
					if c.upCount > 2 {
						t.Errorf("seed %d: %d times from scratch\n%s", seed, c.upCount, d.log)
					}
				}
			}
		}
		n.until(6*time.Minute, "one pair of SAs", func() bool { never(); return len(ends[0].k.sas) == 2 && len(ends[1].k.sas) == 2 })
	}
}

// The peers of a dynamic map have flows that only the handover knows.
func TestCMapLiveDynamic(t *testing.T) {
	n := newCMapNet(t, 4)
	hubText := cmapNodeConf("198.51.100.1", siteB, "crypto dynamic-map D 10\n match address TO-A\n set ikev2-profile P\ncrypto map M 10 ipsec-isakmp dynamic D\n")
	hub := n.add("198.51.100.1", hubText)
	a := n.add("192.0.2.1", cmapNodeConf("192.0.2.1", siteA, mapA))
	k, r := testPkt("10.1.0.1", "10.2.1.1", 1, 0, 0), testPkt("10.2.1.1", "10.1.0.1", 1, 0, 0)
	both := func() bool {
		return a.forward(k) == "esp 198.51.100.1" && hub.forward(r) == "esp 192.0.2.1"
	}
	n.until(time.Minute, "tunnel", both)
	for range 5 {
		sas := maps.Clone(hub.k.sas)
		hub.succeed(hubText)
		if !both() || !reflect.DeepEqual(slices.Sorted(maps.Keys(sas)), slices.Sorted(maps.Keys(hub.k.sas))) {
			t.Fatalf("the peer was lost\n%s", n.dump())
		}
		n.run(70 * time.Second)
		if !both() {
			t.Fatalf("the peer was lost later\n%s", n.dump())
		}
	}
	// another entry: all of the map begins again, and nothing is left or goes in clear
	other := cmapNodeConf("198.51.100.1", siteB+" permit ip 10.9.0.0 0.0.255.255 10.1.0.0 0.0.255.255\n", "crypto dynamic-map D 10\n match address TO-A\n set ikev2-profile P\ncrypto map M 10 ipsec-isakmp dynamic D\n")
	hub.succeed(other)
	if got := hub.forward(r); got == "esp 192.0.2.1" || len(hub.k.sas) != 0 {
		t.Errorf("after a change: %s, %d SAs", got, len(hub.k.sas))
	}
	n.until(5*time.Minute, "again", both)
}

// ---------------------------------------------------------------- DMVPN

func (d *dmNode) succeed() {
	c := d.conf
	c.Ring = slices.Clone(c.Ring)
	for j := range c.Ring {
		c.Ring[j].Local, c.Ring[j].Remote = slices.Clone(c.Ring[j].Local), slices.Clone(c.Ring[j].Remote)
	}
	t := d.net.t
	old := d.e
	old.mu.Lock()
	b, err := json.Marshal(old.handOver(d.net.now))
	if err != nil {
		t.Fatal(err)
	}
	d.ike, _ = succeed(t, d.ike, nil, []ikeConnConf{c}, d.ike.glob, nil)
	var l liveNHRP
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	neigh, routes := maps.Clone(d.neigh), maps.Clone(d.routes)
	d.e = newNHRPEngine(old.name, old.cfg, old.self, old.nbma, old.multipoint, netip.Addr{}, d, d.net.now)
	d.e.sec = old.sec
	if !d.e.takeOver(l, d.net.now) {
		t.Fatal("nhrp did not take over")
	}
	d.e.tick(d.net.now)
	if !reflect.DeepEqual(neigh, d.neigh) || !reflect.DeepEqual(routes, d.routes) {
		t.Errorf("%s: neighbours %v, were %v; routes %v, were %v", d.name, d.neigh, neigh, d.routes, routes)
	}
}

func TestDMVPNLive(t *testing.T) {
	for seed := range int64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			n := newDM(t, seed, 3, seed%2 == 0, seed%3 != 0, map[int]string{3: "203.0.113.4"})
			w := newIKEWire(t)
			for _, d := range n.nodes {
				send := d.ike.env.Send
				d.ike.env.Send = func(p ikePacket) { w.look(p.Data); send(p) }
				d.conf.Life.Child, d.conf.Life.IKE = 4*time.Minute, 11*time.Minute
				d.start(NHRPConfig{}, -1)
			}
			n.until(30*time.Second, "registration", n.registered)
			for range 200 {
				i, j := n.rnd.Intn(4), 1+n.rnd.Intn(3)
				if d := n.nodes[i]; n.rnd.Intn(3) == 0 {
					sas := len(d.k.sas)
					d.succeed()
					if len(d.k.sas) != sas {
						t.Errorf("%s: %d SAs of %d\n%s", d.name, len(d.k.sas), sas, d.log)
					}
				} else if i != 0 && i != j {
					n.path(d, fmt.Sprintf("10.%d.0.9", j))
				}
				n.run(time.Duration(n.rnd.Intn(6000)) * time.Millisecond)
				if !n.registered() {
					t.Fatalf("a spoke lost its registration\n%s\n%s", n.nodes[0].log, n.nodes[1].log)
				}
			}
			// an SA that was replaced stays for ikeOldInbound, and a rekeying may be under way:
			// the exact state must come, and what is more meanwhile must be on its way out
			n.run(6 * time.Minute)
			over := func(d *dmNode) int {
				want := 1
				if d.name == "hub" {
					want = 3
				}
				if len(d.k.policies) != want || len(d.ike.conns) != want+1 {
					t.Fatalf("%s: %d policies, %d connections; %d wanted\n%s", d.name, len(d.k.policies), len(d.ike.conns), want, d.log)
				}
				return len(d.k.sas) - 2*want
			}
			for range 300 {
				left := 0
				for _, d := range n.nodes {
					more, leaving := over(d), 0
					for _, x := range d.ike.doomed {
						if x.at.After(n.now.Add(ikeOldInbound)) {
							t.Fatalf("%s: a replaced SA stays until %v, now %v", d.name, x.at, n.now)
						}
						leaving++
					}
					if more > leaving+2 { // 2: the new pair of a rekeying, before the old one is given up
						t.Fatalf("%s: %d SAs too many, %d of them leaving\n%s", d.name, more, leaving, d.log)
					}
					left += max(more, -more)
				}
				if left == 0 {
					return
				}
				n.run(100 * time.Millisecond)
			}
			for _, d := range n.nodes {
				t.Errorf("%s: %d SAs too many after 30 s\n%s", d.name, over(d), d.log)
			}
		})
	}
}

// ---------------------------------------------------------------- remote access

func (r *accessRig) succeed(edit func(*ikeConnConf)) {
	r.e, _ = succeed(r.t, r.e, nil, []ikeConnConf{accessConf(edit)}, r.e.glob, nil)
}

// Clients stay, with their addresses, limits and accounts, and the books add up.
func TestVPNUsersLive(t *testing.T) {
	users := []string{"alice", "bob", "carol"}
	for seed := range int64(8) {
		edit := withUsers(func(a *ikeAccess) {
			a.AcctEvery = time.Minute
			a.Pools4 = map[string][]netip.Addr{"P": {ip("10.12.0.1"), ip("10.12.0.2")}}
			a.Pool4 = append(a.Pool4, ip("10.9.0.14"), ip("10.9.0.15"))
		})
		r := newAccessRig(t, edit)
		r.rnd = mrand.New(mrand.NewSource(seed))
		w := newIKEWire(t)
		send := r.e.env.Send
		r.e.env.Rand, r.e.env.Send = r.rnd, func(p ikePacket) { w.look(p.Data); send(p) }
		some := []vpnGrant{{}, {Addr4: ip("10.9.0.12")}, {Addr4: ip("10.20.0.1"), Addr6: ip("2001:db8:20::1")}, {Pool4: "P"}, {Idle: 90 * time.Second}, {Limit: 3 * time.Minute}, {Addr6: ip("2001:db8:9::2")}}
		r.grants = map[string]vpnGrant{}
		sent := map[string]uint64{}
		type dev struct {
			*vpnClient
			id string
		}
		live := map[int]*dev{}
		kept := 0
		for step := range 100 {
			if step%10 == 0 {
				r.grants[users[r.rnd.Intn(3)]] = some[r.rnd.Intn(len(some))]
			}
			i := r.rnd.Intn(5)
			d := live[i]
			switch op := r.rnd.Intn(8); {
			case d == nil && op < 6:
				v := r.client(fmt.Sprintf("198.51.100.%d:%d", 1+i%3, 2000+step), fmt.Sprint("dev", i))
				if u := users[i%3]; v.connect(u, rigUsers[u]) == nil {
					live[i] = &dev{v, r.conn(v).client.acct.ID}
				}
			case d == nil:
			case op == 0:
				d.bye()
			case op == 1:
				d.at = netip.AddrPortFrom(d.at.Addr(), 1)
				delete(live, i)
			case op == 2:
				if d.linked() == nil && d.rekeyChild() != nil {
					t.Fatal(seed, step)
				}
			}
			for range 1 + r.rnd.Intn(20) {
				r.run(time.Second)
				if r.rnd.Intn(6) == 0 {
					before, routes, records := r.sessions(), slices.Clone(r.hosts), len(r.records)
					r.succeed(edit)
					if r.sessions() != before || !reflect.DeepEqual(r.hosts, routes) || len(r.records) != records {
						t.Fatalf("seed %d step %d: %d sessions of %d, routes %v of %v\n%s", seed, step, r.sessions(), before, r.hosts, routes, r.log)
					}
					kept += before
				}
				for i, d := range live {
					for len(r.inbox[d.at]) > 0 {
						d.receive()
					}
					if d.linked() != nil {
						delete(live, i)
					} else if r.rnd.Intn(3) == 0 {
						d.carry(5)
						sent[d.id] += 5
					}
				}
			}
			r.sessions()
			for id, l := range r.books() {
				if e := l[len(l)-1]; e.Status == radAcctStop && (e.In.Packets != sent[id] || e.Out.Bytes != 3000*sent[id]) {
					t.Errorf("session %s of %s carried %d packets, not %+v", id, e.User, sent[id], e)
				}
			}
			if t.Failed() {
				t.Fatalf("seed %d step %d\n%s", seed, step, r.log)
			}
		}
		if kept < 20 {
			t.Errorf("seed %d: only %d sessions were handed over", seed, kept)
		}
		r.e.Shutdown()
		r.books()
		if len(r.k.sas)+len(r.k.policies) != 0 {
			t.Fatalf("seed %d: %d SAs left", seed, len(r.k.sas))
		}
	}
}

// A template that is not the same ends its clients, and their accounts.
func TestVPNLiveOtherTemplate(t *testing.T) {
	r := newAccessRig(t, withUsers(nil))
	v := r.client("198.51.100.1:2000", "phone")
	v.mustConnect("alice", "wonderland")
	r.succeed(func(c *ikeConnConf) { withUsers(nil)(c); c.LocalID.Data = "other.example.com" })
	if len(r.k.sas)+len(r.k.policies)+r.sessions()+len(r.hosts) != 0 {
		t.Errorf("left: %v %v %v", r.k.sas, r.k.policies, r.hosts)
	}
	if l := r.records; len(l) == 0 || l[len(l)-1].Status != radAcctStop {
		t.Errorf("no end in the books: %+v", l)
	}
}

// A phone that changes its network at the moment of the upgrade is tested again or goes on.
func TestMobikeLive(t *testing.T) {
	edit := func(c *ikeConnConf) { c.Mobike = true }
	r, v := mobikeRig(t)
	v.moveTo("203.0.113.9:51000", true)
	if sa := v.sa(); sa.trying == nil || sa.pending == nil {
		t.Fatal("no path test is under way")
	}
	r.succeed(edit)
	if sa := v.sa(); sa == nil || sa.trying == nil || sa.doing == nil || sa.doing.test == nil {
		t.Fatal("the path test was forgotten")
	}
	v.mustFollow()
	r.succeed(edit)
	v.mustFollow()
	if err := v.rekeyChild(); err != nil {
		t.Fatal(err)
	}
	v.mustFollow()
}
