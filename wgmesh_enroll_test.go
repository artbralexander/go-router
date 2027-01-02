package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// A published test vector of the Noise protocol framework (cacophony), so that what we call
// Noise_IK_25519_AESGCM_SHA256 is that.
func TestEnrollNoiseVector(t *testing.T) {
	key := func(s string) *ecdh.PrivateKey {
		k, err := ecdh.X25519().NewPrivateKey(unhex(t, s))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	prologue := unhex(t, "4a6f686e2047616c74")
	is, ie := key("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"), key("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a")
	rs, re := key("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"), key("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b")
	s, msg, err := noiseInit(prologue, is, ie, [32]byte(rs.PublicKey().Bytes()), unhex(t, "4c756477696720766f6e204d69736573"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444e417bc55c7a8166c993356c1be41ef67818a292426f301556c7f26b21d25ddb097153891a9a956cff47b83e63ad8d701c1342c209cff1ca5ecd43402762ac249e3bd3a4c0a145fe07cb5dae28ea13a3"; hex.EncodeToString(msg) != want {
		t.Fatalf("first message\n%x\n%s", msg, want)
	}
	msg, err = s.noiseRespond(re, ie.PublicKey().Bytes(), is.PublicKey().Bytes(), unhex(t, "4d757272617920526f746862617264"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843af2ccf9972e22afc67aeafcd25162f7f98c363b7762e3e4cb7d272e39f27a5"; hex.EncodeToString(msg) != want {
		t.Fatalf("second message\n%x\n%s", msg, want)
	}
}

// ---------------------------------------------------------------- a simulated network

// enNode is a router: the engine, the peers its worker would have installed, and its disk.
type enNode struct {
	w       *enWorld
	name    string
	e       *wgEnroll
	conf    enrollConf
	addr    netip.Addr // as the others see it
	peers   map[netip.Addr]*enPeer
	disk    []byte
	offset  time.Duration // its clock is wrong by this
	down    bool
	replies int
	noBGP   bool                    // its BGP makes no sessions
	cache   map[netip.Addr][32]byte // its site cache: peers of sites that may not be enrolled
	renewed map[netip.Addr]uint64
}

type enPeer struct {
	enrolledPeer
	hs, heard time.Time
	shake     int // the number of the handshake
	rx        uint64
	calls     int
	up        bool // a BGP session
}

type enPacket struct {
	at       time.Time
	from, to netip.AddrPort
	msg      []byte
}

type enWorld struct {
	t     *testing.T
	now   time.Time
	rnd   *rand.Rand
	loss  float64
	nodes []*enNode
	queue []enPacket
	log   []enPacket // every request that reached somebody
	sent  int
	// shakes counts the handshakes
	shakes int
	root   ed25519.PrivateKey
}

func newEnWorld(t *testing.T) *enWorld {
	return &enWorld{t: t, now: certNow, rnd: rand.New(rand.NewSource(7)), root: testKey(10)}
}

func enKey(n byte) (secretKey, [32]byte) {
	k := secretKey(bytes.Repeat([]byte{n}, 32))
	p, err := wgPublicKey(k)
	if err != nil {
		panic(err)
	}
	return k, p
}

// node adds a router with the site ID 10.255.0.N; anchors are those it enrolls with.
func (w *enWorld) node(n byte, role uint8, anchors ...*enNode) *enNode {
	priv, pub := enKey(n)
	id := fmt.Sprintf("10.255.0.%d", n)
	asn := 4200000000 + uint32(n)
	c := testCert(id, pub, testKey(100+n), role, "65000:100")
	c.Serial, c.ASN = uint64(n), asn
	x := &enNode{w: w, name: id, addr: ip(fmt.Sprintf("192.0.2.%d", n))}
	x.conf = enrollConf{ID: ip(id), ASN: asn, Cert: issueCert(c, w.root), Priv: priv, Pub: pub, Trust: *trustOf(w.root), Server: role == certRoleAnchor, MaxSites: 10}
	for _, a := range anchors {
		x.conf.Anchors = append(x.conf.Anchors, enrollAnchorConf{Key: a.conf.Pub, Asks: []netip.AddrPort{netip.AddrPortFrom(a.addr, 51819)}, Tunnel: []netip.AddrPort{netip.AddrPortFrom(a.addr, 51820)}})
	}
	w.nodes = append(w.nodes, x)
	x.boot()
	return x
}

func (x *enNode) clock() time.Time { return x.w.now.Add(x.offset) }

// boot starts the process anew: only the disk stays.
func (x *enNode) boot() {
	x.e, x.peers, x.down = newWGEnroll(), map[netip.Addr]*enPeer{}, false
	x.renewed = map[netip.Addr]uint64{}
	x.e.rnd = x.w.rnd.Float64
	x.e.send = func(to enrollFrom, msg []byte) {
		x.replies++
		x.w.send(netip.AddrPortFrom(x.addr, 51819), to.Addr, msg)
	}
	x.e.ask = func(to netip.AddrPort, msg []byte) error {
		x.w.send(netip.AddrPortFrom(x.addr, 40000), to, msg)
		return nil
	}
	x.e.reserve = func(f *enrollFile) error {
		x.disk, _ = json.Marshal(f)
		return nil
	}
	if x.disk != nil {
		f := &enrollFile{}
		if err := json.Unmarshal(x.disk, f); err != nil {
			x.w.t.Fatal(err)
		}
		x.e.load(f, x.clock())
	}
	c := x.conf
	x.e.configure(&c, x.clock())
}

func (w *enWorld) send(from, to netip.AddrPort, msg []byte) {
	if len(msg) > 1200 {
		w.t.Fatalf("a datagram of %d octets", len(msg))
	}
	p := enPacket{w.now.Add(20 * time.Millisecond), from, to, bytes.Clone(msg)}
	if to.Port() == 51819 {
		w.sent++
	}
	if w.rnd.Float64() >= w.loss {
		w.queue = append(w.queue, p)
	}
}

func (w *enWorld) at(a netip.Addr) *enNode {
	for _, x := range w.nodes {
		if x.addr == a && !x.down {
			return x
		}
	}
	return nil
}

// run lets time pass, in steps of 100 ms, or larger ones when it is long.
func (w *enWorld) run(d time.Duration) {
	step := 100 * time.Millisecond
	if d > 10*time.Minute {
		step = 5 * time.Second
	}
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(step)
		q := w.queue
		w.queue = nil
		for _, p := range q {
			x := w.at(p.to.Addr())
			switch {
			case x == nil:
			case p.at.After(w.now):
				w.queue = append(w.queue, p)
			case p.to.Port() == 51819:
				w.log = append(w.log, p)
				x.e.request(enrollFrom{Addr: p.from}, p.msg, x.clock())
			default:
				x.e.answer(p.from, p.msg, x.clock())
			}
		}
		for _, x := range w.nodes {
			if !x.down {
				x.work()
			}
		}
	}
}

// work is the part of the worker, of WireGuard and of BGP.
func (x *enNode) work() {
	c := x.conf
	x.e.configure(&c, x.clock())
	enrolled := x.e.peers()
	want := map[netip.Addr]enrolledPeer{}
	for id, key := range x.cache {
		want[id] = enrolledPeer{Key: key} // the worker makes peers of all sites that it knows
	}
	for id, p := range enrolled {
		want[id] = p
	}
	for id, p := range want {
		o := x.peers[id]
		_, known := enrolled[id]
		renew := o != nil && known && x.renewed[id] != p.Renew && x.w.now.Sub(o.hs) >= 10*time.Second
		if o == nil || renew || o.Key != p.Key {
			o = &enPeer{heard: x.w.now}
			x.peers[id] = o
		}
		o.enrolledPeer = p
		if known {
			x.renewed[id] = p.Renew
			x.e.installed(id, p.Renew, !o.hs.IsZero() && x.w.now.Sub(o.hs) < wgFresh)
		} else {
			delete(x.renewed, id)
		}
	}
	for id := range x.peers {
		if _, ok := want[id]; !ok {
			delete(x.peers, id)
		}
	}
	for id, p := range x.peers {
		if p.Client {
			if a := x.w.at(p.Endpoint.Addr()); a != nil && a.conf.Pub == p.Key {
				if q := a.peers[x.conf.ID]; q != nil && q.Key == x.conf.Pub {
					// WireGuard: a handshake when it has no key, when the key is old, or when
					// nothing came back for 15 seconds. The other end takes it if it has the peer.
					if p.hs.IsZero() || x.w.now.Sub(p.hs) > 120*time.Second || x.w.now.Sub(p.heard) > 15*time.Second {
						x.w.shakes++
						p.shake, q.shake = x.w.shakes, x.w.shakes
						p.hs, q.hs = x.w.now, x.w.now
					}
					if p.shake == q.shake {
						p.rx, q.rx = p.rx+1, q.rx+1
						p.heard, q.heard = x.w.now, x.w.now
					}
				}
			}
		}
		up := x.talks(id)
		if !up {
			p.calls = 0
		} else if p.calls++; p.calls < 5 {
			up = false // a session takes a moment
		}
		p.up = up
		var hs time.Time
		if !p.hs.IsZero() {
			hs = p.hs.Add(x.offset)
		}
		x.e.tunnel(id, p.Key, hs, p.rx, up, x.clock())
	}
	x.e.tick(x.clock())
	if f := x.e.file(false); f != nil {
		x.disk, _ = json.Marshal(f)
	}
}

// other is the router with a site ID, if it runs.
func (x *enNode) other(id netip.Addr) *enNode {
	for _, y := range x.w.nodes {
		if y.conf.ID == id && !y.down {
			return y
		}
	}
	return nil
}

// tunnelUp: both ends have each other, and the keys of the same handshake.
func (x *enNode) tunnelUp(id netip.Addr) bool {
	p, y := x.peers[id], x.other(id)
	if p == nil || y == nil || p.hs.IsZero() {
		return false
	}
	q := y.peers[x.conf.ID]
	return q != nil && q.shake == p.shake && q.Key == x.conf.Pub && p.Key == y.conf.Pub
}

// talks: BGP can have a session. Both ends must have the neighbor, which follows from the
// enrollment and not from the peer in WireGuard.
func (x *enNode) talks(id netip.Addr) bool {
	if !x.tunnelUp(id) || x.noBGP {
		return false
	}
	y := x.other(id)
	_, here := x.e.peers()[id]
	_, there := y.e.peers()[x.conf.ID]
	return here && there && !y.noBGP
}

func (x *enNode) sessionWith(y *enNode) bool {
	p := x.peers[y.conf.ID]
	return p != nil && p.up
}

// wantSession waits for the session and returns how long it took.
func (w *enWorld) wantSession(x, y *enNode, most time.Duration) time.Duration {
	w.t.Helper()
	start := w.now
	for !x.sessionWith(y) || !y.sessionWith(x) {
		if w.now.Sub(start) > most {
			w.t.Fatalf("%s: no session with %s after %v: %+v", x.name, y.name, most, x.e.anchors[0])
		}
		w.run(100 * time.Millisecond)
	}
	return w.now.Sub(start)
}

func (w *enWorld) wantUp(x *enNode, anchors ...*enNode) {
	w.t.Helper()
	for _, a := range anchors {
		if !x.tunnelUp(a.conf.ID) {
			w.t.Fatalf("%s: no tunnel to %s: %+v", x.name, a.name, x.e.anchors[0])
		}
	}
}

func TestEnrollSites(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s2, s3 := w.node(2, certRoleSpoke, a), w.node(3, certRoleSpoke, a)
	w.run(3 * time.Second)
	w.wantUp(s2, a)
	w.wantUp(s3, a)
	p := s2.peers[a.conf.ID]
	if !p.Client || p.ASN != a.conf.ASN || p.Role != certRoleAnchor || p.Endpoint != ap("192.0.2.1:51820") {
		t.Fatalf("the anchor as the spoke knows it: %+v", p)
	}
	if q := a.peers[s2.conf.ID]; q.Client || q.Endpoint.IsValid() || q.ASN != s2.conf.ASN {
		t.Fatalf("the spoke as the anchor knows it: %+v", q)
	}
	// a tunnel that works needs no more of it
	n := w.sent
	w.run(time.Hour)
	if w.sent != n {
		t.Fatalf("%d requests while the tunnels are up", w.sent-n)
	}
	for _, p := range w.log {
		if len(p.msg) != enrollRequestLen {
			t.Fatalf("request of %d octets", len(p.msg))
		}
	}
	if enrollReplyLen > enrollRequestLen {
		t.Fatal("an answer is larger than the question")
	}
}

func TestEnrollLossyNetwork(t *testing.T) {
	w := newEnWorld(t)
	w.loss = 0.5
	a, b := w.node(1, certRoleAnchor), w.node(4, certRoleAnchor)
	// the anchors enroll with each other too
	a.conf.Anchors = []enrollAnchorConf{{Key: b.conf.Pub, Asks: []netip.AddrPort{ap("192.0.2.4:51819")}, Tunnel: []netip.AddrPort{ap("192.0.2.4:51820")}}}
	b.conf.Anchors = []enrollAnchorConf{{Key: a.conf.Pub, Asks: []netip.AddrPort{ap("192.0.2.1:51819")}, Tunnel: []netip.AddrPort{ap("192.0.2.1:51820")}}}
	var spokes []*enNode
	for n := byte(10); n < 15; n++ {
		spokes = append(spokes, w.node(n, certRoleSpoke, a, b))
	}
	w.run(10 * time.Minute)
	for _, s := range spokes {
		w.wantUp(s, a, b)
	}
	w.wantUp(a, b)
	w.wantUp(b, a)
}

// Whoever restarts, with or without its disk, the tunnels heal within seconds.
func TestEnrollRestarts(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	w.run(3 * time.Second)
	for i := range 4 {
		w.run(time.Minute)
		if i%2 == 1 {
			a.disk = nil
		}
		a.down = true
		w.run(2 * time.Second)
		a.boot()
		w.run(20 * time.Second)
		w.wantUp(s, a)
	}
	s.boot()
	w.run(5 * time.Second)
	w.wantUp(s, a)
	// an anchor that is away for long is asked at a slow pace
	a.down = true
	w.run(5 * time.Minute)
	n := w.sent
	w.run(10 * time.Minute)
	if got := w.sent - n; got < 10 || got > 40 {
		t.Fatalf("%d requests in ten minutes", got)
	}
	a.boot()
	w.run(45 * time.Second)
	w.wantUp(s, a)
}

// An anchor that has lost its state but not its site cache has peers for its sites, which
// complete a handshake with it at once, and no BGP neighbors for them.
func TestEnrollAnchorLostState(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cache, polite bool
		away          time.Duration
	}{
		{"cache kept", true, true, 3 * time.Second},
		{"cache kept, away for minutes", true, true, 4 * time.Minute},
		{"cache kept, crashed", true, false, 3 * time.Second},
		{"cache lost", false, true, 3 * time.Second},
		{"cache lost, away for minutes", false, true, 4 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newEnWorld(t)
			a := w.node(1, certRoleAnchor)
			s := w.node(2, certRoleSpoke, a)
			w.run(2 * time.Minute)
			w.wantSession(s, a, 0)
			a.disk, a.cache = nil, nil
			if tc.cache {
				a.cache = map[netip.Addr][32]byte{s.conf.ID: s.conf.Pub}
			}
			if tc.polite {
				a.down = true
				w.run(tc.away)
			}
			a.boot()
			took := w.wantSession(s, a, 40*time.Second)
			t.Logf("a session after %v", took)
			if tc.away < time.Minute && took > 12*time.Second {
				t.Errorf("the session took %v", took)
			}
			n, shakes := w.sent, w.shakes
			w.run(10 * time.Minute)
			if w.sent != n || w.shakes-shakes > 6 {
				t.Errorf("then %d requests and %d handshakes in ten minutes", w.sent-n, w.shakes-shakes)
			}
		})
	}
}

// "clear wireguard mesh enrollment" of a site that works: it is back within seconds.
func TestEnrollClearLiveSite(t *testing.T) {
	for i := range 4 {
		young, cached := i > 1, i%2 == 1
		w := newEnWorld(t)
		a := w.node(1, certRoleAnchor)
		s := w.node(2, certRoleSpoke, a)
		w.run(90 * time.Second)
		if young { // the anchor was restarted: it knew the site before the session was back
			a.noBGP = true
			w.run(5 * time.Second)
			a.noBGP = false
			w.run(20 * time.Second)
		}
		w.wantSession(s, a, 0)
		if cached {
			a.cache = map[netip.Addr][32]byte{s.conf.ID: s.conf.Pub}
		}
		n, shakes := w.sent, w.shakes
		a.e.forgetSite(s.conf.ID)
		w.run(200 * time.Millisecond)
		took := w.wantSession(s, a, 5*time.Second)
		t.Logf("young %v, cached %v: a session after %v, %d requests", young, cached, took, w.sent-n)
		if cached && w.shakes != shakes {
			t.Error("the tunnel was made anew although the anchor still had it")
		}
	}
}

// A session that is held down for another reason costs the anchor little, and the tunnel is
// not touched. When it may come up again, it does.
func TestEnrollNoSession(t *testing.T) {
	for _, flaps := range []bool{false, true} {
		w := newEnWorld(t)
		a := w.node(1, certRoleAnchor)
		var spokes []*enNode
		for n := byte(10); n < 15; n++ {
			spokes = append(spokes, w.node(n, certRoleSpoke, a))
		}
		w.run(2 * time.Minute)
		n, shakes := w.sent, w.shakes
		renewed := map[netip.Addr]uint64{}
		for id, p := range a.e.peers() {
			renewed[id] = p.Renew
		}
		a.noBGP = true
		for range 60 {
			if flaps {
				a.noBGP = !a.noBGP
			}
			w.run(10 * time.Second)
		}
		sent, shakes := w.sent-n, w.shakes-shakes
		t.Logf("flaps %v: %d requests and %d handshakes of %d sites in ten minutes", flaps, sent, shakes, len(spokes))
		if sent > 10*len(spokes) || sent == 0 || shakes > 6*len(spokes) {
			t.Errorf("flaps %v: %d requests, %d handshakes", flaps, sent, shakes)
		}
		for id, p := range a.e.peers() {
			if p.Renew != renewed[id] {
				t.Errorf("flaps %v: the peer %v was made anew", flaps, id)
			}
		}
		for _, s := range spokes {
			if st := s.e.status(w.now).Anchors[0]; !flaps && (st.State != "enrolled" || !strings.Contains(st.Reason, "no BGP session")) {
				t.Errorf("status: %+v", st)
			}
			w.wantUp(s, a)
		}
		a.noBGP = false
		w.run(time.Second)
		for _, s := range spokes {
			w.wantSession(s, a, time.Second)
		}
		// an anchor that forgets its sites while no session is there to tell: the next request heals
		w.run(2 * time.Minute)
		a.noBGP = true
		w.run(time.Minute)
		a.noBGP, a.disk = false, nil
		a.boot()
		w.wantSession(spokes[0], a, 90*time.Second)
	}
}

func TestEnrollReplaysChangeNothing(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	w.run(3 * time.Second)
	a.down = true
	w.run(5 * time.Second)
	a.boot()
	w.run(20 * time.Second)
	s.disk = nil // it has forgotten the anchor: a second request on record
	s.boot()
	w.run(5 * time.Second)
	if len(w.log) < 2 {
		t.Fatal("only one request was sent")
	}
	check := func(when string) {
		t.Helper()
		before, _ := json.Marshal(a.e.file(true))
		had, replies := a.e.peers(), a.replies
		for _, p := range w.log {
			if res := a.e.request(enrollFrom{Addr: ap("198.51.100.7:4000")}, p.msg, a.clock()); res != "replayed" {
				t.Fatalf("%s: a recorded request: %s", when, res)
			}
			w.now = w.now.Add(time.Second)
		}
		for id := range a.e.peers() {
			a.e.installed(id, a.e.peers()[id].Renew, true)
		}
		after, _ := json.Marshal(a.e.file(true))
		if !bytes.Equal(before, after) || a.replies != replies || fmt.Sprint(had) != fmt.Sprint(a.e.peers()) {
			t.Fatalf("%s: a recorded request changed something\n%s\n%s", when, before, after)
		}
	}
	check("running")
	a.boot()
	check("after a restart")
	// a site that lost its place does not come back by a recording
	a.e.mu.Lock()
	a.e.drop(s.conf.ID)
	a.e.mu.Unlock()
	check("after it was dropped")
	if len(a.e.peers()) != 0 {
		t.Fatal("a recording brought the site back")
	}
}

// A clock that is wrong or goes back, also over a restart, does not lock a site out.
func TestEnrollWrongClock(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	s.offset = 26 * time.Hour
	w.run(3 * time.Second)
	w.wantUp(s, a)
	s.offset = 0
	s.boot()
	w.run(5 * time.Second)
	w.wantUp(s, a)
	// with its state lost, too, its requests are old ones for the anchor until the operator helps
	s.offset, s.disk = -10*time.Minute, nil
	s.boot()
	w.run(time.Minute)
	if s.tunnelUp(a.conf.ID) {
		t.Fatal("an older request was accepted")
	}
	if a.e.counts["replayed"] == 0 {
		t.Fatal("not counted")
	}
	if !a.e.forgetSite(s.conf.ID) {
		t.Fatal("nothing to forget")
	}
	w.run(45 * time.Second)
	w.wantUp(s, a)
}

func TestEnrollInvalidIsSilent(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	priv, pub := enKey(2)
	cert := func(change func(*wgCert)) []byte {
		c := testCert("10.255.0.2", pub, testKey(102), certRoleSpoke, "65000:100")
		c.ASN = 4200000002
		change(&c)
		return issueCert(c, w.root)
	}
	info := func(c []byte) enrollInfo {
		return enrollInfo{Time: uint64(w.now.UnixMilli()), ASN: 4200000002, Cert: c}
	}
	good := cert(func(*wgCert) {})
	a.conf.Trust.Revoked = map[uint64]bool{77: true}
	c := a.conf
	a.e.configure(&c, w.now)
	_, wrong := enKey(9)
	for name, tc := range map[string]struct {
		key  secretKey
		to   [32]byte
		info enrollInfo
		want string
	}{
		"another anchor's key": {priv, wrong, info(good), "malformed"},
		"stolen certificate":   {secretKey(bytes.Repeat([]byte{5}, 32)), a.conf.Pub, info(good), "certificate"},
		"unknown root":         {priv, a.conf.Pub, info(issueCert(testCert("10.255.0.2", pub, testKey(102), certRoleSpoke), testKey(66))), "certificate"},
		"expired":              {priv, a.conf.Pub, info(cert(func(c *wgCert) { c.NotAfter = w.now.Add(-time.Second) })), "certificate"},
		"revoked":              {priv, a.conf.Pub, info(cert(func(c *wgCert) { c.Serial = 77 })), "certificate"},
		"our site ID":          {priv, a.conf.Pub, info(cert(func(c *wgCert) { c.SiteID = a.conf.ID })), "certificate"},
		"the other family":     {priv, a.conf.Pub, info(cert(func(c *wgCert) { c.SiteID = ip("2001:db8::2") })), "certificate"},
		"wrong AS":             {priv, a.conf.Pub, enrollInfo{Time: 1 << 41, ASN: 65001, Cert: good}, "certificate"},
		"our AS":               {priv, a.conf.Pub, enrollInfo{Time: 1 << 41, ASN: a.conf.ASN, Cert: cert(func(c *wgCert) { c.ASN = 0 })}, "certificate"},
		"clock far ahead":      {priv, a.conf.Pub, enrollInfo{Time: 1 << 62, ASN: 4200000002, Cert: good}, "clock"},
		"no certificate":       {priv, a.conf.Pub, info(nil), "certificate"},
	} {
		msg, _, err := sealEnrollRequest(tc.key, tc.to, tc.info, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		if got := a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg, w.now); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	msg, pending, err := sealEnrollRequest(priv, a.conf.Pub, info(good), nil)
	if err != nil {
		t.Fatal(err)
	}
	// every octet counts, and so does the length
	for i := 0; i < len(msg); i += 7 {
		w.now = w.now.Add(time.Second)
		bad := bytes.Clone(msg)
		bad[i] ^= 1
		if got := a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, bad, w.now); got != "malformed" {
			t.Fatalf("octet %d changed: %s", i, got)
		}
		if i >= len(bad)-16 {
			continue // the code itself: made anew, it is the good message
		}
		copy(bad[len(bad)-16:], enrollMAC(a.conf.Pub, bad[:len(bad)-16]))
		if got := a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, bad, w.now); got == "accepted" {
			t.Fatalf("octet %d changed, with a good code: %s", i, got)
		}
	}
	a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg[:len(msg)-1], w.now)
	a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, nil, w.now)
	a.work()
	if a.replies != 0 || len(a.peers) != 0 {
		t.Fatalf("%d answers, %d peers", a.replies, len(a.peers))
	}
	// the good one is answered after its peer is there, and nobody else can use the answer
	var reply []byte
	a.e.send = func(_ enrollFrom, m []byte) { reply = m }
	w.now = w.now.Add(time.Minute)
	if got := a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg, w.now); got != "accepted" || reply != nil {
		t.Fatalf("%s, answered before the peer was installed: %v", got, reply != nil)
	}
	a.work()
	got, err := pending.open(reply)
	if err != nil || !bytes.Equal(got.Cert, a.conf.Cert) || got.ASN != a.conf.ASN {
		t.Fatalf("%+v %v", got, err)
	}
	_, other, _ := sealEnrollRequest(priv, a.conf.Pub, info(good), nil)
	if _, err := other.open(reply); err == nil {
		t.Fatal("the answer fits another request")
	}
	reply[len(reply)-1] ^= 1
	if _, err := pending.open(reply); err == nil {
		t.Fatal("a changed answer was taken")
	}
}

// What the spoke refuses from the holder of the anchor's key.
func TestEnrollAnswerChecks(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*wgCert)
		want   string
	}{
		"not an anchor": {func(c *wgCert) { c.Role = certRoleSpoke }, "not an anchor's"},
		"our site ID":   {func(c *wgCert) { c.SiteID = ip("10.255.0.2") }, "our own site ID"},
		"wrong AS":      {func(c *wgCert) { c.ASN = 65009 }, "not the certificate's"},
	} {
		w := newEnWorld(t)
		a := w.node(1, certRoleAnchor)
		s := w.node(2, certRoleSpoke, a)
		c := testCert("10.255.0.1", a.conf.Pub, testKey(101), certRoleAnchor)
		c.ASN = a.conf.ASN
		tc.change(&c)
		a.conf.Cert = issueCert(c, w.root)
		w.run(5 * time.Second)
		if len(s.peers) != 0 || !strings.Contains(s.e.anchors[0].reason, tc.want) {
			t.Errorf("%s: %d peers, reason %q", name, len(s.peers), s.e.anchors[0].reason)
		}
	}
}

func TestEnrollFlood(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	w.run(3 * time.Second)
	w.wantUp(s, a)
	a.boot() // it knows its sites' addresses after a restart, too
	// valid codes from very many addresses: anybody who knows the anchor's public key can
	priv, _ := enKey(200)
	junk, _, err := sealEnrollRequest(priv, a.conf.Pub, enrollInfo{Time: 1, ASN: 1, Cert: []byte{1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened := 0
	for i := range 20000 {
		w.now = w.now.Add(100 * time.Microsecond)
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 1)
		if a.e.request(enrollFrom{Addr: from}, junk, w.now) != "rate-limited" {
			opened++
		}
	}
	if opened > enrollBurst+3*enrollRate {
		t.Fatalf("%d of 20000 cost a key exchange within two seconds", opened)
	}
	if len(a.e.sources) > enrollSources+1 {
		t.Fatalf("%d addresses remembered", len(a.e.sources))
	}
	// an enrolled site is served all the same
	msg, _, _ := sealEnrollRequest(s.conf.Priv, a.conf.Pub, enrollInfo{Time: uint64(w.now.UnixMilli()) + 1, ASN: s.conf.ASN, Cert: s.conf.Cert}, nil)
	if got := a.e.request(enrollFrom{Addr: ap("192.0.2.2:40000")}, msg, w.now); got != "accepted" {
		t.Fatalf("enrolled site during a flood: %s", got)
	}
	// one address cannot use up what the others have
	n := 0
	for range 1000 {
		if a.e.request(enrollFrom{Addr: ap("203.0.113.9:1")}, junk, w.now.Add(time.Minute)) != "rate-limited" {
			n++
		}
	}
	if n > enrollSourceBurst {
		t.Fatalf("%d requests from one address", n)
	}
}

func TestEnrollMaximumSites(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	a.conf.MaxSites = 2
	s2, s3 := w.node(2, certRoleSpoke, a), w.node(3, certRoleSpoke, a)
	w.run(3 * time.Second)
	s4 := w.node(4, certRoleSpoke, a)
	w.run(time.Minute)
	w.wantUp(s2, a)
	w.wantUp(s3, a)
	if s4.tunnelUp(a.conf.ID) || a.e.counts["full"] == 0 {
		t.Fatal("more sites than the maximum")
	}
	// one that has been gone for a day gives way
	s3.down = true
	w.run(24*time.Hour + 5*time.Minute)
	w.wantUp(s4, a)
	w.wantUp(s2, a)
}

func TestEnrollRevocationAndRotation(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s2, s3 := w.node(2, certRoleSpoke, a), w.node(3, certRoleSpoke, a)
	w.run(3 * time.Second)
	a.conf.Trust.Revoked = map[uint64]bool{3: true}
	w.run(time.Second)
	if a.peers[s3.conf.ID] != nil || a.peers[s2.conf.ID] == nil {
		t.Fatal("revocation must remove one peer")
	}
	a.boot()
	w.run(time.Second)
	if a.peers[s3.conf.ID] != nil {
		t.Fatal("the disk brought a revoked site back")
	}
	w.run(20 * time.Second)
	// the anchor rotates while the spoke is away: the spoke has seen the announcement
	priv, pub := enKey(61)
	s2.e.announced(a.conf.ID, &pub)
	w.run(time.Second)
	s2.down = true
	c := testCert("10.255.0.1", pub, testKey(101), certRoleAnchor)
	c.ASN = a.conf.ASN
	a.conf.Priv, a.conf.Pub, a.conf.Cert = priv, pub, issueCert(c, w.root)
	w.run(5 * time.Second)
	s2.boot()
	w.run(20 * time.Second)
	w.wantUp(s2, a)
	if s2.e.anchors[0].Key != pub || s2.e.anchors[0].Pin == pub {
		t.Fatal("the spoke does not use the new key")
	}
	// a site whose certificate ends goes at that time
	w.now = certNow.Add(31 * 24 * time.Hour)
	w.run(time.Second)
	if len(a.peers) != 0 || len(s2.peers) != 0 {
		t.Fatal("expired certificates keep their peers")
	}
}

// An anchor with two addresses is one anchor; the one that answers is used.
func TestEnrollTwoAddresses(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	c := &s.conf.Anchors[0]
	c.Asks = slices.Insert(c.Asks, 0, ap("203.0.113.1:51819"))
	c.Tunnel = slices.Insert(c.Tunnel, 0, ap("203.0.113.1:51820"))
	s.disk = nil
	s.boot()
	w.run(10 * time.Second)
	w.wantUp(s, a)
	if len(s.peers) != 1 || s.peers[a.conf.ID].Endpoint != ap("192.0.2.1:51820") {
		t.Fatalf("%+v", s.peers[a.conf.ID])
	}
}

func TestEnrollLargeCertificate(t *testing.T) {
	root := testKey(10)
	priv, pub := enKey(2)
	size := func(n int) []byte {
		c := testCert("2001:db8::2", pub, testKey(102), certRoleSpoke)
		c.ASN = 4200000002
		for i := range n {
			c.RTs = append(c.RTs, uint64(i))
		}
		return issueCert(c, root)
	}
	n := 0
	for len(size(n+1)) <= enrollMaxCert {
		n++
	}
	t.Logf("%d route targets fit, %d octets", n, len(size(n)))
	if n < 64 {
		t.Fatalf("only %d route targets fit", n)
	}
	if _, _, err := sealEnrollRequest(priv, pub, enrollInfo{Cert: size(n)}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sealEnrollRequest(priv, pub, enrollInfo{Cert: size(n + 1)}, nil); err == nil || !strings.Contains(err.Error(), "route targets") {
		t.Fatalf("too large: %v", err)
	}
}

// Whoever calls again after a stop of the clock file on disk uses no time twice.
func TestEnrollClockIsReserved(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	w.run(3 * time.Second)
	last := s.e.clock
	s.offset = -time.Hour
	s.boot()
	w.run(3 * time.Second)
	if s.e.clock <= last {
		t.Fatalf("time %d after %d", s.e.clock, last)
	}
	s.e.reserve = func(*enrollFile) error { return fmt.Errorf("read-only file system") }
	s.e.clock, s.e.ceiling = 5, 5
	n := w.sent
	s.e.anchors[0].doubted(s.clock().Add(time.Minute))
	s.e.tick(s.clock().Add(time.Minute))
	if w.sent != n || !strings.Contains(s.e.anchors[0].reason, "read-only") {
		t.Fatalf("sent without a saved clock: %q", s.e.anchors[0].reason)
	}
}

func enrollSeed(t testing.TB) []byte {
	b, err := enrollInfo{Time: 5, ASN: 4200000002, DiscoveryOnly: true, Cert: []byte{1, 0, 1, 7}}.bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// identity makes another WireGuard key with a certificate for a node's site ID.
func (x *enNode) identity(n byte, serial uint64) (enrollIdentity, []byte) {
	priv, pub := enKey(n)
	c := testCert(x.name, pub, testKey(101), certRoleAnchor)
	c.ASN, c.Serial = x.conf.ASN, serial
	return enrollIdentity{Priv: priv, Pub: pub}, issueCert(c, x.w.root)
}

// An anchor rotates its key. Whenever the spoke hears of it, and whenever the operator changes
// the "anchor" line, the tunnel is back within seconds, also after a restart of the spoke and
// with the old certificate revoked.
func TestEnrollAnchorRotates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hears bool // the announcement
		away  bool // from before the announcement until after the switch
		line  int  // when the line gets the new key: 0 never, 1 before the switch, 2 after it
		gone  bool // the anchor has deleted the old key
	}{
		{"heard, line stays", true, false, 0, true},
		{"heard, line early", true, false, 1, true},
		{"heard, line late", true, false, 2, true},
		{"not heard, line stays", false, false, 0, false},
		{"not heard, line early", false, false, 1, true},
		{"not heard, line late", false, false, 2, true},
		{"away, line stays", false, true, 0, false},
		{"away, line late", false, true, 2, true},
		{"away, line late, old key kept", false, true, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newEnWorld(t)
			a := w.node(1, certRoleAnchor)
			s := w.node(2, certRoleSpoke, a)
			w.run(5 * time.Second)
			w.wantUp(s, a)
			old := enrollIdentity{Priv: a.conf.Priv, Pub: a.conf.Pub}
			next, cert := a.identity(61, 61)
			next.Next = true
			line := func(when int) {
				if tc.line == when {
					s.conf.Anchors = slices.Clone(s.conf.Anchors)
					s.conf.Anchors[0].Key = next.Pub
				}
			}
			s.down = tc.away
			a.conf.Also = []enrollIdentity{next}
			w.run(time.Second)
			if tc.hears {
				s.e.announced(a.conf.ID, &next.Pub)
			}
			line(1)
			w.run(10 * time.Second)
			if !tc.away {
				w.wantUp(s, a)
			}
			if a.conf.Pub != old.Pub || !tc.away && s.e.peers()[a.conf.ID].Key != old.Pub {
				t.Fatal("the new key is used before the switch")
			}
			a.conf.Priv, a.conf.Pub, a.conf.Cert, a.conf.Also = next.Priv, next.Pub, cert, []enrollIdentity{old}
			if tc.gone {
				a.conf.Also = nil
			}
			revoked := map[uint64]bool{1: true}
			a.conf.Trust.Revoked, s.conf.Trust.Revoked = revoked, revoked
			w.run(5 * time.Second)
			line(2)
			if tc.away {
				s.boot()
			}
			w.run(20 * time.Second)
			for _, when := range []string{"after the switch", "after a restart"} {
				w.wantUp(s, a)
				if k := s.e.peers()[a.conf.ID].Key; k != next.Pub {
					t.Fatalf("%s: the spoke uses the key %x", when, k)
				}
				text := s.e.status(w.now).Anchors[0].Line
				if old := strings.Contains(text, "old key"); old != (tc.line == 0) || old && !strings.Contains(text, base64.StdEncoding.EncodeToString(next.Pub[:])) {
					t.Fatalf("%s: %q", when, text)
				}
				a.conf.Also = nil // the old key is not needed again
				s.disk, _ = json.Marshal(s.e.file(true))
				s.boot()
				w.run(20 * time.Second)
			}
		})
	}
}

// A spoke that was away for the whole rotation, and an anchor that has deleted its old key:
// nothing proves the new key. The spoke says what to do, and the new line is all it needs.
func TestEnrollAnchorRotatedLongAgo(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	next, cert := a.identity(61, 61)
	a.conf.Priv, a.conf.Pub, a.conf.Cert = next.Priv, next.Pub, cert
	s.disk = nil
	s.boot()
	w.run(time.Minute)
	if s.tunnelUp(a.conf.ID) {
		t.Fatal("a tunnel with a key that nothing proves")
	}
	if why := s.e.status(w.now).Anchors[0].Reason; !strings.Contains(why, "changed its key") {
		t.Fatalf("%q", why)
	}
	s.conf.Anchors = slices.Clone(s.conf.Anchors)
	s.conf.Anchors[0].Key = next.Pub
	w.run(5 * time.Second)
	w.wantUp(s, a)
}

// Whoever has stolen the anchor's old key and answers in its place cannot lead a spoke to a
// key that the root has not certified for this anchor, and not back to the old one.
func TestEnrollStolenOldKey(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	other := w.node(3, certRoleAnchor)
	w.run(5 * time.Second)
	w.wantUp(s, a)
	oldKey, oldCert := enrollIdentity{Priv: a.conf.Priv, Pub: a.conf.Pub}, a.conf.Cert
	thief := func(cert []byte) *enNode {
		a.down = true
		x := &enNode{w: w, name: a.name, addr: a.addr, conf: a.conf}
		x.conf.Priv, x.conf.Pub, x.conf.Cert, x.conf.Also = oldKey.Priv, oldKey.Pub, cert, nil
		w.nodes = append(w.nodes, x)
		x.boot()
		return x
	}
	mine := func(change func(*wgCert)) []byte {
		_, pub := enKey(66)
		c := testCert(a.name, pub, testKey(101), certRoleAnchor)
		c.ASN = a.conf.ASN
		root := w.root
		if change == nil {
			root = testKey(67)
		} else {
			change(&c)
		}
		return issueCert(c, root)
	}
	for name, cert := range map[string][]byte{
		"signed by himself":     mine(nil),
		"a spoke's certificate": mine(func(c *wgCert) { c.Role = certRoleSpoke }),
		"another anchor's":      other.conf.Cert,
	} {
		x := thief(cert)
		if name == "another anchor's" {
			x.conf.ASN = other.conf.ASN
		}
		w.run(time.Minute)
		if x.e.counts["accepted"] == 0 {
			t.Fatalf("%s: the spoke has not asked", name)
		}
		if k := s.e.anchors[0].Key; k != oldKey.Pub {
			t.Fatalf("%s: the spoke follows to %x", name, k)
		}
		x.down, a.down = true, false
		a.boot()
		w.run(45 * time.Second)
		w.wantUp(s, a)
	}
	// after the rotation the old key gets nothing at all, even with its certificate valid
	next, cert := a.identity(61, 61)
	a.conf.Priv, a.conf.Pub, a.conf.Cert, a.conf.Also = next.Priv, next.Pub, cert, []enrollIdentity{oldKey}
	w.run(45 * time.Second)
	w.wantUp(s, a)
	x := thief(oldCert)
	w.run(5 * time.Minute)
	if x.e.counts["accepted"] != 0 || s.e.peers()[a.conf.ID].Key != next.Pub {
		t.Fatal("the old key was used again")
	}
	x.down, a.down = true, false
	a.boot()
	w.run(45 * time.Second)
	w.wantUp(s, a)
}

// thiefOf answers in the anchor's place with a stolen key, and names cert as the key in use.
func (x *enNode) thiefOf(stolen enrollIdentity, cert []byte) *enNode {
	x.down = true
	y := &enNode{w: x.w, name: x.name, addr: x.addr, conf: x.conf}
	y.conf.Priv, y.conf.Pub, y.conf.Cert, y.conf.Also = stolen.Priv, stolen.Pub, cert, nil
	x.w.nodes = append(x.w.nodes, y)
	y.boot()
	return y
}

// A thief of the old key can name the right new key with a false AS and a false
// discovery-only flag. The holder of the new key is asked as well, and his word stays.
func TestEnrollThiefTellsLies(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first bool // the spoke has never enrolled before
		early bool // the thief goes on while the anchor is back, and the spoke has no tunnel
	}{{"known anchor", false, false}, {"first contact", true, false}, {"known anchor, again and again", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newEnWorld(t)
			a := w.node(1, certRoleAnchor)
			s := w.node(2, certRoleSpoke, a)
			if tc.first {
				s.down = true
			}
			w.run(5 * time.Second)
			old := enrollIdentity{Priv: a.conf.Priv, Pub: a.conf.Pub}
			// a certificate without an AS leaves that to the answer
			priv, pub := enKey(61)
			c := testCert(a.name, pub, testKey(101), certRoleAnchor)
			c.ASN, c.Serial = 0, 61
			asn, cert := a.conf.ASN, issueCert(c, w.root)
			x := a.thiefOf(old, cert)
			x.conf.ASN, x.conf.DiscoveryOnly = 64999, true
			if tc.first {
				s.boot()
			}
			w.run(4 * time.Minute)
			anchor := func() *enrollAnchor { return s.e.anchors[0] }
			if r := anchor(); r.Key != pub || !r.Heard || r.Prev == nil || *r.Prev != old.Pub || r.Left || r.ASN != 64999 || !r.Only {
				t.Fatalf("after the thief's answer: %+v", r)
			}
			s.boot() // it remembers that this is hearsay
			w.run(time.Second)
			a.conf.Priv, a.conf.Pub, a.conf.Cert, a.conf.Also = priv, pub, cert, []enrollIdentity{old}
			if tc.early {
				// genuine answers, but no handshake yet: the thief is asked in between
				a.e.configure(&a.conf, w.now)
				for range 3 {
					for _, who := range []*enNode{a, x} {
						key := map[*enNode][32]byte{a: pub, x: old.Pub}[who]
						s.e.mu.Lock()
						_ = s.e.askLocked(anchor(), key, w.now)
						s.e.mu.Unlock()
						q := w.queue[len(w.queue)-1]
						o, err := openEnrollRequest(who.conf.Priv, who.conf.Pub, q.msg)
						if err != nil {
							t.Fatal(err)
						}
						msg, _ := o.reply(enrollInfo{ASN: who.conf.ASN, DiscoveryOnly: who.conf.DiscoveryOnly, Cert: cert})
						if !s.e.answer(netip.AddrPortFrom(a.addr, 51819), msg, w.now) {
							t.Fatal("not an answer")
						}
						if r := anchor(); r.ASN != asn || r.Only || r.Heard || r.Prev == nil {
							t.Fatalf("the thief has the last word: %+v", r)
						}
					}
				}
				w.queue = nil
			}
			x.down, a.down = true, false
			a.boot()
			w.run(75 * time.Second)
			w.wantUp(s, a)
			if r := anchor(); r.Heard || r.Prev != nil || !r.Left || r.ASN != asn || r.Only || r.Was != a.conf.ID {
				t.Fatalf("with the anchor back: %+v", r)
			}
			n := w.sent
			w.run(5 * time.Minute)
			if w.sent != n {
				t.Fatal("still asking")
			}
		})
	}
}

// At the first contact a thief can name the key of another anchor. That takes neither the
// place of the other one nor keeps the spoke from the right one.
func TestEnrollThiefNamesAnotherAnchor(t *testing.T) {
	w := newEnWorld(t)
	a, other := w.node(1, certRoleAnchor), w.node(3, certRoleAnchor)
	next, cert := a.identity(61, 61)
	old := enrollIdentity{Priv: a.conf.Priv, Pub: a.conf.Pub}
	s := w.node(2, certRoleSpoke, a, other)
	other.down = true
	x := a.thiefOf(old, other.conf.Cert)
	x.conf.ASN = other.conf.ASN
	w.run(time.Minute)
	if r := s.e.anchors[0]; r.ID != other.conf.ID || !r.Heard || r.Was.IsValid() {
		t.Fatalf("the test needs the thief's answer: %+v", r)
	}
	other.boot()
	a.conf.Priv, a.conf.Pub, a.conf.Cert, a.conf.Also = next.Priv, next.Pub, cert, []enrollIdentity{old}
	x.down, a.down = true, false
	a.boot()
	w.run(2 * time.Minute)
	w.wantUp(s, a, other)
}

// "clear wireguard mesh enrollment" works while the mesh is idle, too.
func TestEnrollForgetWhileIdle(t *testing.T) {
	w := newEnWorld(t)
	a := w.node(1, certRoleAnchor)
	s := w.node(2, certRoleSpoke, a)
	w.run(3 * time.Second)
	w.wantUp(s, a)
	a.e.configure(nil, w.now)
	if !a.e.forgetSite(s.conf.ID) || a.e.forgetSite(s.conf.ID) {
		t.Fatal("it must be there once")
	}
	f := a.e.file(true)
	if len(f.Sites) != 0 || len(f.Seen) != 0 || len(a.e.members) != 0 {
		t.Fatalf("left behind: %+v", f)
	}
}
