package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A mesh of whole routers in one process: configuration text, key store, enrollment, worker,
// BGP over real TCP connections and VRFs. Only the kernels and the wires between them are
// simulated: WireGuard devices that make handshakes when keys and endpoints allow it, and a
// session that can only be opened through a tunnel that is up.

type meshWorld struct {
	t     *testing.T
	mu    sync.Mutex // the devices and what is on the wire
	nodes map[netip.Addr]*meshNode
	names map[string]*meshNode
	queue []func()
	log   []enPacket // all requests ever sent
	late  int        // connections to routers that are stopping
	clear int        // attempts to open a session that is not inside a tunnel
	// block keeps two devices from a new handshake; what they have goes on
	block func(x, y *meshNode, dev string) bool
	// quiet: nobody sends anything in a tunnel but keepalives that the worker asks for
	quiet bool
	// real: workers, enrollment and handshakes at the pace of the real ones (wgmesh_restart_test.go),
	// for measuring; otherwise everything is done a hundred times a second
	real bool
	// refuse is the error of every new session, for wgmesh_doctor_test.go
	refuse error
	shook  map[string]time.Time // real: when a device last called a peer, or lost it
	// the Internet between NATs (wgmesh_nat_mesh_test.go); nil: nobody has one
	net     *natSim
	natKind simNATKind
}

type meshNode struct {
	w    *meshWorld
	name string
	id   netip.Addr
	wan  netip.Addr // where its packets come from
	nat  bool       // nobody can call it
	dir  string
	text string
	keys *keyStore

	up    bool
	k     *meshOS
	b     *BGP
	m     *wgMesh
	wk    *wgWorker
	vs    *VRFs
	stop  context.CancelFunc
	conns []net.Conn

	box     *simNAT
	inside  netip.Addr
	flows   map[string]*natFlow
	relay   *mnRelay
	relayOf *mnRelayConf

	failOS func(op string) error // what the kernel refuses
	life   *meshLife

	stopping         bool // the next router that calls is heard by the kernel alone
	crashed          bool // the kernel has still what the last process made
	passed, enrolled time.Time
}

// meshOS is wgFakeOS with loopbacks and the wire.
type meshOS struct {
	*wgFakeOS
	x      *meshNode
	lo     []netip.Addr
	shakes map[string]map[[32]byte]int // device, peer: number of the handshake
}

func (k *wgFakeOS) dropAddress(name string, p netip.Prefix) error {
	if err := k.try("drop " + name); err != nil {
		return err
	}
	k.devs[name].addrs = slices.DeleteFunc(k.devs[name].addrs, func(a netip.Addr) bool { return a == p.Addr() })
	return nil
}
func (k *wgFakeOS) elsewhere(netip.Addr) (bool, error) { return true, k.try("elsewhere") }
func (k *meshOS) elsewhere(id netip.Addr) (bool, error) {
	return slices.Contains(k.lo, id), nil
}
func (k *meshOS) addresses(name string) []netip.Addr {
	if name == "Dialer0" {
		return []netip.Addr{k.x.wan}
	}
	return k.wgFakeOS.addresses(name)
}

const meshAnchorText = `router-id %[1]s
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id %[1]s
 role anchor
 endpoint advertise ipv4 static %[2]s
 trust root-key %[3]s
!
router bgp %[4]d
!
`

const meshSpokeText = `router-id %[1]s
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id %[1]s
 source-interface Dialer0
 endpoint advertise ipv4 dynamic
 trust root-key %[3]s
!
vrf definition red
 rd %[1]s:100
 route-target both 65000:100
 wireguard-overlay
  listen-port 51901
  tunnel-address 100.64.1.%[5]d/24
  no bfd
!
router bgp %[4]d
!
`

func newMeshWorld(t *testing.T) *meshWorld {
	t.TempDir() // so that the routers' files are removed after the routers have stopped
	w := &meshWorld{t: t, nodes: map[netip.Addr]*meshNode{}, names: map[string]*meshNode{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			w.step()
			time.Sleep(10 * time.Millisecond)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		for _, x := range w.nodes {
			x.halt(false)
		}
	})
	return w
}

// node makes a router; n gives its addresses, keys and AS. mesh are more lines of its mesh block.
func (w *meshWorld) node(n byte, text string, mesh ...string) *meshNode {
	w.t.Helper()
	root, sign := testKey(10), testKey(100+n)
	priv, pub := enKey(n)
	x := &meshNode{w: w, name: fmt.Sprintf("10.255.0.%d", n), wan: ip(fmt.Sprintf("192.0.2.%d", n)), dir: w.t.TempDir()}
	x.id = ip(x.name)
	asn := 4200000000 + uint32(n)
	x.text = fmt.Sprintf(text, x.name, x.wan, base64.StdEncoding.EncodeToString(root.Public().(ed25519.PublicKey)), asn, n)
	if len(mesh) > 0 {
		x.text = strings.Replace(x.text, " trust root-key", " "+strings.Join(mesh, "\n ")+"\n trust root-key", 1)
	}
	x.nat = strings.Contains(x.text, "ipv4 nat")
	role := uint8(certRoleSpoke)
	if strings.Contains(x.text, "role anchor") {
		role = certRoleAnchor
	}
	c := testCert(x.name, pub, sign, role, "65000:100")
	c.Serial, c.ASN = uint64(n), asn
	c.NotBefore, c.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	x.keys = &keyStore{dir: filepath.Join(x.dir, "keys")}
	for _, f := range []struct {
		name, kind string
		data       []byte
	}{{"WG", keyKindWireGuard, priv[:]}, {"SIGN", keyKindEd25519, sign.Seed()}, {"SITE", keyKindCert, issueCert(c, root)}} {
		if err := x.keys.write(f.name, f.kind, f.data); err != nil {
			w.t.Fatal(err)
		}
	}
	w.mu.Lock()
	w.nodes[x.id] = x
	w.mu.Unlock()
	return x
}

func (x *meshNode) anchorLine() string {
	_, pub := enKey(x.id.As4()[3])
	return fmt.Sprintf("anchor %s port 51820 key %s", x.wan, base64.StdEncoding.EncodeToString(pub[:]))
}

func (x *meshNode) config() *Config {
	c, err := parseIOS(x.text)
	if err != nil {
		x.w.t.Fatalf("%s: %v\n%s", x.name, err, x.text)
	}
	c.BGP.ConnectRetry = 1
	return c
}

// boot starts the router: only its key store and its files are from before.
func (x *meshNode) boot() *meshNode {
	t := x.w.t
	t.Helper()
	c := x.config()
	c.BGP.Listen = "127.0.0.1:0"
	b, err := newBGP(c.BGP, x.id, loopRIB())
	if err != nil {
		t.Fatal(err)
	}
	b.log = discardLogger()
	ctx, stop := context.WithCancel(context.Background())
	fake := &wgFakeOS{t: t, now: time.Now, devs: map[string]*wgFakeDev{}, routes: map[string]bool{}, files: map[string][]byte{}, asked: map[string]int{}, ribs: map[string]*MainRIB{}, fail: x.failOS}
	vs := newVRFs(b, b.pol, nil, x.id)
	vs.log = discardLogger()
	for i := range c.VRFs {
		vc := &c.VRFs[i]
		vc.num = i + 1
		p, err := vc.params(c.BGP.ASN, x.id)
		if err != nil {
			t.Fatal(err)
		}
		vb, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		vb.vrf = vc.Name
		vs.add(&VRF{cfg: vc, p: p, name: vc.Name, idx: 50 + i, mrib: vb.mrib, bgp: vb})
		fake.ribs["wg-"+vc.Name] = vb.mrib
	}
	m := newWGMesh(c, b, vs, x.keys)
	m.dial = x.dial
	run := newEnrollRunner(m.enroll, filepath.Join(x.dir, "wg-enroll.json"))
	run.load(time.Now())
	m.enroll.send = func(to enrollFrom, msg []byte) { x.w.answer(x, to.Addr, msg) }
	m.enroll.ask = func(to netip.AddrPort, msg []byte) error { x.w.request(x, to, msg); return nil }
	wk := newWGWorker(m, time.Now())
	k := &meshOS{wgFakeOS: fake, x: x, shakes: map[string]map[[32]byte]int{}}
	wk.os = &meshDisk{k}
	if x.crashed {
		fake.devs, fake.routes, fake.next, fake.table, k.lo = x.k.devs, x.k.routes, x.k.next, x.k.table, x.k.lo
		x.crashed = false
	}
	b.attachMesh(m)
	go b.Run(ctx)
	go vs.Run(ctx)
	x.w.mu.Lock()
	defer x.w.mu.Unlock()
	x.life.back()
	x.life = newMeshLife()
	x.b, x.m, x.vs, x.wk, x.k, x.stop, x.up = b, m, vs, wk, k, stop, true
	if x.w.net != nil {
		x.joinNet()
	}
	return x
}

// meshDisk writes the worker's files for real: they outlive the process.
type meshDisk struct{ *meshOS }

func (d *meshDisk) save(path string, data []byte) error { return writeFileAtomic(path, data) }

// halt stops the router; polite: it says goodbye to its BGP neighbors.
func (x *meshNode) halt(polite bool) {
	x.w.mu.Lock()
	if !x.up {
		x.w.mu.Unlock()
		return
	}
	x.up = false
	b, conns := x.b, x.conns
	x.conns = nil
	if f := x.m.enroll.file(false); f != nil {
		_ = newEnrollRunner(newWGEnroll(), filepath.Join(x.dir, "wg-enroll.json")).save(f)
	}
	if polite {
		x.wk.stopping(time.Now())
	}
	x.w.mu.Unlock()
	if polite {
		b.Shutdown()
	}
	x.stop()
	for _, c := range conns {
		c.Close()
	}
}

func (w *meshWorld) at(wan netip.Addr) *meshNode {
	for _, x := range w.nodes {
		if x.wan == wan && x.up {
			return x
		}
	}
	return nil
}

// request and answer are called with an engine's lock held: they only queue. Both hold w.mu
// already, since every engine runs in step.
func (w *meshWorld) request(from *meshNode, to netip.AddrPort, msg []byte) {
	src := netip.AddrPortFrom(from.wan, 40000)
	w.log = append(w.log, enPacket{from: src, to: to, msg: slices.Clone(msg)})
	w.queue = append(w.queue, func() {
		if x := w.at(to.Addr()); x != nil && to.Port() == uint16(x.m.cfg.WGMesh.enrollPort()) {
			x.m.enroll.request(enrollFrom{Addr: src}, msg, time.Now())
		}
	})
}

func (w *meshWorld) answer(from *meshNode, to netip.AddrPort, msg []byte) {
	w.queue = append(w.queue, func() {
		if x := w.at(to.Addr()); x != nil {
			x.m.enroll.answer(netip.AddrPortFrom(from.wan, uint16(from.m.cfg.WGMesh.enrollPort())), msg, time.Now())
		}
	})
}

func (w *meshWorld) step() {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	q := w.queue
	w.queue = nil
	for _, f := range q {
		f()
	}
	for _, x := range w.nodes {
		if x.up && w.due(x, now) {
			x.m.enroll.tick(now)
		}
		if x.up && w.turn(x, now) {
			x.wk.pass(now)
		}
	}
	w.wire(now)
	if w.net != nil {
		w.stepNet(now)
	}
}

// peerOf finds the entry of a peer in a device.
func (x *meshNode) peerOf(dev string, key [32]byte) *wgPeerState {
	if !x.up || x.k.devs[dev] == nil || !x.k.devs[dev].up {
		return nil
	}
	ps := x.k.devs[dev].Peers
	if i := slices.IndexFunc(ps, func(p wgPeerState) bool { return p.PublicKey == key }); i >= 0 {
		return &ps[i]
	}
	return nil
}

func (x *meshNode) key(dev string) [32]byte { return x.k.devs[dev].PublicKey }

// tunnel reports whether two routers have a tunnel: each the entry of the other, with the same
// handshake.
func (x *meshNode) tunnel(y *meshNode, dev string) bool {
	if !x.up || !y.up || x.k.devs[dev] == nil || y.k.devs[dev] == nil {
		return false
	}
	p, q := x.peerOf(dev, y.key(dev)), y.peerOf(dev, x.key(dev))
	return p != nil && q != nil && !p.LastHandshake.IsZero() && !q.LastHandshake.IsZero() && p.LastHandshake.Equal(q.LastHandshake)
}

func (w *meshWorld) wire(now time.Time) {
	for _, x := range w.nodes {
		if !x.up {
			continue
		}
		for dev, d := range x.k.devs {
			for i := range d.Peers {
				p := &d.Peers[i]
				for _, y := range w.nodes {
					if y == x || !y.up || y.k.devs[dev] == nil || y.key(dev) != p.PublicKey || w.net != nil && x.nat && y.nat {
						continue
					}
					q := y.peerOf(dev, d.PublicKey)
					if q == nil {
						continue
					}
					if x.tunnel(y, dev) {
						p.RxBytes++
						continue
					}
					if w.block != nil && w.block(x, y, dev) || w.quiet && d.calls[p.PublicKey] == 0 || w.real && !w.calls(x, dev, p, now) {
						continue
					}
					// x calls y: it needs y's address, and no NAT may be in front of y unless y
					// has called before
					to := netip.AddrPortFrom(y.wan, uint16(y.k.devs[dev].ListenPort))
					if p.Endpoint != to || y.nat && q.Endpoint.Addr() != x.wan {
						continue
					}
					p.LastHandshake, q.LastHandshake = now, now
					delete(d.calls, p.PublicKey)
					q.Endpoint = netip.AddrPortFrom(x.wan, uint16(d.ListenPort))
				}
			}
		}
	}
}

// meshConn has the addresses inside the tunnel instead of those of the loopback.
type meshConn struct {
	net.Conn
	local, remote netip.Addr
	far           *meshLife // of the router at the other end (wgmesh_restart_test.go)

	until atomic.Int64 // the read deadline
	over  chan struct{}
	reset sync.Once
}

func (c *meshConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: c.local.AsSlice(), Port: 1} }
func (c *meshConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: c.remote.AsSlice(), Port: 1} }

// dial opens a BGP session from x, as the kernel does it: through wg-ctl, if the tunnel is up
// and both sides route the other's site ID into it.
func (x *meshNode) dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	w := x.w
	w.mu.Lock()
	if w.refuse != nil {
		defer w.mu.Unlock()
		return nil, w.refuse
	}
	y := w.nodes[to.Addr()]
	if y != nil && !y.up && y.stopping {
		w.late++
		w.mu.Unlock()
		here, there := net.Pipe()
		w.t.Cleanup(func() { here.Close(); there.Close() })
		go io.Copy(io.Discard, there)
		return &meshConn{Conn: here, local: x.id, remote: y.id, far: newMeshLife(), over: make(chan struct{})}, nil
	}
	route := func(a, b *meshNode) bool {
		for r := range a.k.routes {
			if strings.HasPrefix(r, netip.PrefixFrom(b.id, 32).String()+" ") && strings.Contains(r, "dev wg-ctl") {
				return true
			}
		}
		return false
	}
	has := func(a *meshNode) bool {
		return slices.Contains(a.k.lo, a.id) || slices.Contains(a.k.addresses("wg-ctl"), a.id)
	}
	if y == nil || !y.up || !x.up || !x.tunnel(y, "wg-ctl") || !route(x, y) || !route(y, x) || !has(x) || !has(y) {
		w.clear++
		w.mu.Unlock()
		return nil, errors.New("no route to host")
	}
	b := y.b
	w.mu.Unlock()
	p := b.neighborAt(x.id)
	if p == nil {
		p = b.dynamicPeer(ctx, x.id)
	}
	if p == nil || p.quiet() {
		return nil, errors.New("connection refused")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer l.Close()
	here, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		return nil, err
	}
	there, err := l.Accept()
	if err != nil {
		here.Close()
		return nil, err
	}
	w.mu.Lock()
	mine, its := x.life, y.life
	x.conns, y.conns = append(x.conns, here), append(y.conns, there)
	w.mu.Unlock()
	go p.handleConn(&meshConn{Conn: there, local: y.id, remote: x.id, far: mine, over: make(chan struct{})}, false)
	return &meshConn{Conn: here, local: x.id, remote: y.id, far: its, over: make(chan struct{})}, nil
}

// ---------------------------------------------------------------- questions

func (x *meshNode) sees(y *meshNode) bool { return x.m.view.Load().sites[y.id] != nil }

// lan announces a customer network in the VRF red.
func (x *meshNode) lan(p string) {
	vb := x.vs.lookup("red").bgp
	ce := &session{peer: &Peer{addr: ip("10.0.0.2"), cfg: NeighborConfig{RemoteAS: 65002}}, families: map[afiSafi]bool{famIPv4: true}, adjOut: map[nlri]struct{}{}}
	vb.mu.Lock()
	defer vb.mu.Unlock()
	vb.addPath(ce, prefixNLRI(pfx(p)), ceAttrs(), nil)
}

// forwards: a customer network of y is in x's VRF table, through the tunnel to y.
func (x *meshNode) forwards(p string, y *meshNode) bool {
	x.w.mu.Lock()
	defer x.w.mu.Unlock()
	if !x.up {
		return false
	}
	key, ok := x.k.allowed("wg-red", pfx(p))
	if !ok || y.k.devs["wg-red"] == nil || key != y.key("wg-red") {
		return false
	}
	rib := x.vs.lookup("red").mrib
	rib.mu.Lock()
	defer rib.mu.Unlock()
	_, fib := rib.fib.(*fakeFIB).routes[pfx(p)]
	return fib && x.tunnel(y, "wg-red")
}

func (x *meshNode) sessions() (out []string) {
	for _, n := range x.b.NeighborStatus() {
		if n.State == "Established" {
			out = append(out, n.Address)
		}
	}
	slices.Sort(out)
	return out
}

func (w *meshWorld) wait(what string, f func() bool) {
	w.t.Helper()
	if !polls(30*time.Second, 50*time.Millisecond, f) {
		for _, x := range w.nodes {
			if !x.up {
				continue
			}
			v := x.m.view.Load()
			st := x.m.enroll.status(time.Now())
			w.t.Logf("%s: idle %q problems %v sessions %v members %v control %v sites %d\n  enrollment %+v\n  paths %+v", x.name, v.problem, v.problems, x.sessions(), v.members, v.control, len(v.sites), *st, v.paths)
		}
		w.t.Fatal("timeout waiting for " + what)
	}
}

// ---------------------------------------------------------------- tests

// An anchor without a VRF and two spokes, with nothing but the anchor line: they enroll, have
// one session each, and exchange sites and VPN routes. Nothing of it was outside of a tunnel.
func TestWGMeshEnrollsAndRoutes(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	c.lan("10.44.3.0/24")
	w.wait("the customer networks", func() bool { return b.forwards("10.44.3.0/24", c) && c.forwards("10.44.2.0/24", b) })
	if s := a.sessions(); !slices.Equal(s, []string{b.name, c.name}) {
		t.Errorf("sessions of the anchor: %v", s)
	}
	for _, x := range []*meshNode{b, c} {
		if s := x.sessions(); !slices.Equal(s, []string{a.name}) {
			t.Errorf("sessions of %s: %v", x.name, s)
		}
	}
	for _, x := range []*meshNode{a, b, c} {
		if n := selected(x.b.mrib, b.name+"/32"); n != nil {
			t.Errorf("%s: a site became a unicast route", x.name)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Contains(a.k.devs["wg-ctl"].addrs, a.id) {
		t.Error("the anchor's site ID is not on wg-ctl")
	}
	if len(a.k.devs) != 1 {
		t.Errorf("devices of the anchor: %d", len(a.k.devs))
	}
	for r := range a.k.routes {
		if !strings.Contains(r, "dev wg-ctl") {
			t.Errorf("route of the anchor: %s", r)
		}
	}
	// what was recorded on the way changes nothing now
	was := a.m.enroll.peers()
	for _, p := range w.log {
		if res := a.m.enroll.request(enrollFrom{Addr: netip.MustParseAddrPort("198.51.100.66:1")}, p.msg, time.Now()); res != "replayed" && res != "rate-limited" {
			t.Errorf("a recorded request was %s", res)
		}
	}
	for id, p := range a.m.enroll.peers() {
		if p.Renew != was[id].Renew || p.Key != was[id].Key {
			t.Errorf("a recorded request changed the peer %s", id)
		}
	}
}

// An anchor that goes away and comes back, with and without its files, has its sites back
// without anybody doing something.
func TestWGMeshAnchorRestart(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	routes := func() bool { return c.forwards("10.44.2.0/24", b) }
	w.wait("the customer network", routes)
	for _, files := range []string{"all", "no wg-enroll.json", "none"} {
		a.halt(true)
		w.wait("the route to go", func() bool { return !routes() })
		switch files {
		case "no wg-enroll.json":
			if _, err := os.Stat(filepath.Join(a.dir, "wg-site-cache.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(a.dir, "wg-enroll.json")); err != nil {
				t.Fatal(err)
			}
		case "none":
			a.keys = &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
			priv, pub := enKey(1)
			cert := testCert(a.name, pub, testKey(101), certRoleAnchor, "65000:100")
			cert.Serial, cert.ASN = 1, 4200000001
			cert.NotBefore, cert.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
			_ = a.keys.write("WG", keyKindWireGuard, priv[:])
			_ = a.keys.write("SIGN", keyKindEd25519, testKey(101).Seed())
			_ = a.keys.write("SITE", keyKindCert, issueCert(cert, testKey(10)))
			a.dir = filepath.Dir(a.keys.dir)
		}
		a.boot()
		start := time.Now()
		w.wait(fmt.Sprintf("the customer network again (files kept: %s)", files), routes)
		t.Logf("files kept %s: back after %v", files, time.Since(start).Round(100*time.Millisecond))
	}
}

// Without an anchor, a direct session between two sites is quiet: the worker runs a hundred
// times a second here, and nothing changes.
func TestWGMeshQuietWithoutAnchor(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine(), "direct-peering").boot()
	c := w.node(3, meshSpokeText, a.anchorLine(), "direct-peering").boot()
	b.lan("10.44.2.0/24")
	w.wait("the direct session", func() bool { return slices.Contains(b.sessions(), c.name) && c.forwards("10.44.2.0/24", b) })
	a.halt(true)
	w.wait("the sites to be stale", func() bool {
		for _, x := range []*meshNode{b, c} {
			for _, r := range x.m.view.Load().sites {
				if !r.stale {
					return false
				}
			}
		}
		return !slices.Contains(b.sessions(), a.name) && !slices.Contains(c.sessions(), a.name)
	})
	time.Sleep(time.Second)
	sent := func() uint64 { return uint64(b.b.peerMap()[c.id].msgOut.Load() + c.b.peerMap()[b.id].msgOut.Load()) }
	was := sent()
	time.Sleep(3 * time.Second)
	if n := sent() - was; n > 4 {
		t.Errorf("%d messages in 3 seconds on a session at rest", n)
	}
	if !c.forwards("10.44.2.0/24", b) {
		t.Error("the route is gone")
	}
}

// "clear wireguard mesh enrollment" on a site that works: its session ends and comes back.
func TestWGMeshClearEnrollment(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	routes := func() bool { return c.forwards("10.44.2.0/24", b) }
	w.wait("the customer network", routes)
	at := func() (t time.Time) {
		for _, s := range a.m.enroll.status(time.Now()).Sites {
			if s.Site == b.name {
				t = s.Enrolled
			}
		}
		return t
	}
	was := at()
	if !a.m.enroll.forgetSite(b.id) {
		t.Fatal("nothing to forget")
	}
	start := time.Now()
	w.wait("the site to enroll again", func() bool { return at().After(was) && slices.Contains(a.sessions(), b.name) && routes() })
	t.Logf("back after %v", time.Since(start).Round(100*time.Millisecond))
}

// A discovery-only anchor passes no VPN routes on: the spokes exchange them directly, and one
// that has no direct-peering is told why it has none.
func TestWGMeshDiscoveryOnly(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText, "discovery-only").boot()
	b := w.node(2, meshSpokeText, a.anchorLine(), "direct-peering").boot()
	c := w.node(3, meshSpokeText, a.anchorLine(), "direct-peering").boot()
	d := w.node(4, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	c.lan("10.44.3.0/24")
	w.wait("the customer networks", func() bool { return b.forwards("10.44.3.0/24", c) && c.forwards("10.44.2.0/24", b) })
	w.wait("all sites", func() bool { return d.sees(b) && d.sees(c) && d.sees(a) })
	if s := b.sessions(); !slices.Equal(s, []string{a.name, c.name}) {
		t.Errorf("sessions: %v", s)
	}
	if why := d.m.view.Load().noRoutes; !strings.Contains(why, "direct-peering") {
		t.Errorf("the spoke without direct-peering says %q", why)
	}
	if why := b.m.view.Load().noRoutes; why != "" {
		t.Errorf("a spoke with direct-peering says %q", why)
	}
	a.b.mu.Lock()
	defer a.b.mu.Unlock()
	for n := range a.b.dests {
		if isVPN(n.Fam) {
			t.Errorf("the anchor has the VPN route %v", n)
		}
	}
}

// A site behind NAT reaches those with a public address, both ways; two behind NAT have no
// path, and say so.
func TestWGMeshBehindNAT(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	hidden := strings.Replace(meshSpokeText, "ipv4 dynamic", "ipv4 nat", 1)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	n1 := w.node(3, hidden, a.anchorLine()).boot()
	n2 := w.node(4, hidden, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	n1.lan("10.44.3.0/24")
	n2.lan("10.44.4.0/24")
	w.wait("the public site and those behind NAT", func() bool {
		return b.forwards("10.44.3.0/24", n1) && n1.forwards("10.44.2.0/24", b) && b.forwards("10.44.4.0/24", n2)
	})
	state := func(x, y *meshNode) string {
		for _, p := range x.m.view.Load().paths {
			if p.Site == y.name && p.Device == "wg-ctl" {
				return p.State
			}
		}
		return ""
	}
	w.wait("the reason", func() bool { return strings.HasPrefix(state(n1, n2), "no direct path") })
	if n1.forwards("10.44.4.0/24", n2) {
		t.Error("a route without a path")
	}
}

// Two anchors that know each other, with one spoke each: the sites and routes of both reach
// both, and nothing runs in circles.
func TestWGMeshTwoAnchors(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a1, a2 := w.node(1, meshAnchorText), w.node(2, meshAnchorText)
	a1.text = strings.Replace(a1.text, " trust root-key", " "+a2.anchorLine()+"\n trust root-key", 1)
	a2.text = strings.Replace(a2.text, " trust root-key", " "+a1.anchorLine()+"\n trust root-key", 1)
	a1.boot()
	a2.boot()
	b := w.node(3, meshSpokeText, a1.anchorLine()).boot()
	c := w.node(4, meshSpokeText, a2.anchorLine()).boot()
	b.lan("10.44.3.0/24")
	c.lan("10.44.4.0/24")
	w.wait("the customer networks", func() bool { return b.forwards("10.44.4.0/24", c) && c.forwards("10.44.3.0/24", b) })
	b.halt(true)
	w.wait("the route to go", func() bool { return !c.forwards("10.44.3.0/24", b) && !c.sees(b) && !a2.sees(b) })
}

// The operator's neighbor for a site ID is used instead of the automatic one.
func TestWGMeshExplicitNeighbor(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText)
	a.text = strings.Replace(a.text, "router bgp 4200000001\n", `router bgp 4200000001
 bgp listen range 10.255.0.0/24 peer-group SITES
 neighbor SITES peer-group
 neighbor SITES remote-as external
 neighbor SITES route-server-client
 neighbor SITES transport overlay
 address-family ipv4 unicast
  neighbor SITES activate
  neighbor SITES tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor SITES activate
  neighbor SITES next-hop wireguard-overlay
 exit-address-family
`, 1)
	a.boot()
	b := w.node(2, meshSpokeText, a.anchorLine())
	b.text = strings.Replace(b.text, "router bgp 4200000002\n", `router bgp 4200000002
 neighbor 10.255.0.1 remote-as external
 neighbor 10.255.0.1 description by hand
 neighbor 10.255.0.1 route-server
 neighbor 10.255.0.1 transport overlay
 address-family ipv4 unicast
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
`, 1)
	b.boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	w.wait("the customer network", func() bool { return c.forwards("10.44.2.0/24", b) })
	if p := b.b.peerMap()[a.id]; p == nil || p.cfg.meshAuto() || p.cfg.Description != "by hand" {
		t.Errorf("the spoke's neighbor is %+v", p)
	}
	if p := a.b.peerMap()[b.id]; p == nil || p.dynamic == "" {
		t.Errorf("the anchor's neighbor is %+v", p)
	}
}

// The site ID goes to an interface that the operator gives it, and comes back.
func TestWGMeshSiteIDPlace(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	on := func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return slices.Contains(b.k.addresses("wg-ctl"), b.id)
	}
	w.wait("the site ID on wg-ctl", on)
	w.mu.Lock()
	b.k.lo = []netip.Addr{b.id}
	w.mu.Unlock()
	w.wait("the site ID on the loopback only", func() bool { return !on() })
	w.mu.Lock()
	b.k.lo = nil
	w.mu.Unlock()
	w.wait("the site ID back", on)
	w.wait("the session", func() bool { return len(a.sessions()) == 1 })
}

// An anchor rotates its key. The spokes follow by themselves, keep their routes, and find the
// anchor again after a restart, although their "anchor" line has the old key.
func TestWGMeshAnchorRotates(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine()).boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	b.lan("10.44.2.0/24")
	routes := func() bool { return c.forwards("10.44.2.0/24", b) }
	w.wait("the customer network", routes)
	priv, pub := enKey(61)
	cert := testCert(a.name, pub, testKey(101), certRoleAnchor)
	cert.Serial, cert.ASN = 61, 4200000001
	cert.NotBefore, cert.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	_ = a.keys.write("WG2", keyKindWireGuard, priv[:])
	_ = a.keys.write("SITE2", keyKindCert, issueCert(cert, testKey(10)))
	change := func(from, to string) {
		a.text = strings.Replace(a.text, from, to, 1)
		a.m.reconfigure(a.config(), a.keys)
	}
	uses := func(x *meshNode) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		p := x.m.enroll.peers()[a.id]
		return p.Key == pub && x.tunnel(a, "wg-ctl")
	}
	change(" certificate SITE\n", " certificate SITE\n next-identity key WG2\n next-certificate SITE2\n rotation-delay 3\n")
	w.wait("the new key", func() bool { return uses(b) && uses(c) })
	w.wait("the routes with the new key", routes)
	c.halt(true)
	c.boot()
	w.wait("a restarted spoke", func() bool { return uses(c) && routes() })
	change(" local-identity key WG\n signing key SIGN\n certificate SITE\n next-identity key WG2\n next-certificate SITE2\n rotation-delay 3\n",
		" local-identity key WG2\n signing key SIGN\n certificate SITE2\n")
	// a spoke that comes for the first time, with the old line
	d := w.node(4, meshSpokeText, a.anchorLine()).boot()
	w.wait("a new spoke with the old key", func() bool { return uses(d) && d.forwards("10.44.2.0/24", b) && routes() })
	if l := d.m.enroll.status(time.Now()).Anchors[0].Line; !strings.Contains(l, "old key") {
		t.Errorf("the status says %q", l)
	}
}

// The mesh goes away while its sessions are up and their goroutines ask for it (run with
// -race). The automatic session ends, the operator's stays without bringing anything, and
// nothing new is dialed until the mesh is back.
func TestWGMeshRemovedUnderSessions(t *testing.T) {
	t.Parallel()
	w := newMeshWorld(t)
	a := w.node(1, meshAnchorText).boot()
	a2 := w.node(4, meshAnchorText).boot()
	b := w.node(2, meshSpokeText, a.anchorLine(), a2.anchorLine())
	b.text = strings.Replace(b.text, "router bgp 4200000002\n", `router bgp 4200000002
 neighbor 10.255.0.1 remote-as external
 neighbor 10.255.0.1 route-server
 neighbor 10.255.0.1 transport overlay
 address-family ipv4 unicast
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
`, 1)
	b.boot()
	c := w.node(3, meshSpokeText, a.anchorLine()).boot()
	c.lan("10.44.3.0/24")
	w.wait("both sessions", func() bool { return len(b.sessions()) == 2 && b.forwards("10.44.3.0/24", c) })
	power := func(on bool) { // the worker does not run while the mesh is off
		w.mu.Lock()
		b.up = on
		w.mu.Unlock()
	}
	for range 3 {
		power(false)
		p := b.b.peerMap()[a.id]
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 200 {
				select {
				case p.kick <- struct{}{}:
				default:
				}
				time.Sleep(time.Millisecond)
			}
		}()
		b.b.detachMesh()
		c.lan("10.44.5.0/24") // an update for a session without a mesh
		<-done
		if b.b.peerMap()[a2.id] != nil {
			t.Fatal("the automatic session is still there")
		}
		w.mu.Lock()
		conns := b.conns
		b.conns = nil
		w.mu.Unlock()
		for _, x := range conns {
			x.Close() // now the operator's neighbor wants to dial, and may not
		}
		w.wait("the session to end", func() bool { return len(b.sessions()) == 0 })
		b.b.attachMesh(b.m)
		power(true)
		w.wait("everything again", func() bool { return len(b.sessions()) == 2 && b.forwards("10.44.5.0/24", c) })
	}
}

// A connection that cannot be tied to wg-ctl is no session of the mesh.
func TestWGMeshUnboundConnectionRefused(t *testing.T) {
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	if (*wgMesh)(nil).intoTunnel(x) == nil || new(wgMesh).intoTunnel(x) == nil {
		t.Fatal("accepted")
	}
}
