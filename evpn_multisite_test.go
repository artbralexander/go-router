package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Bridge domains with several sides, on whole networks: VTEPs, PEs of an EVPN instance over
// MPLS, PEs of a VPLS and gateways between them, with real engines, routes in their wire
// form that take their time, and a model of the kernel's bridges that forwards frames.
//
// At any moment, whatever the order in which the routers hear of a change: no frame
// circulates and none arrives twice (msNet.send fails). When things have settled, every frame
// arrives exactly once.

const (
	msBD   = 10
	msSite = 100
	msAC   = "s1"
	msVX   = "vx"
	msEV   = "ev" // the ports toward PEs of the instance, which are one split horizon group with
	msPW   = "l2pw-"
)

type msEntry struct {
	port  string
	ext   bool
	at    time.Time // last heard
	fixed bool      // static: no frame moves it
}

// msRouter is a router.
type msRouter struct {
	net   *msNet
	name  string
	a     netip.Addr
	mode  msMode
	bgp   *BGP
	x, m  *EVPN
	ev    *evFake
	gates *bdGates
	rr    [3]bool // sessions to the reflectors of the sides (msMode.sides)
	alive bool
	// The kernel goes on without the daemon: the process has ended (alive is false, died says
	// when), or it stands still. cut: the neighbors have given up the sessions of one that
	// stands still, and owed is what it will hear of that.
	kern         bool
	died, frozen time.Time
	cut          bool
	owed         []nlri
	fence        bool
	lease        time.Time
	fixed        []string             // static MACs of its access port
	late         map[string]time.Time // pseudowires that come up later than BGP
	slow         bool                 // the pseudowire manager has not made its first pass

	fdb    map[string]msEntry
	vxfdb  map[string]netip.Addr
	floods map[netip.Addr]bool
	vxup   bool
	joined bool
	// evpn_sites_test.go: the device of our fabric, beside that of another one
	hfdb    map[string]netip.Addr
	hfloods map[netip.Addr]bool
	hup     bool
	hjoined bool
	src     map[uint32]farSources

	got     map[string]map[nlri]string // delivered, by sender
	queued  map[string]map[nlri]string
	queue   map[string][]msMsg
	waiting map[string]bool // for the End-of-RIB
}

type msMode struct {
	vni, evi bool
	pws      []string
	site     uint64
	home     uint32 // the VNI of the fabric it is in; vni says that it has that of the other one
	fabric   int    // which, if there are more
	ext      bool   // the sessions to the other fabric are marked
}

// sides: vni is side 0, evi or the home fabric another.
func (m msMode) sides() (out [3]bool) {
	out[0], out[1] = m.vni, m.evi
	if m.home != 0 {
		out[1+m.fabric] = true
	}
	return out
}

type msMsg struct {
	n    nlri
	path *bgpPath // nil: withdrawn
	ext  bool     // from a session that is marked
	end  bool     // End-of-RIB
	at   time.Time
}

type msNet struct {
	renewFirst bool // at the last pause that ended, the lease was renewed before the loop ran
	t          testing.TB
	rnd        *rand.Rand
	clock      time.Time
	nodes      map[string]*msRouter
	names      []string
	at         map[string]string // host -> router
	log        []string
	steps      int
	loops      int
	allow      bool              // loops are possible: count them
	clears     bool              // the reflectors clear the label of type 1 routes (FRR before 10.3)
	pinned     map[string]string // sticky addresses, and the router that says so
}

// ---------------------------------------------------------------- the dataplane

type msX struct {
	*mhBridge
	n *msRouter
}
type msM struct {
	*mhBridge
	n *msRouter
}
type msEVD struct {
	*evFake
	n *msRouter
}

func (n *msRouter) local(v *evpnVNI, skip string) (out []localMAC, _ error) {
	for mac, e := range n.fdb {
		if !e.ext && !e.fixed && n.net.clock.Sub(e.at) >= 300*time.Second {
			delete(n.fdb, mac)
		}
	}
	there := map[string]bool{}
	for _, mac := range slices.Sorted(maps.Keys(n.fdb)) {
		there[mac] = true
		if e := n.fdb[mac]; e.port != skip {
			p := e.port
			if p != msAC && !isPWPort(p) { // as linuxEVPNDataplane.LocalFDB
				p = ""
			}
			out = append(out, localMAC{MAC: hwaddr(mac), Port: p, Ext: e.ext})
		}
	}
	return append(out, lostFDB(v, there)...), nil
}

func (d *msX) LocalFDB(v *evpnVNI) ([]localMAC, error) { return d.n.local(v, msVX) }
func (d *msM) LocalFDB(v *evpnVNI) ([]localMAC, error) { return d.n.local(v, msEV) }
func (d *msX) AddRemoteMAC(_ *evpnVNI, m net.HardwareAddr, a netip.Addr) error {
	d.n.free(m.String())
	d.n.vxfdb[m.String()], d.n.fdb[m.String()] = a, msEntry{port: msVX, ext: true}
	return nil
}

// static entries: only one that is not there can be replaced
func (n *msRouter) free(m string) {
	if n.fdb[m].fixed {
		n.net.fail("%s: the static entry of %s holds it on its port", n.name, m)
	}
}
func (n *msRouter) hold(m string, on bool) error {
	if on {
		if n.fdb[m].ext {
			n.net.fail("%s: a static entry of %s beside a remote one", n.name, m)
		}
		n.fdb[m] = msEntry{port: msAC, fixed: true}
	} else if n.fdb[m].fixed {
		delete(n.fdb, m)
	}
	return nil
}
func (d *msX) AccessPort(_ *evpnVNI, port string) (int, bool) { return 1, port == msAC }
func (d *msM) AccessPort(_ *evpnVNI, port string) (int, bool) { return 1, port == msAC }
func (d *msX) AddStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), true)
}
func (d *msM) AddStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), true)
}
func (d *msX) DelStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), false)
}
func (d *msM) DelStaticMAC(_ *evpnVNI, _ string, m net.HardwareAddr) error {
	return d.n.hold(m.String(), false)
}

func (d *msX) DelRemoteMAC(_ *evpnVNI, m net.HardwareAddr, _ netip.Addr) error {
	delete(d.n.vxfdb, m.String())
	if d.n.fdb[m.String()].port == msVX {
		delete(d.n.fdb, m.String())
	}
	return nil
}
func (d *msX) AddFlood(_ *evpnVNI, a netip.Addr) error { d.n.floods[a] = true; return nil }
func (d *msX) DelFlood(_ *evpnVNI, a netip.Addr) error { delete(d.n.floods, a); return nil }
func (d *msX) JoinBridge(*evpnVNI, netip.Addr) (bool, error) {
	if d.n.mode.evi && len(d.n.ev.bridges) == 0 {
		return false, fmt.Errorf("no bridge")
	}
	was := d.n.joined
	d.n.joined = true
	return !was, nil
}
func (d *msX) OpenVNI(_ *evpnVNI, up bool) error { d.n.vxup = up; return nil }
func (d *msX) Fence(_ *evpnVNI, on bool) error   { d.n.fence = on; return nil }
func (d *msX) SetLease(until time.Time) error    { d.n.lease = until; return nil }

// vx: the VXLAN device passes frames. The gate of a process that ended closes a moment later.
func (n *msRouter) vx() bool {
	return n.kern && n.vxup && (!n.fence || n.lingers() && n.net.clock.Before(n.lease))
}

// lingers: the kernel has not yet dropped what the process held.
func (n *msRouter) lingers() bool {
	return n.alive || n.kern && n.net.clock.Before(n.died.Add(mhLostMargin/2))
}

const msHold = 9 * time.Second // of the BGP sessions

// kill ends a router's process and leaves its kernel.
func (w *msNet) kill(name string) {
	n := w.nodes[name]
	n.alive, n.died, n.frozen = false, w.clock, time.Time{}
	w.connect(name, false)
}

func (w *msNet) freeze(name string) { w.nodes[name].frozen = w.clock }

// expire: the neighbors of a router that stands still give it up.
func (w *msNet) expire() {
	for _, a := range w.names {
		if n := w.nodes[a]; !n.frozen.IsZero() && !n.cut && w.clock.Sub(n.frozen) >= msHold {
			w.note("the sessions of %s end", a)
			n.cut = true
			w.connect(a, false)
		}
	}
}

func (w *msNet) thaw(name string) {
	n := w.nodes[name]
	n.frozen = time.Time{}
	if w.renewFirst = !w.renewFirst; !w.renewFirst {
		// the loop wakes up before the one that renews the lease
		for _, e := range n.engines() {
			e.mu.Lock()
			e.mh.run()
			e.mu.Unlock()
		}
		w.pump(name)
	}
	owed, cut := n.owed, n.cut
	n.owed, n.cut = nil, false
	for _, x := range owed {
		for _, e := range n.engines() {
			e.process(evpnEvent{x, nil})
		}
	}
	w.run(name)
	if cut {
		w.connect(name, true)
		w.run(name)
	}
}
func (d *msX) ListenProbes(func(string, uint8, []byte)) func() {
	return func() {}
}
func (d *msX) SideMTU(*evpnVNI) (int, int) { return 1450, 1500 }
func (d *msX) SendProbe(_ *evpnVNI, frame func(uint8) []byte) {
	d.n.eachOut(msVX, "", func(o *msRouter, port string) { o.x.ms.hear(l2BridgeName(msBD), gwSideX, frame(gwSideX)) })
	for _, p := range d.n.ports() {
		if p == msEV || p == msVH || isPWPort(p) {
			d.n.eachOut(p, "", func(o *msRouter, port string) {
				if o.x != nil {
					o.x.ms.hear(l2BridgeName(msBD), gwSideM, frame(gwSideM))
				}
			})
		}
	}
}

func (d *msEVD) SetMAC(evi uint32, mac []byte, id uint32) error {
	d.n.free(hwText(mac))
	d.n.fdb[hwText(mac)] = msEntry{port: msEV, ext: true}
	return d.evFake.SetMAC(evi, mac, id)
}
func (d *msEVD) DelMAC(evi uint32, mac []byte) error {
	if d.n.fdb[hwText(mac)].port == msEV {
		delete(d.n.fdb, hwText(mac))
	}
	return d.evFake.DelMAC(evi, mac)
}

func (n *msRouter) ports() (out []string) {
	out = append(out, msAC)
	if n.mode.vni {
		out = append(out, msVX)
	}
	if n.mode.evi {
		out = append(out, msEV)
	}
	if n.mode.home != 0 {
		out = append(out, msVH)
	}
	for _, p := range n.mode.pws {
		out = append(out, msPW+p)
	}
	return out
}

// pwUp: a pseudowire forwards when neither end has blocked it.
func (n *msRouter) pwUp(peer string) bool {
	o := n.net.nodes[peer]
	return n.lingers() && o.lingers() && !n.cut && !o.cut && !n.isLate(peer) && !o.isLate(n.name) && slices.Contains(n.mode.pws, peer) && slices.Contains(o.mode.pws, n.name) &&
		n.gates.view()[msBD].why(o.a) == "" && o.gates.view()[msBD].why(n.a) == ""
}

// isLate: the signalling of a pseudowire takes its time after a start.
func (n *msRouter) isLate(peer string) bool { return n.net.clock.Before(n.late[peer]) }

// eachOut calls f for every router that a frame reaches through a port; mac "" is a flooded
// one.
func (n *msRouter) eachOut(port, mac string, f func(o *msRouter, port string)) {
	net := n.net
	to := func(a netip.Addr) *msRouter {
		if o := net.nodes[a.String()]; o != nil && o.kern {
			return o
		}
		return nil
	}
	switch {
	case port == msVX:
		if !n.vx() {
			return
		}
		as := sortedAddrs(n.floods)
		if a, ok := n.vxfdb[mac]; ok && mac != "" {
			as = []netip.Addr{a}
		}
		for _, a := range as {
			if o := to(a); o != nil {
				o.receive(n.a, mhVNI, f)
			}
		}
	case port == msVH:
		if !n.hx() {
			return
		}
		as := sortedAddrs(n.hfloods)
		if a, ok := n.hfdb[mac]; ok && mac != "" {
			as = []netip.Addr{a}
		}
		for _, a := range as {
			if o := to(a); o != nil {
				o.receive(n.a, n.mode.home, f)
			}
		}
	case port == msEV:
		var txs []pwTxValue
		if id, ok := n.ev.macs[mhVNI][mac]; ok && mac != "" {
			if id >= mhGroupBase {
				if g := n.ev.groups[id]; len(g) > 0 {
					id = g[0]
				}
			}
			if v := n.ev.nhs[id]; v != nil {
				txs = append(txs, *v)
			}
		} else {
			for _, name := range slices.Sorted(maps.Keys(n.ev.pws)) {
				if p := n.ev.pws[name]; p.EV == evFloodTx && p.Up {
					txs = append(txs, p.Tx)
				}
			}
		}
		for _, tx := range txs {
			o := to(tx.NextHop)
			if o == nil || o.ev == nil {
				continue
			}
			for _, p := range o.ev.pws {
				if p.RxLabel == tx.Labels[len(tx.Labels)-1] {
					f(o, msEV)
				}
			}
		}
	default:
		if peer := strings.TrimPrefix(port, msPW); n.pwUp(peer) {
			f(net.nodes[peer], msPW+n.name)
		}
	}
}

// send is a frame of a host. It returns the routers whose access port it left.
func (w *msNet) send(host, dst string) map[string]int {
	out := map[string]int{}
	hops := 0
	var in func(n *msRouter, port string)
	in = func(n *msRouter, port string) {
		if hops++; hops > 200 {
			return
		}
		if (port == msAC || isPWPort(port)) && !n.fdb[host].fixed {
			n.fdb[host] = msEntry{port: port, at: n.net.clock}
		}
		split := func(p string) bool { return p == msEV || isPWPort(p) }
		give := func(p, mac string) {
			if p == port && p != msEV || split(p) && split(port) {
				return
			}
			if p == msAC {
				out[n.name]++
				return
			}
			n.eachOut(p, mac, in)
		}
		if e, ok := n.fdb[dst]; ok {
			give(e.port, dst)
			return
		}
		for _, p := range n.ports() {
			give(p, "")
		}
	}
	from := w.nodes[w.at[host]]
	if !from.kern {
		return out
	}
	in(from, msAC)
	bad := hops > 200 || out[from.name] > 0 && !w.shared(host, dst)
	for _, c := range out {
		bad = bad || c > 1
	}
	if bad {
		w.loops++
		if !w.allow {
			w.fail("a frame of %s (at %s) to %q arrives more than once: %v, %d hops", host, from.name, dst, out, hops)
		}
	}
	return out
}

func (w *msNet) shared(a, b string) bool { return w.at[a] == w.at[b] }

func (w *msNet) fail(f string, a ...any) {
	w.t.Helper()
	tail := w.log[max(0, len(w.log)-60):]
	w.t.Fatalf("step %d: "+f+"\n%s\n%s", append(append([]any{w.steps}, a...), strings.Join(tail, "\n"), w.state())...)
}

func (w *msNet) state() string {
	var b strings.Builder
	for _, name := range w.names {
		n := w.nodes[name]
		fmt.Fprintf(&b, "%s alive %v kernel %v frozen %v rr %v vxup %v floods %v fdb %v\n", name, n.alive, n.kern, !n.frozen.IsZero(), n.rr, n.vxup, sortedAddrs(n.floods), n.fdb)
		if n.x != nil {
			for _, g := range n.x.gateways() {
				fmt.Fprintf(&b, "    open %v joined-sides %v why %q sides %v held %v warning %q block %v\n", g.open, g.xon, g.why, g.side, g.held, g.warning, g.block)
			}
		}
	}
	return b.String()
}

func (w *msNet) note(f string, a ...any) {
	w.log = append(w.log, fmt.Sprintf("%6d %7.2f ", w.steps, w.clock.Sub(time.Unix(1700000000, 0)).Seconds())+fmt.Sprintf(f, a...))
}

// ---------------------------------------------------------------- the routers

func newMSNet(t testing.TB, seed int64, modes map[string]msMode) *msNet {
	w := &msNet{t: t, rnd: rand.New(rand.NewSource(seed)), clock: time.Unix(1700000000, 0), nodes: map[string]*msRouter{}, at: map[string]string{}}
	w.names = slices.Sorted(maps.Keys(modes))
	for _, a := range w.names {
		w.nodes[a] = &msRouter{net: w, name: a, a: ip(a), mode: modes[a], queue: map[string][]msMsg{}, queued: map[string]map[nlri]string{},
			got: map[string]map[nlri]string{}, waiting: map[string]bool{}, gates: newBDGates()}
	}
	for _, a := range w.names {
		w.boot(a)
	}
	return w
}

func (n *msRouter) engines() (out []*EVPN) {
	for _, e := range []*EVPN{n.x, n.m} {
		if e != nil {
			out = append(out, e)
		}
	}
	return out
}

func (w *msNet) boot(name string) {
	n := w.nodes[name]
	n.fdb, n.vxfdb, n.floods, n.vxup, n.joined = map[string]msEntry{}, map[string]netip.Addr{}, map[netip.Addr]bool{}, false, false
	n.alive, n.gates = true, newBDGates()
	n.kern, n.frozen, n.cut, n.owed, n.fence, n.lease = true, time.Time{}, false, nil, false, time.Time{}
	n.x, n.m, n.ev = nil, nil, nil
	n.hfdb, n.hfloods, n.hup, n.hjoined, n.src = map[string]netip.Addr{}, map[netip.Addr]bool{}, false, false, nil
	n.bgp, _, _ = policyBGP(w.t.(*testing.T), nil, NeighborConfig{})
	now := func() time.Time { return w.clock }
	stub := func() *mhBridge {
		return &mhBridge{fakeDP: newFakeDP(), table: map[uint32]map[string]localMAC{}, born: map[string]time.Time{}, groups: map[uint32][]netip.Addr{},
			byNH: map[string]uint32{}, known: map[string]bool{}, links: map[string]bool{}, now: now}
	}
	quiet := func(e *EVPN) {
		e.log, e.now, e.gates = discardLogger(), now, n.gates
		e.mh.member = &mhLinkState{}
		e.mh.linkUp = func(string) bool { return true }
		e.mh.speaks = func(time.Time) bool { return (n.rr != [3]bool{}) && len(n.waiting) == 0 }
		e.mh.watch = func(now time.Time) leaseEnd { return leaseEnd{now.Add(msHold - msHold/20), "a test"} }
	}
	stitched := n.mode.vni && (n.mode.evi || len(n.mode.pws) > 0)
	if len(n.mode.pws) > 0 {
		n.gates.attach(func() {})
	}
	if n.mode.home != 0 {
		n.bootHome(stub, quiet)
	} else if n.mode.vni {
		x, err := newEVPN(&EVPNConfig{VTEP: name, VNIs: []EVPNVNIConf{{VNI: mhVNI, RD: name + ":1", RouteTarget: "65000:10100", Ports: []IfaceRef{{Name: msAC}}}}}, n.bgp, n.a, &msX{stub(), n})
		if err != nil {
			w.t.Fatal(err)
		}
		n.x = x
		quiet(x)
	}
	if n.mode.evi {
		n.ev = newEVFake()
		ls := newLabelSpace()
		for range 100 * slices.Index(w.names, name) {
			ls.Alloc("other")
		}
		p := evTestPlan(name, mhVNI)
		p.EVIs[0].RD, p.EVIs[0].Imp, p.EVIs[0].Exp = rdIP(n.a, 2), []uint64{routeTarget(65000, 7)}, []uint64{routeTarget(65000, 7)}
		p.EVIs[0].ACs = []string{msAC}
		m := newEVPNMPLS(p, n.bgp, &msM{stub(), n}, &msEVD{n.ev, n}, ls.For(labelOwnerEVPN))
		quiet(m)
		m.mpls.transport = func(pe netip.Addr) []PathNH { return []PathNH{{Addr: pe, Ifindex: 2}} }
		n.m = m
	}
	if n.x != nil && n.m != nil {
		n.m.mu = n.x.mu
	}
	if stitched {
		n.x.ms.sessions = func() (bool, bool) { return n.rr != [3]bool{}, len(n.waiting) == 0 }
		p := gwPlan{VNI: mhVNI, BD: msBD, ACs: []string{msAC}, PWs: len(n.mode.pws) > 0}
		if n.mode.evi {
			p.EVI = mhVNI
		}
		n.x.SetGateways([]gwPlan{p}, n.mode.site)
	} else if n.mode.vni && n.mode.home == 0 {
		n.vxup = true
	}
	if n.mode.evi {
		for _, v := range n.m.sortedVNIs() {
			n.m.mpls.start(v)
		}
		n.m.mpls.tick()
	}
	if n.mode.home != 0 {
		n.startHome()
	} else if n.x != nil {
		if stitched {
			pairGateways(n.x, n.m)
		} else {
			v := n.x.vnis[mhVNI]
			n.bgp.SetLocal(n.x.imetNLRI(v), n.x.attrs(v, true), nil)
		}
		n.x.ms.start()
	}
	for _, e := range n.engines() {
		e.mh.start()
	}
	n.setMobility(nil)
	w.connect(name, true)
	w.run(name)
}

// setMobility configures the router's static MACs and the limit of moves (nil: the default).
func (n *msRouter) setMobility(d *EVPNDuplication) {
	p := mobilityPlan{MAC: d.plan(), IP: d.plan(), Static: map[uint32][]EVPNStaticMAC{}}
	for _, m := range n.fixed {
		vni := mhVNI
		if n.mode.home != 0 {
			vni = int(n.mode.home)
		}
		p.Static[uint32(vni)] = append(p.Static[uint32(vni)], EVPNStaticMAC{m, msAC})
	}
	if n.mode.home != 0 {
		n.m.SetMobility(p) // and the instance of the other fabric
		return
	}
	if n.x != nil {
		n.x.SetMobility(p)
		p = p.limits()
	}
	if n.m != nil {
		n.m.SetMobility(p)
	}
}

func (w *msNet) setStatic(at, mac string, on bool) {
	n := w.nodes[at]
	n.fixed = slices.DeleteFunc(n.fixed, func(m string) bool { return m == mac })
	if on {
		n.fixed = append(n.fixed, mac)
	}
	if n.alive {
		n.setMobility(nil)
	}
}

func (w *msNet) close() {
	for _, n := range w.nodes {
		for _, e := range n.engines() {
			if e.mh.timer != nil {
				e.mh.timer.Stop()
			}
		}
	}
}

// manage is the pseudowire manager's pass.
func (n *msRouter) manage() {
	if n.slow {
		return
	}
	v := n.gates.view()
	ready := map[int]map[netip.Addr]bool{msBD: {}}
	for _, p := range n.mode.pws {
		if o := n.net.nodes[p]; !v[msBD].pes[o.a] {
			ready[msBD][o.a] = o.alive && !n.isLate(p) && !o.isLate(n.name)
		}
		if !n.pwUp(p) { // the port goes down and the bridge forgets
			for _, e := range []struct {
				n    *msRouter
				port string
			}{{n, msPW + p}, {n.net.nodes[p], msPW + n.name}} {
				for mac, x := range e.n.fdb {
					if x.port == e.port {
						delete(e.n.fdb, mac)
					}
				}
			}
		}
	}
	n.gates.done(v, ready)
}

// run is what a router does when something wakes it.
func (w *msNet) run(name string) {
	n := w.nodes[name]
	if !n.alive || !n.frozen.IsZero() {
		return
	}
	if n.x != nil {
		n.x.mh.renew(w.clock)
	}
	for range 2 {
		for _, e := range n.engines() {
			e.mu.Lock()
			for _, g := range e.gateways() {
				g.tick()
			}
			e.mh.run()
			e.mu.Unlock()
		}
		n.manage()
	}
	w.pump(name)
}

// ---------------------------------------------------------------- routes

func (w *msNet) reach(a, b *msRouter) bool {
	return a.alive && b.alive && (a.rr[0] && b.rr[0] || a.rr[1] && b.rr[1] || a.rr[2] && b.rr[2])
}

// connect brings a router's sessions up or down: to the reflector of each side it is on.
func (w *msNet) connect(name string, up bool) {
	n := w.nodes[name]
	n.rr = [3]bool{}
	if up {
		n.rr = n.mode.sides()
	}
	w.relink()
	if up {
		for _, o := range w.names {
			if o != name && w.reach(w.nodes[o], n) {
				w.pump(o)
				n.waiting[o] = true
				n.queue[o] = append(n.queue[o], msMsg{end: true, at: w.clock})
			}
		}
	}
}

// relink takes the routes away that no session brings any more.
func (w *msNet) relink() {
	for _, to := range w.names {
		n := w.nodes[to]
		for _, from := range w.names {
			if from == to || w.reach(w.nodes[from], n) {
				continue
			}
			delete(n.queue, from)
			delete(n.queued, from)
			delete(n.waiting, from)
			had := n.got[from]
			delete(n.got, from)
			if !n.alive {
				continue
			}
			if !n.frozen.IsZero() {
				n.owed = append(n.owed, w.shuffled(had)...)
				continue
			}
			for _, x := range w.shuffled(had) {
				for _, e := range n.engines() {
					e.process(evpnEvent{x, nil})
				}
			}
		}
	}
	for _, o := range w.names {
		w.pump(o)
	}
}

func (w *msNet) shuffled(m map[nlri]string) []nlri {
	ns := slices.Collect(maps.Keys(m))
	slices.SortFunc(ns, func(a, b nlri) int { return strings.Compare(a.EVPN, b.EVPN) })
	w.rnd.Shuffle(len(ns), func(i, j int) { ns[i], ns[j] = ns[j], ns[i] })
	return ns
}

// pump queues what a router has changed, for each of the others.
func (w *msNet) pump(from string) {
	f := w.nodes[from]
	if f.bgp == nil { // the reflectors have the routes of one that stands still
		return // not started yet
	}
	now := map[nlri]*bgpPath{}
	sig := map[nlri]string{}
	f.bgp.mu.Lock()
	for n, d := range f.bgp.dests {
		if n.Fam == famEVPN && d.best != nil {
			now[n] = d.best
			sig[n] = fmt.Sprint(now[n].Attrs.ExtCommunities, d.best.Attrs.PMSI, d.best.extra)
		}
	}
	f.bgp.mu.Unlock()
	allNow, allSig := now, sig
	for _, to := range w.names {
		n := w.nodes[to]
		if to == from || !w.reach(f, n) {
			continue
		}
		now, sig, ext := w.crosses(f, n, allNow, allSig)
		q := n.queued[from]
		if q == nil {
			q = map[nlri]string{}
			n.queued[from] = q
		}
		for _, x := range w.shuffled(q) {
			if now[x] == nil {
				delete(q, x)
				n.queue[from] = append(n.queue[from], msMsg{n: x, at: w.clock})
			}
		}
		for _, x := range w.shuffled(sig) {
			if q[x] != sig[x] {
				q[x] = sig[x]
				n.queue[from] = append(n.queue[from], msMsg{n: x, path: now[x], ext: ext[x], at: w.clock})
			}
		}
	}
}

// wantPinned: every router that hears of a sticky address hears that it is one.
func (w *msNet) wantPinned() {
	for mac, at := range w.pinned {
		for _, a := range w.names {
			for _, e := range w.nodes[a].engines() {
				if a == at || !w.nodes[a].alive {
					continue
				}
				v := msVNI(e)
				if v.mirror[mac] != nil && !v.mirror[mac].sticky {
					w.fail("%s passes the sticky address %s of %s on without the flag", a, mac, at)
				}
				if r := e.bestRoute(v, mac); r != nil && !r.sticky {
					w.fail("%s has the sticky address %s of %s from %s without the flag", a, mac, at, r.vtep)
				}
			}
		}
	}
}

// deliver hands over up to k messages from one router to another.
func (w *msNet) deliver(from, to string, k int) bool {
	n := w.nodes[to]
	q := n.queue[from]
	if len(q) == 0 || !n.frozen.IsZero() {
		return false
	}
	k = min(k, len(q))
	n.queue[from] = q[k:]
	for _, m := range q[:k] {
		if m.end {
			delete(n.waiting, from)
			continue
		}
		if n.got[from] == nil {
			n.got[from] = map[nlri]string{}
		}
		if m.path == nil {
			delete(n.got[from], m.n)
			for _, e := range n.engines() {
				e.process(evpnEvent{m.n, nil})
			}
			continue
		}
		n.got[from][m.n] = "x"
		extras := map[nlri][]byte{}
		ns, err := decodeEVPNNLRI(appendEVPNNLRI(nil, m.n, m.path.extra), extras)
		if err != nil {
			w.t.Fatal(err)
		}
		if w.clears && ns[0].EVPN[0] == evpnEthAD {
			extras[ns[0]] = make([]byte, 3)
		}
		for _, e := range n.engines() {
			e.process(evpnEvent{ns[0], &bgpPath{src: msSession(m.ext), Attrs: m.path.Attrs, extra: extras[ns[0]]}})
		}
	}
	w.run(to)
	return true
}

func (w *msNet) deliverAll() {
	for i := 0; ; i++ {
		busy := false
		for _, from := range w.names {
			for _, to := range w.names {
				busy = w.deliver(from, to, 1<<30) || busy
			}
		}
		if !busy {
			return
		}
		if i > 200 {
			w.fail("the routers never settle: they keep sending each other routes")
		}
	}
}

// deliverLate: a route takes a second, not longer.
func (w *msNet) deliverLate() {
	for _, from := range w.names {
		for _, to := range w.names {
			k := 0
			for _, m := range w.nodes[to].queue[from] {
				k += int(b2i(w.clock.Sub(m.at) >= time.Second))
			}
			if k > 0 {
				w.deliver(from, to, k)
			}
		}
	}
}

// pass lets time go by, with all routes delivered within half a second.
func (w *msNet) pass(d time.Duration) {
	for i := 1; d > 0; i++ {
		d -= 500 * time.Millisecond
		w.clock = w.clock.Add(500 * time.Millisecond)
		w.expire()
		for _, a := range w.names {
			if n := w.nodes[a]; i%4 == 0 && n.alive && n.frozen.IsZero() {
				for _, e := range n.engines() {
					e.pollLocal()
				}
			}
			w.run(a)
		}
		w.deliverAll()
	}
}

// ---------------------------------------------------------------- checks

func (w *msNet) hosts() []string { return slices.Sorted(maps.Keys(w.at)) }

// announce has every host say where it is.
func (w *msNet) announce() {
	for _, h := range w.hosts() {
		w.send(h, bcast)
	}
}

const bcast = "ff:ff:ff:ff:ff:ff"

// serves: nobody has given it up.
func (n *msRouter) serves() bool { return n.alive && !n.cut }

// check: every frame arrives exactly once, known or flooded.
func (w *msNet) check(what string, skip ...string) {
	w.t.Helper()
	for _, h := range w.hosts() {
		if slices.Contains(skip, h) || !w.nodes[w.at[h]].serves() {
			continue
		}
		out := w.send(h, bcast)
		for _, a := range w.names {
			want := b2i(a != w.at[h] && w.nodes[a].serves())
			if out[a] != int(want) {
				w.fail("%s: a broadcast of %s (at %s) arrives at %s %d times", what, h, w.at[h], a, out[a])
			}
		}
		for _, d := range w.hosts() {
			if slices.Contains(skip, d) || w.shared(h, d) || !w.nodes[w.at[d]].serves() {
				continue
			}
			if out := w.send(h, d); out[w.at[d]] != 1 || len(out) != 1 {
				w.fail("%s: a frame of %s (at %s) to %s (at %s) arrives at %v", what, h, w.at[h], d, w.at[d], out)
			}
		}
	}
}

func (w *msNet) opened() (out []string) {
	for _, a := range w.names {
		if n := w.nodes[a]; n.x != nil && n.serves() {
			for _, g := range n.x.gateways() {
				if g.open {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

func (w *msNet) wantOpen(step string, want ...string) {
	w.t.Helper()
	if got := w.opened(); !slices.Equal(got, want) {
		w.fail("%s: %v forward, want %v", step, got, want)
	}
}

const (
	gA, gB = "10.0.0.1", "10.0.0.2" // gateways
	xA, xB = "10.0.1.1", "10.0.1.2" // VTEPs
	pA, pB = "10.0.2.1", "10.0.2.2" // PEs of the instance
	wA, wB = "10.0.3.1", "10.0.3.2" // PEs of the VPLS
)

// the kinds of networks
func msModes(kind string) map[string]msMode {
	m := map[string]msMode{xA: {vni: true}, xB: {vni: true}}
	switch kind {
	case "mpls":
		for _, g := range []string{gA, gB} {
			m[g] = msMode{vni: true, evi: true, site: msSite}
		}
		m[pA], m[pB] = msMode{evi: true}, msMode{evi: true}
	case "vpls":
		m[gA] = msMode{vni: true, site: msSite, pws: []string{gB, wA, wB}}
		m[gB] = msMode{vni: true, site: msSite, pws: []string{gA, wA, wB}}
		m[wA], m[wB] = msMode{pws: []string{gA, gB, wB}}, msMode{pws: []string{gA, gB, wA}}
	case "all": // an instance that VPLS PEs migrate to, joined to a VNI
		m[gA] = msMode{vni: true, evi: true, site: msSite, pws: []string{gB, pA, wA, wB}}
		m[gB] = msMode{vni: true, evi: true, site: msSite, pws: []string{gA, pA, wA, wB}}
		m[pA] = msMode{evi: true, pws: []string{gA, gB, wA, wB}}
		m[wA], m[wB] = msMode{pws: []string{gA, gB, pA, wB}}, msMode{pws: []string{gA, gB, pA, wA}}
	case "seamless": // RFC 8560 alone
		delete(m, xA)
		delete(m, xB)
		m[pA], m[pB] = msMode{evi: true, pws: []string{pB, wA, wB}}, msMode{evi: true, pws: []string{pA, wA, wB}}
		m[wA], m[wB] = msMode{pws: []string{pA, pB, wB}}, msMode{pws: []string{pA, pB, wA}}
	default:
		msFabrics(kind, m)
	}
	return m
}

var msKinds = []string{"mpls", "vpls", "all", "seamless", "vxlan", "vxlan-same", "vxlan-ext", "dci"}

var msGWKinds = []string{"mpls", "vpls", "all", "vxlan", "vxlan-same", "vxlan-ext"}

func msHost(i int) string { return fmt.Sprintf("02:00:00:00:00:%02x", i) }

func (w *msNet) place() {
	for i, a := range w.names {
		w.at[msHost(i+1)] = a
	}
}

func TestMultisiteForwards(t *testing.T) {
	for _, kind := range msKinds {
		t.Run(kind, func(t *testing.T) {
			w := newMSNet(t, 1, msModes(kind))
			defer w.close()
			w.place()
			w.deliverAll()
			for range 40 { // nothing arrives twice while they start
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.announce()
			w.pass(4 * time.Second)
			if kind != "seamless" {
				w.wantOpen("start", msFirst(kind)...) // 10100 mod 2
			}
			w.check("start")
		})
	}
}

// What a gateway that fails leaves behind is taken over, and given back.
func TestMultisiteFailover(t *testing.T) {
	for _, kind := range msGWKinds {
		t.Run(kind, func(t *testing.T) {
			w := newMSNet(t, 2, msModes(kind))
			defer w.close()
			w.clears = true
			w.place()
			w.deliverAll()
			w.pass(20 * time.Second)
			w.announce()
			w.pass(4 * time.Second)
			w.check("start")

			w.nodes[gA].alive, w.nodes[gA].kern = false, false
			w.connect(gA, false)
			w.deliverAll()
			w.pass(1500 * time.Millisecond)
			w.wantOpen("lost", gB)
			w.pass(2 * time.Second)
			w.announce()
			w.pass(4 * time.Second)
			w.check("lost")

			w.nodes[gA].slow = true
			w.boot(gA)
			w.deliverAll()
			w.wantOpen("back, but it listens first", gB)
			w.pass(2 * time.Second)
			w.wantOpen("back, its pseudowires are not ready", gB)
			w.nodes[gA].slow = false
			for range 30 {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.wantOpen("back", gA)
			w.announce()
			w.pass(4 * time.Second)
			w.check("back")

			// the sessions are lost, not the router
			w.connect(gA, false)
			w.deliverAll()
			for range 10 {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.wantOpen("no sessions", gB)
			w.connect(gA, true)
			for range 30 {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.wantOpen("sessions back", gA)
			w.announce()
			w.pass(4 * time.Second)
			w.check("sessions back")
		})
	}
}

// A gateway without its daemon: the kernel must not go on joining the sides beside the one
// that takes over.
func TestMultisiteDaemonGone(t *testing.T) {
	for _, kind := range msGWKinds {
		t.Run(kind, func(t *testing.T) {
			w := newMSNet(t, 3, msModes(kind))
			defer w.close()
			w.place()
			w.deliverAll()
			settle := func(what string) {
				t.Helper()
				for range 40 {
					w.announce()
					w.pass(500 * time.Millisecond)
				}
				w.wantOpen(what, gA)
				w.pass(4 * time.Second)
				w.check(what)
			}
			settle("start")
			w.kill(gA)
			w.deliverAll()
			w.announce()
			w.wantOpen("its kernel still joins the sides")
			w.clock = w.clock.Add(mhLostMargin)
			w.run(gB)
			w.deliverAll()
			for range 10 {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.wantOpen("the daemon was killed", gB)
			w.pass(4 * time.Second)
			w.check("the daemon was killed")
			w.boot(gA)
			w.deliverAll()
			settle("it runs again")

			// a pause that nobody notices
			w.freeze(gA)
			w.pass(5 * time.Second)
			w.check("it stands still, and nobody else forwards")
			w.thaw(gA)
			w.wantOpen("a short pause", gA)
			w.pass(2 * time.Second)
			w.wantOpen("a short pause", gA)

			w.freeze(gA)
			for range 40 {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
			w.wantOpen("it stands still", gB)
			w.pass(4 * time.Second)
			w.check("it stands still")
			w.thaw(gA)
			w.announce()
			w.wantOpen("it goes on", gB)
			w.run(gB)
			if g := w.nodes[gB].x.vnis[mhVNI].gw; g.block != 0 {
				t.Error("the gateway that went on stopped the one that forwards")
			}
			w.deliverAll()
			settle("it has the role again")
		})
	}
}

// A gateway that comes back has its routes before all its pseudowires are up. The other one
// goes on until then, but does not wait for ever.
func TestMultisiteWaitsForPseudowires(t *testing.T) {
	for _, late := range []time.Duration{13 * time.Second, time.Hour} {
		w := newMSNet(t, 3, msModes("vpls"))
		w.place()
		steps := func(d time.Duration) {
			for range d / (500 * time.Millisecond) {
				w.announce()
				w.pass(500 * time.Millisecond)
			}
		}
		steps(20 * time.Second)
		w.wantOpen("start", gA)
		w.kill(gA)
		steps(8 * time.Second)
		w.wantOpen("the daemon was killed", gB)
		g := w.nodes[gA]
		var far string // a PE
		for _, p := range g.mode.pws {
			if p != gB {
				far = p
			}
		}
		g.late = map[string]time.Time{far: w.clock.Add(late)}
		if late < time.Hour {
			g.late[gB] = w.clock.Add(time.Hour) // the way to the other gateway does not matter
		}
		w.boot(gA)
		steps(8 * time.Second)
		w.wantOpen("a pseudowire is missing", gB)
		if why := g.x.vnis[mhVNI].gw.why; !strings.Contains(why, "PE "+far+" cannot be reached yet") {
			t.Error(why)
		}
		if late < time.Hour {
			w.pass(4 * time.Second)
			w.check("a pseudowire is missing")
			steps(4 * time.Second)
			w.wantOpen("all are up", gA)
			w.pass(4 * time.Second)
			w.check("all are up")
		} else {
			steps(gwWhole - 6*time.Second)
			w.wantOpen("it does not come", gA)
		}
		w.close()
	}
}

// A gateway that stands still while it listens has not listened: when it goes on, the other
// one may have the role, and the message that says so is still to be read.
func TestMultisitePauseWhileStarting(t *testing.T) {
	w := newMSNet(t, 4, msModes("mpls"))
	defer w.close()
	w.place()
	w.deliverAll()
	w.pass(20 * time.Second)
	for _, a := range []string{gA, gB} {
		w.nodes[a].alive, w.nodes[a].kern = false, false
		w.connect(a, false)
	}
	w.boot(gA)
	w.boot(gB)
	w.deliverAll()
	w.freeze(gA)
	w.freeze(gB)
	w.clock = w.clock.Add(5 * time.Second)
	w.thaw(gB)
	w.thaw(gA)
	w.announce()
	w.pass(20 * time.Second)
	w.wantOpen("both went on", gA)
}

// A gateway that starts does not ask the VTEPs to flood to it before it has the role.
func TestMultisiteStartSaysNothing(t *testing.T) {
	w := newMSNet(t, 1, msModes("mpls"))
	defer w.close()
	w.deliverAll()
	w.pass(20 * time.Second)
	w.wantOpen("start", gA)
	n := w.nodes[gB]
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := n.x.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n.bgp.dests[n.x.imetNLRI(n.x.vnis[mhVNI])] != nil {
		t.Error("the gateway on standby has a type 3 route for its VNI")
	}
}

// A gateway cut off from one side gives the role up and does not come back for it, although
// it goes on hearing of the other gateway.
func TestMultisiteOneSide(t *testing.T) {
	for _, x := range []struct {
		kind string
		side int
	}{{"mpls", 0}, {"mpls", 1}, {"all", 0}, {"vxlan", 0}, {"vxlan", 1}, {"vxlan-same", 0}, {"vxlan-same", 1}, {"vxlan-ext", 0}, {"vxlan-ext", 1}} {
		t.Run(fmt.Sprint(x.kind, x.side), func(t *testing.T) {
			w := newMSNet(t, 4, msModes(x.kind))
			defer w.close()
			w.place()
			w.deliverAll()
			w.pass(20 * time.Second)
			w.wantOpen("start", gA)
			w.nodes[gA].rr[x.side] = false
			w.relink()
			w.deliverAll()
			w.pass(6 * time.Second)
			for range 80 {
				w.wantOpen("one side lost", gB)
				w.pass(500 * time.Millisecond)
			}
			w.connect(gA, true)
			w.deliverAll()
			w.pass(20 * time.Second)
			w.wantOpen("back", gA)
			w.announce()
			w.pass(4 * time.Second)
			w.check("back")
		})
	}
}

// A static address on either side stays there, whoever else sends with it.
func TestMultisiteSticky(t *testing.T) {
	for i := range 4 {
		side := []string{xA, pA}[i%2]
		w := newMSNet(t, 3, msModes([]string{"mpls", "vxlan-same"}[i/2]))
		w.place()
		mac := msHost(slices.Index(w.names, side) + 1)
		w.pinned = map[string]string{mac: side}
		w.setStatic(side, mac, true)
		w.deliverAll()
		w.pass(20 * time.Second)
		w.announce()
		w.pass(4 * time.Second)
		w.check("start")
		w.wantPinned()
		heard := 0
		for _, a := range []string{xA, xB, pA, pB} {
			for _, e := range w.nodes[a].engines() {
				if r := e.bestRoute(msVNI(e), mac); r != nil && r.sticky {
					heard++
				}
			}
		}
		if heard != 3 {
			w.fail("%d of 3 routers know that the address of %s is sticky", heard, side)
		}
		for _, thief := range []string{xB, pB, gA, gB} {
			w.at[mac] = thief
			w.send(mac, bcast)
			w.at[mac] = side
			w.pass(6 * time.Second)
			w.announce()
			w.pass(4 * time.Second)
			w.check("after a frame from " + thief)
			w.wantPinned()
		}
		w.close()
	}
}

// wantOneStatic: of the routers that have a static address, all routers follow one and the
// same, and the others have given it up. It returns that one.
func (w *msNet) wantOneStatic(mac string) (owner string) {
	w.t.Helper()
	var has []string
	for _, a := range w.names {
		if n := w.nodes[a]; n.alive && slices.Contains(n.fixed, mac) {
			has = append(has, a)
		}
		if w.nodes[a].fdb[mac].fixed {
			if owner != "" {
				w.fail("%s and %s both hold the static address %s", owner, a, mac)
			}
			owner = a
		}
	}
	if len(has) == 0 {
		return ""
	}
	if !slices.Contains(has, owner) {
		w.fail("%q holds the static address %s of %v", owner, mac, has)
	}
	for _, h := range w.hosts() {
		if n := w.nodes[w.at[h]]; h == mac || !n.alive || n.name == owner {
			continue
		}
		// a PE that has only the VPLS hears of no static address: it floods until it has heard it
		if out := w.send(h, mac); out[owner] != 1 || len(out) != 1 && len(w.nodes[w.at[h]].engines()) > 0 {
			w.fail("a frame of %s (at %s) to the static address %s arrives at %v, not at %s", h, w.at[h], mac, out, owner)
		}
	}
	for _, a := range w.names {
		for _, e := range w.nodes[a].engines() {
			if r := e.bestRoute(msVNI(e), mac); a != owner && r != nil && !r.sticky {
				w.fail("%s does not know that %s is static", a, mac)
			}
		}
	}
	return owner
}

// msGateways is a network with one gateway or two.
func msGateways(kind string, n int) map[string]msMode {
	m := msModes(kind)
	if n == 1 {
		delete(m, gB)
	}
	return m
}

func (w *msNet) active() *evpnGW {
	w.t.Helper()
	o := w.opened()
	if len(o) != 1 {
		w.fail("%v forward", o)
	}
	return w.nodes[o[0]].x.gateways()[0]
}

// A static address wins over a learned one whichever side it is on, a gateway's own too, and
// one that both sides have configured is at one router, the same for everybody.
func TestMultisiteStaticBothSides(t *testing.T) {
	const mac = "02:00:00:00:00:78"
	settle := func(w *msNet) {
		w.pass(8 * time.Second)
		w.announce()
		w.pass(6 * time.Second)
	}
	for i := range 4 {
		gws, kind := 1+i%2, []string{"mpls", "vxlan-same"}[i/2]
		for _, x := range []struct {
			at   []string // in this order
			want string
			once bool // all at the same moment
		}{
			{at: []string{xA}, want: xA}, {at: []string{pA}, want: pA}, {at: []string{gA}, want: gA},
			// a router compares itself with the gateway, whose address is lower: the first one keeps it
			{at: []string{xA, pA}, want: xA}, {at: []string{pA, xA}, want: pA},
			// the gateway compares the routers: the lower address
			{at: []string{xA, pA}, want: xA, once: true}, {at: []string{pA, xA}, want: xA, once: true},
			{at: []string{pA, gA}, want: gA}, {at: []string{xA, gA}, want: gA}, {at: []string{gA, xA, pA}, want: gA},
			{at: []string{pA, xA, gA}, want: gA, once: true},
		} {
			t.Run(fmt.Sprint(kind, gws, x.at, x.once), func(t *testing.T) {
				w := newMSNet(t, 5, msGateways(kind, gws))
				defer w.close()
				w.place()
				w.deliverAll()
				w.pass(20 * time.Second)
				for _, a := range x.at {
					w.setStatic(a, mac, true)
					if !x.once {
						settle(w)
					}
				}
				settle(w)
				if o := w.wantOneStatic(mac); o != x.want {
					w.fail("%s has it, want %s", o, x.want)
				}
				w.check("static")
				if len(x.at) > 1 {
					logged := 0
					for _, a := range w.names {
						for _, e := range w.nodes[a].engines() {
							logged += int(b2i(msVNI(e).claims[mac] == claimedTwice))
						}
					}
					if logged == 0 {
						w.fail("the conflict was not logged")
					}
				}
				// somebody else sends with it, everywhere
				for _, thief := range w.names {
					if thief == x.want {
						continue
					}
					w.at[mac] = thief
					w.send(mac, bcast)
					delete(w.at, mac)
					settle(w)
					if o := w.wantOneStatic(mac); o != x.want {
						w.fail("after a frame from %s, %s has it, want %s", thief, o, x.want)
					}
				}
				if m := w.active().xv.moves[mac]; m != nil {
					w.fail("counted as a move: %+v", m)
				}
				if gws == 2 && x.want != gA {
					// the other gateway comes to the same answer
					w.nodes[gA].alive = false
					w.connect(gA, false)
					settle(w)
					w.wantOpen("lost", gB)
					if o := w.wantOneStatic(mac); o != x.want {
						w.fail("behind the other gateway %s has it, want %s", o, x.want)
					}
				}
				for _, a := range x.at {
					w.setStatic(a, mac, false)
				}
				settle(w)
				for _, a := range w.names {
					if e, ok := w.nodes[a].fdb[mac]; ok && w.nodes[a].alive {
						w.fail("%s still has %+v", a, e)
					}
				}
			})
		}
	}
}

// Somebody else's frame moves the bridge's entry of an address to another port, which goes
// down before the router looks: the entry is written again, once a minute at most.
func TestMultisiteLostEntry(t *testing.T) {
	for _, kind := range []string{"mpls", "vxlan-same"} {
		t.Run(kind, func(t *testing.T) { testMultisiteLostEntry(t, kind) })
	}
}

func testMultisiteLostEntry(t *testing.T, kind string) {
	w := newMSNet(t, 9, msGateways(kind, 2))
	defer w.close()
	w.place()
	w.deliverAll()
	w.pass(20 * time.Second)
	w.announce()
	w.pass(4 * time.Second)
	for i, at := range []string{gA, xB, pB} { // a gateway, a VTEP, a PE
		mac := msHost(slices.Index(w.names, []string{xA, xA, pA}[i]) + 1)
		n := w.nodes[at]
		delete(n.fdb, mac)
		w.pass(3 * time.Second)
		if e := n.fdb[mac]; !e.ext {
			w.fail("%s: the entry of %s is not back: %+v", at, mac, e)
		}
		delete(n.fdb, mac)
		w.pass(10 * time.Second)
		if e, ok := n.fdb[mac]; ok {
			w.fail("%s: written again and again: %+v", at, e)
		}
		w.pass(60 * time.Second)
	}
	w.announce()
	w.pass(4 * time.Second)
	w.check("entries are back")
}

// A move between the sides is one move, whoever repeats the routes; a frozen address is
// frozen in both instances, and cleared in both.
func TestMultisiteMovesCountOnce(t *testing.T) {
	for i := range 4 {
		gws, kind := 1+i%2, []string{"mpls", "vxlan"}[i/2]
		w := newMSNet(t, 6, msGateways(kind, gws))
		w.place()
		w.deliverAll()
		w.pass(20 * time.Second)
		w.announce()
		w.pass(4 * time.Second)
		mac := msHost(slices.Index(w.names, xA) + 1)
		limits := func(d *EVPNDuplication) {
			for _, a := range w.names {
				w.nodes[a].setMobility(d)
			}
		}
		limits(&EVPNDuplication{Limit: 4, Time: 600, Freeze: -1})
		g := w.active()
		move := func(to string) {
			w.at[mac] = to
			w.send(mac, bcast)
			w.pass(6 * time.Second)
			w.announce()
			w.pass(4 * time.Second)
		}
		for i, to := range []string{pA, xB, pB, gA} { // the last one onto the gateway itself
			move(to)
			w.check("moved to " + to)
			if m := g.xv.moves[mac]; m == nil || len(m.at) != i+1 {
				w.fail("%d moves counted as %+v", i+1, m)
			}
			w.pass(20 * time.Second)
			if n := len(g.xv.moves[mac].at); n != i+1 {
				w.fail("%d moves counted as %d after a while", i+1, n)
			}
		}
		// away from the gateway is counted where it arrives, as between VTEPs
		move(xA)
		if n := len(g.xv.moves[mac].at); n != 4 {
			w.fail("%d moves after it has left the gateway", n)
		}
		move(pA)
		x, m := g.xv.moves[mac], g.mv.moves[mac]
		if x == nil || m == nil || !w.clock.Before(x.frozen) || !w.clock.Before(m.frozen) {
			w.fail("not frozen on both sides: %+v %+v", x, m)
		}
		for i, clear := range []*EVPN{g.x, g.m} {
			if i == 1 {
				g.xv.moves[mac] = &evpnMoves{frozen: w.clock.Add(time.Hour)}
				w.pass(4 * time.Second)
			}
			// the move that was held is made now, and is the first one that counts
			n := clear.ClearDuplicates(0, mac)
			w.pass(2 * time.Second) // the instance over MPLS reads the bridge's table
			x, m := g.xv.moves[mac], g.mv.moves[mac]
			if n != 1 || x != m || x != nil && (w.clock.Before(x.frozen) || len(x.at) > 1) || g.held[mac] {
				w.fail("clear %d does not release both sides: %d %+v %+v", i, n, x, m)
			}
		}
		limits(nil)
		w.at[mac] = pA
		w.pass(310 * time.Second)
		w.announce()
		w.pass(6 * time.Second)
		w.announce()
		w.pass(4 * time.Second)
		w.check("cleared")
		w.close()
	}
}

// Every entry of a MAC leaves EVPN's picture of the dataplane through setFDB or forgetFDB:
// over MPLS an entry holds a reference to its next hop.
func TestEVPNFDBOnlyThroughItsFunctions(t *testing.T) {
	files, err := filepath.Glob("*evpn*.go")
	if err != nil || len(files) < 20 {
		t.Fatal(files, err)
	}
	fs := gotoken.NewFileSet()
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fs, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		isFDB := func(e ast.Expr) bool {
			if i, ok := e.(*ast.IndexExpr); ok {
				e = i.X
			}
			s, ok := e.(*ast.SelectorExpr)
			return ok && s.Sel.Name == "fdb"
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				hit := false
				switch n := n.(type) {
				case *ast.CallExpr:
					id, ok := n.Fun.(*ast.Ident)
					hit = ok && (id.Name == "delete" || id.Name == "clear") && isFDB(n.Args[0])
				case *ast.AssignStmt:
					hit = slices.ContainsFunc(n.Lhs, isFDB)
				}
				if hit {
					if found++; fn.Name.Name != "setFDB" && fn.Name.Name != "forgetFDB" {
						t.Errorf("%s: %s changes the table of MACs itself: use setFDB or forgetFDB", fs.Position(n.Pos()), fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	if found < 4 {
		t.Errorf("only %d changes found: does this test still see them?", found)
	}
}

// Anything in any order.
func TestMultisiteRandom(t *testing.T) {
	seeds := 12
	if os.Getenv("LAB_FULL") != "" {
		seeds = 400
	}
	first := int64(1)
	if s, err := strconv.Atoi(os.Getenv("MS_SEED")); err == nil {
		first, seeds = int64(s), 1
	}
	for _, kind := range msKinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			for seed := first; seed < first+int64(seeds); seed++ {
				testMultisiteRandom(t, kind, seed)
			}
		})
	}
}

func testMultisiteRandom(t *testing.T, kind string, seed int64) {
	w := newMSNet(t, seed, msModes(kind))
	defer w.close()
	w.clears = seed%2 == 0
	w.note("kind %s, MS_SEED=%d", kind, seed)
	w.place()
	twin := "02:00:00:00:00:77" // a MAC address that exists twice
	pick := func(xs []string) string { return xs[w.rnd.Intn(len(xs))] }
	gws := []string{}
	for _, a := range w.names {
		if n := w.nodes[a]; n.x != nil && len(n.x.gateways()) > 0 {
			gws = append(gws, a)
		}
	}
	w.pinned = map[string]string{}
	if w.rnd.Intn(2) == 0 && kind != "vpls" && kind != "seamless" { // the PEs of a VPLS know of no such thing
		if a := pick([]string{xA, pA}); w.nodes[a] != nil {
			w.pinned[msHost(slices.Index(w.names, a)+1)] = a
			w.setStatic(a, msHost(slices.Index(w.names, a)+1), true)
		}
	}
	twinAt := []string{w.names[0], w.names[len(w.names)-1]}
	useTwin := w.rnd.Intn(2) == 0
	// a static address configured on both sides, or on two routers of one
	fixed, fixedAt := "02:00:00:00:00:78", []string{}
	for _, a := range w.names {
		if n := w.nodes[a]; n.mode.sides() != [3]bool{} {
			fixedAt = append(fixedAt, a)
		}
	}
	if w.rnd.Intn(2) == 0 || kind == "vpls" || kind == "seamless" {
		fixedAt = nil
	}
	for round := 0; round < 3; round++ {
		for i := 0; i < 250; i++ {
			w.steps++
			switch op := w.rnd.Intn(100); {
			case op < 40:
				if from, to := pick(w.names), pick(w.names); from != to {
					w.deliver(from, to, 1+w.rnd.Intn(4))
				}
			case op < 70:
				h, d := pick(w.hosts()), bcast
				if w.rnd.Intn(2) == 0 {
					d = pick(w.hosts())
				}
				w.send(h, d)
			case op < 72 && round < 2:
				h := pick(w.hosts())
				if w.pinned[h] != "" {
					break
				}
				w.at[h] = pick(w.names)
				w.note("%s moves to %s", h, w.at[h])
				w.send(h, bcast)
			case op < 76 && useTwin:
				w.at[twin] = pick(twinAt)
				w.send(twin, bcast)
			case op < 77 && w.rnd.Intn(2) == 0:
				for mac, at := range w.pinned { // somebody else uses it
					w.at[mac] = pick(w.names)
					w.send(mac, bcast)
					w.at[mac] = at
				}
			case op < 78 && len(fixedAt) > 0 && w.rnd.Intn(3) == 0:
				a, on := pick(fixedAt), w.rnd.Intn(3) > 0
				w.note("%s static at %s: %v", fixed, a, on)
				w.setStatic(a, fixed, on)
			case op < 78 && len(gws) > 0:
				g := w.nodes[pick(gws)]
				switch {
				case !g.alive:
					w.note("%s starts", g.name)
					g.late = map[string]time.Time{}
					for _, p := range g.mode.pws {
						g.late[p] = w.clock.Add(time.Duration(w.rnd.Intn(8000)) * time.Millisecond)
					}
					w.boot(g.name)
				case !g.frozen.IsZero():
					w.note("%s goes on", g.name)
					w.thaw(g.name)
				case w.rnd.Intn(4) == 0:
					w.note("the daemon of %s ends", g.name)
					w.kill(g.name)
				case w.rnd.Intn(4) == 0:
					w.note("%s stands still", g.name)
					w.freeze(g.name)
				case w.rnd.Intn(2) == 0:
					w.note("%s fails", g.name)
					g.alive, g.kern = false, false
					w.connect(g.name, false)
				default:
					was := g.rr
					g.rr = g.mode.sides()
					for i := range g.rr {
						g.rr[i] = g.rr[i] && w.rnd.Intn(2) == 0
					}
					w.note("%s: sessions %v -> %v", g.name, was, g.rr)
					w.relink()
					if g.rr != was {
						for _, o := range w.names {
							if o != g.name && w.reach(w.nodes[o], g) {
								g.waiting[o] = true
								g.queue[o] = append(g.queue[o], msMsg{end: true, at: w.clock})
							}
						}
					}
				}
			default:
				// routes take a second at most
				w.clock = w.clock.Add(time.Duration(w.rnd.Intn(500)) * time.Millisecond)
				w.expire()
				for _, a := range w.names {
					n := w.nodes[a]
					if n.alive && n.frozen.IsZero() && w.rnd.Intn(4) == 0 {
						for _, e := range n.engines() {
							e.pollLocal()
						}
					}
					w.run(a)
				}
				if w.rnd.Intn(3) == 0 {
					w.deliverAll()
				}
				w.deliverLate()
			}
		}
		w.note("round %d ends", round)
		for _, g := range gws {
			n := w.nodes[g]
			if !n.frozen.IsZero() {
				w.thaw(g)
			}
			if !n.alive {
				w.boot(g)
			} else if n.rr != n.mode.sides() {
				w.connect(g, true)
			}
		}
		delete(w.at, twin)
		w.pass(20 * time.Second)
		w.announce()
		// an address that moved too often stays where it was for three minutes; what a
		// pseudowire has learned wins over a route until it ages (RFC 8560)
		w.pass(310 * time.Second)
		w.announce()
		w.pass(6 * time.Second)
		w.announce()
		w.pass(4 * time.Second)
		w.check(fmt.Sprintf("round %d", round), twin)
		w.wantPinned()
		w.wantOneStatic(fixed)
		if o := w.opened(); len(gws) > 0 && len(o) != len(msFirst(kind)) {
			w.fail("%v forward", o)
		}
	}
}
