package main

// bgprouter as the only writer of VPP's FIB ("dataplane vpp"). vppDP holds what
// VPP should have, whether VPP runs or not: every route the RIBs install whose
// paths go through VPP ports, and per port its VRF table, addresses and MTU.
// A tee in front of each kernel FIB feeds it: the kernel is written first and
// VPP second, and a removal goes to VPP first (and waits for it) and then to
// the kernel, as mplsFwd orders the label table.
//
// Parity with the kernel dataplane: what VPP cannot forward itself goes to the
// kernel, which has the same routes. A route through an interface that is not
// a VPP-forwarded port (a tunnel, a loopback, a VXLAN bridge, a port in kernel
// mode) is written to VPP with one path, out of the tap of a VPP port in the
// route's table into that port's mirror (the table's "door"); the kernel then
// forwards it as it would without VPP. A port in kernel mode is cross-connected
// to its mirror at layer 2, so that the kernel sees all of its traffic.
//
// Changes are queued and written by one goroutine in pipelined batches through
// the binary API (vppapi.go). When the API connects (VPP started or restarted),
// a reconcile reads VPP's tables back and writes only the difference, so a VPP
// that already holds state is brought in line rather than replayed blindly.
// See docs/vpp.md.

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type vppKey struct {
	Table  uint32
	Prefix netip.Prefix
}

// vppPathWant is one path: through an interface (by Linux name; Kernel when
// it has none the router knows) or, with neither, a next hop VPP resolves
// itself in the route's table.
type vppPathWant struct {
	Port    string
	Kernel  bool
	NextHop netip.Addr
	Labels  []uint32
	VNI     uint32 // EVPN type-5: via the L3VNI's BVI to the VTEP NextHop
	Weight  uint8  // share of an ECMP route (0 means 1)
	// Discard is a static discard route's type: blackhole, unreachable or prohibit.
	Discard string
}

type vppRouteWant struct {
	Paths []vppPathWant
	// Connected: the subnet of an interface. VPP makes those of its own
	// ports itself; the others go to the kernel.
	Connected bool
	layout    uint64 // in have: the port modes and doors it was written with
}

// vppIfWant is what a port has in VPP. Kernel, when set, says why the kernel
// handles the port's traffic (vppPortModes): it is then cross-connected to its
// mirror and has nothing else in VPP. Bridge, when set, makes it an access
// port of that EVPN VNI's bridge domain (vpp_evpn.go), with nothing else in
// VPP either.
type vppIfWant struct {
	Table  uint32
	Addrs  []netip.Prefix
	MTU    int
	Kernel string
	Bridge uint32
	Down   bool // "shutdown": the port is administratively down (iface_links.go)
	IP4    bool // take IPv4 without an IPv4 address: BGP interface neighbors (bgp_unnum.go)
}

// The next hops of the routes VPP hands to the kernel: never on the wire, they
// only name the static neighbour (the mirror's MAC) on the door's tap.
var (
	vppKernelNH4 = netip.MustParseAddr("169.254.255.254")
	vppKernelNH6 = netip.MustParseAddr("fe80::ffff:ffff:ffff:fffe")
)

type VPPFIBStatus struct {
	Connected     bool              `json:"connected"`
	RIBRoutes     int               `json:"rib_routes"` // routes the RIBs installed in the kernel
	Wanted        int               `json:"wanted"`     // of them through VPP ports
	ToKernel      int               `json:"to_kernel"`  // of them handed to the kernel by VPP
	PortOwn       int               `json:"port_own"`   // subnets of VPP ports (VPP's own routes)
	InVPP         int               `json:"in_vpp"`     // written to VPP
	Pending       int               `json:"pending"`
	Failed        int               `json:"failed"`
	Writes        uint64            `json:"writes"`
	WriteErrors   uint64            `json:"write_errors"`
	LastError     string            `json:"last_error,omitempty"`
	LastReconcile string            `json:"last_reconcile,omitempty"`
	ReconcileMs   int64             `json:"reconcile_ms"`
	Added         int               `json:"reconcile_added"`
	Removed       int               `json:"reconcile_removed"`
	Unchanged     int               `json:"reconcile_unchanged"`
	Ports         map[string]uint32 `json:"ports,omitempty"`   // mirror -> VPP sw_if_index
	Modes         map[string]string `json:"modes,omitempty"`   // port -> why the kernel handles it
	Doors         map[uint32]string `json:"doors,omitempty"`   // table -> port whose mirror takes the kernel's routes
	Tunnels       map[string]string `json:"tunnels,omitempty"` // tunnel -> its VPP interface, or why not yet
	EVPN          []VPPEVPNStatus   `json:"evpn,omitempty"`    // VNIs' bridge domains
	L2            *VPPL2Status      `json:"ethernet_over_mpls,omitempty"`
}

type vppDP struct {
	enabled atomic.Bool
	ifName  func(int) (string, error)

	mu      sync.Mutex
	cond    *sync.Cond
	ports   map[string]bool           // Linux names of the ports
	routes  map[vppKey]*vppRouteWant  // every installed route; nil: not through VPP
	have    map[vppKey]*vppRouteWant  // what VPP has
	failed  map[vppKey]string         // why a route is not in VPP
	ifs     map[string]vppIfWant      // wanted per port
	ifsHave map[string]vppIfWant      // what VPP has
	ifsConf map[string]vppIfWant      // ifs without the learned addresses
	learned map[string][]netip.Prefix // addresses from leases and delegated prefixes (learned.go)
	tables  map[uint32]bool           // IP tables created in VPP
	dirty   map[vppKey]bool           // routes to write
	ifDirty bool                      // interfaces to write
	writing bool                      // a batch is on its way: VPP may have more than have says
	names   map[int]string            // ifindex -> name cache
	api     vppClient                 // nil: not connected
	swIf    map[string]uint32         // mirror name -> VPP interface
	tapIf   map[string]uint32         // mirror name -> VPP side of its tap
	doors   map[uint32]string         // table -> door port, as written
	layout  uint64                    // bumped when modes or doors change
	global  bool                      // punts and ethertypes are set
	osi     bool                      // VPP loads the osi plugin: punt IS-IS
	macOf   func(name string) net.HardwareAddr
	prep    func(name string) // readies a door mirror in Linux
	// tunnels (vpp_tunnel.go): wanted, in VPP, and why one failed
	tuns     map[string]*vppTunnel
	tunSt    map[string]*vppTunState
	tunErr   map[string]string
	mirrorUp func(name string, mtu int) // brings a new tunnel mirror up in Linux
	// mirrorAdded is told, in its own goroutine, of a mirror VPP created after
	// the interfaces were set up (a VNI's BVI): its addresses go on it then
	mirrorAdded func(name string)
	// EVPN (vpp_evpn.go): on, the wanted bridge domains per VNI (kept across
	// VPP restarts), what VPP has, why one failed, and the BVIs' mirrors
	evpn     bool
	bds      map[uint32]*vppBDWant
	bdSt     map[uint32]*vppBDState
	bdErr    map[uint32]string
	bviPorts map[string]bool
	l2       vppL2State // Ethernet over MPLS (vpp_l2.go)
	gen      uint64     // bumped by every change
	done     uint64     // the generation VPP has
	kick     chan struct{}
	stop     chan struct{}
	wg       sync.WaitGroup

	writes, writeErrs uint64
	lastErr           string
	// written tells BGP, per table, what the writer has dealt with (bgp_fibpending.go)
	written map[uint32]func([]netip.Prefix)
	wrote   []vppKey
	rec     struct {
		at                     time.Time
		took                   time.Duration
		added, removed, unchgd int
	}
}

func newVPPDP() *vppDP {
	d := &vppDP{ifName: kernelIfName, macOf: kernelMAC, prep: func(string) {}, mirrorUp: func(string, int) {}, mirrorAdded: func(string) {},
		tuns: map[string]*vppTunnel{}, tunSt: map[string]*vppTunState{}, tunErr: map[string]string{},
		bds: map[uint32]*vppBDWant{}, bdSt: map[uint32]*vppBDState{}, bdErr: map[uint32]string{}, bviPorts: map[string]bool{},
		doors: map[uint32]string{}, ports: map[string]bool{}, routes: map[vppKey]*vppRouteWant{},
		have: map[vppKey]*vppRouteWant{}, failed: map[vppKey]string{}, ifs: map[string]vppIfWant{},
		ifsHave: map[string]vppIfWant{}, tables: map[uint32]bool{}, dirty: map[vppKey]bool{}, names: map[int]string{}}
	d.l2.init()
	d.cond = sync.NewCond(&d.mu)
	return d
}

// configure sets the ports (none: VPP is not configured, and nothing is kept).
func (d *vppDP) configure(ports []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ports = map[string]bool{}
	for _, p := range ports {
		d.ports[p] = true
	}
	d.l2.order = slices.Clone(ports)
	for n := range d.tuns {
		d.ports[n] = true
	}
	d.enabled.Store(len(ports) > 0)
	if len(ports) == 0 {
		d.routes, d.have, d.failed, d.dirty = map[vppKey]*vppRouteWant{}, map[vppKey]*vppRouteWant{}, map[vppKey]string{}, map[vppKey]bool{}
		d.ifs, d.ifsConf, d.ifsHave = map[string]vppIfWant{}, nil, map[string]vppIfWant{}
		d.tuns, d.tunSt, d.tunErr = map[string]*vppTunnel{}, map[string]*vppTunState{}, map[string]string{}
	}
	d.names = map[int]string{}
}

func (d *vppDP) name(ifindex int) string {
	if n, ok := d.names[ifindex]; ok {
		return n
	}
	n, err := d.ifName(ifindex)
	if err != nil {
		return ""
	}
	d.names[ifindex] = n
	return n
}

// want turns a kernel route into its VPP form, or nil when it has no path.
// VXLAN and WireGuard routes go to the kernel whole. Caller holds mu.
func (d *vppDP) want(r *Route) *vppRouteWant {
	if r.Encap == "vxlan" && d.bdWanted(r.VNI) != nil && d.bdWanted(r.VNI).cfg.L3 {
		// EVPN type-5 in VPP: via the BVI to each VTEP (vpp_evpn.go)
		w := &vppRouteWant{}
		for _, p := range r.paths() {
			if p.Addr.IsValid() {
				w.Paths = append(w.Paths, vppPathWant{VNI: r.VNI, NextHop: p.Addr.Unmap()})
			}
		}
		if len(w.Paths) > 0 {
			return w
		}
	}
	if r.Encap == "vxlan" || r.Encap == "wireguard" || r.Encap == "srv6" {
		return &vppRouteWant{Paths: []vppPathWant{{Kernel: true}}}
	}
	if r.Type != "" {
		// a static discard route: VPP drops (and answers) itself
		return &vppRouteWant{Paths: []vppPathWant{{Discard: r.Type}}}
	}
	w := &vppRouteWant{}
	for _, p := range r.paths() {
		pw := vppPathWant{NextHop: p.Addr.Unmap(), Weight: p.Weight}
		for _, l := range p.Labels {
			if l != ldpImplicitNull {
				pw.Labels = append(pw.Labels, l)
			}
		}
		if p.Ifindex != 0 {
			if pw.Port = d.name(p.Ifindex); pw.Port == "" {
				pw.Kernel = true
			}
		} else if !pw.NextHop.IsValid() {
			continue
		}
		w.Paths = append(w.Paths, pw)
	}
	if len(w.Paths) == 0 {
		return nil
	}
	return w
}

func (a *vppRouteWant) same(b *vppRouteWant) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Connected == b.Connected && slices.EqualFunc(a.Paths, b.Paths, func(x, y vppPathWant) bool {
		return x.Port == y.Port && x.Kernel == y.Kernel && x.NextHop == y.NextHop && slices.Equal(x.Labels, y.Labels) && x.VNI == y.VNI &&
			x.Weight == y.Weight && x.Discard == y.Discard
	})
}

// current: VPP has w as the ports and doors are now. Caller holds mu.
func (d *vppDP) current(k vppKey, w *vppRouteWant) bool {
	h := d.have[k]
	return w.same(h) && (h == nil || h.layout == d.layout)
}

// vppPort: a port VPP forwards for (not in kernel mode). Caller holds mu.
func (d *vppDP) vppPort(name string) bool {
	return d.ports[name] && d.ifs[name].Kernel == "" && d.ifs[name].Bridge == 0
}

// replace records an installed route; VPP gets it asynchronously.
func (d *vppDP) replace(table uint32, r *Route) {
	if !d.enabled.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := vppKey{table, r.Prefix.Masked()}
	w := d.want(r)
	old, had := d.routes[k]
	d.routes[k] = w
	if had && old.same(w) && !d.dirty[k] && (w == nil || d.current(k, w)) {
		return
	}
	d.mark(k)
}

// connected records the subnet of an interface (on) or forgets it: the RIB
// installs no kernel route for it, but VPP needs one for the subnets that are
// not on its own ports.
// It returns the generation to await before the subnet is gone, 0 for none.
func (d *vppDP) connected(table uint32, r *Route, on bool) (gen uint64) {
	if !d.enabled.Load() {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := vppKey{table, r.Prefix.Masked()}
	old, had := d.routes[k]
	if !on {
		if !had || old == nil || !old.Connected {
			return 0
		}
		delete(d.routes, k)
		if d.have[k] == nil && !d.dirty[k] && !d.writing {
			delete(d.failed, k)
			return 0
		}
		d.mark(k)
		return d.gen
	}
	n := d.name(r.Ifindex)
	w := &vppRouteWant{Connected: true, Paths: []vppPathWant{{Port: n, Kernel: n == ""}}}
	if had && old.same(w) {
		return 0
	}
	d.routes[k] = w
	d.mark(k)
	return 0
}

// remove forgets a route. The kernel must keep it until VPP no longer has it, which await
// tells.
func (d *vppDP) remove(table uint32, p netip.Prefix) (gen uint64) {
	if !d.enabled.Load() {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := vppKey{table, p.Masked()}
	if _, ok := d.routes[k]; !ok {
		return 0
	}
	delete(d.routes, k)
	if d.have[k] == nil && !d.dirty[k] && !d.writing {
		delete(d.failed, k)
		return 0
	}
	d.mark(k)
	return d.gen
}

// await waits until generation g is in VPP, or VPP is gone.
func (d *vppDP) await(g uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.waitLocked(g)
}

// mark queues a route. Caller holds mu.
func (d *vppDP) mark(k vppKey) {
	d.dirty[k] = true
	d.gen++
	d.poke()
}

func (d *vppDP) poke() {
	if d.kick != nil {
		select {
		case d.kick <- struct{}{}:
		default:
		}
	}
}

// waitLocked waits until generation g is in VPP, or VPP is gone.
func (d *vppDP) waitLocked(g uint64) {
	for d.api != nil && d.done < g {
		d.cond.Wait()
	}
}

// sync waits until everything queued so far is in VPP (tests, show).
func (d *vppDP) sync() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.waitLocked(d.gen)
}

// setIfaces sets the ports' tables, configured addresses and MTUs.
func (d *vppDP) setIfaces(ifs map[string]vppIfWant) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ifsConf = ifs
	d.updateIfs()
}

// setLearned sets the addresses an interface has besides the configured ones. They are
// kept for interfaces that are not ports too: one may become a port later.
func (d *vppDP) setLearned(iface string, addrs []netip.Prefix) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.learned == nil {
		d.learned = map[string][]netip.Prefix{}
	}
	if d.learned[iface] = addrs; len(addrs) == 0 {
		delete(d.learned, iface)
	}
	d.updateIfs()
}

// updateIfs gives the writer what the ports should have, when that changed. Caller holds mu.
func (d *vppDP) updateIfs() {
	ifs := map[string]vppIfWant{}
	for n, w := range d.ifsConf {
		if w.Addrs = slices.Clone(w.Addrs); w.Kernel == "" && w.Bridge == 0 {
			for _, a := range d.learned[n] {
				if !slices.Contains(w.Addrs, a) {
					w.Addrs = append(w.Addrs, a)
				}
			}
		}
		slices.SortFunc(w.Addrs, func(a, b netip.Prefix) int { return cmp.Compare(a.String(), b.String()) })
		ifs[n] = w
	}
	if maps.EqualFunc(d.ifs, ifs, ifEqual) {
		return
	}
	d.ifs = ifs
	d.ifDirty = true
	d.gen++
	d.poke()
	d.waitLocked(d.gen)
}

func ifEqual(a, b vppIfWant) bool {
	return a.Table == b.Table && a.MTU == b.MTU && a.Kernel == b.Kernel && a.Bridge == b.Bridge && a.Down == b.Down && a.IP4 == b.IP4 && slices.Equal(a.Addrs, b.Addrs)
}

// ---------------------------------------------------------------- connection

// connect takes over a VPP: it maps the ports to VPP interfaces, reconciles
// interfaces and routes against VPP's tables, and starts the writer.
func (d *vppDP) connect(api vppClient) error {
	d.disconnect()
	pairs, err := api.LCPPairs()
	if err != nil {
		return fmt.Errorf("vpp: linux-cp pairs: %w", err)
	}
	d.mu.Lock()
	d.swIf, d.tapIf = map[string]uint32{}, map[string]uint32{}
	for _, p := range pairs {
		d.swIf[p.HostName] = p.Phy
		d.tapIf[p.HostName] = p.Host
	}
	d.names = map[int]string{} // the mirrors are new devices
	d.api = api
	d.ifsHave, d.tables, d.doors, d.global = map[string]vppIfWant{}, map[uint32]bool{}, map[uint32]string{}, false
	d.mu.Unlock()
	if err := d.reconcile(); err != nil {
		d.disconnect()
		return err
	}
	d.mu.Lock()
	d.kick, d.stop = make(chan struct{}, 1), make(chan struct{})
	kick, stop := d.kick, d.stop
	d.mu.Unlock()
	d.wg.Add(1)
	go func() { defer d.wg.Done(); d.writer(kick, stop) }()
	d.poke()
	return nil
}

func (d *vppDP) disconnect() {
	d.mu.Lock()
	stop := d.stop
	d.stop, d.kick = nil, nil
	d.mu.Unlock()
	if stop != nil {
		close(stop)
		d.wg.Wait()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.api != nil {
		_ = d.api.Close()
		d.api = nil
	}
	// what VPP had is unknown until the next reconcile; its tunnels go with it
	d.have, d.ifsHave, d.doors, d.global = map[vppKey]*vppRouteWant{}, map[string]vppIfWant{}, map[uint32]string{}, false
	d.tunSt, d.tunErr = map[string]*vppTunState{}, map[string]string{}
	// bridge domains are created again from d.bds; the BVIs' mirrors went with VPP
	d.bdSt, d.bdErr = map[uint32]*vppBDState{}, map[uint32]string{}
	for m := range d.bviPorts {
		delete(d.ports, m)
	}
	d.bviPorts = map[string]bool{}
	d.l2.forget()
	for k := range d.routes {
		d.dirty[k] = true
	}
	d.cond.Broadcast()
}

func (d *vppDP) writer(kick, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-kick:
		}
		for more := true; more; {
			more = d.flush()
			d.tellWritten()
		}
	}
}

// flush writes one batch of queued changes; it reports whether more remain.
func (d *vppDP) flush() bool {
	d.mu.Lock()
	api := d.api
	if api == nil {
		d.mu.Unlock()
		return false
	}
	g := d.gen
	var ops []vppOp
	var after []func(err error)
	ops, after, tunMore := d.tunnelOps(ops, after)
	ops, after, bdMore := d.evpnOps(ops, after)
	ops, after, l2More := d.l2Ops(ops, after)
	tunMore = tunMore || bdMore || l2More
	if d.ifDirty {
		d.ifDirty = false
		ops, after = d.ifOps(ops, after)
	}
	const batch = 16384
	n := 0
	for k := range d.dirty {
		if n == batch {
			break
		}
		delete(d.dirty, k)
		n++
		if d.written[k.Table] != nil {
			d.wrote = append(d.wrote, k)
		}
		ops, after = d.routeOps(k, ops, after)
	}
	more := len(d.dirty) > 0 || d.ifDirty || d.l2.dirty || tunMore
	d.writing = true
	d.mu.Unlock()

	errs := api.Batch(ops)

	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing = false
	for i, err := range errs {
		after[i](err)
	}
	d.writes += uint64(len(ops))
	if !more && d.done < g {
		d.done = g
	}
	d.cond.Broadcast()
	return more
}

func (d *vppDP) tellWritten() {
	d.mu.Lock()
	by := map[uint32][]netip.Prefix{}
	for _, k := range d.wrote {
		by[k.Table] = append(by[k.Table], k.Prefix)
	}
	d.wrote = nil
	fs := maps.Clone(d.written)
	d.mu.Unlock()
	for t, ps := range by {
		if f := fs[t]; f != nil {
			f(ps)
		}
	}
}

// state is what became of the route for p.
func (d *vppDP) state(table uint32, p netip.Prefix) fibState {
	if !d.enabled.Load() {
		return fibOK
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := vppKey{table, p.Masked()}
	w := d.routes[k]
	switch {
	case w == nil:
		return fibOK // not VPP's business
	case d.dirty[k]:
		return fibPending
	case d.failed[k] != "":
		return fibFailed
	case !d.current(k, w):
		return fibPending // with the writer
	}
	return fibOK
}

func (d *vppDP) fail(k vppKey, what string, err error) {
	d.writeErrs++
	d.failed[k] = err.Error()
	d.lastErr = fmt.Sprintf("%s %s table %d: %v", what, k.Prefix, k.Table, err)
	slog.Warn("vpp route", "proto", "vpp", "table", k.Table, "prefix", k.Prefix, "err", err)
}

// routeOps queues the operation that takes VPP from have to want for k. Caller holds mu.
func (d *vppDP) routeOps(k vppKey, ops []vppOp, after []func(error)) ([]vppOp, []func(error)) {
	w, have := d.routes[k], d.have[k]
	if d.current(k, w) {
		return ops, after
	}
	if w != nil && w.Connected && d.vppPort(w.Paths[0].Port) {
		w = nil // VPP's own: it has the port's address
		if have == nil {
			delete(d.failed, k)
			return ops, after
		}
	}
	if w == nil {
		ops = append(ops, d.routeOp(false, k, have))
		after = append(after, func(err error) {
			if err != nil && err != vppErrno(-60) { // already gone
				d.fail(k, "delete", err)
				return
			}
			delete(d.have, k)
			delete(d.failed, k)
		})
		return d.resetSubnet(k, ops, after)
	}
	if !d.tables[k.Table] && k.Table != 0 {
		ops, after = d.tableOps(k.Table, ops, after)
	}
	r, why := d.build(k, w)
	if why != "" {
		d.failed[k] = why
		if have != nil { // the old one must not stay
			ops = append(ops, d.routeOp(false, k, have))
			after = append(after, func(error) { delete(d.have, k) })
		}
		return ops, after
	}
	ops = append(ops, vppOp{Desc: fmt.Sprintf("route add %d %s", k.Table, k.Prefix), Msg: vppMsgIPRouteAddDel, Reply: vppMsgIPRouteAddDelReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppIPRouteMsg(id, c, ctx, true, r) }})
	after = append(after, func(err error) {
		if err != nil {
			d.fail(k, "add", err)
			delete(d.have, k)
			return
		}
		d.have[k] = d.stamp(w)
		delete(d.failed, k)
	})
	return ops, after
}

// stamp is what have keeps: w with the layout it was written with.
func (d *vppDP) stamp(w *vppRouteWant) *vppRouteWant {
	cp := *w
	cp.layout = d.layout
	return &cp
}

// toKernel: a route VPP hands to the kernel. Caller holds mu.
func (d *vppDP) toKernel(k vppKey, w *vppRouteWant) bool {
	return slices.ContainsFunc(w.Paths, func(p vppPathWant) bool {
		if p.Kernel || p.Port != "" && !d.vppPort(p.Port) {
			return true
		}
		leak, own := d.onLinkLeak(k, p)
		return leak && !own
	})
}

// onLinkLeak: the path is out of a port in another table without a next hop, as a
// static "nexthop-vrf" route to a subnet of that VRF makes it; own says that the
// route is (part of) one of the port's own subnets.
//
// Such a route must not be an attached path in VPP. VPP then copies the port's
// neighbours into the route's table, and does it wrong: a neighbour that was still
// unresolved when it was copied stays unresolved there for ever, so its traffic is
// dropped while the port's own table forwards it; and deleting the route while a
// neighbour is in use crashes VPP (26.10, fib_attached_export_purge). For the port's
// own subnets the route is a lookup in the port's table, which has the neighbours;
// any other on-link prefix goes to the kernel. Caller holds mu.
func (d *vppDP) onLinkLeak(k vppKey, p vppPathWant) (leak, own bool) {
	if p.Port == "" || p.NextHop.IsValid() || d.tuns[p.Port] != nil || d.ifs[p.Port].Table == k.Table {
		return false, false
	}
	return true, slices.ContainsFunc(d.ifs[p.Port].Addrs, func(a netip.Prefix) bool {
		return a.Bits() <= k.Prefix.Bits() && a.Masked().Contains(k.Prefix.Addr())
	})
}

// staleLeaks marks the on-link routes of other tables through a port whose
// addresses change: how they are written depends on its subnets. Caller holds mu.
func (d *vppDP) staleLeaks(port string) {
	for k, w := range d.routes {
		if w == nil || !slices.ContainsFunc(w.Paths, func(p vppPathWant) bool { l, _ := d.onLinkLeak(k, p); return l && p.Port == port }) {
			continue
		}
		if h := d.have[k]; h != nil {
			h.layout = ^uint64(0) // not as it would be written now
		}
		d.dirty[k] = true
	}
}

// door is the path into the kernel for table t: out of the tap of a VPP port
// in that table, to its mirror. Caller holds mu.
func (d *vppDP) door(t uint32, v6 bool) (vppPath, bool) {
	name, ok := d.doors[t]
	if !ok {
		return vppPath{}, false
	}
	p := vppPath{SwIfIndex: d.tapIf[name], TableID: t, Type: vppPathNormal, NextHop: vppKernelNH4, Proto: vppNHIP4}
	if v6 {
		p.NextHop, p.Proto = vppKernelNH6, vppNHIP6
	}
	return p, true
}

func (d *vppDP) routeOp(add bool, k vppKey, w *vppRouteWant) vppOp {
	r, _ := d.build(k, w)
	if r == nil {
		r = &vppRoute{Table: k.Table, Prefix: k.Prefix}
	}
	return vppOp{Desc: fmt.Sprintf("route del %d %s", k.Table, k.Prefix), Msg: vppMsgIPRouteAddDel, Reply: vppMsgIPRouteAddDelReply,
		Build: func(id uint16, c, ctx uint32) []byte { return vppIPRouteMsg(id, c, ctx, add, r) }}
}

// build makes the API form of a route. Caller holds mu.
func (d *vppDP) build(k vppKey, w *vppRouteWant) (*vppRoute, string) {
	r := &vppRoute{Table: k.Table, Prefix: k.Prefix}
	if d.toKernel(k, w) {
		// the kernel has the same route and does the rest (labels included)
		p, ok := d.door(k.Table, k.Prefix.Addr().Is6())
		if !ok {
			return nil, fmt.Sprintf("no VPP-forwarded port in table %d to hand it to the kernel", k.Table)
		}
		r.Paths = []vppPath{p}
		return r, ""
	}
	for _, p := range w.Paths {
		vp := vppPath{SwIfIndex: vppNoIf, TableID: k.Table, Type: vppPathNormal, NextHop: p.NextHop, Labels: p.Labels, Weight: p.Weight}
		switch p.Discard {
		case "blackhole":
			vp.Type = vppPathDrop
		case "unreachable":
			vp.Type = vppPathUnreach
		case "prohibit":
			vp.Type = vppPathProhibit
		}
		if p.VNI != 0 {
			bvi, ok := d.bdBVI(p.VNI)
			if !ok {
				return nil, fmt.Sprintf("L3VNI %d is not in VPP yet", p.VNI)
			}
			vp.SwIfIndex = bvi
			if k.Prefix.Addr().Is6() {
				// the VTEP's IPv4-mapped form, as the kernel does
				vp.NextHop = netip.AddrFrom16(p.NextHop.As16())
			}
		}
		if p.Port != "" {
			sw, ok := d.swIf[p.Port]
			if !ok {
				return nil, "port " + p.Port + " has no VPP interface"
			}
			vp.SwIfIndex = sw
			if leak, _ := d.onLinkLeak(k, p); leak {
				vp.SwIfIndex, vp.TableID = vppNoIf, d.ifs[p.Port].Table // neither interface nor next hop: a lookup there
			}
			if !p.NextHop.IsValid() && d.wgPort(p.Port) {
				// VPP picks a WireGuard peer by the next hop, among its
				// allowed IPs: the route's own address is one of them
				vp.NextHop = k.Prefix.Addr()
			}
		}
		vp.Proto = vppNHIP4
		if vp.NextHop.Is6() || !vp.NextHop.IsValid() && k.Prefix.Addr().Is6() {
			vp.Proto = vppNHIP6
		}
		r.Paths = append(r.Paths, vp)
	}
	return r, ""
}

func (d *vppDP) tableOps(t uint32, ops []vppOp, after []func(error)) ([]vppOp, []func(error)) {
	for _, v6 := range []bool{false, true} {
		ops = append(ops, vppOp{Desc: fmt.Sprintf("table add %d v6=%v", t, v6), Msg: vppMsgIPTableAddDel, Reply: vppMsgIPTableAddDelReply,
			Build: func(id uint16, c, ctx uint32) []byte { return vppIPTableMsg(id, c, ctx, true, v6, t) }})
		after = append(after, func(err error) {
			if err != nil {
				d.lastErr = fmt.Sprintf("table %d: %v", t, err)
				return
			}
			d.tables[t] = true
		})
	}
	return ops, after
}

// vppPuntGroups are the link-local multicast groups VPP hands to the mirrors:
// OSPF, OSPFv3, RIP, VRRP, PIM, IS-IS over IP and the rest live there, and VPP
// drops multicast its mFIB has no entry for (RPF check). VPP answers ND and the
// all-nodes groups itself. PTP has groups outside that range (ptp.go).
var vppPuntGroups = []netip.Prefix{netip.MustParsePrefix("224.0.0.0/24"), netip.MustParsePrefix("ff02::/16"),
	netip.MustParsePrefix("224.0.1.129/32"), netip.MustParsePrefix("ff0e::181/128")}

// vppPuntOps accepts the groups on a port in its table, and forwards them to
// this host, where linux-cp sends them to the mirror. Removing a port's accept
// leaves the table's forward-local, which other ports may still use.
func vppPuntOps(ops []vppOp, after []func(error), sw uint32, name string, table uint32, add bool, f func(error)) ([]vppOp, []func(error)) {
	for _, g := range vppPuntGroups {
		proto := uint32(vppNHIP4)
		if g.Addr().Is6() {
			proto = vppNHIP6
		}
		accept := vppPath{SwIfIndex: sw, TableID: table, Type: vppPathNormal, Proto: proto}
		ops = append(ops, vppOp{Desc: fmt.Sprintf("mroute %s accept %s table %d add=%v", g, name, table, add), Msg: vppMsgIPMrouteAddDel, Reply: vppMsgIPMrouteReply,
			Build: func(id uint16, c, ctx uint32) []byte {
				return vppMrouteMsg(id, c, ctx, add, table, g, vppMfibAccept, accept)
			}})
		after = append(after, f)
		if !add {
			continue
		}
		local := vppPath{SwIfIndex: vppNoIf, TableID: table, Type: vppPathLocal, Proto: proto}
		ops = append(ops, vppOp{Desc: fmt.Sprintf("mroute %s local table %d", g, table), Msg: vppMsgIPMrouteAddDel, Reply: vppMsgIPMrouteReply,
			Build: func(id uint16, c, ctx uint32) []byte {
				return vppMrouteMsg(id, c, ctx, true, table, g, vppMfibForward, local)
			}})
		after = append(after, f)
	}
	return ops, after
}

// vppPuntUDP are UDP ports VPP's core claims for itself (BFD): the router's
// BFD runs in Linux, so they are punted like every port nothing claims.
var vppPuntUDP = []uint16{3784, 3785, 4784}

// globalOps hands VPP's host-bound traffic to Linux as the kernel dataplane
// would see it: UDP (BFD, DNS, DHCP, WireGuard, VXLAN, LDP hellos), IPv4 ICMP
// (Linux answers pings, under the input firewall), LLDP and LACP frames. VPP
// keeps ARP, ND and IPv6 echo, which it needs or answers itself. Caller holds mu.
func (d *vppDP) globalOps(ops []vppOp, after []func(error), note func(string) func(error)) ([]vppOp, []func(error)) {
	add := func(desc, msg, reply string, b func(id uint16, c, ctx uint32) []byte) {
		ops = append(ops, vppOp{Desc: desc, Msg: msg, Reply: reply, Build: b})
		after = append(after, note(desc))
	}
	for _, v6 := range []bool{false, true} {
		add(fmt.Sprintf("punt udp v6=%v", v6), vppMsgSetPunt, vppMsgSetPuntReply, func(id uint16, c, ctx uint32) []byte {
			return vppPuntL4Msg(id, c, ctx, v6, vppProtoUDP, 0xffff)
		})
		for _, port := range vppPuntUDP {
			add(fmt.Sprintf("punt udp %d v6=%v", port, v6), vppMsgSetPunt, vppMsgSetPuntReply, func(id uint16, c, ctx uint32) []byte {
				return vppPuntL4Msg(id, c, ctx, v6, vppProtoUDP, port)
			})
		}
	}
	if d.osi {
		add("punt osi is-is", vppMsgLCPOSIProto, vppMsgLCPOSIProtoReply, func(id uint16, c, ctx uint32) []byte { return vppOSIProtoMsg(id, c, ctx, 0x83) })
	}
	for _, et := range []uint16{0x88cc, 0x8809} {
		add(fmt.Sprintf("punt ethertype %#04x", et), vppMsgLCPEthertype, vppMsgLCPEthertypeReply, func(id uint16, c, ctx uint32) []byte { return vppEthertypeMsg(id, c, ctx, et) })
	}
	d.global = true
	return ops, after
}

// ifOps brings every port to what it should have. A port whose table changes
// loses its addresses first: VPP refuses to move an interface with addresses.
// IPv6 is enabled only once the port is in its table: enabling it makes the
// port accept on VPP's own IPv6 multicast entries (all-nodes, solicited-node)
// of the table it is in then, and a later table change leaves them behind, so
// that neighbour discovery fails in the new table. A table change therefore
// turns IPv6 off and on again around the rebinding.
//
// A port in kernel mode has nothing in VPP but the cross-connect with its tap.
// Each table's door is its first VPP-forwarded port; when doors or modes
// change, every route is rewritten. Caller holds mu.
func (d *vppDP) ifOps(ops []vppOp, after []func(error)) ([]vppOp, []func(error)) {
	ignore := func(error) {}
	note := func(what string) func(error) {
		return func(err error) {
			if err != nil {
				d.writeErrs++
				d.lastErr = what + ": " + err.Error()
				slog.Warn("vpp interface", "proto", "vpp", "op", what, "err", err)
			}
		}
	}
	add := func(desc, msg, reply string, b func(id uint16, c, ctx uint32) []byte, f func(error)) {
		ops = append(ops, vppOp{Desc: desc, Msg: msg, Reply: reply, Build: b})
		after = append(after, f)
	}
	xconnect := func(name string, phy, tap uint32, on bool, f func(error)) {
		add(fmt.Sprintf("xconnect %s %v", name, on), vppMsgL2Xconnect, vppMsgL2XconnectReply, func(id uint16, c, ctx uint32) []byte { return vppXconnectMsg(id, c, ctx, phy, tap, on) }, f)
		add(fmt.Sprintf("xconnect %s tap %v", name, on), vppMsgL2Xconnect, vppMsgL2XconnectReply, func(id uint16, c, ctx uint32) []byte { return vppXconnectMsg(id, c, ctx, tap, phy, on) }, f)
		if !on {
			// leaving L2 mode resets the tap's ethernet flags to an L3
			// interface's, which drops what Linux sends through it (its frames
			// carry the neighbour's MAC, not the tap's): linux-cp creates the tap
			// accepting every MAC, so set that again
			add("promisc tap "+name, vppMsgSetPromisc, vppMsgSetPromiscReply, func(id uint16, c, ctx uint32) []byte { return vppPromiscMsg(id, c, ctx, tap, true) }, note("promisc tap "+name))
		}
	}
	if !d.global {
		ops, after = d.globalOps(ops, after, note)
	}
	bridge := func(name string, sw, bd uint32, on bool, f func(error)) {
		add(fmt.Sprintf("bridge %s %d %v", name, bd, on), vppMsgL2Bridge, vppMsgL2BridgeReply, func(id uint16, c, ctx uint32) []byte {
			return vppL2BridgeMsg(id, c, ctx, sw, bd, vppL2PortNormal, 0, on)
		}, f)
	}
	// admin sets a port's administrative state after the ops that bring it up; fresh
	// says those ops have just set it up
	admin := func(name string, sw uint32, w, h vppIfWant, fresh bool) {
		if w.Down == (!fresh && h.Down) {
			return
		}
		up := !w.Down
		add(fmt.Sprintf("admin %s up=%v", name, up), vppMsgSetFlags, vppMsgSetFlagsReply, func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, up) }, note("admin "+name))
	}
	// VPP drops IPv4 on a port without an IPv4 address (ip4-not-enabled)
	ip4 := func(name string, sw uint32, on bool, f func(error)) {
		add(fmt.Sprintf("ip4 %s %v", name, on), vppMsgIP4Enable, vppMsgIP4EnableReply, func(id uint16, c, ctx uint32) []byte {
			return vppIfEnableMsg(id, c, ctx, sw, on == vppIP4On)
		}, f)
	}
	relayout := false
	for _, name := range slices.Sorted(maps.Keys(d.ports)) {
		sw, ok := d.swIf[name]
		if !ok {
			continue
		}
		tap := d.tapIf[name]
		w := d.ifs[name]
		h, known := d.ifsHave[name]
		if w.Bridge != 0 && !d.bdCreated(w.Bridge) {
			// an EVPN access port whose domain is not (yet) in VPP: out of
			// any domain, it waits for it
			if known && h.Bridge != 0 {
				bridge(name, sw, h.Bridge, false, ignore)
			}
			if known && h.Kernel != "" {
				xconnect(name, sw, tap, false, ignore) // or the tap would stay connected
			}
			delete(d.ifsHave, name)
			if d.bdWanted(w.Bridge) != nil && d.bdErr[w.Bridge] == "" {
				d.ifDirty = true // being created: another round
			}
			continue
		}
		if known && h.Bridge != 0 && h.Bridge != w.Bridge {
			bridge(name, sw, h.Bridge, false, ignore)
			if w.Bridge == 0 {
				known, h = false, vppIfWant{} // set up from scratch below
			} else {
				h.Bridge = 0
			}
		}
		if known && h.IP4 && (w.Bridge != 0 || w.Kernel != "") {
			ip4(name, sw, false, ignore)
		}
		if w.Bridge != 0 {
			fresh := !known || h.Bridge == 0
			if fresh {
				if known && h.Kernel != "" {
					xconnect(name, sw, tap, false, ignore)
				} else if known {
					ops, after = vppPuntOps(ops, after, sw, name, h.Table, false, ignore)
				}
				add("addresses clear "+name, vppMsgAddDelAddress, vppMsgAddDelAddressReply, func(id uint16, c, ctx uint32) []byte {
					return vppAddressMsg(id, c, ctx, sw, false, true, netip.MustParsePrefix("0.0.0.0/0"))
				}, ignore)
				add("ip6 disable "+name, vppMsgIP6Enable, vppMsgIP6EnableReply, func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, false) }, ignore)
				add("up "+name, vppMsgSetFlags, vppMsgSetFlagsReply, func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, true) }, note("up "+name))
				bridge(name, sw, w.Bridge, true, note(fmt.Sprintf("bridge %s vni %d", name, w.Bridge)))
				relayout = true
			}
			if w.MTU > 0 && (!known || h.MTU != w.MTU) {
				mtu := uint32(w.MTU)
				add(fmt.Sprintf("mtu %s %d", name, mtu), vppMsgSetMTU, vppMsgSetMTUReply, func(id uint16, c, ctx uint32) []byte {
					return vppSetMTUMsg(id, c, ctx, sw, mtu)
				}, note(fmt.Sprintf("mtu %s", name)))
			}
			admin(name, sw, w, h, fresh)
			d.ifsHave[name] = vppIfWant{Bridge: w.Bridge, MTU: w.MTU, Down: w.Down}
			if b := d.bds[w.Bridge]; (fresh || h.Down != w.Down) && b != nil && len(b.statics) > 0 {
				d.ifDirty = true // another round, for its static MACs (vpp_evpn.go)
			}
			continue
		}
		if w.Kernel != "" {
			fresh := !known || h.Kernel == ""
			if fresh {
				if known {
					ops, after = vppPuntOps(ops, after, sw, name, h.Table, false, ignore)
				}
				add("addresses clear "+name, vppMsgAddDelAddress, vppMsgAddDelAddressReply, func(id uint16, c, ctx uint32) []byte {
					return vppAddressMsg(id, c, ctx, sw, false, true, netip.MustParsePrefix("0.0.0.0/0"))
				}, ignore)
				add("ip6 disable "+name, vppMsgIP6Enable, vppMsgIP6EnableReply, func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, false) }, ignore)
				add("up "+name, vppMsgSetFlags, vppMsgSetFlagsReply, func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, true) }, note("up "+name))
				xconnect(name, sw, tap, true, note("kernel mode "+name))
				relayout = true
			}
			admin(name, sw, w, h, fresh)
			d.ifsHave[name] = vppIfWant{Kernel: w.Kernel, Down: w.Down}
			continue
		}
		if known && h.Kernel != "" {
			xconnect(name, sw, tap, false, note("vpp mode "+name))
			known, h = false, vppIfWant{}
			relayout = true
		}
		if !known {
			add("up "+name, vppMsgSetFlags, vppMsgSetFlagsReply, func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, true) }, note("up "+name))
		}
		if tap != 0 && !known && d.tuns[name] == nil {
			// what Linux sends goes past VPP's routing, except packets with IP options
			// (router alert: RSVP Path messages, IGMP reports): VPP looks at those before
			// linux-cp's cross-connect sees them, and punts them
			add("options from the mirror of "+name, vppMsgPuntRedirect, vppMsgPuntRedirectReply, func(id uint16, c, ctx uint32) []byte {
				return vppPuntRedirectMsg(id, c, ctx, tap, sw)
			}, note("options from the mirror of "+name))
		}
		if known && h.Table != w.Table {
			ops, after = vppPuntOps(ops, after, sw, name, h.Table, false, ignore)
			relayout = true
		}
		if !known || h.Table != w.Table {
			add("addresses clear "+name, vppMsgAddDelAddress, vppMsgAddDelAddressReply, func(id uint16, c, ctx uint32) []byte {
				return vppAddressMsg(id, c, ctx, sw, false, true, netip.MustParsePrefix("0.0.0.0/0"))
			}, ignore)
			h.Addrs = nil
			if known {
				add("ip6 disable "+name, vppMsgIP6Enable, vppMsgIP6EnableReply, func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, false) }, ignore)
			}
			if w.Table != 0 && !d.tables[w.Table] {
				ops, after = d.tableOps(w.Table, ops, after)
			}
			for _, v6 := range []bool{false, true} {
				add(fmt.Sprintf("table %s %d", name, w.Table), vppMsgSetTable, vppMsgSetTableReply, func(id uint16, c, ctx uint32) []byte {
					return vppSetTableMsg(id, c, ctx, sw, v6, w.Table)
				}, note(fmt.Sprintf("table %s %d", name, w.Table)))
			}
			add("ip6 enable "+name, vppMsgIP6Enable, vppMsgIP6EnableReply, func(id uint16, c, ctx uint32) []byte { return vppIfEnableMsg(id, c, ctx, sw, true) }, note("ip6 enable "+name))
			if d.tuns[name] == nil { // VPP sends no RAs on tunnels, and refuses the setting
				add("ra suppress "+name, vppMsgRAConfig, vppMsgRAConfigReply, func(id uint16, c, ctx uint32) []byte { return vppRASuppressMsg(id, c, ctx, sw) }, note("ra suppress "+name))
			}
			ops, after = vppPuntOps(ops, after, sw, name, w.Table, true, note("multicast punt "+name))
		}
		if known && !slices.Equal(h.Addrs, w.Addrs) {
			d.staleLeaks(name)
		}
		for _, a := range h.Addrs {
			if !slices.Contains(w.Addrs, a) {
				add("address del "+name+" "+a.String(), vppMsgAddDelAddress, vppMsgAddDelAddressReply, func(id uint16, c, ctx uint32) []byte {
					return vppAddressMsg(id, c, ctx, sw, false, false, a)
				}, ignore)
			}
		}
		for _, a := range w.Addrs {
			if !slices.Contains(h.Addrs, a) {
				add("address add "+name+" "+a.String(), vppMsgAddDelAddress, vppMsgAddDelAddressReply, func(id uint16, c, ctx uint32) []byte {
					return vppAddressMsg(id, c, ctx, sw, true, false, a)
				}, note("address add "+name+" "+a.String()))
			}
		}
		if w.MTU > 0 && (!known || h.MTU != w.MTU) {
			mtu := uint32(w.MTU)
			add(fmt.Sprintf("mtu %s %d", name, mtu), vppMsgSetMTU, vppMsgSetMTUReply, func(id uint16, c, ctx uint32) []byte {
				return vppSetMTUMsg(id, c, ctx, sw, mtu)
			}, note(fmt.Sprintf("mtu %s", name)))
		}
		if w.IP4 != h.IP4 {
			ip4(name, sw, w.IP4, note("ip4 enable "+name))
		}
		admin(name, sw, w, h, !known)
		d.ifsHave[name] = w
	}

	// doors: the first VPP-forwarded port of each table whose mirror is known
	doors := map[uint32]string{}
	for _, name := range slices.Sorted(maps.Keys(d.ports)) {
		w := d.ifs[name]
		_, hasPhy := d.swIf[name]
		_, hasTap := d.tapIf[name]
		if w.Kernel != "" || w.Bridge != 0 || w.Down || d.bviPorts[name] || !hasPhy || !hasTap {
			continue
		}
		if _, taken := doors[w.Table]; !taken && len(d.macOf(name)) == 6 {
			doors[w.Table] = name
		}
	}
	for t, old := range d.doors {
		if doors[t] != old {
			ops, after = d.doorNeighbors(ops, after, old, false, ignore)
		}
	}
	for t, name := range doors {
		if d.doors[t] != name {
			d.prep(name)
			ops, after = d.doorNeighbors(ops, after, name, true, note("door "+name))
			relayout = true
		}
	}
	if len(doors) != len(d.doors) {
		relayout = true
	}
	d.doors = doors
	if relayout {
		d.l2.dirty = true // labels that go through the door
		if f := d.l2.moved; f != nil {
			go f()
		}
		d.layout++
		for k := range d.routes {
			d.dirty[k] = true
		}
		for k := range d.have {
			d.dirty[k] = true
		}
	}
	return ops, after
}

// doorNeighbors adds (or removes) the static neighbours that send the kernel's
// routes out of a door's tap to its mirror. Caller holds mu.
func (d *vppDP) doorNeighbors(ops []vppOp, after []func(error), name string, add bool, f func(error)) ([]vppOp, []func(error)) {
	tap, mac := d.tapIf[name], d.macOf(name)
	for _, nh := range []netip.Addr{vppKernelNH4, vppKernelNH6} {
		ops = append(ops, vppOp{Desc: fmt.Sprintf("door %s %s add=%v", name, nh, add), Msg: vppMsgNeighbor, Reply: vppMsgNeighborReply,
			Build: func(id uint16, c, ctx uint32) []byte { return vppNeighborMsg(id, c, ctx, add, tap, mac, nh) }})
		after = append(after, f)
	}
	return ops, after
}

// reconcile reads VPP's routes in every table the router uses, and writes the
// difference: missing and changed routes, and routes of the router's kind
// (normal paths with a next hop) that it no longer wants.
func (d *vppDP) reconcile() error {
	start := time.Now()
	d.mu.Lock()
	api := d.api
	tables := map[uint32]bool{0: true}
	for k := range d.routes {
		tables[k.Table] = true
	}
	for _, w := range d.ifs {
		tables[w.Table] = true
	}
	d.ifDirty = true
	ops, after := d.ifOps(nil, nil)
	d.ifDirty = false
	d.mu.Unlock()
	errs := api.Batch(ops)
	d.mu.Lock()
	for i, err := range errs {
		after[i](err)
	}
	d.mu.Unlock()

	inVPP := map[vppKey]*vppRoute{}
	for t := range tables {
		for _, v6 := range []bool{false, true} {
			rs, err := api.DumpRoutes(t, v6)
			if err != nil {
				if t != 0 {
					continue // the table does not exist yet
				}
				return fmt.Errorf("vpp: route dump: %w", err)
			}
			for _, r := range rs {
				if vppRouteIsOurs(r) {
					inVPP[vppKey{r.Table, r.Prefix.Masked()}] = r
				}
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	added, removed, same := 0, 0, 0
	d.have = map[vppKey]*vppRouteWant{}
	for k, r := range inVPP {
		w := d.routes[k]
		if w == nil {
			// VPP holds a route the router does not want: delete it
			d.pendingDel(k, r) // so that the next flush deletes it
			d.dirty[k] = true
			removed++
			continue
		}
		if b, why := d.build(k, w); why == "" && vppSameRoute(b, r) {
			d.have[k] = d.stamp(w)
			delete(d.dirty, k)
			if d.written[k.Table] != nil {
				d.wrote = append(d.wrote, k)
			}
			same++
			continue
		}
		d.dirty[k] = true
	}
	for k, w := range d.routes {
		if w != nil && d.have[k] == nil && !(w.Connected && d.vppPort(w.Paths[0].Port)) {
			d.dirty[k] = true
			if _, there := inVPP[k]; !there {
				added++
			}
		}
	}
	d.gen++ // waiters wait for the writer to finish what the reconcile queued
	d.rec.at, d.rec.took = time.Now(), time.Since(start)
	d.rec.added, d.rec.removed, d.rec.unchgd = added, removed, same
	slog.Info("vpp reconciled", "proto", "vpp", "unchanged", same, "to_add", added, "to_remove", removed, "took", time.Since(start).Round(time.Millisecond))
	return nil
}

// pendingDel makes the next flush delete a route VPP has and the router does
// not know: have holds it in its VPP form. Caller holds mu.
func (d *vppDP) pendingDel(k vppKey, r *vppRoute) {
	w := &vppRouteWant{}
	for _, p := range r.Paths {
		pw := vppPathWant{NextHop: p.NextHop, Labels: p.Labels}
		for n, sw := range d.swIf {
			if sw == p.SwIfIndex {
				pw.Port = n
			}
		}
		w.Paths = append(w.Paths, pw)
	}
	d.have[k] = w
}

// vppRouteIsOurs: a route of the kind the router writes. VPP's own entries
// (attached and local prefixes, neighbours' host routes, drops) are left alone.
func vppRouteIsOurs(r *vppRoute) bool {
	if len(r.Paths) == 0 {
		return false
	}
	for _, p := range r.Paths {
		if p.Type != vppPathNormal {
			return false
		}
		if !p.NextHop.IsValid() || p.NextHop.IsUnspecified() {
			if len(p.Labels) == 0 {
				return false // attached
			}
			continue
		}
		if r.Prefix.IsSingleIP() && r.Prefix.Addr() == p.NextHop {
			return false // a neighbour's host route
		}
	}
	return true
}

func vppSameRoute(a, b *vppRoute) bool {
	norm := func(r *vppRoute) []string {
		var s []string
		for _, p := range r.Paths {
			nh := p.NextHop
			if nh.IsValid() && nh.IsUnspecified() {
				nh = netip.Addr{}
			}
			w := uint8(1)
			if len(r.Paths) > 1 {
				w = max(p.Weight, 1)
			}
			s = append(s, fmt.Sprint(p.SwIfIndex, nh, p.Labels, w))
		}
		slices.Sort(s)
		return s
	}
	return slices.Equal(norm(a), norm(b))
}

func (d *vppDP) Status() VPPFIBStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := VPPFIBStatus{Connected: d.api != nil, RIBRoutes: len(d.routes), InVPP: len(d.have), Pending: len(d.dirty),
		Failed: len(d.failed), Writes: d.writes, WriteErrors: d.writeErrs, LastError: d.lastErr,
		ReconcileMs: d.rec.took.Milliseconds(), Added: d.rec.added, Removed: d.rec.removed, Unchanged: d.rec.unchgd,
		Ports: maps.Clone(d.swIf), Modes: map[string]string{}, Doors: maps.Clone(d.doors), Tunnels: d.tunnelStatus(), EVPN: d.evpnStatus(), L2: d.l2Status()}
	for n, w := range d.ifs {
		if w.Kernel != "" {
			st.Modes[n] = w.Kernel
		}
	}
	for k, w := range d.routes {
		switch {
		case w == nil:
		case w.Connected && d.vppPort(w.Paths[0].Port):
			st.PortOwn++
		case d.toKernel(k, w):
			st.ToKernel++
		default:
			st.Wanted++
		}
	}
	if !d.rec.at.IsZero() {
		st.LastReconcile = d.rec.at.UTC().Format(time.RFC3339)
	}
	return st
}

// ---------------------------------------------------------------- the tee

// vppTeeFIB writes a FIB's routes to the kernel and then to VPP.
type vppTeeFIB struct {
	inner FIB
	dp    *vppDP
	table uint32
}

func (f *vppTeeFIB) Replace(r *Route) error {
	if err := f.inner.Replace(r); err != nil {
		return err
	}
	f.dp.replace(f.table, r)
	return nil
}

// Delete takes the route out of VPP and then out of the kernel. VPP may have a full table to
// write first: the RIB does not wait for that either.
func (f *vppTeeFIB) Delete(r *Route) error {
	gen := f.dp.remove(f.table, r.Prefix)
	if l, ok := f.inner.(*lateFIB); ok {
		return l.deleteAfter(r, func() { f.dp.await(gen) })
	}
	f.dp.await(gen)
	return f.inner.Delete(r)
}

// connected passes an interface subnet to VPP (the kernel has it already).
func (f *vppTeeFIB) fibState(r *Route) fibState {
	if a, ok := f.inner.(asyncFIB); ok && a.fibState(r) == fibPending { // fib_late.go
		return fibPending
	}
	return f.dp.state(f.table, r.Prefix)
}

func (f *vppTeeFIB) onEnded(fn func(netip.Prefix, func() bool, error)) {
	if l, ok := f.inner.(lateTeller); ok {
		l.onEnded(fn)
	}
}

func (f *vppTeeFIB) unwritten(p netip.Prefix) bool { // fib_late.go
	l, ok := f.inner.(interface{ unwritten(netip.Prefix) bool })
	return ok && l.unwritten(p)
}

func (f *vppTeeFIB) flush() {
	if l, ok := f.inner.(interface{ flush() }); ok {
		l.flush()
	}
}

func (f *vppTeeFIB) onWritten(fn func([]netip.Prefix)) {
	if a, ok := f.inner.(asyncFIB); ok {
		a.onWritten(fn)
	}
	f.dp.mu.Lock()
	defer f.dp.mu.Unlock()
	if fn == nil {
		delete(f.dp.written, f.table)
		return
	}
	if f.dp.written == nil {
		f.dp.written = map[uint32]func([]netip.Prefix){}
	}
	f.dp.written[f.table] = fn
}

func (f *vppTeeFIB) connected(r *Route, on bool) {
	gen := f.dp.connected(f.table, r, on)
	if l, ok := f.inner.(*lateFIB); ok {
		if gen != 0 { // one more order, for flush
			_ = l.w.do(r.Prefix, false, func() error { f.dp.await(gen); return nil })
		}
		return
	}
	f.dp.await(gen)
}

// kernelTable lets the kernel monitor (fibwatch.go) see through the tee.
func (f *vppTeeFIB) kernelTable() (table, port uint32) {
	if inner, ok := f.inner.(interface{ kernelTable() (uint32, uint32) }); ok {
		return inner.kernelTable()
	}
	return 0, 0
}

func (f *vppTeeFIB) refreshMapped() {
	if inner, ok := f.inner.(interface{ refreshMapped() }); ok {
		inner.refreshMapped()
	}
}

func (f *vppTeeFIB) Close() error {
	f.onWritten(nil)
	if c, ok := f.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

func kernelMAC(name string) net.HardwareAddr {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	return ifi.HardwareAddr
}

// table is a port's VRF table in VPP.
func (d *vppDP) table(port string) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ifs[port].Table
}
