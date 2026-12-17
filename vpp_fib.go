package main

// bgprouter as the only writer of VPP's FIB ("dataplane vpp"). vppDP holds what
// VPP should have, whether VPP runs or not: every route the RIBs install whose
// paths go through VPP ports, and per port its VRF table, addresses and MTU.
// A tee in front of each kernel FIB feeds it: the kernel is written first and
// VPP second, and a removal goes to VPP first (and waits for it) and then to
// the kernel, as mplsFwd orders the label table.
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

// vppPathWant is one path: through a port (by Linux name) or, with no port, a
// next hop VPP resolves itself in the route's table.
type vppPathWant struct {
	Port    string
	NextHop netip.Addr
	Labels  []uint32
}

type vppRouteWant struct {
	Paths []vppPathWant
}

// vppIfWant is what a port has in VPP.
type vppIfWant struct {
	Table uint32
	Addrs []netip.Prefix
	MTU   int
}

type VPPFIBStatus struct {
	Connected     bool              `json:"connected"`
	RIBRoutes     int               `json:"rib_routes"`  // routes the RIBs installed in the kernel
	Wanted        int               `json:"wanted"`      // of them through VPP ports
	KernelOnly    int               `json:"kernel_only"` // of them not through VPP ports
	InVPP         int               `json:"in_vpp"`      // written to VPP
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
	Ports         map[string]uint32 `json:"ports,omitempty"` // mirror -> VPP sw_if_index
}

type vppDP struct {
	enabled atomic.Bool
	ifName  func(int) (string, error)

	mu      sync.Mutex
	cond    *sync.Cond
	ports   map[string]bool          // Linux names of the ports
	routes  map[vppKey]*vppRouteWant // every installed route; nil: not through VPP
	have    map[vppKey]*vppRouteWant // what VPP has
	failed  map[vppKey]string        // why a route is not in VPP
	ifs     map[string]vppIfWant     // wanted per port
	ifsHave map[string]vppIfWant     // what VPP has
	tables  map[uint32]bool          // IP tables created in VPP
	dirty   map[vppKey]bool          // routes to write
	ifDirty bool                     // interfaces to write
	names   map[int]string           // ifindex -> name cache
	api     vppClient                // nil: not connected
	swIf    map[string]uint32        // mirror name -> VPP interface
	gen     uint64                   // bumped by every change
	done    uint64                   // the generation VPP has
	kick    chan struct{}
	stop    chan struct{}
	wg      sync.WaitGroup

	writes, writeErrs uint64
	lastErr           string
	rec               struct {
		at                     time.Time
		took                   time.Duration
		added, removed, unchgd int
	}
}

func newVPPDP() *vppDP {
	d := &vppDP{ifName: kernelIfName, ports: map[string]bool{}, routes: map[vppKey]*vppRouteWant{},
		have: map[vppKey]*vppRouteWant{}, failed: map[vppKey]string{}, ifs: map[string]vppIfWant{},
		ifsHave: map[string]vppIfWant{}, tables: map[uint32]bool{}, dirty: map[vppKey]bool{}, names: map[int]string{}}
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
	d.enabled.Store(len(ports) > 0)
	if len(ports) == 0 {
		d.routes, d.have, d.failed, d.dirty = map[vppKey]*vppRouteWant{}, map[vppKey]*vppRouteWant{}, map[vppKey]string{}, map[vppKey]bool{}
		d.ifs, d.ifsHave = map[string]vppIfWant{}, map[string]vppIfWant{}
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

// want turns a kernel route into its VPP form, or nil when no path goes
// through a VPP port (VXLAN and WireGuard routes never do). Caller holds mu.
func (d *vppDP) want(r *Route) *vppRouteWant {
	if r.Encap == "vxlan" || r.Encap == "wireguard" {
		return nil
	}
	w := &vppRouteWant{}
	for _, p := range r.paths() {
		pw := vppPathWant{NextHop: p.Addr.Unmap()}
		for _, l := range p.Labels {
			if l != ldpImplicitNull {
				pw.Labels = append(pw.Labels, l)
			}
		}
		if p.Ifindex != 0 {
			n := d.name(p.Ifindex)
			if !d.ports[n] {
				continue // through an interface VPP does not own
			}
			pw.Port = n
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
	return slices.EqualFunc(a.Paths, b.Paths, func(x, y vppPathWant) bool {
		return x.Port == y.Port && x.NextHop == y.NextHop && slices.Equal(x.Labels, y.Labels)
	})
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
	if had && old.same(w) && !d.dirty[k] && (w == nil || d.have[k].same(w)) {
		return
	}
	d.mark(k)
}

// remove forgets a route and waits until VPP no longer has it, so the kernel
// removes it after VPP.
func (d *vppDP) remove(table uint32, p netip.Prefix) {
	if !d.enabled.Load() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := vppKey{table, p.Masked()}
	if _, ok := d.routes[k]; !ok {
		return
	}
	delete(d.routes, k)
	if d.have[k] == nil && !d.dirty[k] {
		delete(d.failed, k)
		return
	}
	d.mark(k)
	d.waitLocked(d.gen)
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

// setIfaces sets the ports' tables, addresses and MTUs.
func (d *vppDP) setIfaces(ifs map[string]vppIfWant) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for n, w := range ifs {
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
	return a.Table == b.Table && a.MTU == b.MTU && slices.Equal(a.Addrs, b.Addrs)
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
	d.swIf = map[string]uint32{}
	for _, p := range pairs {
		d.swIf[p.HostName] = p.Phy
	}
	d.names = map[int]string{} // the mirrors are new devices
	d.api = api
	d.ifsHave, d.tables = map[string]vppIfWant{}, map[uint32]bool{}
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
	// what VPP had is unknown until the next reconcile
	d.have, d.ifsHave = map[vppKey]*vppRouteWant{}, map[string]vppIfWant{}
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
		for d.flush() {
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
		ops, after = d.routeOps(k, ops, after)
	}
	more := len(d.dirty) > 0 || d.ifDirty
	d.mu.Unlock()

	errs := api.Batch(ops)

	d.mu.Lock()
	defer d.mu.Unlock()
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

func (d *vppDP) fail(k vppKey, what string, err error) {
	d.writeErrs++
	d.failed[k] = err.Error()
	d.lastErr = fmt.Sprintf("%s %s table %d: %v", what, k.Prefix, k.Table, err)
	slog.Warn("vpp route", "proto", "vpp", "table", k.Table, "prefix", k.Prefix, "err", err)
}

// routeOps queues the operation that takes VPP from have to want for k. Caller holds mu.
func (d *vppDP) routeOps(k vppKey, ops []vppOp, after []func(error)) ([]vppOp, []func(error)) {
	w, have := d.routes[k], d.have[k]
	if w.same(have) {
		return ops, after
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
		return ops, after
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
		d.have[k] = w
		delete(d.failed, k)
	})
	return ops, after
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
	for _, p := range w.Paths {
		vp := vppPath{SwIfIndex: vppNoIf, TableID: k.Table, Type: vppPathNormal, NextHop: p.NextHop, Labels: p.Labels}
		if p.Port != "" {
			sw, ok := d.swIf[p.Port]
			if !ok {
				return nil, "port " + p.Port + " has no VPP interface"
			}
			vp.SwIfIndex = sw
		}
		vp.Proto = vppNHIP4
		if p.NextHop.Is6() || !p.NextHop.IsValid() && k.Prefix.Addr().Is6() {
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
// all-nodes groups itself.
var vppPuntGroups = []netip.Prefix{netip.MustParsePrefix("224.0.0.0/24"), netip.MustParsePrefix("ff02::/16")}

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

// ifOps brings every port to what it should have. A port whose table changes
// loses its addresses first: VPP refuses to move an interface with addresses.
// IPv6 is enabled only once the port is in its table: enabling it makes the
// port accept on VPP's own IPv6 multicast entries (all-nodes, solicited-node)
// of the table it is in then, and a later table change leaves them behind, so
// that neighbour discovery fails in the new table. A table change therefore
// turns IPv6 off and on again around the rebinding. Caller holds mu.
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
	for _, name := range slices.Sorted(maps.Keys(d.ports)) {
		sw, ok := d.swIf[name]
		if !ok {
			continue
		}
		w := d.ifs[name]
		h, known := d.ifsHave[name]
		if !known {
			add("up "+name, vppMsgSetFlags, vppMsgSetFlagsReply, func(id uint16, c, ctx uint32) []byte { return vppIfFlagsMsg(id, c, ctx, sw, true) }, note("up "+name))
		}
		if known && h.Table != w.Table {
			ops, after = vppPuntOps(ops, after, sw, name, h.Table, false, ignore)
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
			ops, after = vppPuntOps(ops, after, sw, name, w.Table, true, note("multicast punt "+name))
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
		d.ifsHave[name] = w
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
			d.have[k] = w
			delete(d.dirty, k)
			same++
			continue
		}
		d.dirty[k] = true
	}
	for k, w := range d.routes {
		if w != nil && d.have[k] == nil {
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
			s = append(s, fmt.Sprint(p.SwIfIndex, nh, p.Labels))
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
		Ports: maps.Clone(d.swIf)}
	for _, w := range d.routes {
		if w == nil {
			st.KernelOnly++
		} else {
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

func (f *vppTeeFIB) Delete(r *Route) error {
	f.dp.remove(f.table, r.Prefix)
	return f.inner.Delete(r)
}

func (f *vppTeeFIB) refreshMapped() {
	if inner, ok := f.inner.(interface{ refreshMapped() }); ok {
		inner.refreshMapped()
	}
}

func (f *vppTeeFIB) Close() error {
	if c, ok := f.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

func kernelIfName(ifindex int) (string, error) {
	ifi, err := net.InterfaceByIndex(ifindex)
	if err != nil {
		return "", err
	}
	return ifi.Name, nil
}

// table is a port's VRF table in VPP.
func (d *vppDP) table(port string) uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ifs[port].Table
}
