package main

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// The default routes of a PPPoE client ("ppp default-route"), docs/home-router.md#pppoe:
// candidates of protocol "pppoe" in the RIB of the session's table while the session is
// up, so that they are compared with the other protocols' defaults and only the RIB
// writes the kernel route. pppd installs none.
//
// The candidate forwards the router's traffic and does nothing else. It is not
// redistributed, not leaked to another VRF, not a reason for "default-information
// originate", and by itself it does not make a next hop, a tracked route or an NHRP
// destination reachable: pppd's route, which the RIB did not know, did none of that,
// and a saved configuration must not start to.

const (
	protoPPPoE = "pppoe"
	// distPPPoE is below eBGP and everything after it (IGPs, routes leaked or learned
	// from a VPN, DHCP) and above a static route, unless that one is a floating backup.
	distPPPoE = 19
)

var pppDefaults = [2]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// pppSession is what a dialer has negotiated: its device, 0 without one, and whether
// IPCP and IPv6CP are up.
type pppSession struct {
	index  int
	v4, v6 bool
}

// pppSessionOf reads the state of a dialer's device, which pppd creates for each
// connection and gives its addresses once a protocol is up.
func pppSessionOf(device string) (s pppSession) {
	dev, err := net.InterfaceByName(device)
	if err != nil || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagPointToPoint == 0 {
		return s
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return s
	}
	s.index = dev.Index
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(n.IP)
		ip = ip.Unmap()
		s.v4 = s.v4 || ip.Is4()
		s.v6 = s.v6 || ip.Is6() && ip.IsLinkLocalUnicast()
	}
	return s
}

// pppDefaultRoute keeps the default routes of one client in step with its session.
type pppDefaultRoute struct {
	device  string
	ipv6    bool
	rib     func() *MainRIB
	session func() pppSession
	// elsewhere: something else in the configuration installs this family's default
	// route over the session (multi-WAN)
	elsewhere func(v6 bool) bool
	// claim adds the route to the kernel table unless a default route is there, or takes
	// over the one an earlier process of the router left; false means that there is one
	// that the router did not install
	claim func(r *Route, table uint32) bool
	wakes *wakeSet

	offered [2]*Route
	held    [2]bool
}

func (d *pppDefaultRoute) sync() {
	s := d.session()
	m := d.rib()
	if m == nil {
		return
	}
	for i, p := range pppDefaults {
		up := s.v4
		if i == 1 {
			up = s.v6 && d.ipv6
		}
		if !up || d.elsewhere(i == 1) {
			d.withdraw(m, i)
			continue
		}
		r := &Route{Prefix: p, Proto: protoPPPoE, Distance: distPPPoE, Ifindex: s.index}
		if r.same(d.offered[i]) {
			continue
		}
		// A default route from outside the router stays, as pppd leaves it in place.
		if table, _, ok := m.kernelTable(); ok && !m.Installed(p) && !d.claim(r, table) {
			if !d.held[i] {
				slog.Warn("PPPoE default route not installed: the kernel has a default route the router did not install",
					"device", d.device, "prefix", p, "vrf", m.name)
			}
			d.held[i] = true
			continue
		}
		m.Set(r)
		d.offered[i], d.held[i] = r, false
	}
}

func (d *pppDefaultRoute) withdraw(m *MainRIB, i int) {
	d.held[i] = false
	if d.offered[i] != nil {
		m.Delete(protoPPPoE, pppDefaults[i])
		d.offered[i] = nil
	}
}

// pppDefaultIs says what the route in a RTM_NEWROUTE dump is to r, a default route of a
// session: a route of another table, prefix or metric does not count (other); any other one
// is in its way, and is ours when it is what this router writes, to the last detail: protocol
// static, straight to the session's own device, without gateway, encapsulation or further
// paths. After a live upgrade the session goes on, and with it the route of the previous
// process, which nobody owns any more. What pppd, DHCP, a router advertisement or
// "ip route add" leave has another protocol number, a gateway, or another device. An
// administrator who types the very same route by hand loses nothing when the router takes
// it: packets go the same way, and the kernel drops it with the device in either case.
func pppDefaultIs(d []byte, r *Route, table uint32) (ours, other bool) {
	family, metric := byte(afINET), uint32(0)
	if r.Prefix.Addr().Is6() {
		family, metric = afINET6, 1024 // what the kernel makes of none
	}
	if len(d) < 12 || d[0] != family || d[1] != 0 || d[3] != 0 {
		return false, true
	}
	t, prio := uint32(d[4]), uint32(0)
	attrs := parseAttrs(d[12:])
	if v := attrs[rtaTable]; len(v) == 4 {
		t = binary.NativeEndian.Uint32(v)
	}
	if v := attrs[rtaPriority]; len(v) == 4 {
		prio = binary.NativeEndian.Uint32(v)
	}
	if t != table || prio != metric {
		return false, true
	}
	oif := attrs[rtaOif]
	ours = d[5] == routeProto(r.Proto) && d[7] == rtnUnicast && len(oif) == 4 && int(binary.NativeEndian.Uint32(oif)) == r.Ifindex
	for _, a := range []uint16{rtaGateway, rtaVia, rtaMultipath, rtaEncap} {
		ours = ours && attrs[a] == nil
	}
	return ours, false
}

// pppDefaultLeft reports whether what stands in the way of r is what this router left there:
// its default route of the same session, or one of BGP that waits for the end of a restart.
func pppDefaultLeft(dump [][]byte, r *Route, table uint32) bool {
	left := false
	for _, d := range dump {
		ours, other := pppDefaultIs(d, r, table)
		if other {
			continue
		}
		if k, ok := parseGRRoute(d, []uint32{table}); ok && grNote.Load().isStale(k) {
			ours = true
		}
		if !ours {
			return false
		}
		left = true
	}
	return left
}

// wakeSet wakes goroutines that otherwise look at their subject once a second.
type wakeSet struct {
	mu sync.Mutex
	cs map[chan struct{}]bool
}

func (w *wakeSet) add() (c chan struct{}, remove func()) {
	c = make(chan struct{}, 1)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cs == nil {
		w.cs = map[chan struct{}]bool{}
	}
	w.cs[c] = true
	return c, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		delete(w.cs, c)
	}
}

func (w *wakeSet) wake() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for c := range w.cs {
		select {
		case c <- struct{}{}:
		default: // it has not looked since the last one
		}
	}
}

// follow runs sync at every interface event of the kernel, so that the default is there
// as soon as the session is, and every second in case the monitor is down or something
// else in sync's way has gone. The returned function stops it and withdraws the routes.
func (d *pppDefaultRoute) follow(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	woken, remove := d.wakes.add()
	go func() {
		defer close(done)
		defer remove()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-woken:
			}
			d.sync()
		}
	}()
	return func() {
		cancel()
		<-done
		if m := d.rib(); m != nil {
			for i := range pppDefaults {
				d.withdraw(m, i)
			}
		}
	}
}

// followPPPDefault offers the default routes of client p to its table's RIB.
func (r *Router) followPPPDefault(p PPPoEConfig) (stop func()) {
	if p.Role != "client" || !p.DefaultRoute {
		return func() {}
	}
	d := &pppDefaultRoute{device: p.Device, ipv6: p.IPv6,
		rib:       func() *MainRIB { return r.ribOf(p.VRF) },
		session:   func() pppSession { return pppSessionOf(p.Device) },
		elsewhere: func(v6 bool) bool { return mwanOwnsDefault(r.config(), p.Device, v6) },
		claim:     claimRoute,
		wakes:     &r.pppWake}
	return d.follow(r.ctx)
}

// mwanOwnsDefault: iface is a multi-WAN uplink with a gateway for the family, so the
// default route is multi-WAN's, whatever its distance.
func mwanOwnsDefault(c *Config, iface string, v6 bool) bool {
	return c.MultiWAN != nil && slices.ContainsFunc(c.MultiWAN.Uplinks, func(u WANUplink) bool {
		return u.Interface == iface && (v6 && u.NextHop6 != "" || !v6 && u.NextHop != "")
	})
}

// pppoeUnitDeps are the VRFs a session stands on: the one its interfaces are in and the
// one of its Ethernet port, which leaves and joins with the VRF's device.
func pppoeUnitDeps(iface string, cs ...*Config) []string {
	var out []string
	for _, c := range cs {
		if c == nil {
			continue
		}
		entries, _ := c.pppSessions()
		for _, p := range entries {
			if p.Interface != iface {
				continue
			}
			for _, v := range []string{p.VRF, c.interfaceVRF(iface)} {
				if v != "" {
					out = appendUnique(out, "vrf "+v)
				}
			}
		}
	}
	return out
}

// carrierOf is the route that carries next hops when best is selected: best itself, but
// none for a PPPoE default unless another protocol's default (BGP's does not count)
// stands behind it, which would have made them reachable without the session. It is
// worked out at selection, not when a next hop is resolved: that would go in circles
// through usable. Caller holds mu.
func (m *MainRIB) carrierOf(e *ribEntry, best *Route) *Route {
	if best != nil && best.Proto == protoPPPoE {
		if r := m.bestOf(e, protoPPPoE); r == nil || r.Proto == "bgp" {
			return nil
		}
	}
	return best
}

// selectedBehindPPPoE returns the selected route for exactly p, looking past a PPPoE
// default at the route that would be selected without it.
func (m *MainRIB) selectedBehindPPPoE(p netip.Prefix) (Route, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p]
	if e == nil || e.sel == nil {
		return Route{}, false
	}
	if e.sel.Proto != protoPPPoE {
		return *e.sel, true
	}
	if r := m.bestOf(e, protoPPPoE); r != nil {
		return *r, true
	}
	return Route{}, false
}
