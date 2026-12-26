package main

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// The kernel changes its routing tables behind the router's back. When an interface
// goes down, loses an address or is deleted, Linux drops every route through it,
// and for IPv4 says nothing about it. An operator can delete routes by hand. The RIB
// would go on believing they are installed, and would not write them again because
// nothing changed: traffic is dropped while "show ip route" looks right.
//
// So the router listens to the kernel (rtnetlink) and puts back what it lost:
//
//   - an interface changed between up and down, appeared or disappeared, or an
//     address was added or removed: the attached subnets are read again at once and
//     every installed route through that interface is written again. One that the
//     kernel refuses, because the interface is down, is retried;
//   - the kernel says one of our routes was deleted, and it was not us: it is
//     written again;
//   - a route the kernel refused is tried again after any of these events and every
//     30 seconds, so a route to an interface that was not ready is not lost for good.

// Kernel event kinds.
const (
	kevRouteGone = iota + 1 // RTM_DELROUTE
	kevLink                 // RTM_NEWLINK, RTM_DELLINK
	kevAddr                 // RTM_NEWADDR, RTM_DELADDR
	kevOverflow             // the socket dropped events: anything may have happened
)

// rtnetlink message types; the routing ones are in netlink_msg.go, IFF_UP in wg_msg.go.
const (
	rtmNewLink = 16
	rtmDelLink = 17
	rtmNewAddr = 20
	rtmDelAddr = 21
)

type kernelEvent struct {
	kind    int
	table   uint32       // route: kernel table
	prefix  netip.Prefix // route
	proto   uint8        // route: rtm_protocol
	port    uint32       // route: netlink port of whoever deleted it, 0 for the kernel itself
	ifindex int          // link, address
	up      bool         // link: administratively up
	gone    bool         // link: deleted
	at      time.Time    // when it was read
}

// fibWriters knows who writes the kernel's tables. The monitor waits while a configuration
// is applied, and reads what the kernel said meanwhile afterwards. By then a table may belong
// to another VRF: the deletions with which the VRF before it left are no loss of the new one.
type fibWriters struct {
	mu    sync.Mutex
	since map[uint32]time.Time // when the table got its present writer
	ports map[uint32]bool      // netlink ports this process has written routes from
}

var fibOwners fibWriters

// opened is told of every writer of a kernel table.
func (w *fibWriters) opened(table, port uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.since == nil {
		w.since, w.ports = map[uint32]time.Time{}, map[uint32]bool{}
	}
	w.since[table] = time.Now()
	if port != 0 {
		w.ports[port] = true
	}
}

// foreign reports whether a deletion hit the table's present writer and came from the kernel
// or another program.
func (w *fibWriters) foreign(ev kernelEvent) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.ports[ev.port] && (ev.at.IsZero() || ev.at.After(w.since[ev.table]))
}

// parseKernelEvent decodes the body of an rtnetlink notification. ok is false for
// what the router does not act on.
func parseKernelEvent(typ uint16, b []byte) (ev kernelEvent, ok bool) {
	switch typ {
	case rtmNewLink, rtmDelLink: // struct ifinfomsg
		if len(b) < 16 {
			return ev, false
		}
		ev.kind, ev.ifindex = kevLink, int(int32(binary.NativeEndian.Uint32(b[4:])))
		ev.gone = typ == rtmDelLink
		ev.up = !ev.gone && binary.NativeEndian.Uint32(b[8:])&iffUp != 0
		return ev, ev.ifindex > 0
	case rtmNewAddr, rtmDelAddr: // struct ifaddrmsg
		if len(b) < 8 || (b[0] != afINET && b[0] != afINET6) {
			return ev, false
		}
		ev.kind, ev.ifindex = kevAddr, int(binary.NativeEndian.Uint32(b[4:]))
		return ev, ev.ifindex > 0
	case rtmDelRoute: // struct rtmsg, then attributes
		if len(b) < 12 || b[7] != rtnUnicast {
			return ev, false
		}
		family, bits := b[0], int(b[1])
		alen := 4
		switch family {
		case afINET:
		case afINET6:
			alen = 16
		default:
			return ev, false
		}
		if bits > alen*8 {
			return ev, false
		}
		ev.kind, ev.table, ev.proto = kevRouteGone, uint32(b[4]), b[5]
		dst := make([]byte, alen) // no RTA_DST: the default route
		for a := b[12:]; len(a) >= 4; {
			l, t := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])
			if l < 4 || l > len(a) {
				return ev, false
			}
			v := a[4:l]
			switch t {
			case rtaDst:
				if len(v) != alen {
					return ev, false
				}
				copy(dst, v)
			case rtaTable:
				if len(v) == 4 {
					ev.table = binary.NativeEndian.Uint32(v)
				}
			}
			a = a[min((l+3)&^3, len(a)):]
		}
		addr, _ := netip.AddrFromSlice(dst)
		ev.prefix = netip.PrefixFrom(addr, bits).Masked()
		return ev, true
	}
	return ev, false
}

// kernelTable is the kernel table this RIB programs and the netlink port it does so
// from; ok is false for a RIB that programs none.
func (m *MainRIB) kernelTable() (table, port uint32, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, is := m.fib.(interface{ kernelTable() (uint32, uint32) }); is {
		table, port = f.kernelTable()
		return table, port, true
	}
	return 0, 0, false
}

// reprogram writes the installed route of e again. If the kernel refuses it, nothing
// is left there and the prefix is retried later. Caller holds mu.
func (m *MainRIB) reprogram(p netip.Prefix, e *ribEntry) bool {
	err := m.program(e, e.inst, m.fib.Replace)
	if err == nil || errors.Is(err, errFIBSkipped) {
		return true
	}
	slog.Debug("fib reinstall failed, will retry", "vrf", m.name, "prefix", p, "err", err)
	_ = m.fib.Delete(e.inst) // whatever is there is not what we believe
	e.inst = nil
	m.failInstall(p)
	return false
}

func (m *MainRIB) failInstall(p netip.Prefix) {
	if m.failed == nil {
		m.failed = map[netip.Prefix]struct{}{}
	}
	m.failed[p] = struct{}{}
	m.noteFIB(p) // bgp_fibpending.go
}

// KernelLost handles the kernel's report that a route for p with protocol id proto
// was deleted from this RIB's table. It reports whether that was a route the RIB
// believed installed, which it then wrote again.
func (m *MainRIB) KernelLost(p netip.Prefix, proto uint8) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.table[p]
	if e == nil || e.inst == nil || m.fib == nil || routeProto(e.inst.Proto) != proto {
		return false
	}
	m.reprogram(p, e)
	return true
}

// through reports whether r forwards through one of the interfaces: by its index, or
// by a gateway on a subnet attached there. Caller holds mu.
func (m *MainRIB) through(r *Route, ifaces map[int]bool) bool {
	for _, h := range r.paths() {
		switch {
		case h.Ifindex != 0:
			if ifaces[h.Ifindex] {
				return true
			}
		case h.Addr.IsValid():
			if rs := m.resolve(h.Addr, nil, true); rs.ok && rs.direct && ifaces[rs.ifindex] {
				return true
			}
		}
	}
	return false
}

// InterfacesChanged writes the installed routes through the given interfaces again:
// the kernel may have dropped them. It returns how many it wrote and how many the
// kernel refused, which stay out until RetryFailed gets them in.
func (m *MainRIB) InterfacesChanged(ifaces map[int]bool) (written, refused int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fib == nil || len(ifaces) == 0 {
		return 0, 0
	}
	for p, e := range m.table {
		if e.inst == nil || !m.through(e.inst, ifaces) {
			continue
		}
		if m.reprogram(p, e) {
			written++
		} else {
			refused++
		}
	}
	return written, refused
}

// RetryFailed tries again to install the selected routes the kernel refused. It
// returns how many are in now and how many are still refused.
func (m *MainRIB) RetryFailed() (installed, left int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fib == nil {
		return 0, 0
	}
	m.quietFIB = true // the first refusal was logged; do not repeat it every round
	defer func() { m.quietFIB = false }()
	for p := range m.failed {
		e := m.table[p]
		if e == nil || e.sel == nil || e.inst != nil {
			delete(m.failed, p)
			continue
		}
		m.syncFIB(e, p, e.sel)
		if e.inst != nil {
			installed++
		}
	}
	return installed, len(m.failed)
}

// ReinstallAll writes every installed route again, a batch at a time so that the RIB
// is not held for the whole table. It is for when kernel events were lost.
func (m *MainRIB) ReinstallAll() (written, refused int) {
	m.mu.Lock()
	var ps []netip.Prefix
	if m.fib != nil {
		for p, e := range m.table {
			if e.inst != nil {
				ps = append(ps, p)
			}
		}
	}
	m.mu.Unlock()
	for len(ps) > 0 {
		n := min(len(ps), 512)
		m.mu.Lock()
		for _, p := range ps[:n] {
			if e := m.table[p]; e != nil && e.inst != nil && m.fib != nil {
				if m.reprogram(p, e) {
					written++
				} else {
					refused++
				}
			}
		}
		m.mu.Unlock()
		ps = ps[n:]
	}
	return written, refused
}

// ribs lists the default RIB and those of the VRFs.
func (r *Router) ribs() []*MainRIB {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	out := []*MainRIB{r.mrib}
	for _, v := range r.vrfs.list() {
		out = append(out, v.mrib)
	}
	return out
}

// Timers of the monitor; tests shorten them in an init.
var (
	fibSettle = 200 * time.Millisecond // gathers the burst of events one change makes
	fibRetry  = 30 * time.Second
)

// watchKernel follows the kernel's route, link and address events until ctx ends.
func (r *Router) watchKernel(ctx context.Context) error {
	events := make(chan kernelEvent, 4096)
	errc := make(chan error, 1)
	rctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { errc <- readKernelEvents(rctx, events) }()
	return r.followKernel(ctx, events, errc)
}

// policyRoutesLost tells those that write routes beside the RIBs that the kernel may have
// dropped some with an interface or address, also when both are back by now.
func (r *Router) policyRoutesLost() {
	r.rtg.mu.Lock()
	p := r.rtg.pbr
	r.rtg.mu.Unlock()
	if p != nil {
		p.lost.Store(true)
		p.poke()
	}
	h := r.haState()
	h.mu.Lock()
	m := h.mwan
	h.mu.Unlock()
	if m != nil {
		m.lost.Store(true)
		m.poke()
	}
}

func (r *Router) followKernel(ctx context.Context, events <-chan kernelEvent, errc <-chan error) error {
	retry := time.NewTicker(fibRetry)
	defer retry.Stop()
	up := map[int]bool{} // administrative state of each interface, as last reported
	changed := map[int]bool{}
	overflow := false
	var settle <-chan time.Time
	arm := func() {
		if settle == nil {
			settle = time.After(fibSettle)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case ev := <-events:
			if ev.kind != kevRouteGone {
				r.pppWake.wake()
			}
			switch ev.kind {
			case kevRouteGone:
				for _, m := range r.ribs() {
					table, port, ok := m.kernelTable()
					// our own deletions come back too, with our port on them
					if !ok || table != ev.table || (ev.port != 0 && port == ev.port) {
						continue
					}
					switch lost := m.KernelLost(ev.prefix, ev.proto); {
					case lost && !fibOwners.foreign(ev):
						// written again all the same: that costs nothing, a missing route does
						slog.Debug("a deletion from before this table changed hands", "vrf", m.name, "prefix", ev.prefix)
					case lost:
						slog.Warn("a route was removed from the kernel by something else; installed again", "vrf", m.name, "prefix", ev.prefix)
					}
				}
			case kevLink:
				// RTM_NEWLINK also reports carrier, MTU and statistics changes: routes
				// are only dropped when the interface goes down or away
				was, known := up[ev.ifindex]
				if ev.gone {
					delete(up, ev.ifindex)
				} else {
					up[ev.ifindex] = ev.up
				}
				if !known || was != ev.up || ev.gone {
					changed[ev.ifindex] = true
					arm()
				}
			case kevAddr:
				changed[ev.ifindex] = true
				arm()
			case kevOverflow:
				overflow = true
				arm()
			}
		case <-settle:
			settle = nil
			var written, refused, retried int
			for _, m := range r.ribs() {
				m.scanConnected()
				var w, f int
				if overflow {
					w, f = m.ReinstallAll()
				} else {
					w, f = m.InterfacesChanged(changed)
				}
				n, _ := m.RetryFailed()
				written, refused, retried = written+w, refused+f, retried+n
			}
			if overflow {
				slog.Warn("kernel events were lost; every installed route was written again", "routes", written, "refused", refused)
			} else if written+refused+retried > 0 {
				slog.Info("interface or address change: routes through it written again", "interfaces", len(changed),
					"routes", written, "refused_by_kernel", refused, "installed_after_refusal", retried)
			}
			r.policyRoutesLost()
			clear(changed)
			overflow = false
		case <-retry.C:
			for _, m := range r.ribs() {
				if n, left := m.RetryFailed(); n > 0 {
					slog.Info("routes the kernel had refused are installed", "vrf", m.name, "routes", n, "still_refused", left)
				}
			}
		}
	}
}
