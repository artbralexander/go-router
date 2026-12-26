package main

import (
	"io"
	"net"
	"net/netip"
	"slices"
)

// Interfaces as the distance vector protocols (RIP, RIPng, EIGRP) see them.

// dvIface is one interface of a routing table and its addresses.
type dvIface struct {
	Name  string
	Index int
	MTU   int
	Up    bool // administratively up and with a carrier
	Loop  bool
	V4    []netip.Prefix // address/length, the primary first
	V6    []netip.Prefix // global addresses
	LL    netip.Addr     // IPv6 link-local address
}

func (d *dvIface) equal(o *dvIface) bool {
	return d.Name == o.Name && d.Index == o.Index && d.MTU == o.MTU && d.Up == o.Up && d.LL == o.LL &&
		slices.Equal(d.V4, o.V4) && slices.Equal(d.V6, o.V6)
}

// owns reports whether a is an address of the interface.
func (d *dvIface) owns(a netip.Addr) bool {
	has := func(l []netip.Prefix) bool {
		return slices.ContainsFunc(l, func(p netip.Prefix) bool { return p.Addr() == a })
	}
	return a == d.LL || has(d.V4) || has(d.V6)
}

// subnetOf is the attached subnet a is in.
func (d *dvIface) subnetOf(a netip.Addr) (netip.Prefix, bool) {
	l := d.V4
	if a.Is6() {
		l = d.V6
	}
	for _, p := range l {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// dvScan lists the interfaces of the default table (vrf "") or of a VRF. Members of
// bridges and bonds route nothing and are left out. nil: the kernel did not tell.
func dvScan(vrf string) []dvIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := []dvIface{}
	for _, ifc := range ifs {
		if ifaceMaster(ifc.Name) != vrf {
			continue
		}
		d := dvIface{Name: ifc.Name, Index: ifc.Index, MTU: ifc.MTU,
			Loop: ifc.Flags&net.FlagLoopback != 0 || isLoopback(ifc.Name),
			Up:   ifc.Flags&net.FlagUp != 0 && (ifc.Flags&net.FlagRunning != 0 || isLoopback(ifc.Name))}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLoopback() {
				continue
			}
			switch {
			case p.Addr().Is4():
				d.V4 = append(d.V4, p)
			case p.Addr().IsLinkLocalUnicast():
				if !d.LL.IsValid() {
					d.LL = p.Addr()
				}
			default:
				d.V6 = append(d.V6, p)
			}
		}
		out = append(out, d)
	}
	return out
}

// dvLinked is scan with the state of the links that the link monitor knows (igp_linkdown.go).
func dvLinked(scan func() []dvIface, up func(index int) bool) func() []dvIface {
	return func() []dvIface {
		l := slices.Clone(scan()) // nil stays nil: no answer
		for n := range l {
			l[n].Up = l[n].Up && (l[n].Loop || up(l[n].Index))
		}
		return l
	}
}

// dvKernel is how the distance vector protocols look at the interfaces and open sockets: in the
// loop that sends the hellos, which must not wait for the kernel (late.go). C is a connection.
type dvKernel[C io.Closer] struct {
	scans late[int, []dvIface]
	gen   int // of the links: an answer from before one changed is about the old link
	opens late[dvPort, dvOpened[C]]
}

type dvPort struct {
	name  string
	index int
}

type dvOpened[C any] struct {
	c   C
	err error
}

// list is what scan says, or said last. ok is false while the kernel never answered.
func (k *dvKernel[C]) list(scan func() []dvIface) (l []dvIface, ok bool) {
	l, ok = k.scans.ask(k.gen, scan)
	k.scans.forget(func(g int) bool { return g == k.gen }, func([]dvIface) {})
	return l, ok && l != nil
}

// open opens a socket on d. The error is errNotYet until the kernel is done: ask again soon.
func (k *dvKernel[C]) open(d dvIface, open func(*dvIface) (C, error)) (C, error) {
	o, ok := k.opens.take(dvPort{d.Name, d.Index}, func() (o dvOpened[C]) {
		o.c, o.err = open(&d)
		return o
	})
	if !ok {
		o.err = errNotYet
	}
	return o.c, o.err
}

// keep closes the sockets that came too late for a port nobody wants any more (nil: all).
func (k *dvKernel[C]) keep(want func(dvPort) bool) {
	k.opens.forget(want, func(o dvOpened[C]) {
		if o.err == nil {
			_ = o.c.Close()
		}
	})
}
