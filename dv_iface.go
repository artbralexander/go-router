package main

import (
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
// bridges and bonds route nothing and are left out.
func dvScan(vrf string) []dvIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []dvIface
	for _, ifc := range ifs {
		if ifaceMaster(ifc.Name) != vrf {
			continue
		}
		d := dvIface{Name: ifc.Name, Index: ifc.Index, MTU: ifc.MTU,
			Loop: ifc.Flags&net.FlagLoopback != 0 || isLoopback(ifc.Name),
			Up:   ifc.Flags&net.FlagUp != 0 && (ifc.Flags&net.FlagRunning != 0 || isLoopback(ifc.Name))}
		addrs, _ := ifc.Addrs()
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
