package main

// The IP MTU of a routed port with MACsec. Encryption makes every frame 32 octets longer,
// so packets must be shorter for the frames to stay within the link's MTU. The port's own
// MTU cannot be lowered for that: it also says how large a frame the port receives, and the
// other side's encrypted frames are full size. (Many adapters accept more than they must; a
// veth and some fast adapters do not.) So the port keeps its MTU and only IP learns of the
// smaller one:
//
//   - IPv6 has an MTU per interface (net.ipv6.conf.PORT.mtu);
//   - IPv4 has none, but takes one from the route: the routes the router writes through the
//     port carry it (routeMsg), and the kernel's own route to the attached subnet is given it;
//   - OSPF, OSPFv3 and IS-IS size and announce by it, because the interface lookups of
//     iface.go answer with it.

import (
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// ipMTUView is what the encoders and lookups read, without a lock.
type ipMTUView struct {
	name  map[string]int
	index map[int]int
	nets  []ipMTUNet // attached subnets, for a route that names only its gateway
}

type ipMTUNet struct {
	net netip.Prefix
	mtu int
}

var ipMTUs atomic.Pointer[ipMTUView]

// ifaceIPMTU is the MTU of packets on an interface whose device has the MTU dev.
func ifaceIPMTU(name string, dev int) int {
	if v := ipMTUs.Load(); v != nil {
		if m := v.name[name]; m != 0 && m < dev {
			return m
		}
	}
	return dev
}

// routeMTU is the MTU an IPv4 route needs, 0 for that of its device.
func routeMTU(r *Route) int {
	v := ipMTUs.Load()
	if v == nil || !r.Prefix.Addr().Is4() {
		return 0
	}
	low := 0
	for _, h := range r.paths() {
		m := v.index[h.Ifindex]
		if a := h.Addr.Unmap(); h.Ifindex == 0 && a.IsValid() {
			for _, n := range v.nets {
				if n.net.Contains(a) {
					m = n.mtu
				}
			}
		}
		if m != 0 && (low == 0 || m < low) {
			low = m
		}
	}
	return low
}

// ipMTUArgs is the end of an "ip route" command for a route through dev.
func ipMTUArgs(dev string) []string {
	if v := ipMTUs.Load(); v != nil && v.name[dev] != 0 {
		return []string{"mtu", strconv.Itoa(v.name[dev])}
	}
	return nil
}

type ipMTULink struct {
	index, mtu int
	up         bool
	changes    int // a link that went down and up lost its routes
	addrs      []netip.Prefix
}

func (l ipMTULink) same(o ipMTULink) bool {
	return l.index == o.index && l.mtu == o.mtu && l.up == o.up && l.changes == o.changes && slices.Equal(l.addrs, o.addrs)
}

// macsecIP keeps the IP MTU of the routed ports. The runtime's lock guards it.
type macsecIP struct {
	link    func(port string) (ipMTULink, bool)
	run     l2Runner
	sysctl  func(path, val string) error
	changed func(ifaces map[int]bool) // the routes through these need writing again
	have    map[string]ipMTULink
}

func newMACsecIP() *macsecIP {
	return &macsecIP{link: kernelIPMTULink, run: execRunner, sysctl: writeSysctl, changed: func(map[int]bool) {}}
}

func kernelIPMTULink(port string) (l ipMTULink, ok bool) {
	i, err := net.InterfaceByName(port)
	if err != nil {
		return l, false
	}
	l.index, l.mtu, l.up = i.Index, i.MTU, i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0
	as, _ := i.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			l.addrs = append(l.addrs, p)
		}
	}
	return l, true
}

// sync gives the ports their IP MTU, and what is no routed MACsec port any more its own
// back. changes counts a port's link changes.
func (k *macsecIP) sync(ports []string, changes func(port string) int) {
	now := map[string]ipMTULink{}
	for _, p := range ports {
		if l, ok := k.link(p); ok && l.mtu > macsecOverhead {
			l.changes = changes(p)
			now[p] = l
		}
	}
	v := &ipMTUView{name: map[string]int{}, index: map[int]int{}}
	for p, l := range now {
		m := l.mtu - macsecOverhead
		v.name[p], v.index[l.index] = m, m
		for _, a := range l.addrs {
			v.nets = append(v.nets, ipMTUNet{a.Masked(), m})
		}
	}
	if len(now) == 0 {
		if len(k.have) == 0 {
			return
		}
		v = nil
	}
	ipMTUs.Store(v)
	again := map[int]bool{}
	for _, p := range slices.Sorted(maps.Keys(k.have)) {
		if _, still := now[p]; still {
			continue
		}
		if l, ok := k.link(p); ok && l.index == k.have[p].index {
			k.set(p, l.mtu, 0)
			again[l.index] = true
		}
	}
	for _, p := range slices.Sorted(maps.Keys(now)) {
		l, old := now[p], k.have[p]
		if l.same(old) {
			continue
		}
		k.set(p, l.mtu-macsecOverhead, l.mtu-macsecOverhead)
		if l.index != old.index || l.mtu != old.mtu {
			again[l.index] = true
		}
	}
	k.have = now
	if len(again) > 0 {
		k.changed(again)
	}
}

// set writes a port's IPv6 MTU and that of the IPv4 routes the RIB does not write: the
// kernel's own (attached subnets) and those of policy routing and multi-WAN. 0 is for none.
func (k *macsecIP) set(port string, v6, v4 int) {
	if err := k.sysctl("net/ipv6/conf/"+port+"/mtu", strconv.Itoa(v6)); err != nil {
		slog.Debug("macsec: IPv6 MTU", "interface", port, "err", err)
	}
	for _, proto := range []string{"kernel", "boot"} {
		out, err := k.run("ip", "-4", "route", "show", "table", "all", "dev", port, "proto", proto, "type", "unicast")
		if err != nil {
			slog.Warn("macsec: the MTU of attached subnets is not set", "interface", port, "err", err)
			return
		}
		for _, line := range strings.Split(string(out), "\n") {
			args := routeWithMTU(line, port, proto, v4)
			if args == nil {
				continue
			}
			// "change" takes the first route to the subnet. When that is another interface's,
			// attached to the same one, this port's route gets a new one behind it instead.
			q := []string{"ip", "-4", "route", "show", "exact", args[0]}
			if i := slices.Index(args, "table"); i > 0 {
				q = append(q, args[i:i+2]...)
			}
			all, err := k.run(q...)
			if err != nil {
				slog.Debug("macsec: the routes to a subnet", "interface", port, "prefix", args[0], "err", err)
				continue
			}
			first, _, _ := strings.Cut(strings.TrimSpace(string(all)), "\n")
			steps := [][]string{append([]string{"ip", "-4", "route", "change"}, args...)}
			if f := strings.Fields(first); !slices.Contains(f, port) {
				old := args
				if v4 != 0 {
					old = args[:len(args)-2] // a deletion takes the first that matches: the old one
				}
				steps = [][]string{append([]string{"ip", "-4", "route", "append"}, args...), append([]string{"ip", "-4", "route", "del"}, old...)}
			}
			for _, s := range steps {
				if out, err = k.run(s...); err != nil {
					break
				}
			}
			if err != nil {
				slog.Warn("macsec: the MTU of a route is not set", "interface", port, "prefix", args[0], "err", strings.TrimSpace(string(out)))
			}
		}
	}
}

// routeWithMTU turns a line of "ip route show dev PORT proto PROTO" into the arguments that
// give the route an MTU (0: none), or nil when it has it already.
func routeWithMTU(line, port, proto string, mtu int) []string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil
	}
	args, had := []string{f[0]}, 0
	for i := 1; i < len(f); i++ {
		switch f[i] {
		case "via", "table", "scope", "src", "metric":
			if i+1 < len(f) {
				args = append(args, f[i], f[i+1])
			}
			i++
		case "onlink":
			args = append(args, f[i])
		case "mtu":
			if i+1 < len(f) {
				had = atoi(f[i+1])
			}
			i++
		}
	}
	if had == mtu {
		return nil
	}
	args = append(args, "dev", port, "proto", proto)
	if mtu != 0 {
		args = append(args, "mtu", strconv.Itoa(mtu))
	}
	return args
}

// staleIPMTU is for a router that starts without MACsec on a port that an earlier run left
// with the smaller MTU: outer is the device of that run beside the port.
func staleIPMTU(outer string, ports []string, k *macsecIP) {
	for _, p := range ports {
		if macsecDevices(p).Outer == outer {
			if l, ok := k.link(p); ok {
				k.set(p, l.mtu, 0)
			}
		}
	}
}
