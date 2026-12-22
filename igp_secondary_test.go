package main

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
)

// ownStubs lists the stub networks of a router's own router LSA in an area, sorted.
func ownStubs(o *OSPF, area uint32) (stubs []string, transit int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.findLSA(area, lsaRouter, o.rid)
	if l == nil {
		return nil, 0
	}
	_, links := decodeRouterLSA(l.body())
	for _, lk := range links {
		switch lk.Type {
		case linkStub:
			stubs = append(stubs, fmt.Sprintf("%s/%d %d", u32ToAddr(lk.ID), maskBits(u32ToAddr(lk.Data)), lk.Metric))
		case linkTransit:
			transit++
		}
	}
	slices.Sort(stubs)
	return stubs, transit
}

func TestSecondaryNets(t *testing.T) {
	info := func(loop bool, primary string, more ...string) *ifaceInfo {
		p := pfx(primary)
		i := &ifaceInfo{Addr: p.Addr(), Prefix: p.Masked(), Bits: p.Bits(), Loop: loop}
		for _, m := range more {
			i.Secondary = append(i.Secondary, pfx(m))
		}
		return i
	}
	for _, c := range []struct {
		name string
		i    *ifaceInfo
		want string
	}{
		{"none", info(false, "192.0.2.1/24"), "[]"},
		{"other subnet", info(false, "192.0.2.1/24", "198.51.100.1/24"), "[198.51.100.0/24]"},
		{"same subnet", info(false, "192.0.2.1/24", "192.0.2.2/24"), "[]"},
		{"two in one other subnet", info(false, "192.0.2.1/24", "198.51.100.1/24", "198.51.100.2/24"), "[198.51.100.0/24]"},
		{"VRRP virtual addresses", info(false, "192.0.2.1/24", "192.0.2.254/32", "198.51.100.1/24", "198.51.100.254/32"), "[198.51.100.0/24]"},
		{"loopback host addresses", info(true, "192.0.2.1/32", "192.0.2.2/32"), "[192.0.2.2/32]"},
		{"loopback, host inside the primary's subnet", info(true, "192.0.2.1/24", "192.0.2.2/32"), "[192.0.2.2/32]"},
	} {
		if got := fmt.Sprint(c.i.secondaryNets()); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	var addrs []net.Addr
	for _, a := range []string{"127.0.0.1/8", "192.0.2.1/32", "192.0.2.3/32", "169.254.1.1/16", "192.0.2.2/32", "2001:db8::1/64"} {
		ip, n, _ := net.ParseCIDR(a)
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	if got := fmt.Sprint(otherIPv4(addrs, ip("192.0.2.1"))); got != "[192.0.2.2/32 192.0.2.3/32]" {
		t.Errorf("otherIPv4: %s", got)
	}
}

// Loopback and link secondaries are stub networks of the router LSA, follow the
// interface live, and leave the adjacency and the transit network alone.
func TestOSPFSecondaryAddresses(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.setSecondary("r1-a", "192.0.2.2/32")
	l.setSecondary("r1-b", "198.51.100.1/24", "10.0.12.254/32") // the /32 as VRRP adds it
	r1 := l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{addr: "192.0.2.1/32", loop: true},
		labIf{seg: "s", addr: "10.0.12.1/24", cost: 10, bcast: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10, bcast: true})
	ospfWantRoute(t, r2, "192.0.2.1/32", 10)
	ospfWantRoute(t, r2, "192.0.2.2/32", 10)
	ospfWantRoute(t, r2, "198.51.100.0/24", 20)
	stubs, transit := ownStubs(r1, 0)
	if want := []string{"192.0.2.1/32 0", "192.0.2.2/32 0", "198.51.100.0/24 10"}; !reflect.DeepEqual(stubs, want) || transit != 1 {
		t.Errorf("r1 stubs %v and %d transit links, want %v and 1", stubs, transit, want)
	}

	r2.mu.Lock()
	var nbr *ospfNbr
	for _, n := range r2.ifaces[0].nbrs {
		nbr = n
	}
	r2.mu.Unlock()
	l.setSecondary("r1-a", "192.0.2.2/32", "192.0.2.3/32")
	l.setSecondary("r1-b")
	ospfWantRoute(t, r2, "192.0.2.3/32", 10)
	eventually(t, 15*time.Second, "the removed secondary's network withdrawn", func() bool {
		_, have := r2.route("198.51.100.0/24")
		return !have
	})
	r2.mu.Lock()
	defer r2.mu.Unlock()
	if n := r2.ifaces[0].nbrs[ip("10.0.12.1")]; n == nil || n != nbr || !n.full() {
		t.Errorf("a change of secondaries reset the adjacency: %+v", n)
	}
}

// An ABR summarises the secondary's network into the other areas.
func TestOSPFSecondarySummary(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	l.setSecondary("r1-a", "192.0.2.2/32")
	l.router("r1", "1.1.1.1", OSPFConfig{},
		labIf{addr: "192.0.2.1/32", loop: true, area: "0.0.0.1"},
		labIf{seg: "s", addr: "10.0.12.1/24", cost: 10, bcast: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s", addr: "10.0.12.2/24", cost: 10, bcast: true})
	ospfWantRoute(t, r2, "192.0.2.1/32", 10)
	ospfWantRoute(t, r2, "192.0.2.2/32", 10)
}

// Network statements: the primary address decides where OSPF runs, and a secondary is
// advertised only if a statement of the same area covers it.
func TestOSPFSecondaryNetworkStatements(t *testing.T) {
	pick := func(addrs ...string) string {
		var scan []ifAddr
		for _, a := range addrs {
			scan = append(scan, ifAddr{"eth1", pfx(a)})
		}
		eff := expandNetworks(&OSPFConfig{Networks: []OSPFNetwork{{"10.0.0.0/8", "0.0.0.0"}}}, scan)
		if len(eff.Interfaces) != 1 {
			return fmt.Sprint(len(eff.Interfaces))
		}
		return eff.Interfaces[0].Address
	}
	if got := pick("10.9.0.1/24", "10.1.0.1/24"); got != "10.9.0.1" {
		t.Errorf("OSPF runs on %s, want the primary 10.9.0.1 although a secondary is lower", got)
	}
	if got := pick("192.0.2.1/24", "10.1.0.1/24"); got != "10.1.0.1" {
		t.Errorf("OSPF runs on %s, want 10.1.0.1: a configuration where only a secondary matches keeps running", got)
	}

	i := &ospfIface{cfg: OSPFIfaceConf{Name: "eth1", Address: "10.0.1.1", Area: "0.0.0.0"},
		ifc: &ifaceInfo{Name: "eth1", Addr: ip("10.0.1.1"), Prefix: pfx("10.0.1.0/24"), Bits: 24,
			Secondary: []netip.Prefix{pfx("10.0.2.1/24"), pfx("10.0.3.1/24"), pfx("192.0.2.1/24")}}}
	nets := []OSPFNetwork{{"10.0.0.0/16", "0.0.0.0"}, {"10.0.3.0/24", "0.0.0.1"}}
	for _, c := range []struct {
		name  string
		user  OSPFConfig
		unnum bool
		want  string
	}{
		{"by network statement", OSPFConfig{Networks: nets}, false, "[10.0.2.0/24]"},
		{"settings only, area by network statement", OSPFConfig{Networks: nets, Interfaces: []OSPFIfaceConf{{Name: "eth1", Cost: 5}}}, false, "[10.0.2.0/24]"},
		{"ip ospf 1 area", OSPFConfig{Networks: nets, Interfaces: []OSPFIfaceConf{{Name: "eth1", Area: "0.0.0.0"}}}, false, "[10.0.2.0/24 10.0.3.0/24 192.0.2.0/24]"},
		{"no network statements", OSPFConfig{Interfaces: []OSPFIfaceConf{{Name: "eth1"}}}, false, "[10.0.2.0/24 10.0.3.0/24 192.0.2.0/24]"},
		{"unnumbered", OSPFConfig{Interfaces: []OSPFIfaceConf{{Name: "eth1"}}}, true, "[]"},
	} {
		o := &OSPF{log: discardLogger()}
		o.qol.user, i.unnum = &c.user, c.unnum
		if got := fmt.Sprint(o.secondaries(i)); got != c.want {
			t.Errorf("%s: advertises %s, want %s", c.name, got, c.want)
		}
	}
}

// "redistribute connected" exports a secondary's network only while OSPF does not
// advertise it itself.
func TestOSPFSecondaryRedistribute(t *testing.T) {
	m := newMainRIB(nil)
	testConnected(m, "10.0.1.0/24", "10.0.2.0/24", "192.0.2.0/24")
	o, err := newOSPF(&OSPFConfig{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40, Redistribute: []string{"connected"},
		Networks: []OSPFNetwork{{"10.0.0.0/16", "0.0.0.0"}}}, ip("1.1.1.1"), m)
	if err != nil {
		t.Fatal(err)
	}
	o.ifaces = []*ospfIface{{cfg: OSPFIfaceConf{Name: "eth1"}, ifc: &ifaceInfo{Name: "eth1", Addr: ip("10.0.1.1"), Prefix: pfx("10.0.1.0/24"), Bits: 24,
		Secondary: []netip.Prefix{pfx("10.0.2.1/24"), pfx("192.0.2.1/24")}}}}
	ext := func() string {
		o.updateRedist()
		var out []string
		for p := range o.redist {
			out = append(out, p.String())
		}
		slices.Sort(out)
		return fmt.Sprint(out)
	}
	if got := ext(); got != "[192.0.2.0/24]" {
		t.Errorf("external %s, want only 192.0.2.0/24, which no network statement covers", got)
	}
	o.ifaces[0].ifc.Secondary = nil
	if got := ext(); got != "[10.0.2.0/24 192.0.2.0/24]" {
		t.Errorf("external %s once OSPF advertises no secondary", got)
	}
}

// OSPFv3 advertises every global address; one added later joins without a reset.
func TestOSPF6AddressAddedLater(t *testing.T) {
	t.Parallel()
	l := newOSPF6Lab(t)
	r1 := l.router("r1", "1.1.1.1", OSPF6Config{}, labIf6{addr: "2001:db8:a::1/128", loop: true}, labIf6{seg: "s", ll: "fe80::1", cost: 10})
	r2 := l.router("r2", "2.2.2.2", OSPF6Config{}, labIf6{seg: "s", ll: "fe80::2", cost: 10})
	have := func(p string) func() bool {
		return func() bool {
			r2.mu.Lock()
			defer r2.mu.Unlock()
			return r2.routes[pfx(p)] != nil
		}
	}
	eventually(t, 30*time.Second, "the first address", have("2001:db8:a::1/128"))
	r1.mu.Lock()
	lookup := r1.resolve
	r1.resolve = func(n string) (*ifaceInfo, error) {
		i, err := lookup(n)
		if err == nil && n == "r1-a" {
			i.Addr6 = append(slices.Clone(i.Addr6), pfx("2001:db8:a::2/128"))
		}
		return i, err
	}
	r1.mu.Unlock()
	eventually(t, 15*time.Second, "the address added later", have("2001:db8:a::2/128"))
}

// IS-IS advertises secondaries and follows IPv4 and IPv6 addresses live, on the same circuit.
func TestISISSecondaryAddresses(t *testing.T) {
	info := ifaceInfo{Name: "lo1", Index: 1, MTU: 1500, Addr: ip("192.0.2.1"), Prefix: pfx("192.0.2.1/32"), Bits: 32, Loop: true,
		Secondary: []netip.Prefix{pfx("192.0.2.2/32")}}
	s := &ISIS{log: discardLogger(), cfg: &ISISConfig{}, lv: [3]*isisLevel{}}
	s.resolve = func(string, string) (*ifaceInfo, error) { c := info; return &c, nil }
	first := info
	c := &isisCircuit{cfg: ISISIfaceConf{Name: "lo1"}, ifc: &first, passive: true, metric: 10}
	s.circuits = []*isisCircuit{c}
	s.ctx = t.Context()
	reach := func() string {
		s.lastWatch = time.Time{}
		s.watchIfaces()
		var out []string
		for p, r := range s.reachability(&isisLevel{n: 2}) {
			out = append(out, fmt.Sprintf("%s %d", p, r.metric))
		}
		slices.Sort(out)
		return fmt.Sprint(out)
	}
	if got := reach(); got != "[192.0.2.1/32 0 192.0.2.2/32 0]" {
		t.Errorf("reachability %s", got)
	}
	info.Secondary = []netip.Prefix{pfx("192.0.2.3/32")}
	info.Addr6 = []netip.Prefix{pfx("2001:db8::1/128")}
	if got := reach(); got != "[192.0.2.1/32 0 192.0.2.3/32 0 2001:db8::1/128 0]" {
		t.Errorf("reachability after a change %s", got)
	}
	if len(s.circuits) != 1 || s.circuits[0] != c {
		t.Error("the circuit was reset")
	}
}
