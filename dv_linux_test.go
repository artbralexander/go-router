//go:build linux

package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// TestDVKernelSockets runs RIP, RIPng and EIGRP for both families over real links: in the
// default table and in two VRFs with the same addresses, each toward its own network
// namespace. It needs root and iproute2; the command is in bgp_listen_linux_test.go
// (-run TestDVKernel).
func TestDVKernelSockets(t *testing.T) {
	keyNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	far := func(l string) (d dvIface) { // the neighbor's interface and what it advertises
		inNetns(t, "kn-"+l, func() {
			i, err := net.InterfaceByName("eth0")
			if err != nil {
				t.Error(err)
				return
			}
			d = dvIface{Name: "eth0", Index: i.Index, MTU: 1500, Up: true}
			as, _ := i.Addrs()
			for _, a := range as {
				p := netip.MustParsePrefix(a.String())
				switch {
				case p.Addr().Is4():
					d.V4 = append(d.V4, p)
				case p.Addr().IsLinkLocalUnicast():
					d.LL = p.Addr()
				default:
					d.V6 = append(d.V6, p)
				}
			}
		})
		return d
	}
	lo := dvIface{Name: "lo9", Index: 99, MTU: 1500, Up: true, Loop: true}
	const all = "0.0.0.0/0"
	ribs := map[string]*MainRIB{}
	rips := map[string][]*RIP{} // both ends, for the report of a failure
	start := func(run func(context.Context) error) { go func() { _ = run(ctx) }() }
	time.Sleep(2 * time.Second) // link-local addresses finish duplicate address detection
	for k, l := range []string{"def", "red", "blue"} {
		vrf := map[string]string{"red": "kred", "blue": "kblue"}[l]
		rib := newMainRIB(nil)
		ribs[l] = rib
		mine := "kr-" + l
		scan := func() []dvIface {
			return slices.DeleteFunc(dvScan(vrf), func(d dvIface) bool { return d.Name != mine })
		}
		for _, v6 := range []bool{false, true} {
			d, host := far(l), lo
			host.V4 = []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(k), 1}), 32)}
			host.V6 = []netip.Prefix{netip.MustParsePrefix("2001:db8:77::1/128")}
			farScan := func() []dvIface { return []dvIface{d, host} }
			run := func() *eigrpRun {
				r := namedRun(v6)
				if !v6 {
					r.AF.Networks = []string{all}
				}
				r.Default = EIGRPIface{Hello: 1, AuthMode: "hmac-sha-256", Key: "k-" + l}
				return r
			}
			a, b := newEIGRP(vrf, run(), rib), newEIGRP("", run(), newMainRIB(nil))
			a.cfg.RID, b.cfg.RID = ip("1.1.1.1"), ip("2.2.2.2")
			a.scan, b.scan = scan, farScan
			b.open = func(d *dvIface, v6 bool) (c eigrpConn, err error) {
				inNetns(t, "kn-"+l, func() { c, err = openEIGRPSocket(d, v6) })
				return c, err
			}
			start(a.Run)
			start(b.Run)
			conf := RIPConfig{Version: 2, Networks: []string{all}, Name: "X"}
			ifs := map[string]ripIfRun{"eth0": {}, "lo9": {}, mine: {}}
			c, e := newRIP(vrf, &ripRun{NG: v6, Conf: conf, Ifaces: ifs}, rib), newRIP("", &ripRun{NG: v6, Conf: conf, Ifaces: ifs}, newMainRIB(nil))
			c.scan, e.scan = scan, farScan
			e.open = func(d *dvIface, v6 bool) (c ripConn, err error) {
				inNetns(t, "kn-"+l, func() { c, err = openRIPSocket(d, v6) })
				return c, err
			}
			rips[l] = append(rips[l], c, e)
			start(c.Run)
			start(e.Run)
		}
	}
	has := func(rib *MainRIB, proto string, p netip.Prefix) bool {
		rib.mu.Lock()
		defer rib.mu.Unlock()
		return rib.byProto[proto][p] != nil
	}
	want := map[string]netip.Prefix{"def": pfx("10.0.0.1/32"), "red": pfx("10.0.1.1/32"), "blue": pfx("10.0.2.1/32")}
	deadline := time.Now().Add(30 * time.Second)
	for l, rib := range ribs {
		for _, x := range []struct {
			proto string
			p     netip.Prefix
		}{{"eigrp", want[l]}, {"rip", want[l]}, {"eigrp6", pfx("2001:db8:77::1/128")}, {"ripng", pfx("2001:db8:77::1/128")}} {
			for !has(rib, x.proto, x.p) && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
			}
			if !has(rib, x.proto, x.p) {
				t.Errorf("%s: no %s route to %s", l, x.proto, x.p)
				for _, r := range rips[l] {
					if st := r.Status(); st.Protocol == x.proto {
						t.Logf("%+v", st)
					}
				}
			}
		}
	}
	for l, rib := range ribs { // nothing of another table
		for m, p := range want {
			if l != m && (has(rib, "eigrp", p) || has(rib, "rip", p)) {
				t.Errorf("%s has %s's route", l, m)
			}
		}
	}
}
