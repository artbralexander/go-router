package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

type massRig struct {
	*vrfRig
	t *testing.T
}

func newMassRig(t *testing.T) *massRig {
	r := &massRig{newVRFRig(t, VRFConfig{Name: "red", VNI: 5000}, &PolicyConfig{}), t}
	r.m.followHosts(newLocalHosts())
	r.v.hostRoutes = true
	return r
}

func (r *massRig) put(e *evpnRoute, vtep string, seq uint32) nlri {
	n, extra := e.nlri()
	at := peAttrs("65000:10100", "65000:5000")
	at.NextHop = ip(vtep)
	at.ExtCommunities = append(at.ExtCommunities, routerMACComm(routerMAC(ip(vtep))), macMobilityEC(seq, false))
	r.global.addPath(r.pe, n, at, extra)
	r.m.drain()
	return n
}

func (r *massRig) host(vtep string, esi esiID, a string, seq uint32) nlri {
	return r.put(&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(vtep), 100), ESI: esi, MAC: hwaddr(mhHost), IP: ip(a), Labels: []uint32{10100, 5000}}, vtep, seq)
}

func (r *massRig) ad(vtep string, esi esiID, disc uint16) nlri {
	return r.put(&evpnRoute{Type: evpnEthAD, RD: rdIP(ip(vtep), disc), ESI: esi, EthTag: ethTagES, Labels: []uint32{0}}, vtep, 0)
}

func (r *massRig) drop(n nlri) {
	r.global.withdrawPath(r.pe, n)
	r.m.drain()
}

func (r *massRig) via(a string) string {
	p := netip.PrefixFrom(ip(a), ip(a).BitLen())
	for _, x := range r.v.mrib.Selected() {
		if x.Prefix == p {
			var out []string
			for _, h := range x.paths() {
				out = append(out, h.Addr.String())
			}
			slices.Sort(out)
			return strings.Join(out, "+")
		}
	}
	return ""
}

func (r *massRig) want(step, a, w string) {
	r.t.Helper()
	if got := r.via(a); got != w {
		r.t.Errorf("%s: %s via %q, want %q", step, a, got, w)
	}
}

// One withdrawn Ethernet A-D route moves every host of the segment.
func TestEVPNHostMassMove(t *testing.T) {
	const a, b = "10.255.0.4", "10.255.0.5"
	r := newMassRig(t)
	other := esiType3(hwaddr("44:38:39:ff:ff:02"), 2)
	adA, adA2, _ := r.ad(a, mhTestESI, 1), r.ad(a, mhTestESI, 2), r.ad(b, mhTestESI, 1)
	var hosts []string
	for i := 1; i <= 50; i++ {
		h := fmt.Sprintf("192.168.100.%d", i)
		hosts = append(hosts, h)
		r.host(a, mhTestESI, h, 0)
		r.host(b, mhTestESI, h, 0)
	}
	r.host(a, mhTestESI, "192.168.100.60", 0) // the other VTEP has not advertised it
	r.host(a, other, "192.168.100.61", 0)
	r.host(b, other, "192.168.100.61", 0)
	r.host(a, esiID{}, "192.168.100.62", 0)
	all := func(step, w string) {
		t.Helper()
		for _, h := range hosts {
			r.want(step, h, w)
		}
		r.want(step, "192.168.100.60", a)
		r.want(step, "192.168.100.61", a+"+"+b)
		r.want(step, "192.168.100.62", a)
	}
	all("both", a+"+"+b)
	r.drop(adA2)
	all("one of two A-D routes left", a+"+"+b)
	r.drop(adA)
	all("segment lost", b)
	// the VTEP's host routes go one by one, and it comes back
	for _, h := range hosts[:25] {
		n, _ := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip(a), 100), ESI: mhTestESI, MAC: hwaddr(mhHost), IP: ip(h), Labels: []uint32{10100, 5000}}).nlri()
		r.drop(n)
	}
	all("withdrawn one by one", b)
	r.ad(a, mhTestESI, 1)
	r.want("back", hosts[30], a+"+"+b)
	r.want("back", hosts[3], b)
	// a later move of the host away from the segment and back
	r.host(a, mhTestESI, hosts[40], 5)
	r.want("newer at one VTEP", hosts[40], a)
}

// Whatever the order of the routes, the result is that of the routes there are; what was
// there before leaves nothing behind.
func TestEVPNHostMassMoveOrder(t *testing.T) {
	vteps := []string{"10.255.0.4", "10.255.0.5", "10.255.0.6"}
	hosts := []string{"192.168.100.1", "192.168.100.2", "2001:db8:100::1"}
	rnd := rand.New(rand.NewSource(5))
	for round := 0; round < 40; round++ {
		r := newMassRig(t)
		ads, hs := map[string]nlri{}, map[string]nlri{}
		had := map[string]bool{} // the VTEP had an A-D route and withdrew it while it had host routes
		for i := 0; i < 60; i++ {
			v := vteps[rnd.Intn(3)]
			if rnd.Intn(3) == 0 {
				if n, ok := ads[v]; ok {
					r.drop(n)
					delete(ads, v)
					had[v] = true
				} else {
					ads[v] = r.ad(v, mhTestESI, 1)
					delete(had, v)
				}
			} else {
				h := hosts[rnd.Intn(3)]
				if n, ok := hs[v+" "+h]; ok {
					r.drop(n)
					delete(hs, v+" "+h)
				} else {
					hs[v+" "+h] = r.host(v, mhTestESI, h, 0)
				}
			}
			if len(hs) == 0 { // nothing left to remember it for
				clear(had)
			}
			for _, h := range hosts {
				var good, bad []string
				for _, v := range vteps {
					if _, ok := hs[v+" "+h]; ok {
						if had[v] {
							bad = append(bad, v)
						} else {
							good = append(good, v)
						}
					}
				}
				if good == nil {
					good = bad
				}
				if got := r.via(h); got != strings.Join(good, "+") {
					t.Fatalf("round %d step %d: %s via %q, want %v (A-D %v)", round, i, h, got, good, ads)
				}
			}
		}
		for _, n := range hs {
			r.drop(n)
		}
		for _, n := range ads {
			r.drop(n)
		}
		if s := r.m.segs; len(s.ad)+len(s.gone)+len(s.hosts)+len(s.esi) != 0 {
			t.Fatalf("left behind: %+v", s)
		}
	}
}
