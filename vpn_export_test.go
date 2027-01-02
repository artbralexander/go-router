package main

import (
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// vpnWire is a VPN neighbor that keeps what the router's UPDATE messages say: the table
// the neighbor has, not the one the router believes it sent.
type vpnWire struct {
	s     *session
	table map[string]string // "RD prefix" -> route targets, label and next hop
}

func newVPNWire(g *BGP, rtc bool) *vpnWire {
	s := &session{peer: &Peer{bgp: g, addr: ip("10.0.1.2"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000}},
		local4: ip("10.0.1.1"), as4: true, refresh: true, adjOut: map[nlri]struct{}{},
		families: map[afiSafi]bool{famVPNv4: true, famVPNv6: true}, qsig: make(chan struct{}, 1)}
	if rtc {
		s.families[famRTC] = true
	}
	return &vpnWire{s: s, table: map[string]string{}}
}

func (w *vpnWire) read(t *testing.T) {
	t.Helper()
	w.s.qmu.Lock()
	q := w.s.queue
	w.s.queue, w.s.qbytes = nil, 0
	w.s.qmu.Unlock()
	for _, m := range q {
		if m[18] != bgpUpdate {
			continue
		}
		u, err := decodeUpdate(m[bgpHeaderLen:], true)
		if err != nil || u.Malformed != "" {
			t.Fatalf("the router sent a bad UPDATE: %v %s", err, u.Malformed)
		}
		if r := u.MPUnreach; r != nil && isVPN(r.Fam) {
			for _, n := range r.NLRI {
				delete(w.table, n.RD.String()+" "+n.Prefix.String())
			}
		}
		if r := u.MPReach; r != nil && isVPN(r.Fam) {
			var rts []string
			for _, c := range u.Attrs.ExtCommunities {
				if isRouteTarget(c) {
					rts = append(rts, extCommText(c))
				}
			}
			for _, n := range r.NLRI {
				w.table[n.RD.String()+" "+n.Prefix.String()] = fmt.Sprintf("%s label %v via %s", strings.Join(rts, " "), labelsFromField(r.labels[n]), r.NextHop.Unmap())
			}
		}
	}
}

// A VPN neighbor must end up with every route of every VRF, with the VRF's current route
// targets, whatever the order of events: VRFs, routes and sessions that come and go, route
// targets that change, route refresh, and route target membership (RFC 4684) that arrives
// before or after the route. The leaker's queue is processed at arbitrary points.
func TestVPNExportAnyOrder(t *testing.T) {
	type vrfState struct {
		v      *VRF
		rts    []string
		routes map[netip.Prefix]bool
	}
	for seed := range int64(400) {
		rnd := rand.New(rand.NewSource(seed))
		rtc := seed%2 == 1
		g, _, _ := policyBGP(t, nil, NeighborConfig{})
		m := newVRFs(g, g.pol, nil, netip.Addr{})
		vrfs := map[string]*vrfState{}
		var peer *vpnWire
		member := map[string]bool{} // what the neighbor imports (RFC 4684)
		var trace []string
		prefixes := []netip.Prefix{pfx("192.0.2.1/32"), pfx("198.51.100.0/24"), pfx("2001:db8:1::1/128")}
		allRTs := []string{"65000:1", "65000:2", "65000:3"}
		pickRTs := func() []string {
			return slices.Clone(allRTs[:1+rnd.Intn(3)])[rnd.Intn(1):]
		}
		start := func(name string, rts []string) {
			slot := map[string]int{"red": 0, "blue": 1}[name]
			vc := VRFConfig{Name: name, num: slot + 1, RD: fmt.Sprintf("65000:%d", 10+slot), RouteTargets: rts}
			p, err := vc.params(65000, ip("1.1.1.1"))
			if err != nil {
				t.Fatal(err)
			}
			vb, _, _ := policyBGP(t, nil, NeighborConfig{})
			vb.vrf = name
			v := &VRF{cfg: &vc, p: p, name: name, mrib: vb.mrib, bgp: vb}
			m.add(v)
			st := vrfs[name]
			if st == nil {
				st = &vrfState{routes: map[netip.Prefix]bool{}}
				vrfs[name] = st
			}
			st.v, st.rts = v, rts
			for p := range st.routes { // connected routes return with the VRF
				vb.SetLocal(prefixNLRI(p), &pathAttrs{Origin: originIncomplete}, nil)
			}
		}
		announce := func(rt string, add bool) {
			v, _ := parseRouteTarget(rt)
			n := rtcNLRI(65000, v)
			if add {
				g.mu.Lock()
				g.addPath(peer.s, n, peAttrs(), nil)
				g.mu.Unlock()
			} else {
				g.mu.Lock()
				g.withdrawPath(peer.s, n)
				g.mu.Unlock()
			}
		}
		for step := range 40 {
			name := []string{"red", "blue"}[rnd.Intn(2)]
			st := vrfs[name]
			p := prefixes[rnd.Intn(len(prefixes))]
			rt := allRTs[rnd.Intn(3)]
			op := ""
			switch k := rnd.Intn(9); {
			case k == 0 && st == nil:
				op = "add vrf " + name
				start(name, pickRTs())
			case k == 1 && st != nil && rnd.Intn(3) == 0:
				op = "remove vrf " + name
				m.remove(st.v)
				delete(vrfs, name)
			case k == 2 && st != nil: // in place, or with a restart (a VRF with a VNI)
				rts := pickRTs()
				if rnd.Intn(2) == 0 {
					op = fmt.Sprint("route targets of ", name, " ", rts, ", with a restart")
					m.remove(st.v)
					start(name, rts)
					break
				}
				if rnd.Intn(4) == 0 {
					rts = nil
				}
				op = fmt.Sprint("route targets of ", name, " ", rts)
				vc := *st.v.cfg
				vc.RouteTargets = rts
				np, err := vc.params(65000, ip("1.1.1.1"))
				if err != nil {
					t.Fatal(err)
				}
				m.retarget(st.v, np)
				st.v.cfg, st.rts = &vc, rts
				m.releak()
			case (k == 3 || k == 4) && st != nil:
				op = fmt.Sprint("route ", p, " in ", name)
				st.routes[p] = true
				st.v.bgp.SetLocal(prefixNLRI(p), &pathAttrs{Origin: originIncomplete}, nil)
			case k == 5 && st != nil:
				op = fmt.Sprint("no route ", p, " in ", name)
				delete(st.routes, p)
				st.v.bgp.RemoveLocal(prefixNLRI(p))
			case k == 6 && peer == nil:
				op = "session up"
				peer = newVPNWire(g, rtc)
				g.peers = map[netip.Addr]*Peer{peer.s.peer.addr: peer.s.peer}
				peer.s.peer.est = peer.s
				g.sessionUp(peer.s)
				if rtc {
					for _, rt := range slices.Sorted(maps.Keys(member)) {
						announce(rt, true)
					}
				}
			case k == 6 && rnd.Intn(3) == 0:
				op = "session down"
				g.sessionDown(peer.s)
				peer = nil
			case k == 7 && peer != nil:
				op = "route refresh"
				for _, f := range []afiSafi{famVPNv4, famVPNv6} {
					b := binary.BigEndian.AppendUint16(nil, f.afi())
					g.routeRefresh(peer.s, append(b, 0, f.safi()))
				}
			case k == 8 && rtc:
				op = fmt.Sprint("membership of ", rt)
				if member[rt] = !member[rt]; !member[rt] {
					delete(member, rt)
				}
				if peer != nil {
					announce(rt, member[rt])
				}
			}
			if op == "" {
				continue
			}
			if rnd.Intn(2) == 0 {
				op += " (queued)"
			} else {
				m.drain()
			}
			trace = append(trace, op)
			if step%5 != 0 && step != 39 || peer == nil {
				continue
			}
			m.drain()
			peer.read(t)
			want := map[string]string{}
			for name, st := range vrfs {
				if rtc && !slices.ContainsFunc(st.rts, func(x string) bool { return member[x] }) {
					continue
				}
				for p := range st.routes {
					if len(st.rts) == 0 {
						break // exported to nobody
					}
					var rts []string
					for _, x := range st.rts {
						rts = append(rts, "RT:"+x)
					}
					want[st.v.p.rd.String()+" "+p.String()] = fmt.Sprintf("%s label [%d] via 10.0.1.1", strings.Join(rts, " "), st.v.p.label)
					_ = name
				}
			}
			// "show ... advertised-routes" must say what the neighbor was sent
			shown := map[string]string{}
			sent, err := g.AdjRIBOut(peer.s.peer.addr.String())
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range sent {
				if strings.HasSuffix(r.Family, "-vpn") {
					shown[r.RD+" "+r.Prefix] = fmt.Sprintf("%s label [%s] via %s", r.ExtComm, r.Labels, strings.TrimPrefix(r.NextHop, "::ffff:"))
				}
			}
			if !maps.Equal(shown, peer.table) {
				t.Fatalf("seed %d: advertised-routes shows %v\nbut sent was %v", seed, shown, peer.table)
			}
			if !maps.Equal(want, peer.table) {
				t.Fatalf("seed %d (rtc %v)\nthe neighbor has %v\nwant             %v\nafter:\n  %s", seed, rtc, peer.table, want, strings.Join(trace, "\n  "))
			}
		}
	}
}

// The routes exchanged with a VPN neighbor show the label and the route targets, on which
// it depends whether the other side uses them.
func TestCLIShowBGPVPNNeighborRoutes(t *testing.T) {
	_, c, out := newFakeRouter(t)
	wantLines(t, cliRun(t, c, out, "show bgp vpnv4 unicast all neighbors 10.91.1.3 advertised-routes"),
		"Network       Next Hop   Label  Metric  LocPrf  Path  Extended Communities",
		"Route Distinguisher: 65001:7",
		"192.0.2.1/32  10.91.1.2  16             100     ?  RT:65001:7",
		"Total number of prefixes 1")
	wantLines(t, cliRun(t, c, out, "show bgp vpnv6 unicast all neighbors 10.91.1.3 advertised-routes"),
		"2001:db8::1/128  ::ffff:10.91.1.2  16             100     ?  RT:65001:7")
	wantLines(t, cliRun(t, c, out, "show bgp vpnv4 unicast all neighbors 10.91.1.4 received-routes"), "Inbound soft reconfiguration not enabled")
	wantLines(t, cliRun(t, c, out, "show bgp vpnv4 unicast all neighbors 10.91.1.3 routes"), "Extended Communities")
}
