package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDPath(t *testing.T) {
	for _, s := range []string{"65000:1", "4200000000:65535"} {
		if id, err := parseDomainID(s); err != nil || id.String() != s {
			t.Errorf("%s: %v %v", s, id, err)
		}
	}
	if id, err := parseDomainID("10.0.0.1:7"); err != nil || id != (domainID{10, 0, 0, 1, 0, 7}) {
		t.Errorf("address: %v %v", id, err)
	}
	for _, s := range []string{"", "1", "1:65536", "x:1", "4294967296:1", "0:0", "2001:db8::1:1", "-1:1"} {
		if _, err := parseDomainID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	// RFC 10039 section 4: a length in domains, then seven octets for each, the newest first
	a, _ := parseDomainID("65000:1")
	b, _ := parseDomainID("65000:2")
	v := dpathPrepend(dpathPrepend(nil, dpathDomain{a, isfEVPN}), dpathDomain{b, isfVPN})
	if want := []byte{2, 0, 0, 0xfd, 0xe8, 0, 2, 128, 0, 0, 0xfd, 0xe8, 0, 1, 70}; !bytes.Equal(v, want) {
		t.Errorf("encoded % x, want % x", v, want)
	}
	if s := dpathString(v); s != "65000:2 (VPN), 65000:1 (EVPN)" {
		t.Error(s)
	}
	for range 254 {
		v = dpathPrepend(v, dpathDomain{a, isfLocal})
	}
	if v[0] != 1 || v[8] != 255 || dpathLen(v) != 256 || len(dpathDomains(v)) != 256 || !validDPath(v) {
		t.Errorf("a full segment: %d domains, first segment %d", dpathLen(v), v[0])
	}
	for _, bad := range [][]byte{nil, {0}, {1, 0, 0, 0, 0, 0, 1}, make([]byte, 8), append(slices.Clone(v), 0), v[:len(v)-1]} {
		if validDPath(bad) {
			t.Errorf("% x accepted", bad)
		}
	}
}

func TestDPathWire(t *testing.T) {
	id, _ := parseDomainID("65000:1")
	a := peAttrs("65000:1")
	a.DPath = dpathPrepend(nil, dpathDomain{id, isfEVPN})
	n := nlri{Fam: famVPNv4, RD: rdIP(ip("1.1.1.1"), 1), Prefix: pfx("10.1.0.0/16")}
	label := func(nlri) []byte { return mplsLabelField(100, true) }
	u, err := decodeUpdate(encodeMPUpdate(famVPNv4, a, []nlri{n}, nil, true, label)[bgpHeaderLen:], true)
	if err != nil || u.Malformed != "" || !bytes.Equal(u.Attrs.DPath, a.DPath) || len(u.Attrs.Unknown) != 0 {
		t.Fatalf("VPN: %v %q %+v", err, u.Malformed, u.Attrs)
	}
	if !attrsSame(u.Attrs, u.Attrs.clone()) || attrsSame(u.Attrs, peAttrs("65000:1")) {
		t.Error("the attribute does not count in the comparison")
	}
	u, err = decodeUpdate(encodeMPUpdate(famIPv6, a, []nlri{prefixNLRI(pfx("2001:db8::/32"))}, nil, true, nil)[bgpHeaderLen:], true)
	if err != nil || u.Malformed == "" {
		t.Errorf("with unicast routes: %v %q", err, u.Malformed)
	}
	bad := slices.Clone(a.DPath)
	bad[0] = 2
	a.DPath = bad
	u, err = decodeUpdate(encodeMPUpdate(famVPNv4, a, []nlri{n}, nil, true, label)[bgpHeaderLen:], true)
	if err != nil || u.Malformed == "" {
		t.Errorf("malformed: %v %q", err, u.Malformed)
	}
}

// ---------------------------------------------------------------- a network of gateways

// bgNode is a router of the simulated network: a gateway with VRF red, or a leaf, which is a
// gateway of nothing.
type bgNode struct {
	*vrfRig
	name string
	addr netip.Addr
	sess map[string]*session // by the other end
	sent map[string]map[nlri]string
}

type bgNet struct {
	t     *testing.T
	nodes map[string]*bgNode
	r     *rand.Rand
}

func (w *bgNet) node(name string, i int, plan borderPlan) *bgNode {
	return w.nodeVRF(name, i, plan, VRFConfig{RouteTargets: []string{"65000:5000"}, VNI: 5000})
}

// nodeVRF is node with other settings of the VRF.
func (w *bgNet) nodeVRF(name string, i int, plan borderPlan, vc VRFConfig) *bgNode {
	addr := netip.AddrFrom4([4]byte{10, 255, 0, byte(i)})
	vc.Name, vc.RD = "red", fmt.Sprintf("65000:%d", i)
	r := newVRFRig(w.t, vc, &PolicyConfig{})
	r.v.rmac, r.m.vtep, r.v.border = routerMAC(addr), addr, plan
	n := &bgNode{vrfRig: r, name: name, addr: addr, sess: map[string]*session{}, sent: map[string]map[nlri]string{}}
	w.nodes[name] = n
	return n
}

// join makes an iBGP session, over which no AS path stops a loop. ext says that each end
// sees the other in another fabric.
func (w *bgNet) join(a, b string, fam afiSafi, ext bool) {
	one := func(x, y *bgNode) {
		cfg := NeighborConfig{RemoteAS: 65000}
		if ext {
			cfg.AFOptions = map[string]NeighborAFOptions{"evpn": {PeerType: peerFabricExternal}}
		}
		x.sess[y.name] = &session{peer: &Peer{addr: y.addr, ibgp: true, cfg: cfg}, remoteID: y.addr, local4: x.addr,
			families: map[afiSafi]bool{fam: true}, adjOut: map[nlri]struct{}{}}
		x.sent[y.name] = map[nlri]string{}
	}
	one(w.nodes[a], w.nodes[b])
	one(w.nodes[b], w.nodes[a])
}

// settle carries routes over the sessions, through the wire format, in random order until
// nothing changes any more.
func (w *bgNet) settle(step string) {
	w.t.Helper()
	for round := range 40 {
		changed := false
		names := sortedKeys(w.nodes)
		w.r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, name := range names {
			x := w.nodes[name]
			x.m.drain()
			for _, to := range sortedKeys(x.sess) {
				s, y := x.sess[to], w.nodes[to]
				back, had := y.sess[name], x.sent[to]
				now := map[nlri]string{}
				for n, d := range x.global.dests {
					if !s.families[n.Fam] || d.best == nil {
						continue
					}
					a := x.global.exportAttrs(s, d.best)
					if a == nil {
						continue
					}
					m := encodeMPUpdate(n.Fam, a, []nlri{n}, nil, true, func(nlri) []byte { return d.best.extra })
					if now[n] = string(m); now[n] == had[n] {
						continue
					}
					u, err := decodeUpdate(m[bgpHeaderLen:], true)
					if err != nil || u.Malformed != "" || len(u.MPReach.NLRI) != 1 {
						w.t.Fatalf("%s: %s to %s: %v: %v %q", step, name, to, n, err, u.Malformed)
					}
					u.Attrs.NextHop = u.MPReach.NextHop
					got := u.MPReach.NLRI[0]
					y.global.addPath(back, got, u.Attrs, u.MPReach.labels[got])
					changed = true
				}
				for n := range had {
					if now[n] == "" {
						y.global.withdrawPath(back, n)
						changed = true
					}
				}
				x.sent[to] = now
				y.m.drain()
			}
		}
		if !changed {
			return
		}
		if round == 39 {
			w.t.Fatalf("%s: the routes do not settle", step)
		}
	}
}

func (w *bgNet) via(name, prefix string) string {
	d := w.nodes[name].v.bgp.dests[prefixNLRI(pfx(prefix))]
	if d == nil || d.best == nil {
		return "none"
	}
	if d.best.vpn == nil {
		return "here"
	}
	for _, n := range w.nodes {
		if n.addr == d.best.Attrs.NextHop {
			return n.name
		}
	}
	return "?" + d.best.Attrs.NextHop.String()
}

func (w *bgNet) want(step, prefix string, want ...string) {
	w.t.Helper()
	for _, x := range want {
		name, vias, _ := strings.Cut(x, "=")
		if got := w.via(name, prefix); !slices.Contains(strings.Split(vias, "|"), got) {
			w.t.Errorf("%s: %s: %s goes to %s, want %s", step, prefix, name, got, vias)
		}
	}
}

func (w *bgNet) originate(name, prefix string) {
	n := w.nodes[name]
	n.v.bgp.addPath(n.ce, prefixNLRI(pfx(prefix)), ceAttrs(), nil)
}

func (w *bgNet) stop(name, prefix string) {
	n := w.nodes[name]
	n.v.bgp.withdrawPath(n.ce, prefixNLRI(pfx(prefix)))
}

func did(s string) domainID { d, _ := parseDomainID(s); return d }

// Two fabrics with two gateways between them: each gateway has sessions into its fabrics
// and with the other gateway on both sides, so every route comes back.
func TestEVPNBorderTwoFabrics(t *testing.T) {
	for seed := range int64(20) {
		w := &bgNet{t: t, nodes: map[string]*bgNode{}, r: rand.New(rand.NewSource(seed))}
		w.node("a", 1, borderPlan{})
		w.node("b", 2, borderPlan{})
		gw := borderPlan{Fabrics: true, External: []string{"b"}, EVPN: did("65000:1"), EVPNOther: did("65000:2")}
		w.node("g1", 3, gw)
		w.node("g2", 4, gw)
		for _, g := range []string{"g1", "g2"} {
			w.join("a", g, famEVPN, false)
			w.join("b", g, famEVPN, true)
			w.nodes["b"].sess[g].peer.cfg.AFOptions = nil // it knows nothing of gateways
		}
		w.join("g1", "g2", famEVPN, false)
		const pa, pb, p6 = "10.1.0.0/16", "10.2.0.0/16", "2001:db8:2::/48"
		w.originate("a", pa)
		w.originate("b", pb)
		w.originate("b", p6)
		w.settle("start")
		w.want("start", pa, "a=here", "b=g1|g2", "g1=a", "g2=a")
		for _, p := range []string{pb, p6} {
			w.want("start", p, "b=here", "a=g1|g2", "g1=b", "g2=b")
		}
		// each fabric sees the other one's routes from the gateways only, with their
		// next hop, RD and MAC, and where they have been
		for n, d := range w.nodes["b"].global.dests {
			for _, x := range d.paths {
				if x.src == nil {
					continue
				}
				if x.Attrs.NextHop != w.nodes["g1"].addr && x.Attrs.NextHop != w.nodes["g2"].addr || dpathString(x.Attrs.DPath) != "65000:1 (EVPN)" ||
					routerMACOf(x.Attrs).String() != routerMAC(x.Attrs.NextHop).String() || x.Attrs.OriginatorID.IsValid() {
					t.Errorf("b has %v: next hop %s, domain path %q", n, x.Attrs.NextHop, dpathString(x.Attrs.DPath))
				}
			}
		}
		// a gateway loses its session into fabric b: through the other one, and it does not
		// send that way on
		drop := func(x, y string) {
			for _, e := range [][2]string{{x, y}, {y, x}} {
				n := w.nodes[e[0]]
				s := n.sess[e[1]]
				for k, d := range n.global.dests {
					if slices.ContainsFunc(d.paths, func(p *bgpPath) bool { return p.src == s }) {
						n.global.withdrawPath(s, k)
					}
				}
				delete(n.sess, e[1])
				delete(n.sent, e[1])
			}
		}
		drop("g1", "b")
		w.settle("g1 lost b")
		w.want("g1 lost b", pb, "a=g2", "g1=g2", "g2=b")
		w.want("g1 lost b", pa, "b=g2")
		// nothing is left anywhere when the origin goes
		w.stop("a", pa)
		w.stop("b", pb)
		w.settle("gone")
		w.want("gone", pa, "a=none", "b=none", "g1=none", "g2=none")
		w.want("gone", pb, "a=none", "b=none", "g1=none", "g2=none")
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// A fabric and an MPLS VPN, with two gateways and a PE.
func TestEVPNBorderVPN(t *testing.T) {
	for seed := range int64(20) {
		w := &bgNet{t: t, nodes: map[string]*bgNode{}, r: rand.New(rand.NewSource(seed))}
		w.node("leaf", 1, borderPlan{})
		w.node("pe", 2, borderPlan{}).v.cfg.VNI = 0
		gw := borderPlan{FromEVPN: [2]bool{true, false}, FromVPN: [2]bool{true, false}, EVPN: did("65000:1"), VPN: [2]domainID{did("65000:9"), did("65000:9")}}
		w.node("g1", 3, gw)
		w.node("g2", 4, gw)
		for _, g := range []string{"g1", "g2"} {
			w.join("leaf", g, famEVPN, false)
			w.join("pe", g, famVPNv4, false)
		}
		w.originate("leaf", "10.1.0.0/16")
		w.originate("pe", "10.2.0.0/16")
		w.originate("leaf", "2001:db8:1::/48")
		w.settle("start")
		w.want("start", "10.1.0.0/16", "pe=g1|g2", "g1=leaf", "g2=leaf")
		w.want("start", "10.2.0.0/16", "leaf=g1|g2", "g1=pe", "g2=pe")
		w.want("IPv6 is not sent on", "2001:db8:1::/48", "g1=leaf", "pe=none")
		for n, d := range w.nodes["pe"].global.dests {
			for _, x := range d.paths {
				if x.src != nil && (dpathString(x.Attrs.DPath) != "65000:1 (EVPN)" || routerMACOf(x.Attrs) != nil || len(labelsFromField(x.extra)) != 1) {
					t.Errorf("pe has %v: %q", n, dpathString(x.Attrs.DPath))
				}
			}
		}
		w.stop("leaf", "10.1.0.0/16")
		w.stop("pe", "10.2.0.0/16")
		w.settle("gone")
		w.want("gone", "10.1.0.0/16", "pe=none", "g1=none", "g2=none", "leaf=none")
		w.want("gone", "10.2.0.0/16", "pe=none", "g1=none", "g2=none", "leaf=none")
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// Without the lines a VRF gives nothing back, and between the fabrics only prefix routes of
// the VRFs pass.
func TestEVPNBorderFilters(t *testing.T) {
	r := newMassRig(t)
	h := r.host("10.255.0.2", esiID{}, "192.168.100.50", 3)
	host := prefixNLRI(pfx("192.168.100.50/32"))
	t5, _ := r.v.type5(host.Prefix)
	if r.v.bgp.dests[host] == nil || r.global.dests[t5] != nil {
		t.Fatal("a VRF that is no gateway sent an imported route on")
	}
	r.v.border = borderPlan{Fabrics: true}
	r.m.releak()
	r.m.drain()
	d := r.global.dests[t5]
	if d == nil || d.best.Attrs.fabric != fabricExternal || d.best.Attrs.NextHop != r.m.vtep || slices.ContainsFunc(d.best.Attrs.ExtCommunities, func(c uint64) bool { return c>>48 == 0x0600 }) {
		t.Fatalf("the host's address is not sent on as a prefix: %+v", d)
	}
	ext := &session{peer: &Peer{addr: ip("10.9.9.9"), ibgp: true, cfg: NeighborConfig{RemoteAS: 65000, AFOptions: map[string]NeighborAFOptions{"evpn": {PeerType: peerFabricExternal}}}},
		local4: ip("10.0.0.1"), families: map[afiSafi]bool{famEVPN: true}, adjOut: map[nlri]struct{}{}}
	r.pe.peer.cfg.RRClient, ext.peer.cfg.RRClient = true, true // so that only the fabric decides
	if r.global.exportAttrs(ext, d.best) == nil || r.global.exportAttrs(r.pe, d.best) != nil {
		t.Error("the route goes to the other fabric only")
	}
	if r.global.exportAttrs(ext, r.global.dests[h].best) != nil {
		t.Error("a MAC/IP route crossed the border")
	}
	mac, extra := (&evpnRoute{Type: evpnMACIP, RD: rdIP(ip("10.9.9.9"), 1), MAC: hwaddr(mhHost), Labels: []uint32{10100}}).nlri()
	r.global.addPath(ext, mac, peAttrs("65000:10100"), extra)
	if d := r.global.dests[mac]; d != nil && d.best != nil {
		t.Error("a MAC route was taken from another fabric")
	}
	r.drop(h)
	if r.global.dests[t5] != nil {
		t.Error("the prefix outlives the host")
	}
}

func TestEVPNBorderConfig(t *testing.T) {
	c, err := parseIOS(`router-id 10.0.0.1
vrf definition red
 rd 65001:1
 route-target both 65001:1
 vni 5000
router bgp 65001
 neighbor 10.0.0.9 remote-as 65001
 neighbor 10.0.0.8 remote-as 65002
 neighbor FAR peer-group
 address-family vpnv4
  neighbor 10.0.0.9 activate
  import l2vpn evpn re-originate
  domain identifier 65001:9
 address-family l2vpn evpn
  neighbor FAR peer-type fabric-external
  neighbor 10.0.0.9 activate
  neighbor 10.0.0.8 activate
  neighbor 10.0.0.8 peer-type fabric-external
  import vpnv4 unicast re-originate
  import vpnv6 unicast re-originate
  domain identifier 65001:1
  domain identifier 10.0.0.1:2 remote
l2vpn evpn
 vtep source 10.0.0.1
end
`)
	if err != nil {
		t.Fatal(err)
	}
	p := c.borderPlan()
	if !p.Fabrics || !slices.Equal(p.External, []string{"10.0.0.8", "peer-group FAR"}) || p.FromEVPN != [2]bool{true, false} || p.FromVPN != [2]bool{true, true} ||
		p.EVPN != did("65001:1") || p.EVPNOther != did("10.0.0.1:2") || p.VPN != [2]domainID{did("65001:9"), {}} {
		t.Errorf("%+v", p)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !jsonEqual(c, back) {
		t.Errorf("round trip: %v\n%s", err, renderIOS(c))
	}
	for _, bad := range []string{`"ipv4":{"import_l2vpn_evpn":true}`, `"evpn":{"import_l2vpn_evpn":true}`, `"ipv4-vpn":{"import_vpnv4":true}`, `"ipv6":{"domain_identifier":"1:1"}`,
		`"evpn":{"domain_identifier":"x"}`, `"evpn":{"domain_identifier":"1:1","domain_identifier_remote":"1:1"}`, `"evpn":{"domain_identifier":"1:1"},"ipv6-vpn":{"domain_identifier":"1:1"}`} {
		if _, err := parseConfig([]byte(`{"router_id":"10.0.0.1","bgp":{"asn":65001,"af_options":{` + bad + `}}}`)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parseConfig([]byte(`{"router_id":"10.0.0.1","bgp":{"asn":65001,"neighbors":[{"address":"10.0.0.2","remote_as":1,"af_options":{"ipv4":{"peer_type":"fabric-external"}}}]}}`)); err == nil {
		t.Error("accepted peer-type for IPv4")
	}
}
