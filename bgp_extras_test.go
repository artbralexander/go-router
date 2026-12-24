package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// bgpExtrasIOS has every command of bgp_afopts.go and bgp_slowpeer.go once.
const bgpExtrasIOS = `router-id 1.1.1.1
ip routing
ip prefix-list WANT seq 5 permit 198.51.100.0/22 le 24
route-map UNSUP permit 10
 match ip address prefix-list WANT
!
route-map TM permit 10
 set tag 77
 set metric 5
!
route-map METRIC permit 10
 set aigp-metric igp-metric
 set extcommunity bandwidth cumulative transitive
!
route-map METRIC permit 20
 set aigp-metric 4000
 set extcommunity bandwidth num-multipaths
!
route-map METRIC permit 30
 set extcommunity bandwidth 100 transitive
!
vrf definition red
 rd 65000:1
 route-target both 65000:1
!
router bgp 65000
 bgp bestpath aigp ignore
 bgp suppress-fib-pending
 bgp slow-peer detection threshold 60
 bgp slow-peer split-update-group dynamic permanent
 neighbor CORE peer-group
 neighbor CORE remote-as 65000
 neighbor CORE slow-peer detection
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 slow-peer detection disable
 neighbor 192.0.2.2 slow-peer split-update-group static
 neighbor 192.0.2.3 peer-group CORE
 neighbor 192.0.2.3 slow-peer split-update-group dynamic disable
 !
 address-family ipv4
  network 203.0.113.0 mask 255.255.255.0 backdoor
  bgp additional-paths select backup
  bgp additional-paths select best-external
  bgp additional-paths install
  bgp dmzlink-bw
  table-map TM filter
  neighbor CORE activate
  neighbor CORE advertise best-external
  neighbor CORE aigp
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 capability orf prefix-list both
  neighbor 192.0.2.2 aigp send med
  neighbor 192.0.2.2 dmzlink-bw
  neighbor 192.0.2.2 unsuppress-map UNSUP
  neighbor 192.0.2.2 prefix-list WANT in
 exit-address-family
 !
 address-family ipv6
  network 2001:db8:5::/48 backdoor
  bgp additional-paths install
  table-map TM
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 capability orf prefix-list receive
 exit-address-family
 !
 address-family vpnv4
  bgp additional-paths install
  neighbor CORE activate
  neighbor CORE advertise best-external
 exit-address-family
 !
 address-family ipv4 vrf red
  network 203.0.113.64 mask 255.255.255.192 backdoor
  bgp additional-paths install
  bgp dmzlink-bw
  table-map TM
  maximum-paths 4
  maximum-paths ibgp 3
  neighbor 192.0.2.9 remote-as 65009
  neighbor 192.0.2.9 activate
  neighbor 192.0.2.9 capability orf prefix-list send
  neighbor 192.0.2.9 dmzlink-bw
  neighbor 192.0.2.9 slow-peer detection threshold 30
 exit-address-family
!
`

func TestBGPExtrasIOSRoundTrip(t *testing.T) {
	c := mustParse(t, bgpExtrasIOS)
	text := renderIOS(c)
	if d := mustParse(t, text); !reflect.DeepEqual(marshal(c), marshal(d)) {
		t.Fatalf("changed by a round trip:\n%s\n%s", marshal(c), marshal(d))
	}
	for _, l := range strings.Split(bgpExtrasIOS, "\n") {
		if l = strings.TrimSpace(l); l == "" || l == "!" || l == "ip routing" || strings.HasPrefix(l, "route-target") ||
			l == "exit-address-family" || strings.HasSuffix(l, "activate") || l == "address-family ipv4" || l == "address-family ipv6" || l == "address-family vpnv4" {
			continue
		}
		if !strings.Contains(text, l+"\n") {
			t.Errorf("%q is not rendered", l)
		}
	}
	o := c.BGP.AFOptions["ipv4"]
	if !o.Install || !o.SelectBackup || !o.SelectBestExternal || !o.DMZLinkBW || o.TableMap != "TM" || !o.TableMapFilter {
		t.Fatalf("%+v", o)
	}
	n := c.BGP.effective(c.BGP.Neighbors[1])
	if !n.AFOptions["ipv4"].AIGP || !n.AFOptions["ipv4"].BestExternal || n.SlowPeer == nil || n.SlowPeer.Detect != "on" || n.SlowPeer.Split != "off" {
		t.Fatalf("not inherited from the peer group: %+v %+v", n.AFOptions, n.SlowPeer)
	}
	v := c.vrfBGPConfig(&c.VRFs[0])
	if !v.afOptions(famIPv4).Install || !v.afOptions(famIPv6).Install == v.afOptions(famIPv6).DMZLinkBW || v.afOptions(famIPv4).MaximumPathsEBGP != 4 || v.afOptions(famIPv4).MaximumPathsIBGP != 3 || v.afOptions(famIPv6).MaximumPathsEBGP != 0 || !v.SuppressFIBPending {
		t.Fatalf("vrf: %+v", v)
	}
	if strings.Contains(renderIOS(mustParse(t, "router-id 1.1.1.1\nrouter bgp 65000\n neighbor 192.0.2.2 remote-as 65002\n")), "additional-paths") {
		t.Fatal("something is on by default")
	}
	// a route-map that is missing is an error as everywhere else
	if _, err := parseIOS("router bgp 65000\n address-family ipv4\n  table-map NONE\n"); err == nil {
		t.Fatal("table-map with an unknown route-map accepted")
	}
}

// Without the commands the OPEN is what it was.
func TestBGPExtrasCapabilities(t *testing.T) {
	caps := func(n NeighborConfig) string {
		p := &Peer{addr: ip("192.0.2.2"), cfg: n, families: []afiSafi{famIPv4, famIPv6}}
		return string(encodeOpen(&bgpOpenMsg{ASN: 65000, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6}, ORF: p.orfCaps()}))
	}
	plain := string(encodeOpen(&bgpOpenMsg{ASN: 65000, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6}}))
	fams := []string{"ipv4", "ipv6"}
	if caps(NeighborConfig{Families: fams}) != plain || caps(NeighborConfig{Families: fams, AFOptions: map[string]NeighborAFOptions{"ipv4": {AIGP: true, BestExternal: true, DMZLinkBW: true}}}) != plain {
		t.Fatal("the OPEN changed")
	}
	o, err := decodeOpen([]byte(caps(NeighborConfig{Families: fams, AFOptions: map[string]NeighborAFOptions{"ipv4": {ORF: "send"}, "ipv6": {ORF: "both"}}}))[bgpHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeORFCap(o.Caps[capORF]); !reflect.DeepEqual(got, map[afiSafi]uint8{famIPv4: 2, famIPv6: 3}) {
		t.Fatalf("%v", got)
	}
}

// ---------------------------------------------------------------- ORF

func randomORF(rnd *rand.Rand, v6 bool, n int) []orfEntry {
	var out []orfEntry
	for i := 0; i < n; i++ {
		raw := make([]byte, 4)
		if v6 {
			raw = make([]byte, 16)
		}
		rnd.Read(raw)
		raw[0] = 10 // so that they overlap
		a, _ := netip.AddrFromSlice(raw)
		bits := rnd.Intn(a.BitLen() + 1)
		e := orfEntry{Seq: uint32(i+1) * 5, Deny: rnd.Intn(3) == 0, Prefix: netip.PrefixFrom(a, bits).Masked()}
		if rnd.Intn(2) == 0 {
			e.GE = uint8(bits + rnd.Intn(a.BitLen()-bits+1))
		}
		if rnd.Intn(2) == 0 {
			e.LE = uint8(max(bits, int(e.GE)) + rnd.Intn(a.BitLen()-max(bits, int(e.GE))+1))
		}
		out = append(out, e)
	}
	return out
}

func TestORFCodec(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		f := []afiSafi{famIPv4, famIPv6}[i%2]
		list := randomORF(rnd, f == famIPv6, rnd.Intn(900))
		got := []orfEntry{{Seq: 1}} // the neighbor's old list
		msgs := encodeORF(f, list)
		for k, m := range msgs {
			if len(m) > bgpMaxLen {
				t.Fatalf("message of %d bytes", len(m))
			}
			body := m[bgpHeaderLen:]
			if mkFam(uint16(body[0])<<8|uint16(body[1]), body[3]) != f {
				t.Fatal("family")
			}
			now, ops, err := decodeORF(body[4:], f == famIPv6)
			if err != nil || now != (k == len(msgs)-1) {
				t.Fatal(k, now, err)
			}
			for _, o := range ops {
				got = o.apply(got)
				if o.action == orfActionClear && (k > 0 || len(ops) > 1) {
					t.Fatal("REMOVE-ALL shares a message: FRR ignores what follows it")
				}
			}
		}
		if len(got) != len(list) || len(list) > 0 && !reflect.DeepEqual(got, list) {
			t.Fatalf("%d entries became %d", len(list), len(got))
		}
	}
	// add, replace, remove one entry
	e := orfEntry{Seq: 5, Prefix: pfx("10.0.0.0/8")}
	l := orfOp{action: orfActionAdd, e: e}.apply(nil)
	l = orfOp{action: orfActionAdd, e: orfEntry{Seq: 1, Prefix: pfx("10.0.0.0/9")}}.apply(l)
	if len(l) != 2 || l[0].Seq != 1 {
		t.Fatalf("not in sequence order: %+v", l)
	}
	if l = (orfOp{action: 1, e: e}).apply(l); len(l) != 1 || l[0].Seq != 1 {
		t.Fatalf("remove: %+v", l)
	}
	for _, bad := range [][]byte{nil, {3}, {1, 64}, {1, 64, 0, 9, 0}, {1, 64, 0, 1, 0}, {1, 64, 0, 8, 0, 0, 0, 0, 5, 0, 0, 33}, {1, 64, 0, 1, 0xc0}} {
		if _, _, err := decodeORF(bad, false); err == nil {
			t.Errorf("% x accepted", bad)
		}
	}
}

// The filter a neighbor applies for us decides as our own prefix-list would.
func TestORFMatchesPrefixList(t *testing.T) {
	rnd := rand.New(rand.NewSource(2))
	for i := 0; i < 60; i++ {
		var es []PrefixListEntry
		for _, e := range randomORF(rnd, false, rnd.Intn(12)) {
			ge, le := int(e.GE), int(e.LE)
			if ge != 0 && ge <= e.Prefix.Bits() || le != 0 && le <= e.Prefix.Bits() {
				ge, le = 0, 0
			}
			act := map[bool]string{true: "deny", false: "permit"}[e.Deny]
			es = append(es, PrefixListEntry{Seq: int(e.Seq), Action: act, Prefix: e.Prefix.String(), GE: ge, LE: le})
		}
		pol := mustPolicy(t, &PolicyConfig{PrefixLists: map[string][]PrefixListEntry{"L": es}})
		list, ok := pol.orfList("L", famIPv4)
		if !ok {
			t.Fatal("not sent")
		}
		s := &session{}
		s.orf.rx = map[afiSafi]bool{famIPv4: true}
		s.orf.lists = map[afiSafi][]orfEntry{famIPv4: list}
		for k := 0; k < 300; k++ {
			p := randomORF(rnd, false, 1)[0].Prefix
			if len(es) > 0 && k%2 == 0 { // near an entry
				e := pfx(es[rnd.Intn(len(es))].Prefix)
				p = netip.PrefixFrom(e.Addr(), e.Bits()+rnd.Intn(33-e.Bits()))
			}
			want := len(es) > 0 && pol.PrefixListPermits("L", p)
			if got := s.orfPermits(prefixNLRI(p)); got != want {
				t.Fatalf("%s: orf %v, prefix-list %v\n%+v", p, got, want, es)
			}
		}
	}
}

// livePair runs two speakers over loopback TCP; change edits the configurations.
func livePair(t *testing.T, change func(a, b *BGPConfig), pa, pb *PolicyConfig) (a, b *BGP) {
	t.Helper()
	la, lb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
	ca := &BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(la), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: lb, LocalAddress: "127.0.0.1", Families: []string{"ipv4"}}}}
	cb := &BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(lb), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, Families: []string{"ipv4"}}}}
	change(ca, cb)
	start := func(c *BGPConfig, id string, pc *PolicyConfig) *BGP {
		x, err := newBGP(c, ip(id), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		x.log, x.pol = discardLogger(), mustPolicy(t, pc)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go x.Run(ctx)
		return x
	}
	return start(ca, "1.1.1.1", pa), start(cb, "2.2.2.2", pb)
}

// received is what a neighbor sent, before the inbound policy.
func received(b *BGP) (out []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.sessions {
		for k := range s.adjIn {
			out = append(out, k.n.Prefix.String())
		}
	}
	slices.Sort(out)
	return out
}

func TestORFLive(t *testing.T) {
	t.Parallel()
	list := func(p string) *PolicyConfig {
		return &PolicyConfig{PrefixLists: map[string][]PrefixListEntry{"WANT": {{Seq: 5, Action: "permit", Prefix: p, LE: 24}}}}
	}
	a, b := livePair(t, func(a, b *BGPConfig) {
		a.Networks = []string{"198.51.100.0/24", "203.0.113.0/24", "10.1.0.0/16"}
		a.Neighbors[0].AFOptions = map[string]NeighborAFOptions{"ipv4": {ORF: "receive"}}
		b.Neighbors[0].AFOptions = map[string]NeighborAFOptions{"ipv4": {ORF: "send"}}
		b.Neighbors[0].PrefixListIn, b.Neighbors[0].SoftReconfigIn = "WANT", true
	}, nil, list("198.51.100.0/22"))
	is := func(what string, want ...string) {
		t.Helper()
		waitFor(t, 10*time.Second, what, func() bool { return slices.Equal(received(b), want) })
	}
	is("the filtered table", "198.51.100.0/24")
	st := a.NeighborStatus()[0].ORF["ipv4-unicast"]
	if !st.Receive || st.Send || st.Received != 1 || st.Waiting {
		t.Fatalf("status %+v", st)
	}
	ls, err := a.ReceivedORF("127.0.0.2")
	if err != nil || len(ls) != 1 || len(ls[0].Entries) != 1 || ls[0].Entries[0].Prefix != pfx("198.51.100.0/22") {
		t.Fatalf("%+v %v", ls, err)
	}
	// a changed list is sent and the neighbor withdraws and adds, without a reset
	b.ApplyPolicy(b.cfg, mustPolicy(t, list("203.0.113.0/24")))
	is("the table of the new list", "203.0.113.0/24")
	if err := b.ClearPrefixFilter("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := a.ClearPrefixFilter("127.0.0.2"); err == nil {
		t.Fatal("nothing to send, but no error")
	}
	if n := b.NeighborStatus()[0]; n.State != "Established" || n.LastError != "" {
		t.Fatalf("the session was reset: %+v", n)
	}
}

// ---------------------------------------------------------------- AIGP

func TestAIGPSelection(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{})
	n := prefixNLRI(pfx("198.51.100.0/24"))
	for i := range r.s {
		r.s[i].peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {AIGP: i != 3}}
	}
	in := func(i int, aigp uint64, has bool) {
		a := r.attrs(i, 100)
		a.ASPath = []asSegment{{asSequence, []uint32{uint32(65100 + i)}}}
		if i == 1 {
			a.ASPath[0].ASNs = append(a.ASPath[0].ASNs, 65200) // a longer path
		}
		a.AIGP, a.HasAIGP = aigp, has
		r.b.importPath(r.s[i], n, 0, a, nil)
	}
	best := func() int { return r.b.dests[n].best.src.ifindex - 11 }
	in(0, 0, false)
	in(1, 500, true)
	if best() != 1 {
		t.Fatal("a route with AIGP beats one without, whatever its AS path")
	}
	in(0, 400, true)
	if best() != 0 {
		t.Fatal("the lower metric wins")
	}
	in(3, 1, true)
	if best() != 0 {
		t.Fatal("AIGP accepted from a neighbor that is not enabled")
	}
	r.b.cfg.AIGPIgnore = true
	in(0, 0, false)
	if best() == 1 {
		t.Fatal("compared in spite of bestpath aigp ignore")
	}
}

func TestAIGPExport(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{})
	n := prefixNLRI(pfx("198.51.100.0/24"))
	a := r.attrs(2, 100)
	a.AIGP, a.HasAIGP = 100, true
	x := &bgpPath{NLRI: n, Attrs: a, src: r.s[2], igp: 30}
	out := func(o NeighborAFOptions) *pathAttrs {
		r.s[3].peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": o}
		return r.b.exportAttrs(r.s[3], x)
	}
	if got := out(NeighborAFOptions{AIGP: true}); !got.HasAIGP || got.AIGP != 130 {
		t.Fatalf("next hop self must add its own metric: %+v", got)
	}
	if got := out(NeighborAFOptions{}); got.HasAIGP {
		t.Fatal("sent to a neighbor that is not enabled")
	}
	if got := out(NeighborAFOptions{AIGPSendMED: true}); got.HasAIGP || !got.HasMED || got.MED != 130 {
		t.Fatalf("send med: %+v", got)
	}
	r.b.pol = mustPolicy(t, &PolicyConfig{RouteMaps: map[string][]RouteMapEntry{"M": {{Seq: 10, Action: "permit", Set: RouteMapSet{AIGP: "7"}}}, "I": {{Seq: 10, Action: "permit", Set: RouteMapSet{AIGP: "igp-metric"}}}}})
	r.s[3].peer.cfg.RouteMapOut = "M"
	if got := out(NeighborAFOptions{AIGP: true}); got.AIGP != 7 {
		t.Fatalf("a metric set by the route-map is sent as it is: %+v", got)
	}
	r.s[3].peer.cfg.RouteMapOut = "I"
	if got := out(NeighborAFOptions{AIGP: true}); got.AIGP != 30 {
		t.Fatalf("igp-metric: %+v", got)
	}
	if aigpAdd(1<<64-1, 5) != 1<<64-1 {
		t.Fatal("overflow")
	}
}

// ---------------------------------------------------------------- table-map, backdoor, unsuppress-map, best external

func TestTableMapAndBackdoor(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{TableMap: "TM"})
	r.b.pol = mustPolicy(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"P": {{Seq: 5, Action: "permit", Prefix: "198.51.100.0/24"}}},
		RouteMaps:   map[string][]RouteMapEntry{"TM": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "P"}, Set: RouteMapSet{Tag: u32(77), Metric: "5"}}}}})
	r.add(2, "198.51.100.0/24", 100)
	r.add(2, "203.0.113.0/24", 100)
	x, y := selected(r.b.mrib, "198.51.100.0/24"), selected(r.b.mrib, "203.0.113.0/24")
	if x == nil || x.Tag != 77 || x.Metric != 5 || y == nil {
		t.Fatalf("%+v %+v", x, y)
	}
	if a := r.b.exportAttrs(r.s[3], r.b.dests[prefixNLRI(pfx("198.51.100.0/24"))].best); a.HasMED && a.MED == 5 {
		t.Fatal("the table-map changed what is advertised")
	}
	reconf := func(f func(c *BGPConfig)) {
		old := *r.b.cfg
		c := old
		f(&c)
		*r.b.cfg = c
		r.b.extrasChanged(&old, r.b.cfg)
	}
	reconf(func(c *BGPConfig) {
		c.AFOptions = map[string]BGPAFOptions{"ipv4": {TableMap: "TM", TableMapFilter: true}}
	})
	if selected(r.b.mrib, "203.0.113.0/24") != nil || selected(r.b.mrib, "198.51.100.0/24") == nil {
		t.Fatal("filter")
	}
	if r.b.dests[prefixNLRI(pfx("203.0.113.0/24"))].best == nil {
		t.Fatal("the filter must leave BGP's own table alone")
	}
	r.b.mrib.Set(&Route{Prefix: pfx("203.0.113.0/24"), Proto: "ospf", NextHop: ip("192.0.2.3"), Distance: 110})
	reconf(func(c *BGPConfig) { c.AFOptions = nil })
	if got := selected(r.b.mrib, "203.0.113.0/24"); got.Proto != "bgp" {
		t.Fatalf("%+v", got)
	}
	reconf(func(c *BGPConfig) { c.Backdoor = []string{"203.0.113.0/24"} })
	if got := selected(r.b.mrib, "203.0.113.0/24"); got.Proto != "ospf" {
		t.Fatalf("backdoor: %+v", got)
	}
	r.b.mrib.Delete("ospf", pfx("203.0.113.0/24"))
	if got := selected(r.b.mrib, "203.0.113.0/24"); got == nil || got.Proto != "bgp" || got.Distance != distIBGP {
		t.Fatalf("without the IGP the BGP route forwards: %+v", got)
	}
}

func TestUnsuppressMap(t *testing.T) {
	b, se, si := softBGP(t, &PolicyConfig{
		PrefixLists: map[string][]PrefixListEntry{"P": {{Seq: 5, Action: "permit", Prefix: "198.51.100.0/24"}}},
		RouteMaps:   map[string][]RouteMapEntry{"U": {{Seq: 10, Action: "permit", Match: RouteMapMatch{PrefixList: "P"}, Set: RouteMapSet{Metric: "9"}}}}}, NeighborConfig{})
	b.cfg.Aggregates = []AggregateConfig{{Prefix: "198.51.100.0/22", SummaryOnly: true}}
	b.initAggregates()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range []string{"198.51.100.0/24", "198.51.101.0/24"} {
		b.addPath(si, prefixNLRI(pfx(p)), &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100}, nil)
	}
	sent := func(p string) bool { _, ok := se.adjOut[prefixNLRI(pfx(p))]; return ok }
	if sent("198.51.100.0/24") || !sent("198.51.100.0/22") {
		t.Fatal("aggregation does not work here")
	}
	se.peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {UnsuppressMap: "U"}}
	b.softOut(se)
	if !sent("198.51.100.0/24") || sent("198.51.101.0/24") || !sent("198.51.100.0/22") {
		t.Fatalf("sent %v", se.adjOut)
	}
	if a := b.exportAttrs(se, b.dests[prefixNLRI(pfx("198.51.100.0/24"))].best); a.MED != 9 {
		t.Fatalf("the map's changes are lost: %+v", a)
	}
}

func TestBestExternal(t *testing.T) {
	const p = "198.51.100.0/24"
	n := prefixNLRI(pfx(p))
	r := newPICRig(t, BGPAFOptions{SelectBestExternal: true})
	r.add(0, p, 200) // the best path is internal
	r.add(2, p, 100)
	d := r.b.dests[n]
	if d.best.src != r.s[0] || d.ext == nil || d.ext.src != r.s[2] {
		t.Fatalf("%+v", d)
	}
	gets := func(i int) *bgpPath {
		if a := r.b.exportAttrs(r.s[i], r.b.exportChoice(r.s[i], n, d.best)); a == nil {
			return nil
		}
		return r.b.exportChoice(r.s[i], n, d.best)
	}
	if gets(0) != d.ext || gets(1) != d.ext {
		t.Fatal("internal neighbors must get the external path")
	}
	if gets(3) != d.best {
		t.Fatal("external neighbors get the best path")
	}
	if _, ok := r.s[1].adjOut[n]; !ok {
		t.Fatal("not sent")
	}
	r.del(2, p)
	if _, ok := r.s[1].adjOut[n]; ok || d.ext != nil {
		t.Fatal("not withdrawn")
	}
	// per neighbor, found when its session comes up
	r = newPICRig(t, BGPAFOptions{})
	r.add(0, p, 200)
	r.add(2, p, 100)
	r.s[1].peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {BestExternal: true}}
	r.b.extStart(r.s[1])
	if _, ok := r.s[1].adjOut[n]; !ok {
		t.Fatal("not sent to the neighbor that asks for it")
	}
	if _, ok := r.s[0].adjOut[n]; ok {
		t.Fatal("sent to one that does not")
	}
}

// ---------------------------------------------------------------- slow peers

func TestSlowPeer(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{})
	b, s := r.b, r.s[3]
	s.qsig = make(chan struct{}, 1)
	b.cfg.SlowPeer = &BGPSlowPeer{Detect: "on", Threshold: 60, Split: "dynamic"}
	now := time.Now()
	flap := func(times int) {
		for i := 0; i < times; i++ {
			r.del(2, "198.51.100.0/24")
			r.add(2, "198.51.100.0/24", 100)
		}
	}
	drain := func() {
		q, at := s.takeQueue()
		for i := range q {
			s.written(q, at, i)
		}
	}
	flap(10)
	if b.slowScan(now); s.slow.slow {
		t.Fatal("slow already")
	}
	before := len(s.queue)
	b.slowScan(now.Add(2 * time.Minute))
	if st := b.slowStatus(s, now.Add(2*time.Minute)); !s.slow.slow || !st.Slow || st.Times != 1 || st.Messages != before {
		t.Fatalf("not detected: %+v", st)
	}
	flap(50)
	if len(s.queue) != before || len(s.slow.pending) != 1 {
		t.Fatalf("%d messages queued for a slow peer, %d prefixes wait", len(s.queue)-before, len(s.slow.pending))
	}
	r.add(2, "203.0.113.0/24", 100)
	r.del(2, "198.51.100.0/24")
	drain()
	b.slowFlush(s)
	if _, ok := s.adjOut[prefixNLRI(pfx("203.0.113.0/24"))]; !ok || len(s.adjOut) != 1 || len(s.queue) != 2 {
		t.Fatalf("after draining: %d messages, sent %v", len(s.queue), s.adjOut)
	}
	drain()
	if b.slowScan(now.Add(3 * time.Minute)); s.slow.slow {
		t.Fatal("not recovered")
	}
	// others are not affected at any time, and off means off
	b.cfg.SlowPeer = nil
	flap(3)
	b.slowScan(now.Add(time.Hour))
	if s.slow.slow || s.slow.pending != nil {
		t.Fatal("detected without the command")
	}
	s.peer.cfg.SlowPeer = &BGPSlowPeer{Split: "static"}
	n := len(s.queue)
	if flap(5); len(s.queue) != n || len(s.slow.pending) != 1 {
		t.Fatal("static: later changes are merged from the start")
	}
}

// ---------------------------------------------------------------- suppress-fib-pending

// slowFIB answers what the test says.
type slowFIB struct {
	fakeFIB
	err map[netip.Prefix]error
}

func (f *slowFIB) Replace(r *Route) error {
	if err := f.err[r.Prefix]; err != nil {
		return err
	}
	return f.fakeFIB.Replace(r)
}

func TestSuppressFIBPending(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{})
	fib := &slowFIB{fakeFIB{map[netip.Prefix]Route{}}, map[netip.Prefix]error{}}
	r.b.mrib = newMainRIB(fib)
	for i := range r.link {
		r.connected(i, true)
	}
	r.b.cfg.SuppressFIBPending = true
	r.b.mrib.TrackFIB(true)
	ok, bad, later, skip := pfx("198.51.100.0/24"), pfx("203.0.113.0/24"), pfx("203.0.113.0/25"), pfx("203.0.113.128/25")
	fib.err[bad], fib.err[later], fib.err[skip] = errors.New("refused"), errFIBPending, errFIBSkipped
	for _, p := range []netip.Prefix{ok, bad, later, skip} {
		r.add(2, p.String(), 100)
	}
	sent := func(p netip.Prefix) bool { _, on := r.s[3].adjOut[prefixNLRI(p)]; return on }
	if !sent(ok) || sent(bad) || sent(later) || !sent(skip) {
		t.Fatalf("sent %v", r.s[3].adjOut)
	}
	if p, f := r.b.fibPendingCount(); p != 1 || f != 1 {
		t.Fatal(p, f)
	}
	delete(fib.err, bad)
	delete(fib.err, later)
	r.b.mrib.RetryFailed()
	r.b.mrib.mu.Lock()
	r.b.mrib.syncFIB(r.b.mrib.table[later], later, r.b.mrib.table[later].sel) // what ResyncMPLS does for a VPN route
	r.b.mrib.mu.Unlock()
	if n := r.b.fibScan(); n != 2 || !sent(bad) || !sent(later) {
		t.Fatalf("%d changed, sent %v", n, r.s[3].adjOut)
	}
	// installed, then refused: withdrawn. Installed, then pending again: left alone
	fib.err[bad], fib.err[later] = errors.New("refused"), errFIBPending
	r.add(2, bad.String(), 150)
	r.del(2, bad.String())
	r.add(2, bad.String(), 100)
	r.b.mrib.mu.Lock()
	r.b.mrib.reprogram(bad, &ribEntry{inst: &Route{Prefix: bad}})
	e := r.b.mrib.table[later]
	e.inst = nil
	r.b.mrib.syncFIB(e, later, e.sel)
	r.b.mrib.mu.Unlock()
	r.b.fibScan()
	if sent(bad) || !sent(later) {
		t.Fatalf("sent %v", r.s[3].adjOut)
	}
	// off again: everything goes out
	old := *r.b.cfg
	c := old
	c.SuppressFIBPending = false
	*r.b.cfg = c
	r.b.extrasChanged(&old, r.b.cfg)
	if !sent(bad) || !sent(later) {
		t.Fatalf("sent %v", r.s[3].adjOut)
	}
}

// ---------------------------------------------------------------- link bandwidth

func TestBWWeights(t *testing.T) {
	for _, c := range []struct {
		bw   []float64
		want []uint8
	}{{[]float64{1e9, 1e9}, []uint8{1, 1}}, {[]float64{10e9, 1e9}, []uint8{10, 1}}, {[]float64{3e6, 2e6}, []uint8{3, 2}},
		{[]float64{100e9, 1}, []uint8{255, 1}}, {[]float64{0, 0}, nil}} {
		if got := bwWeights(c.bw); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v, want %v", c.bw, got, c.want)
		}
	}
	rnd := rand.New(rand.NewSource(3))
	for i := 0; i < 500; i++ {
		bw := []float64{1 + rnd.Float64()*9, 1 + rnd.Float64()*9, 1 + rnd.Float64()*9}
		w := bwWeights(bw)
		for k := range bw {
			if want, got := bw[k]/bw[0], float64(w[k])/float64(w[0]); got < want*0.9 || got > want*1.1 {
				t.Fatalf("%v: %v", bw, w)
			}
		}
	}
}

func TestDMZLinkBandwidth(t *testing.T) {
	speeds := map[int]uint32{13: 1000, 14: 3000}
	old := ifaceSpeed
	ifaceSpeed = func(i int) uint32 { return speeds[i] }
	defer func() { ifaceSpeed = old }()
	const p = "198.51.100.0/24"
	n := prefixNLRI(pfx(p))
	r := newPICRig(t, BGPAFOptions{DMZLinkBW: true})
	r.b.cfg.MaximumPathsEBGP, r.b.cfg.ASPathMultipathRelax = 4, true
	in := func(i int) { r.b.importPath(r.s[i], n, 0, r.attrs(i, 100), nil) }
	for _, i := range []int{2, 3} {
		r.s[i].peer.cfg.AFOptions = map[string]NeighborAFOptions{"ipv4": {DMZLinkBW: true}}
		in(i)
	}
	got := r.fib.routes[pfx(p)]
	if len(got.Alt) != 1 || got.Weight != 1 || got.Alt[0].Weight != 3 {
		t.Fatalf("installed %+v", got)
	}
	// internal neighbors get the sum when this router is the next hop, others nothing
	r.s[0].peer.cfg.NextHopSelf = true
	best := r.b.dests[n].best
	if a := r.b.exportAttrs(r.s[0], best); a == nil || len(a.ExtCommunities) != 1 {
		t.Fatalf("%+v", a)
	} else if v, _ := a.linkBW(); v != 4000e6/8 {
		t.Fatalf("cumulative bandwidth %v", v)
	}
	if a := r.b.exportAttrs(r.s[1], best); a == nil {
		t.Fatal("not exported")
	} else if v, _ := a.linkBW(); v != 1000e6/8 {
		t.Fatalf("next hop unchanged: %v, want the path's own", v)
	}
	if a := r.b.exportAttrs(r.s[3], best); a != nil && len(a.ExtCommunities) != 0 {
		t.Fatalf("a non-transitive community left the AS: %+v", a.ExtCommunities)
	}
	// one path without a bandwidth: equal shares
	r.s[3].peer.cfg.AFOptions = nil
	in(3)
	if got := r.fib.routes[pfx(p)]; len(got.Alt) != 1 || got.Weight != 0 || got.Alt[0].Weight != 0 {
		t.Fatalf("installed %+v", got)
	}
}

// A next hop behind two gateways splits its share, and one gateway of two next hops
// gets both.
func TestWeightedNextHopsResolve(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	testConnected(m, "192.0.2.0/24")
	gw := func(i int) PathNH { return PathNH{Addr: ip(fmt.Sprintf("192.0.2.%d", i))} }
	m.Set(&Route{Prefix: pfx("10.0.0.1/32"), Proto: "ospf", NextHop: ip("192.0.2.1"), Alt: []PathNH{gw(2)}, Distance: 110})
	m.Set(&Route{Prefix: pfx("10.0.0.2/32"), Proto: "ospf", NextHop: ip("192.0.2.2"), Distance: 110})
	m.Set(&Route{Prefix: pfx("198.51.100.0/24"), Proto: "bgp", NextHop: ip("10.0.0.1"), Weight: 2, Distance: 200, Alt: []PathNH{{Addr: ip("10.0.0.2"), Weight: 1}}})
	got := fib.routes[pfx("198.51.100.0/24")]
	if len(got.Alt) != 1 || got.NextHop != ip("192.0.2.1") || got.Weight != 1 || got.Alt[0].Weight != 2 {
		t.Fatalf("%+v", got) // .1 has half of 2; .2 the other half and 1
	}
}

// Sessions with ADD-PATH hold several paths of a prefix from one neighbor: all of them
// go with the session.
func TestSessionDownRemovesEveryPath(t *testing.T) {
	r := newPICRig(t, BGPAFOptions{})
	n := prefixNLRI(pfx("198.51.100.0/24"))
	r.b.mu.Lock()
	for id := uint32(1); id <= 3; id++ {
		r.b.addPathID(r.s[2], n, id, r.attrs(2, 100+id), nil)
	}
	r.b.mu.Unlock()
	r.b.sessionDown(r.s[2])
	if d := r.b.dests[n]; d != nil {
		t.Fatalf("%d paths left", len(d.paths))
	}
}

// ---------------------------------------------------------------- show and clear

func TestCLIBGPExtras(t *testing.T) {
	aigp := uint64(130)
	mux := http.NewServeMux()
	j := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(v) })
	}
	var cleared []string
	mux.HandleFunc("POST /api/bgp/clear", func(w http.ResponseWriter, r *http.Request) {
		cleared = append(cleared, r.URL.Query().Get("neighbor")+" "+r.URL.Query().Get("mode"))
		json.NewEncoder(w).Encode("ok")
	})
	j("/api/system", map[string]any{"RouterID": "1.1.1.1", "ASN": 65000})
	j("/api/bgp/neighbors", []BGPNeighborStatus{{Address: "192.0.2.2", RemoteAS: 65002, Type: "ebgp", State: "Established",
		Families: []string{"ipv4-unicast"}, Slow: &BGPNeighborSlow{Slow: true, Since: "5m0s", Times: 2, Threshold: 60, Split: "dynamic", Oldest: "6m0s", Messages: 40, Bytes: 9000, Pending: 7, Merged: 100},
		ORF: map[string]BGPNeighborORF{"ipv4-unicast": {Send: true, Receive: true, Sent: 3, Received: 2}}}})
	j("/api/bgp/prefix-filter", []ORFList{{"ipv4-unicast", []orfEntry{{Seq: 5, Prefix: pfx("198.51.100.0/22"), LE: 24}, {Seq: 10, Deny: true, Prefix: pfx("0.0.0.0/0"), GE: 1}}}})
	j("/api/bgp/rib", []BGPRouteStatus{
		{Family: "ipv4-unicast", Prefix: "198.51.100.0/24", Best: true, NextHop: "192.0.2.34", From: "192.0.2.34", ASPath: "65002", Origin: "i", AIGP: &aigp, FIB: "pending"},
		{Family: "ipv4-unicast", Prefix: "198.51.100.0/24", Backup: true, NextHop: "192.0.2.50", From: "192.0.2.50", ASPath: "65003", Origin: "i"},
		{Family: "ipv4-unicast", Prefix: "198.51.100.0/24", BestExternal: true, NextHop: "192.0.2.51", From: "192.0.2.51", ASPath: "65004", Origin: "i"}})
	j("/api/rib", []RIBEntry{{Route: Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("192.0.2.34"), Proto: "bgp", Distance: 20,
		Backup: &Route{NextHop: ip("192.0.2.50")}}, Selected: true, FIB: true, Iface: "eth1", BackupIface: "eth2", BackupActive: true}})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	out := &strings.Builder{}
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: out, host: "r1", clock: func() time.Time { return testNow }}

	wantLines(t, cliRun(t, c, out, "show ip bgp neighbors 192.0.2.2"),
		"Slow peer: slow for 5m0s (detection threshold 60 s, split-update-group dynamic), detected 2 time(s)",
		"Output queue: 40 messages, 9000 bytes, oldest 6m0s", "7 prefixes wait for the queue to drain, 100 updates replaced",
		"Outbound route filter, prefix-list, IPv4 Unicast: send (3 entries), receive (2 entries) negotiated")
	wantLines(t, cliRun(t, c, out, "show ip bgp summary slow"), "192.0.2.2", "5m0s")
	wantLines(t, cliRun(t, c, out, "show ip bgp neighbors 192.0.2.2 received prefix-filter"),
		"seq 5 permit 198.51.100.0/22 le 24", "seq 10 deny 0.0.0.0/0 ge 1")
	wantLines(t, cliRun(t, c, out, "show ip bgp"), "*>", "*b", "*x")
	wantLines(t, cliRun(t, c, out, "show ip bgp 198.51.100.0/24"), "Accumulated IGP metric (AIGP): 130",
		"installation in the forwarding table pending", "backup", "best-external")
	wantLines(t, cliRun(t, c, out, "show ip route"), "via 192.0.2.34, eth1", "Backup via 192.0.2.50, eth2, in use")
	wantLines(t, cliRun(t, c, out, "show ip route 198.51.100.0/24"), "Routing entry for 198.51.100.0/24", "    Backup via 192.0.2.50, eth2, in use")
	cliRun(t, c, out, "clear ip bgp 192.0.2.2 in prefix-filter")
	cliRun(t, c, out, "clear ip bgp * slow")
	if !slices.Equal(cleared, []string{"192.0.2.2 prefix-filter", "* slow"}) {
		t.Fatalf("%q", cleared)
	}
}

// A CE route behind a preferred one of another PE is still offered to the VPN, unless
// that route has this VRF's own route distinguisher.
func TestBestExternalVRF(t *testing.T) {
	for _, c := range []struct {
		rd   string
		want bool
	}{{"65000:9", true}, {"65000:1", false}} {
		rig := newVRFRig(t, VRFConfig{Name: "red", RD: "65000:1", RouteTargets: []string{"65000:100"}}, nil)
		rig.v.bgp.cfg.AFOptions = map[string]BGPAFOptions{"ipv4": {SelectBestExternal: true}}
		p := pfx("198.51.100.0/24")
		rd, _ := parseRD(c.rd)
		a := peAttrs("65000:100")
		a.LocalPref = 300
		rig.global.mu.Lock()
		rig.global.importPath(rig.pe, nlri{Fam: famVPNv4, RD: rd, Prefix: p}, 0, a, mplsLabelField(2001, true))
		rig.global.mu.Unlock()
		rig.m.drain()
		rig.v.bgp.mu.Lock()
		rig.v.bgp.addPath(rig.ce, prefixNLRI(p), ceAttrs(), nil)
		rig.v.bgp.mu.Unlock()
		rig.m.drain()
		own := nlri{Fam: famVPNv4, RD: rig.v.p.rd, Prefix: p}
		d := rig.global.dests[own]
		got := d != nil && slices.ContainsFunc(d.paths, func(x *bgpPath) bool { return x.isLocal() })
		if got != c.want {
			t.Errorf("RD %s: exported %v, want %v", c.rd, got, c.want)
		}
	}
}
