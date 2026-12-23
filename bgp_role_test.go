package main

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBGPRoleOpen(t *testing.T) {
	for i, r := range bgpRoles {
		m := encodeOpen(&bgpOpenMsg{ASN: 65001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}, Roles: roleCapability(r)})
		o, err := decodeOpen(m[bgpHeaderLen:])
		if err != nil || !slices.Equal(o.Roles, []uint8{uint8(i)}) || roleText(o.Roles[0]) != r {
			t.Fatalf("%s: %+v %v", r, o, err)
		}
	}
	m := encodeOpen(&bgpOpenMsg{ASN: 65001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4}, Roles: []uint8{0, 3}})
	if o, err := decodeOpen(m[bgpHeaderLen:]); err != nil || len(o.Roles) != 2 {
		t.Fatal(o, err)
	}
	// the codes of RFC 9234 section 4.1
	if !slices.Equal(bgpRoles, []string{"provider", "rs-server", "rs-client", "customer", "peer"}) {
		t.Fatal(bgpRoles)
	}
}

func TestBGPRoleCheck(t *testing.T) {
	_, se, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	se.peer.bgp = &BGP{log: discardLogger()}
	for _, mine := range bgpRoles {
		for code := uint8(0); code < 7; code++ {
			se.peer.cfg.LocalRole = mine
			ok := se.checkRole(&bgpOpenMsg{Roles: []uint8{code}}) == nil
			if want := roleOther[mine] == roleText(code); ok != want {
				t.Errorf("we %s, neighbor %s: accepted %v", mine, roleText(code), ok)
			}
		}
		if se.checkRole(&bgpOpenMsg{}) != nil {
			t.Error("no role refused without strict-mode")
		}
		se.peer.cfg.LocalRoleStrict = true
		err := se.checkRole(&bgpOpenMsg{})
		if n, ok := err.(*notifyError); !ok || n.Code != 2 || n.Subcode != 11 {
			t.Error("strict-mode", err)
		}
		se.peer.cfg.LocalRoleStrict = false
		if se.checkRole(&bgpOpenMsg{Roles: []uint8{3, 0}}) == nil {
			t.Error("several roles accepted")
		}
	}
	se.peer.cfg.LocalRole = ""
	if se.checkRole(&bgpOpenMsg{Roles: []uint8{0}}) != nil {
		t.Error("without a role of our own there is nothing to compare")
	}
}

// Ingress rules (RFC 9234 section 5).
func TestOTCIngress(t *testing.T) {
	const other = 65077
	for _, c := range []struct {
		role string
		in   uint32 // 0: without the attribute
		used bool
		otc  uint32
	}{
		{roleProvider, 0, true, 0}, {roleProvider, aspaFrom, false, 0}, {roleProvider, other, false, 0},
		{roleRS, 0, true, 0}, {roleRS, aspaFrom, false, 0},
		{rolePeer, 0, true, aspaFrom}, {rolePeer, aspaFrom, true, aspaFrom}, {rolePeer, other, false, 0},
		{roleCustomer, 0, true, aspaFrom}, {roleCustomer, other, true, other},
		{roleRSClient, 0, true, aspaFrom}, {roleRSClient, other, true, other},
		{"", 0, true, 0}, {"", other, true, other},
	} {
		b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: c.role})
		attrs := func(otc uint32) *pathAttrs {
			a := pathAttrsOf(aspaFrom, 100)
			a.OTC, a.HasOTC = otc, otc != 0
			return a
		}
		n := prefixNLRI(pfx("10.1.0.0/16"))
		in := attrs(c.in)
		b.handleUpdate(se, &bgpUpdateMsg{Attrs: in, NLRI: []netip.Prefix{n.Prefix}})
		a6 := attrs(c.in)
		a6.NextHop = netip.Addr{}
		n6 := prefixNLRI(pfx("2001:db8:1::/48"))
		b.handleUpdate(se, &bgpUpdateMsg{Attrs: a6, MPReach: &mpReach{Fam: famIPv6, NextHop: ip("2001:db8::2"), NLRI: []nlri{n6}}})
		for _, k := range []nlri{n, n6} {
			d := b.dests[k]
			if (d != nil) != c.used {
				t.Errorf("role %q OTC %d %s: used %v", c.role, c.in, k.Prefix, d != nil)
				continue
			}
			if d != nil && (d.paths[0].Attrs.OTC != c.otc || d.paths[0].Attrs.HasOTC != (c.otc != 0)) {
				t.Errorf("role %q OTC %d %s: stored %d", c.role, c.in, k.Prefix, d.paths[0].Attrs.OTC)
			}
		}
		if in.OTC != c.in {
			t.Error("the received attributes were changed")
		}
		if want := 0; !c.used {
			if want = 2; len(se.leaks) != want || len(b.Leaks()) != want {
				t.Errorf("role %q OTC %d: %d leaks", c.role, c.in, len(se.leaks))
			}
			// sent again without the attribute: a normal route; withdrawn: forgotten
			b.handleUpdate(se, &bgpUpdateMsg{Attrs: attrs(0), NLRI: []netip.Prefix{n.Prefix}})
			b.handleUpdate(se, &bgpUpdateMsg{MPUnreach: &mpUnreach{Fam: famIPv6, NLRI: []nlri{n6}}})
			if len(se.leaks) != 0 || b.dests[n] == nil {
				t.Errorf("role %q: leaks left %v", c.role, se.leaks)
			}
		}
	}
	// a leak replaces a good route of the same neighbor
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider})
	n := prefixNLRI(pfx("10.1.0.0/16"))
	a := pathAttrsOf(aspaFrom)
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{n.Prefix}})
	l := a.clone()
	l.OTC, l.HasOTC = 9, true
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: l, NLRI: []netip.Prefix{n.Prefix}})
	if b.dests[n] != nil {
		t.Error("the leaked route left the earlier one in use")
	}
	if got := b.Leaks(); len(got) != 1 || !strings.Contains(got[0].Reason, "Only to Customer 9") || got[0].OTC != 9 {
		t.Errorf("%+v", got)
	}
	for _, st := range b.NeighborStatus() {
		if st.Address == "10.0.0.2" && (st.Role == nil || st.Role.Leaks != 1 || st.Role.Local != roleProvider) {
			t.Errorf("%+v", st.Role)
		}
	}
}

// Egress rules.
func TestOTCEgress(t *testing.T) {
	for _, c := range []struct {
		role string
		has  bool
		sent bool
		otc  uint32
	}{
		{roleProvider, false, true, 65000}, {roleProvider, true, true, 9},
		{roleRS, false, true, 65000}, {roleRS, true, true, 9},
		{rolePeer, false, true, 65000}, {rolePeer, true, false, 0},
		{roleCustomer, false, true, 0}, {roleCustomer, true, false, 0},
		{roleRSClient, false, true, 0}, {roleRSClient, true, false, 0},
		{"", false, true, 0}, {"", true, true, 9},
	} {
		for _, las := range []uint32{0, 65099} { // with local-as we are that AS to the neighbor
			b, se, si := policyBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: c.role, LocalAS: las})
			best := &bgpPath{NLRI: prefixNLRI(pfx("10.9.0.0/16")), src: si, Attrs: &pathAttrs{NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100, ASPath: seq(100)}}
			best.Attrs.OTC, best.Attrs.HasOTC = 9, c.has
			if !c.has {
				best.Attrs.OTC = 0
			}
			want := c.otc
			if want == 65000 && las != 0 {
				want = las
			}
			a := b.exportAttrs(se, best)
			if (a != nil) != c.sent {
				t.Errorf("role %q OTC %v: sent %v", c.role, c.has, a != nil)
			} else if a != nil && (a.OTC != want || a.HasOTC != (want != 0)) {
				t.Errorf("role %q OTC %v local-as %d: sent with %d", c.role, c.has, las, a.OTC)
			}
			// iBGP gets the attribute as it is
			ibgp := *best
			ibgp.src = se
			if a := b.exportAttrs(si, &ibgp); a == nil || a.HasOTC != c.has || a.OTC != best.Attrs.OTC {
				t.Errorf("to iBGP: %+v", a)
			}
		}
	}
	// default-originate
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider, DefaultOriginate: true})
	b.defaultOriginate(se)
	_, bodies := queued(se)
	if len(bodies) == 0 {
		t.Fatal("no default route sent")
	}
	if u, err := decodeUpdate(bodies[0], se.as4); err != nil || !u.Attrs.HasOTC || u.Attrs.OTC != 65000 {
		t.Fatalf("%+v %v", u, err)
	}
}

func TestOTCOnTheWire(t *testing.T) {
	a := pathAttrsOf(aspaFrom)
	a.OTC, a.HasOTC = 4200000001, true
	for _, partial := range []bool{false, true} {
		a.OTCPartial = partial
		raw := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.1.0.0/16")}}, true)
		u, err := decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil || u.Attrs.OTC != a.OTC || !u.Attrs.HasOTC || u.Attrs.OTCPartial != partial || len(u.Attrs.Unknown) != 0 {
			t.Fatalf("%+v %v", u, err)
		}
	}
	// AS 0 is a value, too: it is there, and it is not the neighbor's
	for _, v := range [][]byte{{}, {0, 0, 1}, {0, 0, 0, 0, 1}} {
		u, err := decodeUpdate(rawUpdate(goodAttrs7606(rawAttr7606{flagOptional | flagTransitive, attrOTC, v}), pfx("10.1.0.0/16")), true)
		if err != nil || u.Malformed == "" {
			t.Errorf("%v: %v %+v", v, err, u)
		}
	}
	u, err := decodeUpdate(rawUpdate(goodAttrs7606(rawAttr7606{flagOptional | flagTransitive, attrOTC, []byte{0, 0, 0, 0}}), pfx("10.1.0.0/16")), true)
	if err != nil || u.Malformed != "" || !u.Attrs.HasOTC || u.Attrs.OTC != 0 {
		t.Errorf("%v %+v", err, u)
	}
	b := a.clone()
	b.OTC++
	if attrsSame(a, b) {
		t.Error("a changed attribute looks like the same route")
	}
}

func TestBGPRoleIOS(t *testing.T) {
	const head = "router-id 1.1.1.1\nrouter bgp 65000\n"
	c, err := parseIOS(head + ` template peer-session TRANSIT
  local-role customer strict-mode
 exit-peer-session
 neighbor CUST peer-group
 neighbor CUST local-role provider
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 peer-group CUST
 neighbor 10.0.0.3 remote-as 65003
 neighbor 10.0.0.3 inherit peer-session TRANSIT
 neighbor 10.0.0.4 remote-as 65004
 neighbor 10.0.0.4 local-role rs-client
 neighbor 10.0.0.4 route-server
vrf definition red
 rd 1:1
router bgp 65000
 address-family ipv4 vrf red
  neighbor 10.1.0.2 remote-as 65010
  neighbor 10.1.0.2 local-role peer
end
`)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"provider false", "customer true", "rs-client false"} {
		e := c.BGP.effective(c.BGP.Neighbors[i])
		if got := e.LocalRole + " " + strconv.FormatBool(e.LocalRoleStrict); got != want {
			t.Errorf("neighbor %d: %s, want %s", i, got, want)
		}
	}
	text := renderIOS(c)
	wantLines(t, text, "  local-role customer strict-mode\n", " neighbor CUST local-role provider\n", " neighbor 10.0.0.4 local-role rs-client\n", "neighbor 10.1.0.2 local-role peer\n")
	if d, err := parseIOS(text); err != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(err, text)
	}
	for _, bad := range []string{
		" neighbor 10.0.0.2 remote-as 65000\n neighbor 10.0.0.2 local-role peer\n",
		" bgp confederation identifier 100\n bgp confederation peers 65002\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 local-role peer\n",
		" neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 local-role boss\n",
		" neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 route-server-client\n neighbor 10.0.0.2 local-role provider\n",
	} {
		if _, err := parseIOS(head + bad + "end\n"); err == nil {
			t.Error("accepted", bad)
		}
	}
}

// Two speakers over TCP: matching roles come up and mark the routes, a mismatch and a
// missing role in strict mode do not come up and say why.
func TestBGPRoleLive(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, roleA, roleB string, strictA bool) (a, b *BGP) {
		pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2")
		a, err := newBGP(&BGPConfig{ASN: 65001, Listen: "127.0.0.1:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.10.0.0/16"},
			Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.1", LocalRole: roleA, LocalRoleStrict: strictA}}}, ip("1.1.1.1"), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b, err = newBGP(&BGPConfig{ASN: 65002, Listen: "127.0.0.2:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.20.0.0/16"},
			Neighbors: []NeighborConfig{{Address: "127.0.0.1", RemoteAS: 65001, Passive: true, LocalRole: roleB}}}, ip("2.2.2.2"), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		a.log, b.log = discardLogger(), discardLogger()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go a.Run(ctx)
		go b.Run(ctx)
		return a, b
	}
	route := func(b *BGP, p string) *BGPRouteStatus {
		for _, r := range b.RIBStatus() {
			if r.Prefix == p {
				return &r
			}
		}
		return nil
	}
	t.Run("match", func(t *testing.T) {
		t.Parallel()
		a, b := run(t, roleProvider, roleCustomer, true)
		waitFor(t, 10*time.Second, "routes", func() bool { return route(a, "10.20.0.0/16") != nil && route(b, "10.10.0.0/16") != nil })
		if r := route(b, "10.10.0.0/16"); r.OTC != 65001 {
			t.Errorf("a customer's route from its provider: OTC %d", r.OTC)
		}
		if r := route(a, "10.20.0.0/16"); r.OTC != 0 {
			t.Errorf("a provider's route from its customer: OTC %d", r.OTC)
		}
		if st := a.NeighborStatus()[0].Role; st == nil || *st != (BGPNeighborRole{Local: roleProvider, Strict: true, Remote: roleCustomer}) {
			t.Errorf("%+v", st)
		}
	})
	t.Run("one side only", func(t *testing.T) {
		t.Parallel()
		a, b := run(t, rolePeer, "", false)
		waitFor(t, 10*time.Second, "routes", func() bool { return route(a, "10.20.0.0/16") != nil && route(b, "10.10.0.0/16") != nil })
		if r := route(a, "10.20.0.0/16"); r.OTC != 65002 {
			t.Errorf("OTC added on receipt: %d", r.OTC)
		}
		if r := route(b, "10.10.0.0/16"); r.OTC != 65001 {
			t.Errorf("OTC added on sending: %d", r.OTC)
		}
		if st := b.NeighborStatus()[0].Role; st == nil || st.Local != "" || st.Remote != rolePeer {
			t.Errorf("%+v", st)
		}
	})
	for name, c := range map[string]struct {
		a, b   string
		strict bool
	}{"mismatch": {roleProvider, roleProvider, false}, "strict": {roleCustomer, "", true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, b := run(t, c.a, c.b, c.strict)
			waitFor(t, 10*time.Second, "role mismatch", func() bool {
				return strings.Contains(strings.ToLower(a.NeighborStatus()[0].LastError+b.NeighborStatus()[0].LastError), "role mismatch")
			})
			if route(a, "10.20.0.0/16") != nil || route(b, "10.10.0.0/16") != nil {
				t.Error("routes exchanged")
			}
		})
	}
}
