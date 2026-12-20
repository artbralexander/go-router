package main

import (
	"bytes"
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestBGPLUCodec(t *testing.T) {
	for _, tc := range []struct {
		f     afiSafi
		p, nh string
	}{
		{famLU4, "192.0.2.128/25", "10.0.0.1"},
		{famLU6, "2001:db8:1::/65", "2001:db8::1"},
		{famLU4, "0.0.0.0/0", "10.0.0.1"},
		{famLU6, "2001:db8::1/128", "2001:db8::2"},
	} {
		n := nlri{Fam: tc.f, Prefix: pfx(tc.p)}
		a := &pathAttrs{NextHop: ip(tc.nh)}
		l := mplsLabelField(12345, true)
		raw := encodeMPUpdate(tc.f, a, []nlri{n}, nil, true, func(nlri) []byte { return l })
		u, err := decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil || u.MPReach == nil || len(u.MPReach.NLRI) != 1 || u.MPReach.NLRI[0] != n || !bytes.Equal(u.MPReach.labels[n], l) || u.MPReach.NextHop != a.NextHop {
			t.Fatalf("%s reach: %v %+v", tc.p, err, u)
		}
		raw = encodeMPUpdate(tc.f, nil, nil, []nlri{n}, true, nil)
		u, err = decodeUpdate(raw[bgpHeaderLen:], true)
		if err != nil || u.MPUnreach == nil || len(u.MPUnreach.NLRI) != 1 || u.MPUnreach.NLRI[0] != n {
			t.Fatalf("%s withdraw: %v %+v", tc.p, err, u)
		}
	}
	for _, bad := range [][]byte{{23, 0, 0, 1}, {24, 0, 0}, {57, 0, 0, 1, 1, 1, 1, 1, 1}, {25, 0, 0, 1}} {
		if _, err := decodeMPNLRI(famLU4, bad, map[nlri][]byte{}); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestBGPLULabels(t *testing.T) {
	for _, f := range []afiSafi{famLU4, famLU6} {
		for v := uint32(0); v <= 16; v++ {
			want := v == 16 || v == 3 || v == 0 && f == famLU4 || v == 2 && f == famLU6
			if validLU(f, mplsLabelField(v, true)) != want {
				t.Fatalf("family %s label %d", f, v)
			}
		}
	}
	s := &session{peer: &Peer{}}
	b := &BGP{}
	n := nlri{Fam: famIPv4, Prefix: pfx("203.0.113.0/24")}
	best := &bgpPath{src: &session{}, Attrs: &pathAttrs{NextHop: ip("192.0.2.2")}, extra: mplsLabelField(222, true)}
	if !bytes.Equal(b.luLabel(s, famLU4, n, best.Attrs, best), best.extra) {
		t.Fatal("reflection lost label")
	}
	// next hop self: a label of our own that swaps to the received one
	got := labelsFromField(b.luLabel(s, famLU4, n, &pathAttrs{NextHop: ip("192.0.2.1")}, best))
	if len(got) != 1 || got[0] < 16 || got[0] == 222 {
		t.Fatalf("next-hop-self label %v", got)
	}
	if e := b.lbl.snapshot(); len(e) != 1 || e[0].Label != got[0] || e[0].NH != ip("192.0.2.2") || !slices.Equal(e[0].Out, []uint32{222}) {
		t.Fatalf("binding %+v", e)
	}
	if !bytes.Equal(b.luLabel(s, famLU4, n, &pathAttrs{NextHop: ip("192.0.2.1")}, &bgpPath{Attrs: &pathAttrs{}}), mplsLabelField(3, true)) {
		t.Fatal("a local route is not implicit null")
	}
}

func TestBGPLUIOS(t *testing.T) {
	c, err := parseIOS(`router-id 1.1.1.1
router bgp 65001
 neighbor 10.40.0.2 remote-as 65007
 address-family ipv4 unicast
  neighbor 10.40.0.2 activate
  neighbor 10.40.0.2 send-label
 exit-address-family
 address-family ipv6 unicast
  neighbor 10.40.0.2 send-label explicit-null
 exit-address-family
end
`)
	if err != nil {
		t.Fatal(err)
	}
	n := c.BGP.Neighbors[0]
	if n.wireFamily(famIPv4) != famLU4 || n.wireFamily(famIPv6) != famLU6 || n.SendLabel["ipv6"] != "explicit-null" {
		t.Fatal(n)
	}
	s := renderIOS(c)
	d, err := parseIOS(s)
	if err != nil || !reflect.DeepEqual(c, d) {
		t.Fatalf("round trip: %v %s", err, s)
	}
	n.SendLabel["ipv4"] = "bad"
	if checkNeighbor("test", n) == nil {
		t.Error("invalid mode accepted")
	}
}

func TestBGPLUForwarding(t *testing.T) {
	fib := &fakeFIB{routes: map[netip.Prefix]Route{}}
	m := newMainRIB(fib)
	m.Set(&Route{Proto: "connected", Prefix: pfx("10.0.0.0/24"), Ifindex: 2})
	m.Set(&Route{Proto: "ospf", Prefix: pfx("192.0.2.1/32"), NextHop: ip("10.0.0.1"), Ifindex: 2})
	m.labeler = func(netip.Prefix, netip.Addr) (uint32, bool) { return 55, true }
	b, err := newBGP(&BGPConfig{ASN: 65001}, ip("1.1.1.1"), m)
	if err != nil {
		t.Fatal(err)
	}
	s := &session{peer: &Peer{bgp: b, addr: ip("10.0.0.1"), cfg: NeighborConfig{RemoteAS: 65002}}, families: map[afiSafi]bool{famLU4: true}}
	n := nlri{Fam: famLU4, Prefix: pfx("203.0.113.0/24")}
	a := &pathAttrs{NextHop: ip("192.0.2.1"), ASPath: []asSegment{{asSequence, []uint32{65002}}}}
	for _, l := range []uint32{100, 200, 3} {
		u, err := decodeUpdate(encodeMPUpdate(famLU4, a, []nlri{n}, nil, true, func(nlri) []byte { return mplsLabelField(l, true) })[bgpHeaderLen:], true)
		if err != nil {
			t.Fatal(err)
		}
		b.handleUpdate(s, u)
		want := []uint32{55}
		if l != 3 {
			want = append(want, l)
		}
		if got := fib.routes[n.Prefix]; !slices.Equal(got.Labels, want) || s.nrecv != 1 {
			t.Fatalf("label %d: %+v prefixes %d", l, got, s.nrecv)
		}
	}
	b.handleUpdate(s, &bgpUpdateMsg{MPUnreach: &mpUnreach{Fam: famLU4, NLRI: []nlri{n}}})
	if m.Installed(n.Prefix) || s.nrecv != 0 {
		t.Fatal("stale binding after withdrawal")
	}
}

func TestBGPLULive(t *testing.T) {
	t.Parallel()
	port := freePort(t, "127.0.0.2")
	mk := func(local, peer string, asn, remote uint32, passive bool) *BGP {
		n := NeighborConfig{Address: peer, LocalAddress: local, RemoteAS: remote, Passive: passive, Port: port, Families: []string{"ipv4", "ipv6"}, SendLabel: map[string]string{"ipv4": "explicit-null", "ipv6": "explicit-null"}, NextHopIPv6: "2001:db8::1"}
		c := &BGPConfig{ASN: asn, HoldTime: 9, ConnectRetry: 1, Neighbors: []NeighborConfig{n}, Listen: local + ":" + strconv.Itoa(port)}
		if !passive {
			c.Networks = []string{"192.0.2.0/24", "2001:db8:123::/48"}
		}
		b, err := newBGP(c, ip(local), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	a, b := mk("127.0.0.1", "127.0.0.2", 65001, 65002, false), mk("127.0.0.2", "127.0.0.1", 65002, 65001, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Run(ctx)
	go a.Run(ctx)
	waitFor(t, 12*time.Second, "both labeled prefixes", func() bool {
		rows := b.RIBStatus()
		return len(rows) == 2 && rows[0].Labels == "0" && rows[1].Labels == "2"
	})
	a.mu.Lock()
	a.removePath(prefixNLRI(pfx("192.0.2.0/24")), nil)
	a.mu.Unlock()
	waitFor(t, 5*time.Second, "LU withdrawal", func() bool { return len(b.RIBStatus()) == 1 })
}
