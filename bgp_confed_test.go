package main

import (
	"context"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// confedRig: a member AS 65001 of confederation 100 with a confed peer (65002),
// an iBGP peer and a true eBGP peer (AS 200).
func confedRig(t *testing.T) (b *BGP, confed, ibgp, ext *session) {
	t.Helper()
	b, _, _ = policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	b.cfg = &BGPConfig{ASN: 65001, ConfedID: 100, ConfedPeers: []uint32{65002, 65003}}
	all := map[afiSafi]bool{famIPv4: true, famIPv6: true}
	mk := func(addr string, as uint32, ibg, cf bool) *session {
		return &session{peer: &Peer{addr: ip(addr), ibgp: ibg, confed: cf, cfg: NeighborConfig{RemoteAS: as}}, local4: ip("10.0.0.1"), families: all, adjOut: map[nlri]struct{}{}}
	}
	return b, mk("10.0.2.2", 65002, false, true), mk("10.0.1.2", 65001, true, false), mk("10.0.3.2", 200, false, false)
}

func seg(t byte, as ...uint32) asSegment { return asSegment{Type: t, ASNs: as} }

func TestConfedPeerKind(t *testing.T) {
	c := &BGPConfig{ASN: 65001, ConfedID: 100, ConfedPeers: []uint32{65002}}
	for _, x := range []struct {
		as          uint32
		ibgp, confd bool
	}{{65001, true, false}, {65002, false, true}, {200, false, false}, {100, false, false}} {
		if i, cf := peerKind(c, x.as); i != x.ibgp || cf != x.confd {
			t.Errorf("AS %d: ibgp=%v confed=%v", x.as, i, cf)
		}
	}
	if _, cf := peerKind(&BGPConfig{ASN: 1, ConfedPeers: []uint32{2}}, 2); cf {
		t.Error("peers without an identifier must not be confederation peers")
	}
}

func TestConfedOpenAS(t *testing.T) {
	b, _, _, _ := confedRig(t)
	confed, ibgp, ext := &Peer{confed: true}, &Peer{ibgp: true}, &Peer{}
	if b.openAS(confed) != 65001 || b.openAS(ibgp) != 65001 || b.openAS(ext) != 100 {
		t.Error("OPEN must carry the member AS inside the confederation and the identifier outside")
	}
	b.cfg.ConfedID = 0
	if b.openAS(ext) != 65001 {
		t.Error("no confederation: own AS")
	}
}

func TestConfedASPathHelpers(t *testing.T) {
	a := &pathAttrs{ASPath: []asSegment{seg(asConfedSequence, 65002, 65003), seg(asConfedSet, 65004, 65005), seg(asSequence, 300, 200), seg(asSet, 1, 2)}}
	if a.asPathLen() != 3 {
		t.Errorf("confederation segments must not count: %d", a.asPathLen())
	}
	if a.neighborAS() != 300 {
		t.Errorf("neighbor AS skips confederation segments: %d", a.neighborAS())
	}
	if s := a.asPathString(); s != "(65002 65003) [65004,65005] 300 200 {1,2}" {
		t.Errorf("string %q", s)
	}
	if (&pathAttrs{ASPath: []asSegment{seg(asConfedSequence, 65002)}}).neighborAS() != 0 {
		t.Error("only confed segments: no neighbor AS")
	}
	a.prependConfed(65009)
	if !reflect.DeepEqual(a.ASPath[0].ASNs, []uint32{65009, 65002, 65003}) {
		t.Errorf("prependConfed %v", a.ASPath[0])
	}
	a.stripConfed()
	if len(a.ASPath) != 2 || a.ASPath[0].Type != asSequence {
		t.Errorf("stripConfed %v", a.ASPath)
	}
	// a path beginning with a plain segment gets a new confed sequence
	p := &pathAttrs{ASPath: []asSegment{seg(asSequence, 200)}}
	p.prependConfed(65001)
	if len(p.ASPath) != 2 || p.ASPath[0].Type != asConfedSequence {
		t.Errorf("new confed segment: %v", p.ASPath)
	}
}

func TestConfedASPathCodec(t *testing.T) {
	a := &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.1"), ASPath: []asSegment{seg(asConfedSequence, 65002, 4200000001), seg(asConfedSet, 65004), seg(asSequence, 200)}}
	msg := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{pfx("10.1.0.0/16")}}, true)
	u, err := decodeUpdate(msg[19:], true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u.Attrs.ASPath, a.ASPath) {
		t.Errorf("round trip %v", u.Attrs.ASPath)
	}
}

func TestConfedExport(t *testing.T) {
	b, cf, ib, ex := confedRig(t)
	n := prefixNLRI(pfx("10.9.0.0/16"))
	// learned from a true eBGP peer
	b.addPath(ex, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.3.2"), ASPath: []asSegment{seg(asSequence, 200)}, HasMED: true, MED: 7}, nil)
	best := b.dests[n].best
	a := b.exportAttrs(cf, best)
	if a == nil || a.asPathString() != "(65001) 200" || a.NextHop != ip("10.0.3.2") || !a.HasLocalPref || a.LocalPref != 100 || !a.HasMED || a.MED != 7 {
		t.Fatalf("to confed peer: %+v", a)
	}
	a = b.exportAttrs(ib, best)
	if a == nil || a.asPathString() != "200" || a.NextHop != ip("10.0.3.2") {
		t.Fatalf("to iBGP: %+v", a)
	}
	// learned from the confederation peer: confed segments go to iBGP unchanged
	// and are replaced by the identifier toward the outside
	n2 := prefixNLRI(pfx("10.8.0.0/16"))
	b.addPath(cf, n2, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.2.2"), ASPath: []asSegment{seg(asConfedSequence, 65002), seg(asSequence, 300)}, HasLocalPref: true, LocalPref: 250}, nil)
	best2 := b.dests[n2].best
	if best2 == nil || best2.Attrs.LocalPref != 250 {
		t.Fatalf("LOCAL_PREF from a confederation peer must be kept: %+v", best2)
	}
	if a = b.exportAttrs(ib, best2); a == nil || a.asPathString() != "(65002) 300" || a.LocalPref != 250 {
		t.Fatalf("to iBGP: %+v", a)
	}
	a = b.exportAttrs(ex, best2)
	if a == nil || a.asPathString() != "100 300" || a.HasLocalPref || a.NextHop != ip("10.0.0.1") {
		t.Fatalf("to the outside: %+v", a)
	}
	// locally originated route
	l := &bgpPath{NLRI: n, Attrs: &pathAttrs{Origin: originIGP, NextHop: ip("10.0.0.1")}, learned: time.Now()}
	if a = b.exportAttrs(ex, l); a == nil || a.asPathString() != "100" {
		t.Fatalf("local to outside: %+v", a)
	}
	if a = b.exportAttrs(cf, l); a == nil || a.asPathString() != "(65001)" {
		t.Fatalf("local to confed peer: %+v", a)
	}
}

func TestConfedLoopDetection(t *testing.T) {
	b, cf, _, ex := confedRig(t)
	n := prefixNLRI(pfx("10.7.0.0/16"))
	b.addPath(cf, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.2.2"), ASPath: []asSegment{seg(asConfedSequence, 65002, 65001)}, HasLocalPref: true, LocalPref: 100}, nil)
	if b.dests[n] != nil {
		t.Error("member AS in a confederation segment is a loop")
	}
	b.addPath(ex, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.3.2"), ASPath: []asSegment{seg(asSequence, 200, 100)}}, nil)
	if b.dests[n] != nil {
		t.Error("confederation identifier in the path from outside is a loop")
	}
	b.addPath(cf, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.2.2"), ASPath: []asSegment{seg(asConfedSequence, 65002)}, HasLocalPref: true, LocalPref: 100}, nil)
	if b.dests[n] == nil {
		t.Error("clean path rejected")
	}
}

func TestConfedBestPathTreatsConfedAsInternal(t *testing.T) {
	b, cf, _, ex := confedRig(t)
	n := prefixNLRI(pfx("10.6.0.0/16"))
	b.addPath(cf, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.2.2"), ASPath: []asSegment{seg(asConfedSequence, 65002), seg(asSequence, 300)}, HasLocalPref: true, LocalPref: 100}, nil)
	b.addPath(ex, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.3.2"), ASPath: []asSegment{seg(asSequence, 200)}}, nil)
	best := b.dests[n].best
	if best.src != ex {
		t.Errorf("a true eBGP path beats a confederation path at equal preference: %v", best.src.peer.addr)
	}
	if !b.dests[n].paths[0].internal() {
		t.Error("confederation path is internal")
	}
}

func TestConfedCommunities(t *testing.T) {
	b, cf, ib, ex := confedRig(t)
	n := prefixNLRI(pfx("10.5.0.0/16"))
	for _, c := range []struct {
		comm       uint32
		cf, ib, ex bool // advertised?
	}{
		{commNoExport, true, true, false},
		{commLocalAS, false, true, false},
		{commNoAdvertise, false, false, false},
	} {
		b.addPath(ib, n, &pathAttrs{Origin: originIGP, NextHop: ip("10.0.1.2"), HasLocalPref: true, LocalPref: 100, Communities: []uint32{c.comm}}, nil)
		best := b.dests[n].best
		if got := b.exportAttrs(cf, best) != nil; got != c.cf {
			t.Errorf("%#x to confed peer: %v", c.comm, got)
		}
		if got := b.exportAttrs(ex, best) != nil; got != c.ex {
			t.Errorf("%#x to eBGP: %v", c.comm, got)
		}
	}
}

func TestConfedValidation(t *testing.T) {
	good := BGPConfig{ASN: 65001, ConfedID: 100, ConfedPeers: []uint32{65002}}
	if err := good.validateConfed(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]BGPConfig{
		"peers without id": {ASN: 1, ConfedPeers: []uint32{2}},
		"id equals member": {ASN: 1, ConfedID: 1},
		"self as peer":     {ASN: 1, ConfedID: 9, ConfedPeers: []uint32{1}},
		"id as peer":       {ASN: 1, ConfedID: 9, ConfedPeers: []uint32{9}},
		"duplicate":        {ASN: 1, ConfedID: 9, ConfedPeers: []uint32{2, 2}},
		"zero":             {ASN: 1, ConfedID: 9, ConfedPeers: []uint32{0}},
	} {
		if c.validateConfed() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConfedIOSRoundTrip(t *testing.T) {
	text := "router-id 1.1.1.1\nrouter bgp 65001\n bgp confederation identifier 100\n bgp confederation peers 65002\n bgp confederation peers 65003\n neighbor 10.0.0.2 remote-as 65002\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.BGP.ConfedID != 100 || !reflect.DeepEqual(c.BGP.ConfedPeers, []uint32{65002, 65003}) {
		t.Fatalf("%+v", c.BGP)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(back.BGP.ConfedPeers, c.BGP.ConfedPeers) || back.BGP.ConfedID != 100 {
		t.Fatalf("round trip: %v\n%s", err, renderIOS(c))
	}
	if _, err := parseIOS("router-id 1.1.1.1\nrouter bgp 65001\n bgp confederation peers 65002\n"); err == nil {
		t.Error("peers without an identifier accepted")
	}
}

// TestConfedLive: X (AS 200) - A (member 65001 of confederation 100) - B (member 65002).
func TestConfedLive(t *testing.T) {
	px, pa, pb := freePort(t, "127.0.0.1"), freePort(t, "127.0.0.2"), freePort(t, "127.0.0.3")
	mk := func(c *BGPConfig, id string) *BGP {
		b, err := newBGP(c, ip(id), loopRIB())
		if err != nil {
			t.Fatal(err)
		}
		b.log = discardLogger()
		return b
	}
	fam := []string{"ipv4"}
	x := mk(&BGPConfig{ASN: 200, Listen: "127.0.0.1:" + strconv.Itoa(px), HoldTime: 9, ConnectRetry: 1, Networks: []string{"10.1.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 100, Port: pa, LocalAddress: "127.0.0.1", Families: fam}}}, "1.1.1.1")
	a := mk(&BGPConfig{ASN: 65001, ConfedID: 100, ConfedPeers: []uint32{65002}, Listen: "127.0.0.2:" + strconv.Itoa(pa), HoldTime: 9, ConnectRetry: 1,
		Neighbors: []NeighborConfig{
			{Address: "127.0.0.1", RemoteAS: 200, Port: px, LocalAddress: "127.0.0.2", Families: fam, Passive: true},
			{Address: "127.0.0.3", RemoteAS: 65002, Port: pb, LocalAddress: "127.0.0.2", Families: fam}}}, "2.2.2.2")
	bb := mk(&BGPConfig{ASN: 65002, ConfedID: 100, ConfedPeers: []uint32{65001}, Listen: "127.0.0.3:" + strconv.Itoa(pb), HoldTime: 9, ConnectRetry: 1,
		Networks:  []string{"10.2.0.0/16"},
		Neighbors: []NeighborConfig{{Address: "127.0.0.2", RemoteAS: 65001, LocalAddress: "127.0.0.3", Families: fam, Passive: true}}}, "3.3.3.3")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []*BGP{x, a, bb} {
		go s.Run(ctx)
	}
	path := func(s *BGP, p string) string {
		s.mu.Lock()
		defer s.mu.Unlock()
		if d := s.dests[prefixNLRI(pfx(p))]; d != nil && d.best != nil {
			return d.best.Attrs.asPathString()
		}
		return "-"
	}
	waitFor(t, 15*time.Second, "paths across the confederation", func() bool {
		return path(bb, "10.1.0.0/16") != "-" && path(x, "10.2.0.0/16") != "-"
	})
	if got := path(bb, "10.1.0.0/16"); got != "(65001) 200" {
		t.Errorf("inside the confederation: %q", got)
	}
	if got := path(x, "10.2.0.0/16"); got != "100" {
		t.Errorf("seen from outside: %q (confederation segments must be hidden)", got)
	}
	if got := path(a, "10.2.0.0/16"); got != "(65002)" {
		t.Errorf("at A: %q", got)
	}
}
