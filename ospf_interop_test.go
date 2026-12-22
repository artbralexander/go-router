package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestLSAIDsOfPrefixesSharingAnAddress(t *testing.T) {
	ps := []netip.Prefix{pfx("10.0.0.0/8"), pfx("10.0.0.0/16"), pfx("10.0.0.0/24"), pfx("192.0.2.0/24"), pfx("0.0.0.0/0")}
	ids := lsaIDs(ps, nil)
	want := map[string]string{"10.0.0.0/24": "10.0.0.0", "10.0.0.0/16": "10.0.255.255", "10.0.0.0/8": "10.255.255.255",
		"192.0.2.0/24": "192.0.2.0", "0.0.0.0/0": "0.0.0.0"}
	for p, id := range want {
		if got := u32ToAddr(ids[pfx(p)]); got != ip(id) {
			t.Errorf("%s: ID %v, want %s", p, got, id)
		}
	}
	// a /31 whose two addresses are both taken by host routes has no ID left
	ids = lsaIDs([]netip.Prefix{pfx("10.0.0.0/31"), pfx("10.0.0.0/32"), pfx("10.0.0.1/32")}, nil)
	if _, ok := ids[pfx("10.0.0.0/31")]; ok || len(ids) != 2 {
		t.Errorf("/31: %v", ids)
	}
}

// An ID is not passed from one prefix to another while the first LSA is out there.
func TestLSAIDsKeepAndAvoidLiveOnes(t *testing.T) {
	id := func(s string) uint32 { return addrToU32(ip(s)) }
	live := map[uint32]netip.Prefix{id("192.0.2.0"): pfx("192.0.2.0/26"), id("10.255.255.255"): pfx("10.0.0.0/8"), id("198.51.100.0"): pfx("198.51.100.0/24")}
	ids := lsaIDs([]netip.Prefix{pfx("192.0.2.0/24"), pfx("10.0.0.0/8"), pfx("198.51.100.0/32")}, live)
	for p, want := range map[string]string{
		"192.0.2.0/24":    "192.0.2.255",    // the /26 it replaces has the address
		"10.0.0.0/8":      "10.255.255.255", // keeps what it has
		"198.51.100.0/32": "198.51.100.0",   // a host route has no other ID
	} {
		if got := ids[pfx(p)]; got != id(want) {
			t.Errorf("%s: %v, want %s", p, u32ToAddr(got), want)
		}
	}
}

func hasKey(o *OSPF, k lsaKey) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	l := o.lsdb[k]
	return l != nil && l.Age() < maxAge
}

// A neighbor with traffic engineering has opaque LSAs in its database: the adjacency
// must form and the LSAs must travel on.
func TestOSPFOpaqueLSAsInTheDatabase(t *testing.T) {
	t.Parallel()
	l := newOSPFLab(t)
	nine := addrToU32(ip("9.9.9.9"))
	te, as := lsaKey{lsaOpaqueArea, 1 << 24, nine, 0}, lsaKey{lsaOpaqueAS, 4 << 24, nine, 0}
	l.prep = func(o *OSPF) {
		if o.rid == addrToU32(ip("1.1.1.1")) {
			for _, k := range []lsaKey{te, as} {
				o.lsdb[k] = buildLSA(k, optE|optO, initialSeq, []byte{0, 1, 0, 4, 9, 9, 9, 9})
			}
		}
	}
	l.router("r1", "1.1.1.1", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.1/24", cost: 10}, labIf{addr: "10.1.1.1/32", loop: true})
	r2 := l.router("r2", "2.2.2.2", OSPFConfig{}, labIf{seg: "s12", addr: "10.0.12.2/24", cost: 10}, labIf{seg: "s23", addr: "10.0.23.2/24", cost: 10})
	r3 := l.router("r3", "3.3.3.3", OSPFConfig{}, labIf{seg: "s23", addr: "10.0.23.3/24", cost: 10})
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	eventually(t, 10*time.Second, "opaque LSAs", func() bool {
		return hasKey(r2, te) && hasKey(r2, as) && hasKey(r3, te) && hasKey(r3, as)
	})
}

// ageLSA makes an LSA look s seconds old.
func (o *OSPF) ageLSA(k lsaKey, s int) (seq int32) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lsdb[k].at = time.Now().Add(-time.Duration(s) * time.Second)
	return o.lsdb[k].Seq
}

func TestOSPFSummariesAreRefreshed(t *testing.T) {
	t.Parallel()
	_, r2, r3 := stubLab(t, "", false)
	ospfWantRoute(t, r3, "10.1.1.1/32", 0)
	k := lsaKey{lsaSummary, addrToU32(ip("10.1.1.1")), addrToU32(ip("2.2.2.2")), 0}
	old := r2.ageLSA(k, lsRefreshTime+1)
	eventually(t, 10*time.Second, "a new instance of the summary", func() bool {
		r3.mu.Lock()
		defer r3.mu.Unlock()
		return r3.lsdb[k] != nil && r3.lsdb[k].Seq > old && r3.lsdb[k].Age() < 60
	})
}

func TestOSPFPrefixesSharingAnAddressAcrossTheNetwork(t *testing.T) {
	t.Parallel()
	r1, _, r3 := stubLab(t, "", false)
	ps := []string{"10.64.0.0/10", "10.64.0.0/16", "10.64.0.0/24"}
	for _, p := range ps {
		addStatic(r3, p)
	}
	for _, p := range ps {
		ospfWantRoute(t, r1, p, 20)
	}
}

// lanRig: this router on a LAN with 2.2.2.2 (the DR), which is an ASBR.
func lanRig(t *testing.T) (*OSPF, func(k lsaKey, body []byte)) {
	r1, r2 := uint32(0x01010101), uint32(0x02020202)
	o, add := ospfRig(t, r2)
	i := o.ifaces[0]
	i.p2p, i.dr = false, ip("10.1.0.2")
	add(lsaKey{lsaRouter, r1, r1, 0}, encodeRouterLSA(0, []routerLink{{ID: 0x0a010002, Data: 0x0a010001, Type: linkTransit, Metric: 10}}))
	add(lsaKey{lsaRouter, r2, r2, 0}, encodeRouterLSA(0x02, []routerLink{{ID: 0x0a010002, Data: 0x0a010002, Type: linkTransit, Metric: 10}}))
	add(lsaKey{lsaNetwork, 0x0a010002, r2, 0}, networkBody(0xffffff00, r1, r2))
	return o, add
}

func TestOSPFForwardingAddress(t *testing.T) {
	r2 := uint32(0x02020202)
	o, add := lanRig(t)
	ext := func(id string, fwd string) {
		add(lsaKey{lsaExternal, addrToU32(ip(id)), r2, 0}, encodeExternalLSATag(0xffffff00, 20, true, addrToU32(ip(fwd)), 77))
	}
	ext("198.51.100.0", "0.0.0.0")
	ext("203.0.113.0", "10.1.0.50") // a router on the LAN that does not run OSPF
	ext("192.0.2.0", "172.31.0.1")  // unreachable
	o.spf()
	for p, nh := range map[string]string{"198.51.100.0/24": "10.1.0.2", "203.0.113.0/24": "10.1.0.50"} {
		r := o.routes[pfx(p)]
		if r == nil || r.NextHop != ip(nh) || r.Ifindex != 7 || r.Tag != 77 {
			t.Errorf("%s: %+v, want next hop %s and tag 77", p, r, nh)
		}
	}
	if r := o.routes[pfx("192.0.2.0/24")]; r != nil {
		t.Errorf("an LSA whose forwarding address is unreachable must not be used: %+v", r)
	}
	// this router's own address as forwarding address would be a loop
	ext("203.0.113.0", "10.1.0.1")
	o.spf()
	if r := o.routes[pfx("203.0.113.0/24")]; r != nil {
		t.Errorf("forwarding address is our own: %+v", r)
	}
}

func TestOSPFNSSATranslationKeepsTagAndPrefersOwn(t *testing.T) {
	t.Parallel()
	r1, r2, r3 := stubLab(t, "nssa", false)
	r1.mu.Lock()
	r1.cfg.Redistribute = []string{"static"}
	r1.mu.Unlock()
	testConnected(r1.mrib, "192.0.2.0/24")
	r1.mrib.Set(&Route{Prefix: pfx("198.51.100.0/24"), NextHop: ip("192.0.2.1"), Proto: "static", Distance: 1, Tag: 4242})
	r := ospfWantRoute(t, r3, "198.51.100.0/24", 20)
	if r.Tag != 4242 {
		t.Errorf("tag %d after translation, want 4242", r.Tag)
	}
	k := lsaKey{lsaExternal, addrToU32(ip("198.51.100.0")), addrToU32(ip("2.2.2.2")), 0}
	if !hasKey(r2, k) {
		t.Error("the translated LSA has another ID than the prefix's address")
	}
	// a type 7 LSA without the P-bit or a forwarding address is not translated by others
	r1.mu.Lock()
	defer r1.mu.Unlock()
	for x, l := range r1.lsdb {
		if x.Type == lsaNSSA && x.Adv == addrToU32(ip("1.1.1.1")) {
			if e, _ := decodeExternalLSA(l.body()); e.FwdAddr == 0 || l.Options&optNP == 0 {
				t.Errorf("type 7 LSA %+v: forwarding address %x options %x", x, e.FwdAddr, l.Options)
			}
		}
	}
}

func TestOSPFTranslatorIgnoresUnreachableRouters(t *testing.T) {
	r1, r2, r9 := uint32(0x01010101), uint32(0x02020202), uint32(0x09090909)
	o, add := ospfRig(t, r2)
	a := o.areas[0]
	add(lsaKey{lsaRouter, r1, r1, 0}, encodeRouterLSA(1, []routerLink{{ID: r2, Data: 0x0a010001, Type: linkP2P, Metric: 10}}))
	add(lsaKey{lsaRouter, r2, r2, 0}, encodeRouterLSA(0, []routerLink{{ID: r1, Data: 0x0a010002, Type: linkP2P, Metric: 10}}))
	add(lsaKey{lsaRouter, r9, r9, 0}, encodeRouterLSA(1, nil)) // gone, its LSA still ages
	o.spf()
	if !o.isTranslator(a) {
		t.Error("a border router that is gone blocks the translation for up to an hour")
	}
	add(lsaKey{lsaRouter, r2, r2, 0}, encodeRouterLSA(1, []routerLink{{ID: r1, Data: 0x0a010002, Type: linkP2P, Metric: 10}}))
	o.spf()
	if o.isTranslator(a) {
		t.Error("the reachable border router with the higher router ID translates")
	}
}

func networkBody(mask uint32, rtrs ...uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, mask)
	for _, r := range rtrs {
		b = binary.BigEndian.AppendUint32(b, r)
	}
	return b
}

// The O-bit belongs to database descriptions only (RFC 5250 section 3.1); FRR logs a
// warning for every hello that carries it.
func TestOSPFOpaqueBitOnlyInDatabaseDescriptions(t *testing.T) {
	a := &ospfArea{}
	i := &ospfIface{ar: a, ifc: &ifaceInfo{MTU: 1500, Bits: 24}}
	o := &OSPF{cfg: &OSPFConfig{}}
	if opts := o.helloPkt(i).Options; opts != optE {
		t.Errorf("hello options %#x, want %#x", opts, optE)
	}
	if opts := o.ddBody(&ospfNbr{ifc: i}, 0, nil)[2]; opts != optE|optO {
		t.Errorf("database description options %#x, want %#x", opts, optE|optO)
	}
}

// An LSA announced again after a flush continues the numbering: a neighbor that still
// has the flushed copy at MaxAge would take the initial sequence number for an old one.
func TestOSPFSequenceContinuesAfterAFlush(t *testing.T) {
	t.Parallel()
	r1, _, r3 := stubLab(t, "", false)
	k := lsaKey{lsaExternal, addrToU32(ip("198.51.100.0")), addrToU32(ip("3.3.3.3")), 0}
	seq := func(o *OSPF) int32 {
		o.mu.Lock()
		defer o.mu.Unlock()
		if l := o.lsdb[k]; l != nil && l.Age() < maxAge {
			return l.Seq
		}
		return 0
	}
	addStatic(r3, "198.51.100.0/24")
	ospfWantRoute(t, r1, "198.51.100.0/24", 20)
	first := seq(r1)
	r3.mrib.Delete("static", pfx("198.51.100.0/24"))
	eventually(t, 10*time.Second, "the flush to leave both databases", func() bool {
		for _, o := range []*OSPF{r1, r3} {
			o.mu.Lock()
			_, there := o.lsdb[k]
			o.mu.Unlock()
			if there {
				return false
			}
		}
		return true
	})
	addStatic(r3, "198.51.100.0/24")
	ospfWantRoute(t, r1, "198.51.100.0/24", 20)
	if s := seq(r1); s <= first {
		t.Errorf("sequence number %#x after a flush at %#x", uint32(s), uint32(first))
	}
}

func TestLastSeqs(t *testing.T) {
	var m lastSeqs[int]
	now := time.Now()
	if m.next(1) != initialSeq {
		t.Error("a new LSA starts at the initial sequence number")
	}
	m.flushed(1, 5, now)
	m.flushed(2, maxSeq, now)
	if m.next(1) != 6 || m.next(2) != initialSeq {
		t.Errorf("next: %d and %#x, want 6 and the initial number after the last one", m.next(1), uint32(m.next(2)))
	}
	m.flushed(3, 1, now.Add((maxAge+1)*time.Second))
	if len(m) != 1 {
		t.Errorf("%d entries, those older than MaxAge must go", len(m))
	}
}

// TestOSPFForwardingAddressOnSecondary: a forwarding address in the network of a
// secondary address is a next hop itself, unless it is this router's own address.
func TestOSPFForwardingAddressOnSecondary(t *testing.T) {
	i := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Addr: netip.MustParseAddr("192.0.2.1"),
		Prefix: netip.MustParsePrefix("192.0.2.0/24"), Secondary: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}}}
	rt := &areaRoute{nhs: []ospfNH{{ifc: i}}}
	fa := netip.MustParseAddr("198.51.100.9")
	if nhs := (&OSPF{}).fwdNextHops(rt, fa); len(nhs) != 1 || nhs[0].addr != fa {
		t.Errorf("neighbor in the secondary network: %+v", nhs)
	}
	for _, own := range []string{"192.0.2.1", "198.51.100.1"} {
		if nhs := (&OSPF{}).fwdNextHops(rt, netip.MustParseAddr(own)); len(nhs) != 0 {
			t.Errorf("own address %s: %+v", own, nhs)
		}
	}
}
