package main

import (
	"net/netip"
	"testing"
)

// An LS request that our database already satisfies (the LSA arrived by
// flooding from another neighbor) must be dropped, or the neighbor stays in
// Loading until the LSA is refreshed.
func TestOSPF6PruneRequests(t *testing.T) {
	k1, k2 := lsa6Key{Type: 0x2001, ID: 0, Adv: 1}, lsa6Key{Type: 0x2001, ID: 0, Adv: 2}
	o := &OSPF6{lsdb: map[lsa6Key]*lsa6{
		k1: {lsa6Key: k1, Seq: 5},
		k2: {lsa6Key: k2, Seq: 2},
	}}
	n := &ospf6Nbr{lsReq: map[lsa6Key]*lsa6{
		k1:                     {lsa6Key: k1, Seq: 4},                            // we hold a newer copy
		k2:                     {lsa6Key: k2, Seq: 3},                            // ours is older: still needed
		{Type: 0x2001, Adv: 9}: {lsa6Key: lsa6Key{Type: 0x2001, Adv: 9}, Seq: 1}, // unknown
	}}
	o.pruneRequests(n)
	if len(n.lsReq) != 2 {
		t.Fatalf("lsReq = %d entries, want 2", len(n.lsReq))
	}
	if _, ok := n.lsReq[k1]; ok {
		t.Error("satisfied request kept")
	}
}

func TestOSPFPruneRequests(t *testing.T) {
	k1, k2 := lsaKey{Type: 1, ID: 1, Adv: 1}, lsaKey{Type: 1, ID: 2, Adv: 2}
	o := &OSPF{lsdb: map[lsaKey]*ospfLSA{k1: {lsaKey: k1, Seq: 5}, k2: {lsaKey: k2, Seq: 2}}}
	n := &ospfNbr{lsReq: map[lsaKey]*ospfLSA{k1: {lsaKey: k1, Seq: 4}, k2: {lsaKey: k2, Seq: 3}}}
	o.pruneRequests(n)
	if _, ok := n.lsReq[k1]; ok || len(n.lsReq) != 1 {
		t.Errorf("lsReq = %v", n.lsReq)
	}
}

// A neighbor in Loading whose last outstanding request is answered by another neighbor's
// flood goes Full at once; it used to stay in Loading for ever, as no request was left to
// retransmit (found with three routers on a point-to-multipoint segment).
func TestOSPFFloodCompletesLoading(t *testing.T) {
	k := lsaKey{Type: 1, ID: 7, Adv: 7}
	i := &ospfIface{ifc: &ifaceInfo{Name: "eth0"}, nbrs: map[netip.Addr]*ospfNbr{}}
	n := &ospfNbr{ifc: i, state: nbrLoading, lsReq: map[lsaKey]*ospfLSA{k: {lsaKey: k, Seq: 5}}, rxmt: map[lsaKey]*ospfLSA{}}
	i.nbrs[netip.MustParseAddr("10.0.0.2")] = n
	o := &OSPF{log: discardLogger(), cfg: &OSPFConfig{}, ifaces: []*ospfIface{i}}
	o.flood(&ospfLSA{lsaKey: k, Seq: 5}, nil)
	if n.state != nbrFull || len(n.lsReq) != 0 {
		t.Fatalf("state %s, %d requests", nbrStateNames[n.state], len(n.lsReq))
	}
}

// The last LSA requested from one neighbor often arrives from another one first. The
// adjacency must then become Full: nothing is left to request, so no timer would do it later.
func TestOSPF6LastRequestAnsweredByAnother(t *testing.T) {
	k := lsa6Key{Type: lsa6Router, Adv: 4}
	for _, c := range []struct {
		name string
		got  int32
		want int
		rxmt int
	}{{"the requested copy", 2, nbrFull, 0}, {"a newer copy", 3, nbrFull, 1}, {"an older copy", 1, nbrLoading, 0}} {
		i, other := &ospf6Iface{ifc: &ifaceInfo{Name: "b"}, p2p: true}, &ospf6Iface{ifc: &ifaceInfo{Name: "a"}, p2p: true}
		n := &ospf6Nbr{ifc: i, rid: 4, state: nbrLoading, lsReq: map[lsa6Key]*lsa6{k: {lsa6Key: k, Seq: 2}}, rxmt: map[lsa6Key]*lsa6{}}
		from := &ospf6Nbr{ifc: other, rid: 1, state: nbrFull, lsReq: map[lsa6Key]*lsa6{}, rxmt: map[lsa6Key]*lsa6{}}
		i.nbrs, other.nbrs = map[uint32]*ospf6Nbr{4: n}, map[uint32]*ospf6Nbr{1: from}
		o := &OSPF6{log: discardLogger(), cfg: &OSPF6Config{}, ifaces: []*ospf6Iface{i, other}}
		o.flood(&lsa6{lsa6Key: k, Seq: c.got, raw: make([]byte, 24)}, from)
		if n.state != c.want || len(n.rxmt) != c.rxmt {
			t.Errorf("%s: state %s, %d to send on; want %s, %d", c.name, nbrStateNames[n.state], len(n.rxmt), nbrStateNames[c.want], c.rxmt)
		}
	}
}
