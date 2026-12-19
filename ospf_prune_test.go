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
	o := &OSPF{log: discardLogger(), ifaces: []*ospfIface{i}}
	o.flood(&ospfLSA{lsaKey: k, Seq: 5}, nil)
	if n.state != nbrFull || len(n.lsReq) != 0 {
		t.Fatalf("state %s, %d requests", nbrStateNames[n.state], len(n.lsReq))
	}
}
