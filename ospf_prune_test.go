package main

import "testing"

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
