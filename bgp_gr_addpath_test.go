package main

import "testing"

// A neighbor that restarts may have sent several paths of one prefix (ADD-PATH). Its
// End-of-RIB removes all that it did not send again; one used to stay for ever.
func TestStaleAddPathsAllRemoved(t *testing.T) {
	b, _, si := policyBGP(t, nil, NeighborConfig{})
	n := prefixNLRI(pfx("10.7.0.0/16"))
	for id, nh := range []string{"10.0.1.2", "10.0.1.3", "10.0.1.4"} {
		b.addPathID(si, n, uint32(id+1), &pathAttrs{Origin: originIGP, NextHop: ip(nh), LocalPref: 100, HasLocalPref: true}, nil)
	}
	if len(b.dests[n].paths) != 3 {
		t.Fatalf("%d paths", len(b.dests[n].paths))
	}
	for _, x := range b.dests[n].paths {
		x.stale = true
	}
	b.stale = map[*Peer]*staleState{si.peer: {fams: map[afiSafi]bool{famIPv4: true}}}
	b.endOfRIB(si.peer, famIPv4)
	if d := b.dests[n]; d != nil && len(d.paths) != 0 {
		t.Errorf("%d stale paths are left", len(d.paths))
	}
}
