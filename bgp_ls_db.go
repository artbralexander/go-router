package main

// From a link-state database to BGP link state: what the three protocols share.
//
// The producer (bgp_ls.go) asks an instance for a copy of its database (linkState), which
// takes that instance's lock for as long as copying takes, and nothing else. Everything
// after that works on the copy, without any lock: objects turns it into NLRI and
// attributes. BGP is only called with the result, so no IGP lock is ever held then.
//
// Objects of nodes that this router cannot reach through two-way links are left out: their
// LSAs or LSPs may be old copies of a part of the network that is cut off, and another
// producer on that side has the current ones (RFC 9552 section 5.9). For the same reason a
// link is reported only when both its ends report it (section 5.2.2).
//
// Segment routing (RFC 9085, bgp_ls_sr.go) comes from the same databases: IS-IS's router
// capability and binding TLVs and sub-TLVs, OSPFv2's router information, extended prefix and
// extended link LSAs, OSPFv3's router information and extended LSAs (bgp_ls_sr6.go). So do
// SRv6 (RFC 9514, bgp_ls_srv6.go) and flexible algorithms (RFC 9351, bgp_ls_flex.go).

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// lsDB is a copy of one instance's link-state database.
type lsDB interface {
	// mark changes when the database does.
	mark() uint64
	// objects are the NLRI the database stands for, with their attributes.
	objects(o lsOrigin) map[nlri][]byte
	// size is the number of LSAs or LSPs.
	size() int
}

// lsMix hashes the identity of one LSA or LSP. The marks are added up, so the order of
// the map they are read from does not matter.
func lsMix(parts ...uint64) uint64 {
	h := uint64(0xcbf29ce484222325)
	for _, p := range parts {
		h ^= p
		h *= 0xff51afd7ed558ccd
		h ^= h >> 32
	}
	return h
}

// lsObjects collects NLRI. When a node says the same thing twice (two fragments with the
// same prefix, parallel links without addresses), the lower metric is kept, as SPF does.
type lsObjects struct {
	o    lsOrigin
	m    map[nlri][]byte
	cost map[nlri]uint32
}

func newLSObjects(o lsOrigin) *lsObjects {
	return &lsObjects{o: o, m: map[nlri][]byte{}, cost: map[nlri]uint32{}}
}

func (c *lsObjects) add(n nlri, metric uint32, attr []lsTLV) {
	v := encodeLSAttr(attr)
	if old, ok := c.m[n]; ok && (c.cost[n] < metric || c.cost[n] == metric && bytes.Compare(old, v) <= 0) {
		return
	}
	c.m[n], c.cost[n] = v, metric
}

func (c *lsObjects) node(d *lsNodeDesc, attr []lsTLV) { c.add(c.o.nlri(lsNode, d), 0, attr) }

func (c *lsObjects) link(local, remote *lsNodeDesc, desc []lsTLV, metric uint32, attr []lsTLV) {
	desc = append([]lsTLV{{lsTLVRemoteNode, remote.encode()}}, desc...)
	c.add(c.o.nlri(lsLink, local, desc...), metric, attr)
}

func (c *lsObjects) prefix(d *lsNodeDesc, p netip.Prefix, desc []lsTLV, metric uint32, attr []lsTLV) {
	c.add(c.prefixKey(d, p, desc), metric, attr)
}

func (c *lsObjects) prefixKey(d *lsNodeDesc, p netip.Prefix, desc []lsTLV) nlri {
	return c.o.nlri(lsPrefixType(p), d, append([]lsTLV{lsReachTLV(p)}, desc...)...)
}

// lsReach walks the graph from root. next lists the neighbors of a vertex; an edge counts
// only when the other side lists it too.
func lsReach[K comparable](root K, next func(K) []K) map[K]bool {
	seen := map[K]bool{root: true}
	adj := map[K]map[K]bool{}
	of := func(k K) map[K]bool {
		m := adj[k]
		if m == nil {
			m = map[K]bool{}
			for _, x := range next(k) {
				m[x] = true
			}
			adj[k] = m
		}
		return m
	}
	for todo := []K{root}; len(todo) > 0; {
		k := todo[0]
		todo = todo[1:]
		for x := range of(k) {
			if !seen[x] && of(x)[k] {
				seen[x] = true
				todo = append(todo, x)
			}
		}
	}
	return seen
}

func lsMetric16(m uint32) lsTLV { return lsTLV{lsTLVIGPMetric, []byte{byte(m >> 8), byte(m)}} }
func lsMetric24(m uint32) lsTLV {
	return lsTLV{lsTLVIGPMetric, []byte{byte(m >> 16), byte(m >> 8), byte(m)}}
}

func lsIDs(local, remote uint32) lsTLV {
	return lsTLV{lsTLVLinkIDs, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, local), remote)}
}

func lsRouterID(id uint32) []byte { return binary.BigEndian.AppendUint32(nil, id) }

// lsPseudonode is the IGP router ID of a LAN's pseudonode in OSPF: the designated router
// and its interface, by address in OSPFv2 and by interface ID in OSPFv3.
func lsPseudonode(dr, ifc uint32) []byte { return binary.BigEndian.AppendUint32(lsRouterID(dr), ifc) }
