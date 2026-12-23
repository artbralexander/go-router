package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"time"
)

// Only complete End-of-Data snapshots become visible to BGP.
type vrp struct {
	asn uint32
	max uint8
}
type roaTable map[netip.Prefix][]vrp

func (v roaTable) validate(p netip.Prefix, origin uint32) string {
	result := "not-found"
	for i := p.Bits(); i >= 0; i-- {
		for _, r := range v[netip.PrefixFrom(p.Addr(), i).Masked()] {
			if origin != 0 && r.asn == origin && p.Bits() <= int(r.max) {
				return "valid"
			}
			result = "invalid"
		}
	}
	return result
}

type rtrState struct {
	table          roaTable
	aspa           aspaTable // aspa.go; nil below RTR version 2
	session        uint16
	serial         uint32
	refresh, retry time.Duration
	expires        time.Time
	count          int
	providers      int    // provider entries in aspa
	ver            byte   // the RTR version the data came with: serials mean nothing in another
	gen            uint64 // changes whenever table or aspa does
	// one update: whether table and aspa are private copies yet
	ownTable, ownASPA bool
}

func readRTR(r io.Reader) ([]byte, error) {
	var h [8]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(h[4:])
	if h[0] > rtrMaxVersion || n < 8 || n > 65536 {
		return nil, fmt.Errorf("invalid RTR header")
	}
	p := make([]byte, n)
	copy(p, h[:])
	_, err := io.ReadFull(r, p[8:])
	return p, err
}

func (s *rtrState) change(p []byte) error {
	size := 4
	if p[1] == 6 {
		size = 16
	}
	if len(p) != 16+size || p[8] > 1 || p[9] > p[10] || int(p[10]) > 8*size {
		return &rtrError{rtrCorrupt, "bad RTR prefix", p}
	}
	a, _ := netip.AddrFromSlice(p[12 : 12+size])
	k := netip.PrefixFrom(a, int(p[9]))
	if a.Is4In6() || k.Masked() != k {
		return &rtrError{rtrCorrupt, "noncanonical RTR prefix", p}
	}
	if !s.ownTable { // the previous table is in use until End of Data
		if s.table = maps.Clone(s.table); s.table == nil {
			s.table = roaTable{}
		}
		s.ownTable = true
	}
	r := vrp{binary.BigEndian.Uint32(p[12+size:]), p[10]}
	rs := s.table[k]
	for i, x := range rs {
		if x != r {
			continue
		}
		if p[8] != 0 {
			return &rtrError{rtrDuplicate, "duplicate VRP", p}
		}
		if len(rs) == 1 {
			delete(s.table, k)
		} else {
			s.table[k] = append(rs[:i:i], rs[i+1:]...)
		}
		s.count--
		return nil
	}
	if p[8] == 0 {
		return &rtrError{rtrUnknownRecord, "withdrawal of an unknown VRP", p}
	}
	if s.count >= 5000000 || len(rs) >= 4096 {
		return &rtrError{rtrInternal, "table limit", nil}
	}
	s.table[k] = append(rs[:len(rs):len(rs)], r)
	s.count++
	return nil
}

func (s *rtrState) deadline(d time.Duration) time.Time {
	t := time.Now().Add(d)
	if s.table != nil && s.expires.Before(t) {
		return s.expires
	}
	return t
}

type rovKey = pathKey

func (b *BGP) rov(n nlri, a *pathAttrs) string {
	if !rpkiConfigured(b.cfg) || n.Fam != famIPv4 && n.Fam != famIPv6 {
		return ""
	}
	origin := b.cfg.ASN
	for i := len(a.ASPath) - 1; i >= 0; i-- {
		seg := a.ASPath[i]
		if seg.Type == asSet {
			origin = 0
			break
		}
		if seg.Type == asSequence && len(seg.ASNs) > 0 {
			origin = seg.ASNs[len(seg.ASNs)-1]
			break
		}
	}
	return b.roas.validate(n.Prefix, origin)
}

func (b *BGP) installROAs(table roaTable) { b.installRPKI(table, b.aspas) }

// installRPKI switches BGP to new validated data and imports again the routes whose
// state it changes.
func (b *BGP) installRPKI(table roaTable, aspas aspaTable) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.roas, b.aspas = table, aspas
	for s := range b.sessions {
		for k, v := range s.rovIn {
			if b.rov(k.n, v.attrs) != v.validation || b.aspaState(s, k.n, v.attrs) != v.aspa {
				b.importPath(s, k.n, k.id, v.attrs, v.extra)
			}
		}
		b.checkMaxPrefix(s)
	}

}

type rovRoute struct {
	adjInRoute
	validation string
	aspa       string // aspa.go
}
