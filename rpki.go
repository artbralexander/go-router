package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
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
	session        uint16
	serial         uint32
	refresh, retry time.Duration
	expires        time.Time
	count          int
}

func readRTR(r io.Reader) ([]byte, error) {
	var h [8]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(h[4:])
	if h[0] != 1 || n < 8 || n > 65536 {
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
		return fmt.Errorf("bad RTR prefix")
	}
	a, _ := netip.AddrFromSlice(p[12 : 12+size])
	k := netip.PrefixFrom(a, int(p[9]))
	if a.Is4In6() || k.Masked() != k {
		return fmt.Errorf("noncanonical RTR prefix")
	}
	r := vrp{binary.BigEndian.Uint32(p[12+size:]), p[10]}
	rs := s.table[k]
	for i, x := range rs {
		if x != r {
			continue
		}
		if p[8] != 0 {
			return fmt.Errorf("duplicate VRP")
		}
		if len(rs) == 1 {
			delete(s.table, k)
		} else {
			s.table[k] = append(rs[:i:i], rs[i+1:]...)
		}
		s.count--
		return nil
	}
	if p[8] == 0 || s.count >= 5000000 || len(rs) >= 4096 {
		return fmt.Errorf("unknown VRP withdrawal or table limit")
	}
	s.table[k] = append(rs[:len(rs):len(rs)], r)
	s.count++
	return nil
}

func (s *rtrState) query(c net.Conn, reset bool) error {
	query := []byte{1, 2, 0, 0, 0, 0, 0, 8}
	if !reset {
		query[1], query[7] = 1, 12
		binary.BigEndian.PutUint16(query[2:], s.session)
		query = binary.BigEndian.AppendUint32(query, s.serial)
	}
	if _, e := c.Write(query); e != nil {
		return e
	}
	var next rtrState
	for {
		p, e := readRTR(c)
		if e != nil {
			return e
		}
		id := binary.BigEndian.Uint16(p[2:])
		switch p[1] {
		case 0:
			if len(p) != 12 {
				return fmt.Errorf("bad serial notify")
			}
		case 8:
			if reset || next.table != nil || len(p) != 8 {
				return fmt.Errorf("unexpected cache reset")
			}
			return s.query(c, true)
		case 3:
			if len(p) != 8 || next.table != nil || !reset && id != s.session {
				return fmt.Errorf("bad cache response")
			}
			if reset {
				next.table = make(roaTable)
			} else {
				next.table = maps.Clone(s.table)
				next.count = s.count
			}
			next.session = id
		case 4, 6:
			if next.table == nil {
				return fmt.Errorf("missing cache response")
			}
			if err := next.change(p); err != nil {
				return err
			}
		case 9:
			if next.table == nil || len(p) < 33 {
				return fmt.Errorf("bad router key")
			}
		// Origin validation does not use BGPsec router keys.
		case 7:
			if next.table == nil || len(p) != 24 || next.session != id {
				return fmt.Errorf("bad end of data")
			}
			u := binary.BigEndian.Uint32
			refresh, retry, expire := u(p[12:]), u(p[16:]), u(p[20:])
			if refresh < 1 || refresh > 86400 || retry < 1 || retry > 7200 || expire < 600 || expire > 172800 || expire <= refresh || expire <= retry {
				return fmt.Errorf("invalid RTR timers")
			}
			next.serial = u(p[8:])
			next.refresh = time.Second * time.Duration(refresh)
			next.retry = time.Second * time.Duration(retry)
			next.expires = time.Now().Add(time.Second * time.Duration(expire))
			*s = next
			return nil
		default:
			return fmt.Errorf("unexpected RTR type %d", p[1])
		}
	}
}

func (s *rtrState) deadline(d time.Duration) time.Time {
	t := time.Now().Add(d)
	if s.table != nil && s.expires.Before(t) {
		return s.expires
	}
	return t
}

func (b *BGP) rtrSession(ctx context.Context, addr string, s *rtrState) error {
	d := net.Dialer{Deadline: s.deadline(10 * time.Second)}
	c, e := d.DialContext(ctx, "tcp", addr)
	if e != nil {
		return e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	for {
		c.SetDeadline(s.deadline(3 * time.Minute))
		if e := s.query(c, s.table == nil); e != nil {
			return e
		}
		b.rpkiSynced(addr, s, nil) // bgp_rpki_multi.go
		b.log.Info("RPKI cache synchronized", "cache", addr, "serial", s.serial, "records", s.count)
		c.SetReadDeadline(s.deadline(s.refresh))
		// Wait for a serial notification or the regular refresh timer.
		var h [1]byte
		n, e := c.Read(h[:])
		if n > 0 {
			c.SetReadDeadline(s.deadline(10 * time.Second))
			var rest [11]byte
			if _, e := io.ReadFull(c, rest[:]); e != nil {
				return e
			}
			if h[0] != 1 || rest[0] != 0 || binary.BigEndian.Uint32(rest[3:]) != 12 {
				return fmt.Errorf("bad serial notify")
			}
		} else if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
			return e
		}
	}
}

func (b *BGP) runRTR(ctx context.Context, addr string) {
	s := rtrState{retry: 30 * time.Second}
	for ctx.Err() == nil {
		err := b.rtrSession(ctx, addr, &s)
		if ctx.Err() != nil {
			return
		}
		b.log.Warn("RPKI cache unavailable", "cache", addr, "error", err)
		b.rpkiSynced(addr, &s, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(s.deadline(s.retry))):
		}
		if s.table != nil && !time.Now().Before(s.expires) {
			b.log.Warn("RPKI data expired", "cache", addr)
			s = rtrState{retry: 30 * time.Second}
			b.rpkiSynced(addr, &s, fmt.Errorf("data expired"))
		}
	}
}

type rovKey struct {
	n  nlri
	id uint32
}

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

func (b *BGP) installROAs(table roaTable) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.roas = table
	for s := range b.sessions {
		for k, v := range s.rovIn {
			if b.rov(k.n, v.attrs) != v.validation {
				b.importPath(s, k.n, k.id, v.attrs, v.extra)
			}
		}
		b.checkMaxPrefix(s)
	}

}

type rovRoute struct {
	adjInRoute
	validation string
}
