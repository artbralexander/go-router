package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const (
	famFlow4    afiSafi = 1<<8 | 133
	famFlow6    afiSafi = 2<<8 | 133
	flowDiscard uint64  = 0x8006000000000000
)

func (f afiSafi) flow() bool { return f == famFlow4 || f == famFlow6 }

type flowTest struct {
	kind, op byte
	value    uint16
}
type flowRule struct {
	dst, src netip.Prefix
	tests    []flowTest
}

func (r flowRule) String() string {
	s := "dst " + r.dst.String()
	if r.src.IsValid() {
		s += " src " + r.src.String()
	}
	names := []string{"", "", "", "proto", "port", "dport", "sport", "icmp-type", "icmp-code", "flags", "length", "dscp"}
	for _, t := range r.tests {
		s += fmt.Sprintf(" %s%s%d", names[t.kind], []string{"", "=", ">", ">=", "<", "<=", "!="}[t.op], t.value)
	}
	return s
}

// A rule must be representable in its entirety. Unimplemented operators,
// components and nonzero IPv6 offsets never become wildcard matches.
func parseFlow(n nlri) (flowRule, error) {
	var r flowRule
	v6 := n.Fam == famFlow6
	p := []byte(n.Flow)
	bad := fmt.Errorf("unsupported FlowSpec component")
	last := byte(0)
	for len(p) > 0 {
		k := p[0]
		p = p[1:]
		if k <= last || k > 11 || k == 9 || len(p) == 0 {
			return r, bad
		}
		last = k
		if k <= 2 {
			bits := int(p[0])
			p = p[1:]
			if v6 {
				if len(p) == 0 || p[0] != 0 {
					return r, bad
				}
				p = p[1:]
			}
			size := (bits + 7) / 8
			if size > len(p) || size > 16 || !v6 && size > 4 {
				return r, bad
			}
			var raw [16]byte
			copy(raw[:], p[:size])
			p = p[size:]
			a := netip.AddrFrom16(raw)
			if !v6 {
				a = netip.AddrFrom4([4]byte(raw[:4]))
			}
			prefix := netip.PrefixFrom(a, bits)
			if a.Is4In6() || prefix != prefix.Masked() {
				return r, bad
			}
			if k == 1 {
				r.dst = prefix
			} else {
				r.src = prefix
			}
			continue
		}
		for i := 0; ; i++ {
			if len(p) < 2 || i > 7 {
				return r, bad
			}
			op := p[0]
			p = p[1:]
			size := 1 << ((op >> 4) & 3)
			if size > len(p) || size > 2 || op&8 != 0 || op&7 == 0 || op&7 == 7 || (op&64 != 0) != (i > 0) {
				return r, bad
			}
			if k == 4 && (op&7 != 1 || i > 0) {
				return r, bad
			}
			val := uint16(p[0])
			if size == 2 {
				val = binary.BigEndian.Uint16(p)
			}
			p = p[size:]
			if (k == 3 || k == 7 || k == 8) && val > 255 || k == 11 && val > 63 {
				return r, bad
			}
			r.tests = append(r.tests, flowTest{k, op & 7, val})
			if op&128 != 0 {
				break
			}
		}
	}
	if !r.dst.IsValid() {
		return r, bad
	}
	return r, nil
}

func decodeFlows(f afiSafi, p []byte) ([]nlri, error) {
	var ns []nlri
	for len(p) > 0 {
		size := int(p[0])
		p = p[1:]
		if size >= 240 {
			if len(p) < 1 {
				return nil, fmt.Errorf("short FlowSpec length")
			}
			size = (size&15)<<8 | int(p[0])
			p = p[1:]
			if size < 240 {
				return nil, fmt.Errorf("invalid FlowSpec length")
			}
		}
		if size == 0 || len(p) < size {
			return nil, fmt.Errorf("truncated FlowSpec")
		}
		ns = append(ns, nlri{Fam: f, Flow: string(p[:size])})
		p = p[size:]
	}
	return ns, nil
}

func appendFlow(p []byte, n nlri) []byte {
	size := len(n.Flow)
	if size < 240 {
		p = append(p, byte(size))
	} else {
		p = binary.BigEndian.AppendUint16(p, 0xf000|uint16(size))
	}
	return append(p, n.Flow...)
}

// Configuration uses one compact token, e.g. 192.0.2.0/24,17,53.
func localFlow(text string) (nlri, error) {
	fields := strings.Split(text, ",")
	var n nlri
	p, e := netip.ParsePrefix(fields[0])
	if e != nil || p != p.Masked() || p.Addr().Is4In6() || len(fields) != 1 && len(fields) != 3 {
		return n, fmt.Errorf("expected destination[,protocol,destination-port]")
	}
	n.Fam = famFlow4
	v := []byte{1, byte(p.Bits())}
	if p.Addr().Is6() {
		n.Fam = famFlow6
		v = append(v, 0)
	}
	v = append(v, p.Addr().AsSlice()[:(p.Bits()+7)/8]...)
	if len(fields) == 3 {
		var proto uint8
		var port uint16
		if _, e := fmt.Sscanf(fields[1]+","+fields[2], "%d,%d", &proto, &port); e != nil || proto != 6 && proto != 17 || fmt.Sprintf("%d,%d", proto, port) != fields[1]+","+fields[2] {
			return n, fmt.Errorf("expected TCP (6) or UDP (17) and numeric port")
		}
		v = append(v, 3, 0x81, proto, 5, 0x91, byte(port>>8), byte(port))
	}
	n.Flow = string(v)
	return n, nil
}

func discardAction(a *pathAttrs) bool {
	found := false
	for _, v := range a.ExtCommunities {
		if v>>48 == 0x8006 && uint32(v) == 0 {
			found = true
			continue
		}
		if v>>56 == 0x80 || v>>56 == 0x81 || v>>56 == 0x82 {
			return false
		}
	}
	return found
}

func acceptsFlow(s *session, n nlri, a *pathAttrs) bool {
	r, e := parseFlow(n)
	if e != nil || !discardAction(a) {
		return false
	}
	for _, scope := range s.peer.cfg.FlowAccept {
		p, e := netip.ParsePrefix(scope)
		if e == nil && p.Bits() <= r.dst.Bits() && p.Contains(r.dst.Addr()) {
			return true
		}
	}
	return false
}

func (b *BGP) flowSnapshot() []flowRule {
	b.mu.Lock()
	defer b.mu.Unlock()
	var rules []flowRule
	for n, d := range b.dests {
		if !n.Fam.flow() || d.best == nil || !discardAction(d.best.Attrs) {
			continue
		}
		if r, e := parseFlow(n); e == nil {
			rules = append(rules, r)
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].String() < rules[j].String() })
	return rules
}

func (b *BGP) runFlows(ctx context.Context, iface string) error {
	defer func() {
		if err := applyFlows(iface, nil); err != nil {
			b.log.Warn("FlowSpec detach failed", "error", err)
		}
	}()
	for {
		rules := b.flowSnapshot()
		if e := applyFlows(iface, rules); e != nil {
			b.log.Warn("FlowSpec install failed", "interface", iface, "error", e)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(5 * time.Second):
			}
			continue
		}
		b.log.Info("FlowSpec installed", "interface", iface, "rules", len(rules))
		select {
		case <-ctx.Done():
			return nil
		case <-b.flowChanged:
		}
	}
}
