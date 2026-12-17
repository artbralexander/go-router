package main

import (
	"fmt"
	"net/netip"
)

// RFC 8277. We negotiate one label per prefix (no Multiple Labels
// capability). SAFI 4 and SAFI 1 share the local unicast best-path process.
func (f afiSafi) labeled() bool { return f == famLU4 || f == famLU6 }
func (f afiSafi) ribFamily() afiSafi {
	switch f {
	case famLU4:
		return famIPv4
	case famLU6:
		return famIPv6
	}
	return f
}

func decodeLUNLRI(f afiSafi, data []byte, labels map[nlri][]byte) ([]nlri, error) {
	var out []nlri
	width := 32
	if f == famLU6 {
		width = 128
	}
	for len(data) > 0 {
		bits := int(data[0]) - 24
		if bits < 0 || bits > width || len(data) < 4+(bits+7)/8 {
			return nil, fmt.Errorf("invalid labeled prefix length %d", data[0])
		}
		field := data[1:4]
		var raw [16]byte
		size := (bits + 7) / 8
		copy(raw[:], data[4:4+size])
		data = data[4+size:]
		addr := netip.AddrFrom16(raw)
		if width == 32 {
			addr = netip.AddrFrom4([4]byte(raw[:4]))
		}
		n := nlri{Fam: f, Prefix: netip.PrefixFrom(addr, bits).Masked()}
		if labels != nil {
			// RFC 8277 section 2.2: ignore TC and S on single-label receive.
			labels[n] = mplsLabelField(readLabel(field)>>4, true)
		}
		out = append(out, n)
	}
	return out, nil
}

func appendLUNLRI(b []byte, n nlri, field []byte) []byte {
	if len(field) == 0 {
		field = []byte{0x80, 0, 0}
	}
	b = append(b, byte(24+n.Prefix.Bits()))
	b = append(b, field...)
	return append(b, n.Prefix.Addr().AsSlice()[:(n.Prefix.Bits()+7)/8]...)
}

func (c NeighborConfig) wireFamily(f afiSafi) afiSafi {
	if f == famIPv4 && c.SendLabel["ipv4"] != "" {
		return famLU4
	}
	if f == famIPv6 && c.SendLabel["ipv6"] != "" {
		return famLU6
	}
	return f
}

// wireFamily maps a common RIB key to the negotiated SAFI.
func (s *session) wireFamily(f afiSafi) afiSafi {
	if f == famIPv4 && s.families[famLU4] {
		return famLU4
	}
	if f == famIPv6 && s.families[famLU6] {
		return famLU6
	}
	return f
}

func (s *session) luLabel(f afiSafi, a *pathAttrs, best *bgpPath) []byte {
	// An unchanged next hop owns its binding. Never propagate its label
	// after next-hop-self. At this hop we can terminate the LSP and route IP.
	if best != nil && best.src != nil && a.NextHop == best.Attrs.NextHop && len(best.extra) == 3 {
		return best.extra
	}
	v := uint32(labelImplicitNul)
	if f == famLU4 && s.peer.cfg.SendLabel["ipv4"] == "explicit-null" {
		v = 0
	}
	if f == famLU6 && s.peer.cfg.SendLabel["ipv6"] == "explicit-null" {
		v = 2
	}
	return mplsLabelField(v, true)
}

// Accept explicit null only for the matching payload family. Other
// reserved labels (e.g. Router Alert) cannot be data-plane bindings.
func validLU(f afiSafi, field []byte) bool {
	if len(field) != 3 {
		return false
	}
	v := readLabel(field) >> 4
	return v >= 16 || v == labelImplicitNul || v == 0 && f == famLU4 || v == 2 && f == famLU6
}
