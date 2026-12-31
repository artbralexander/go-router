package main

// The MTU of what goes into SRv6 (docs/srv6.md, "MTU"). The device srv6 follows the
// smallest path MTU that the kernel has learned toward SIDs, so that the check of the
// device's MTU, which works, tells the senders; the kernel's own check at the outer packet
// does not reach them. For IPv4 that is all. For IPv6 the kernel looks for the way back of
// "packet too big" in the table of the device the packet would leave by, which is not the
// customer's VRF, and the message is lost: the router sends it itself.

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// srv6PMTUHold is how long a learned path MTU counts after the kernel has forgotten it
	// (it does after 10 minutes, and nothing larger is sent that could teach it again).
	srv6PMTUHold = time.Hour

	ip6MinMTU = 1280

	srv6TooBigRate  = 100  // messages per second and port
	srv6TooBigLooks = 2000 // route lookups for them
)

// parseSRv6PMTU reads "ip -6 route show cache": the smallest path MTU toward one of the
// prefixes, 0 without any.
func parseSRv6PMTU(out string, to []netip.Prefix) int {
	least := 0
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		p, err := netip.ParsePrefix(f[0])
		if err != nil {
			a, err := netip.ParseAddr(f[0])
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		inside := false
		for _, x := range to {
			inside = inside || x.Contains(p.Addr())
		}
		if !inside {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] != "mtu" {
				continue
			}
			v := f[i+1]
			if v == "lock" && i+2 < len(f) {
				v = f[i+2]
			}
			if n, err := strconv.Atoi(v); err == nil && n > 0 && (least == 0 || n < least) {
				least = n
			}
			break
		}
	}
	return least
}

// pathMTU is the path MTU to respect now, 0 for none. Owned by the goroutine.
func (s *srv6Node) pathMTU(to []netip.Prefix) int {
	now := s.now()
	switch n := s.dp.PathMTU(to); {
	case n > 0 && (s.pmtu == 0 || n <= s.pmtu):
		s.pmtu, s.pmtuAt = n, now
	case s.pmtu > 0 && now.Sub(s.pmtuAt) > srv6PMTUHold:
		s.pmtu, s.pmtuAt = n, now
	}
	return s.pmtu
}

// srv6TooBig is the "packet too big" message (RFC 4443 section 3.2) for an IPv6 packet p,
// which may be cut off at its end; nil when none is due. gso is the segment size of a
// packet that the kernel has put together from several, else 0.
func srv6TooBig(p []byte, gso, mtu int) (src, dst netip.Addr, msg []byte) {
	if len(p) < 40 || p[0]>>4 != 6 {
		return src, dst, nil
	}
	size := 40 + int(binary.BigEndian.Uint16(p[4:]))
	if gso > 0 {
		l4 := 8
		if p[6] == 6 && len(p) > 52 {
			l4 = int(p[52]>>4) * 4
		}
		size = 40 + l4 + gso
	}
	if size <= mtu {
		return src, dst, nil
	}
	src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
	if !src.IsGlobalUnicast() || src.Is4In6() || !dst.IsGlobalUnicast() {
		return src, dst, nil
	}
	// never about an ICMPv6 error or redirect
	nh, off := p[6], 40
	for nh == 0 || nh == 43 || nh == 60 {
		if len(p) < off+8 {
			return src, dst, nil
		}
		nh, off = p[off], off+8+8*int(p[off+1])
	}
	if nh == 58 && (len(p) <= off || p[off] < 128 || p[off] == 137) {
		return src, dst, nil
	}
	msg = append(make([]byte, 0, ip6MinMTU-40), 2, 0, 0, 0)
	msg = binary.BigEndian.AppendUint32(msg, uint32(mtu))
	return src, dst, append(msg, p[:min(len(p), ip6MinMTU-48)]...)
}

// srv6BigFilter passes IPv6 packets above the MTU to the packet socket, their first 1500
// bytes: classic BPF, relative to the network header.
func srv6BigFilter(mtu int) [][4]uint32 {
	const netOff = 0xfff00000 // SKF_NET_OFF
	return [][4]uint32{
		{0x28, 0, 0, netOff + 4},       // payload length
		{0x25, 0, 1, uint32(mtu - 40)}, // greater?
		{0x06, 0, 0, 1500}, {0x06, 0, 0, 0},
	}
}

// tokens limits messages: n per second, and as many at once.
type tokens struct {
	n    float64
	have float64
	at   time.Time
}

func (t *tokens) take(now time.Time) bool {
	if t.at.IsZero() {
		t.have = t.n
	} else {
		t.have = min(t.n, t.have+t.n*now.Sub(t.at).Seconds())
	}
	t.at = now
	if t.have < 1 {
		return false
	}
	t.have--
	return true
}
