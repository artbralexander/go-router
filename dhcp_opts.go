package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ============================================================================
// DHCPv4 options beyond the basic ones: the domain search list (119, RFC 3397),
// classless static routes (121, RFC 3442) and options configured by number
// ("option 42 ip ..." for NTP servers, "option 66 ascii ..." for a TFTP server).
// ============================================================================

// dhcpReservedOpts are the options the protocol itself manages: they cannot be set
// with "option N".
var dhcpReservedOpts = map[int]string{0: "pad", 1: "subnet mask (from the network)", 50: "requested address",
	51: "lease time (use lease)", 52: "option overload", 53: "message type", 54: "server identifier",
	55: "parameter request list", 57: "maximum message size", 58: "renewal time", 59: "rebinding time",
	61: "client identifier", 82: "relay agent information", 255: "end"}

// dhcpPoolOptions returns the options a pool sends besides mask, routers, DNS servers,
// domain and lease times, in the order they are sent. An "option N" replaces the built-in
// option with the same number.
func dhcpPoolOptions(c DHCPIfaceConf) ([]dhcpOpt, error) {
	var out []dhcpOpt
	set := func(code uint8, data []byte) {
		for i := range out {
			if out[i].code == code {
				out[i].data = data
				return
			}
		}
		out = append(out, dhcpOpt{code, data})
	}
	if len(c.DomainSearch) > 0 {
		b, err := encodeSearchList(c.DomainSearch)
		if err != nil {
			return nil, err
		}
		set(optSearch, b)
	}
	if len(c.Routes) > 0 {
		b, err := encodeClassless(c.Routes)
		if err != nil {
			return nil, err
		}
		set(optClassless, b)
	}
	for _, o := range c.Options {
		b, err := o.encode()
		if err != nil {
			return nil, err
		}
		set(uint8(o.Code), b)
	}
	return out, nil
}

// encode returns the option's value; it checks the option as validation does.
func (o DHCPOptionConf) encode() ([]byte, error) {
	if o.Code < 1 || o.Code > 254 {
		return nil, fmt.Errorf("option %d: the code must be 1-254", o.Code)
	}
	if why, ok := dhcpReservedOpts[o.Code]; ok {
		return nil, fmt.Errorf("option %d (%s) is managed by the server", o.Code, why)
	}
	n := 0
	for _, set := range []bool{len(o.IP) > 0, o.Hex != "", o.ASCII != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("option %d: give exactly one of ip, hex or ascii", o.Code)
	}
	var b []byte
	switch {
	case len(o.IP) > 0:
		for _, s := range o.IP {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("option %d: bad IPv4 address %q", o.Code, s)
			}
			b = appendAddrs(b, []netip.Addr{a})
		}
	case o.Hex != "":
		h := strings.ToLower(strings.NewReplacer(".", "", ":", "", " ", "").Replace(o.Hex))
		var err error
		if b, err = hex.DecodeString(h); err != nil {
			return nil, fmt.Errorf("option %d: bad hex string %q", o.Code, o.Hex)
		}
	default:
		if strings.ContainsAny(o.ASCII, "\r\n\x00") {
			return nil, fmt.Errorf("option %d: the text must be one line", o.Code)
		}
		b = []byte(o.ASCII)
	}
	if len(b) == 0 || len(b) > 1024 {
		return nil, fmt.Errorf("option %d: value must be 1-1024 bytes", o.Code)
	}
	return b, nil
}

// encodeSearchList encodes domain names for option 119 (RFC 3397), uncompressed.
func encodeSearchList(names []string) ([]byte, error) {
	var b []byte
	for _, n := range names {
		if err := checkDomainName(n); err != nil {
			return nil, err
		}
		for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		b = append(b, 0)
	}
	return b, nil
}

// decodeSearchList is the reverse of encodeSearchList, with RFC 1035 compression pointers
// into the option itself.
func decodeSearchList(b []byte) (_ []string, err error) {
	defer recoverInput("dhcp search list", &err)
	var out []string
	for off := 0; off < len(b); {
		var labels []string
		p, jumps, next := off, 0, -1
		for {
			if p >= len(b) {
				return nil, errors.New("truncated search list")
			}
			l := int(b[p])
			if l == 0 {
				p++
				break
			}
			if l&0xc0 == 0xc0 {
				if p+1 >= len(b) || jumps > 16 {
					return nil, errors.New("bad compression pointer")
				}
				if next < 0 {
					next = p + 2
				}
				p = (l&0x3f)<<8 | int(b[p+1])
				jumps++
				continue
			}
			if l > 63 || p+1+l > len(b) {
				return nil, errors.New("bad label")
			}
			labels = append(labels, string(b[p+1:p+1+l]))
			p += 1 + l
		}
		if next < 0 {
			next = p
		}
		out = append(out, strings.Join(labels, "."))
		off = next
	}
	return out, nil
}

func checkDomainName(n string) error {
	n = strings.TrimSuffix(n, ".")
	if n == "" || len(n) > 253 {
		return fmt.Errorf("bad domain name %q", n)
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || strings.IndexFunc(l, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
		}) >= 0 {
			return fmt.Errorf("bad domain name %q", n)
		}
	}
	return nil
}

// encodeClassless encodes classless static routes (RFC 3442): per route the prefix
// length, the significant octets of the destination, and the router.
func encodeClassless(routes []DHCPRouteConf) ([]byte, error) {
	var b []byte
	for _, r := range routes {
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("bad route prefix %q", r.Prefix)
		}
		gw, err := netip.ParseAddr(r.Gateway)
		if err != nil || !gw.Is4() {
			return nil, fmt.Errorf("bad route gateway %q", r.Gateway)
		}
		p = p.Masked()
		a := p.Addr().As4()
		b = append(b, byte(p.Bits()))
		b = append(b, a[:(p.Bits()+7)/8]...)
		g := gw.As4()
		b = append(b, g[:]...)
	}
	return b, nil
}

// classlessRoute is one route of option 121.
type classlessRoute struct {
	Prefix  netip.Prefix
	Gateway netip.Addr
}

// decodeClassless parses option 121. A malformed option is rejected as a whole.
func decodeClassless(b []byte) ([]classlessRoute, error) {
	var out []classlessRoute
	for len(b) > 0 {
		bits := int(b[0])
		n := (bits + 7) / 8
		if bits > 32 || len(b) < 1+n+4 {
			return nil, errors.New("malformed classless static route option")
		}
		var a [4]byte
		copy(a[:], b[1:1+n])
		p := netip.PrefixFrom(netip.AddrFrom4(a), bits)
		if p.Masked() != p {
			return nil, errors.New("classless static route with host bits set")
		}
		out = append(out, classlessRoute{p, addr4(b[1+n : 5+n])})
		b = b[5+n:]
	}
	return out, nil
}
