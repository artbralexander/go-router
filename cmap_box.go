package main

// The traffic a crypto map protects (docs/ipsec.md, "Crypto maps"). The access lists of a
// map's entries become one ordered list of boxes, each a set of packets that the kernel's
// IPsec policies can select: two prefixes, a protocol and single ports. The first box a
// packet is in decides: protect it as this permit line says, or leave it alone. The same
// list makes the kernel's policies (xfrm_cmap.go), the nftables shield behind them
// (cmap_shield.go) and the traffic selectors of IKE (ike_cmap.go).

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

const (
	cmapMaxItems = 512 // of one map after compilation
	protoTCP     = 6
	protoUDP     = 17
)

// cmapBox is what leaves the interface: Local is the source, Remote the destination.
type cmapBox struct {
	Local, Remote netip.Prefix
	Proto         uint8  // 0: any
	LPort, RPort  uint16 // 0: any
}

func (b cmapBox) valid() bool { return b.Local.IsValid() }

func (b cmapBox) v6() bool { return b.Local.Addr().Is6() }

// String is the pair of identities as "show crypto ipsec sa" prints them.
func (b cmapBox) String() string { return b.side(true) + " to " + b.side(false) }

func (b cmapBox) side(local bool) string {
	p, port := b.Remote, b.RPort
	if local {
		p, port = b.Local, b.LPort
	}
	s := p.String()
	if b.Proto != 0 {
		s += "/" + strconv.Itoa(int(b.Proto))
		if port != 0 {
			s += "/" + strconv.Itoa(int(port))
		}
	}
	return s
}

func meetPrefix(a, b netip.Prefix) (netip.Prefix, bool) {
	if !a.Overlaps(b) {
		return a, false
	}
	if a.Bits() > b.Bits() {
		return a, true
	}
	return b, true
}

func meetNum[T uint8 | uint16](a, b T) (T, bool) {
	if a == 0 {
		return b, true
	}
	return a, b == 0 || a == b
}

// meet is the intersection.
func (b cmapBox) meet(o cmapBox) (cmapBox, bool) {
	var x cmapBox
	var ok [5]bool
	x.Local, ok[0] = meetPrefix(b.Local, o.Local)
	x.Remote, ok[1] = meetPrefix(b.Remote, o.Remote)
	x.Proto, ok[2] = meetNum(b.Proto, o.Proto)
	x.LPort, ok[3] = meetNum(b.LPort, o.LPort)
	x.RPort, ok[4] = meetNum(b.RPort, o.RPort)
	return x, ok == [5]bool{true, true, true, true, true}
}

// holds says whether every packet of o is in b.
func (b cmapBox) holds(o cmapBox) bool {
	x, ok := b.meet(o)
	return ok && x == o
}

// cmapPkt is a packet as it leaves the interface.
type cmapPkt struct {
	Src, Dst     netip.Addr
	Proto        uint8
	SPort, DPort uint16
}

func (b cmapBox) has(k cmapPkt) bool {
	return b.Local.Contains(k.Src) && b.Remote.Contains(k.Dst) && (b.Proto == 0 || b.Proto == k.Proto) &&
		(b.LPort == 0 || b.LPort == k.SPort) && (b.RPort == 0 || b.RPort == k.DPort)
}

// ---------------------------------------------------------------- access lists

// cmapRule is one line of an entry's access list.
type cmapRule struct {
	Permit bool
	Boxes  []cmapBox
}

// cmapRules compiles an access list. What the kernel's policies or IKE cannot express is
// refused: a line that covers more or less than it says would be worse than none.
func cmapRules(f *FirewallConfig, name string, v6 bool) ([]cmapRule, error) {
	kind := map[bool]string{false: "extended IPv4", true: "IPv6"}[v6]
	if f == nil {
		return nil, fmt.Errorf("no %s access list %s", kind, name)
	}
	if !v6 && slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name }) {
		return nil, fmt.Errorf("access list %s is a standard one: a crypto map needs source and destination, so an extended one", name)
	}
	p, err := lookupACL(f, name, v6)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("no %s access list %s with entries", kind, name)
	}
	var out []cmapRule
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Implicit {
			continue // neighbor discovery, which never is encrypted
		}
		boxes, err := cmapBoxes(r, v6)
		if err != nil {
			return nil, fmt.Errorf("access list %s: %s: %w", name, r.Text, err)
		}
		out = append(out, cmapRule{r.Permit, boxes})
	}
	if !slices.ContainsFunc(out, func(r cmapRule) bool { return r.Permit }) {
		return nil, fmt.Errorf("access list %s permits nothing: there is nothing to protect", name)
	}
	return out, nil
}

func cmapBoxes(r *aclRule, v6 bool) ([]cmapBox, error) {
	switch {
	case r.perPacket() != "":
		return nil, fmt.Errorf("it %s, which IPsec cannot select", r.perPacket())
	case r.Established:
		return nil, errors.New("established cannot be selected by IPsec")
	case r.ICMPType >= 0:
		return nil, errors.New("an ICMP type cannot be selected by IPsec: use the protocol alone")
	case r.SvcName != "":
		return nil, errors.New("a service object group cannot be used in the list of a crypto map: write one line for each service")
	}
	port := func(rs []portRange) (uint16, error) {
		if rs == nil {
			return 0, nil
		}
		if len(rs) != 1 || rs[0].Lo != rs[0].Hi || rs[0].Lo == 0 {
			return 0, errors.New("only \"eq PORT\" can be selected by IPsec, not a range of ports")
		}
		return uint16(rs[0].Lo), nil
	}
	nets := func(p netip.Prefix, g *ogNetwork, name string) ([]netip.Prefix, error) {
		if g == nil {
			return []netip.Prefix{p}, nil
		}
		if g.Learned || len(g.FQDNs) > 0 || len(g.Lists) > 0 {
			return nil, fmt.Errorf("object group %s has members that are only known at run time (host names, address lists, learned addresses)", name)
		}
		ps := g.Prefixes(v6)
		if len(ps) == 0 {
			return nil, fmt.Errorf("object group %s has no member of this IP version", name)
		}
		return ps, nil
	}
	b := cmapBox{Proto: uint8(max(r.Proto, 0))}
	var err1, err2 error
	b.LPort, err1 = port(r.SPort)
	b.RPort, err2 = port(r.DPort)
	src, err3 := nets(r.Src, r.SrcGroup, r.SrcName)
	dst, err4 := nets(r.Dst, r.DstGroup, r.DstName)
	for _, err := range []error{err1, err2, err3, err4} {
		if err != nil {
			return nil, err
		}
	}
	if r.Proto == 0 {
		return nil, errors.New("protocol 0 cannot be selected by IPsec")
	}
	var out []cmapBox
	for _, s := range src {
		for _, d := range dst {
			b.Local, b.Remote = s, d
			if out = append(out, b); len(out) > cmapMaxItems {
				return nil, fmt.Errorf("more than %d combinations of source and destination", cmapMaxItems)
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- the ordered list

// cmapFlowConf is one pair of networks that an entry protects: what one pair of SAs is
// negotiated for.
type cmapFlowConf struct {
	Entry int
	Box   cmapBox
}

// cmapItem is a step of the list: protect as the flow says, or (Flow < 0) leave alone.
type cmapItem struct {
	Box  cmapBox
	Flow int
}

// cmapCompile puts the lists of a map's entries, by sequence number, into one. A deny line
// means "not by this entry": the packet goes on to the next entries, as on IOS. A box
// cannot jump, so the later entries' boxes are repeated inside the denied one.
func cmapCompile(entries [][]cmapRule) ([]cmapFlowConf, []cmapItem, error) {
	var flows []cmapFlowConf
	var items []cmapItem
	flow := func(e int, b cmapBox) int {
		f := cmapFlowConf{e, b}
		i := slices.Index(flows, f)
		if i < 0 {
			flows, i = append(flows, f), len(flows)
		}
		return i
	}
	var walk func(from int, within *cmapBox) error
	add := func(x cmapItem) error {
		if slices.ContainsFunc(items, func(o cmapItem) bool { return o.Box.holds(x.Box) }) {
			return nil // decided already
		}
		if items = append(items, x); len(items) > cmapMaxItems {
			return fmt.Errorf("its access lists need more than %d IPsec policies: use fewer deny lines, or fewer networks", cmapMaxItems)
		}
		return nil
	}
	walk = func(from int, within *cmapBox) error {
		for e := from; e < len(entries); e++ {
			for _, r := range entries[e] {
				for _, b := range r.Boxes {
					in, ok := b, true
					if within != nil {
						in, ok = b.meet(*within)
					}
					if !ok {
						continue
					}
					if r.Permit {
						if err := add(cmapItem{in, flow(e, b)}); err != nil {
							return err
						}
						continue
					}
					if err := walk(e+1, &in); err != nil {
						return err
					}
					if err := add(cmapItem{in, -1}); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	if err := walk(0, nil); err != nil {
		return nil, nil, err
	}
	for len(items) > 0 && items[len(items)-1].Flow < 0 {
		items = items[:len(items)-1] // what is in no box is left alone anyway
	}
	return flows, items, nil
}

// cmapDecide is what the list does with a packet: the index of a flow, or -1.
func cmapDecide(items []cmapItem, k cmapPkt) int {
	for _, x := range items {
		if x.Box.has(k) {
			return x.Flow
		}
	}
	return -1
}

// ---------------------------------------------------------------- traffic selectors

func boxTS(p netip.Prefix, proto uint8, port uint16) ikeTS {
	t := ikeTS{Proto: proto, PortB: 65535, From: p.Addr(), To: lastAddr(p)}
	if port != 0 {
		t.PortA, t.PortB = port, port
	}
	return t
}

func (b cmapBox) ts() (local, remote ikeTS) {
	return boxTS(b.Local, b.Proto, b.LPort), boxTS(b.Remote, b.Proto, b.RPort)
}

// tsPart is the part of prefix p, protocol and port that a selector lets through. A range
// of addresses is no prefix: of what it has in common with p the largest prefix is taken.
func tsPart(t ikeTS, p netip.Prefix, proto uint8, port uint16) (netip.Prefix, uint8, uint16, bool) {
	none := netip.Prefix{}
	if t.From.Is4() != p.Addr().Is4() {
		return none, 0, 0, false
	}
	pr, ok := meetNum(t.Proto, proto)
	if !ok {
		return none, 0, 0, false
	}
	switch {
	case t.PortA == 0 && t.PortB == 65535:
	case t.PortA > t.PortB: // OPAQUE
		return none, 0, 0, false
	case port != 0 && t.PortA <= port && port <= t.PortB:
	case port == 0 && t.PortA == t.PortB && (pr == protoTCP || pr == protoUDP):
		port = t.PortA
	default:
		return none, 0, 0, false
	}
	lo, hi := p.Addr(), lastAddr(p)
	if t.From.Compare(lo) > 0 {
		lo = t.From
	}
	if t.To.Compare(hi) < 0 {
		hi = t.To
	}
	if lo.Compare(hi) > 0 {
		return none, 0, 0, false
	}
	best := none
	for _, x := range rangePrefixes(lo, hi) {
		if !best.IsValid() || x.Bits() < best.Bits() {
			best = x
		}
	}
	return best, pr, port, best.IsValid()
}

// narrow is the part of the box that a pair of selectors lets through.
func (b cmapBox) narrow(local, remote ikeTS) (cmapBox, bool) {
	x := b
	var ok bool
	if x.Local, x.Proto, x.LPort, ok = tsPart(local, b.Local, b.Proto, b.LPort); !ok {
		return b, false
	}
	x.Remote, x.Proto, x.RPort, ok = tsPart(remote, b.Remote, x.Proto, b.RPort)
	return x, ok
}

// size orders boxes: smaller numbers hold more.
func (b cmapBox) size() int {
	n := b.Local.Bits() + b.Remote.Bits()
	for _, set := range []bool{b.Proto != 0, b.LPort != 0, b.RPort != 0} {
		if set {
			n += 16
		}
	}
	return n
}

// cmapAnswer reads the peer's answer to a request for box asked: it may be narrower, but
// must be one pair of networks, as one SA in the kernel holds no more.
func cmapAnswer(asked cmapBox, local, remote []ikeTS) (cmapBox, error) {
	var best cmapBox
	var all []cmapBox
	for _, l := range local {
		for _, r := range remote {
			x, ok := asked.narrow(l, r)
			if !ok {
				return best, fmt.Errorf("the peer answered with the traffic selectors %v and %v, which are not part of %s", local, remote, asked)
			}
			if xl, xr := x.ts(); xl.From != l.From || xl.To != l.To || xr.From != r.From || xr.To != r.To {
				return best, fmt.Errorf("the peer narrowed the traffic selectors to %v and %v, and only one prefix within each that was asked for is accepted", local, remote)
			}
			all = append(all, x)
			if !best.valid() || x.size() < best.size() {
				best = x
			}
		}
	}
	if !best.valid() {
		return best, errors.New("the peer's answer has no traffic selectors")
	}
	for _, x := range all {
		if !best.holds(x) {
			return best, fmt.Errorf("the peer narrowed %s to several networks (%v and %v): give each a line of its own in the access list", asked, local, remote)
		}
	}
	return best, nil
}
