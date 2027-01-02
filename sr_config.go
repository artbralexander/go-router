package main

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
)

// Segment routing: the configuration model. See docs/segment-routing.md.
//
// Each data plane is one field of SegmentRoutingConfig and one keyword under
// "segment-routing" (srDataplaneNodes in ios_sr.go), so another one is added next
// to MPLS without touching it.

// SegmentRoutingConfig is "segment-routing ...".
type SegmentRoutingConfig struct {
	MPLS *SRMPLSConfig `json:"mpls,omitempty"`
	// TE holds the policies (srte_config.go), which use the MPLS data plane.
	TE *SRTEConfig `json:"traffic_eng,omitempty"`
}

// SRMPLSConfig is "segment-routing mpls": segment routing with labels (RFC 8660).
type SRMPLSConfig struct {
	// GlobalBlock (SRGB) holds the labels of prefix SIDs, LocalBlock (SRLB) is set
	// aside for labels with a meaning on this router only. Defaults 16000-23999 and
	// 15000-15999, as on IOS XE.
	GlobalBlock *SRBlock `json:"global_block,omitempty"`
	LocalBlock  *SRBlock `json:"local_block,omitempty"`
	IPv4        *SRAF    `json:"ipv4,omitempty"`
	IPv6        *SRAF    `json:"ipv6,omitempty"`
	// Mapping is the mapping server's table: SIDs for the prefixes of routers
	// without segment routing (RFC 8661).
	Mapping []SRMap `json:"mapping_server,omitempty"`
}

// SRAF holds the settings of one address family.
type SRAF struct {
	// Preferred: "set-attributes ... sr-label-preferred": use the SR label where LDP has one too.
	Preferred bool `json:"sr_label_preferred,omitempty"`
	// ExplicitNull asks the neighbors to keep a label (0 or 2) on packets for our own SIDs.
	ExplicitNull bool `json:"explicit_null,omitempty"`
	// Connected is connected-prefix-sid-map: the SIDs of our own prefixes.
	Connected []SRMap `json:"connected_prefix_sid_map,omitempty"`
	// Flex is the same per flexible algorithm (flexalgo_config.go).
	Flex []SRFlexMap `json:"flex_algo,omitempty"`
}

// SRBlock is a range of labels, both ends included.
type SRBlock struct {
	Lo uint32 `json:"start"`
	Hi uint32 `json:"end"`
}

func (b SRBlock) size() uint32            { return b.Hi - b.Lo + 1 }
func (b SRBlock) overlaps(o SRBlock) bool { return b.Lo <= o.Hi && o.Lo <= b.Hi }
func (b SRBlock) String() string          { return fmt.Sprintf("%d-%d", b.Lo, b.Hi) }

// SRMap gives Range consecutive prefixes consecutive SIDs.
type SRMap struct {
	Prefix string `json:"prefix"`
	// Index into the global block, or an absolute label of it.
	Index    uint32 `json:"index"`
	Absolute bool   `json:"absolute,omitempty"`
	Range    int    `json:"range,omitempty"` // 0 = 1
}

func (m SRMap) count() uint32 { return uint32(max(m.Range, 1)) }

// SRIGPConfig is segment routing in one IGP ("router isis" and "router ospf").
type SRIGPConfig struct {
	MPLS bool `json:"mpls,omitempty"` // segment-routing mpls
	// AdvertiseMap: segment-routing prefix-sid-map advertise-local
	AdvertiseMap bool `json:"prefix_sid_map_advertise_local,omitempty"`
	// IgnoreMap: segment-routing prefix-sid-map receive disable
	IgnoreMap bool `json:"prefix_sid_map_receive_disable,omitempty"`
}

func (c *SRIGPConfig) on() bool { return c != nil && c.MPLS }

var (
	srDefaultGlobal = SRBlock{16000, 23999}
	srDefaultLocal  = SRBlock{15000, 15999}
)

func (c *SRMPLSConfig) global() SRBlock {
	if c.GlobalBlock != nil {
		return *c.GlobalBlock
	}
	return srDefaultGlobal
}

func (c *SRMPLSConfig) local() SRBlock {
	if c.LocalBlock != nil {
		return *c.LocalBlock
	}
	return srDefaultLocal
}

func (c *SRMPLSConfig) af(v6 bool) SRAF {
	a := c.IPv4
	if v6 {
		a = c.IPv6
	}
	if a == nil {
		return SRAF{}
	}
	return *a
}

// srMPLS is the "segment-routing mpls" block, or nil.
func (c *Config) srMPLS() *SRMPLSConfig {
	if c.SegmentRouting == nil {
		return nil
	}
	return c.SegmentRouting.MPLS
}

// srWanted reports whether segment routing runs: the global block and an IGP or BGP.
func (c *Config) srWanted() bool {
	return c.srIGP() || c.srMPLS() != nil && c.bgpSR()
}

// srIGP reports whether an IGP runs it.
func (c *Config) srIGP() bool {
	return c.srMPLS() != nil && (c.OSPF != nil && c.OSPF.SR.on() || c.ISIS != nil && c.ISIS.SR.on() || len(c.srOSPF6()) > 0)
}

// srOSPF6 are the OSPFv3 instances of the default table that run segment routing.
func (c *Config) srOSPF6() (out []*OSPF6Config) {
	for _, v4 := range []bool{false, true} {
		if o := c.ospf6In("", v4); o != nil && o.SR.on() {
			out = append(out, o)
		}
	}
	return out
}

func (b *SRBlock) validate(what string) error {
	if b != nil && (b.Lo < mplsLabelMin || b.Hi > mplsLabelMax || b.Lo >= b.Hi) {
		return fmt.Errorf("segment-routing mpls %s: want two labels of %d-%d, the lower one first", what, mplsLabelMin, mplsLabelMax)
	}
	return nil
}

func (m SRMap) validate(what string, v6 bool) error {
	p, err := netip.ParsePrefix(m.Prefix)
	if err != nil || p != p.Masked() || p.Addr().Is6() != v6 || p.Addr().Is4In6() {
		return fmt.Errorf("segment-routing mpls %s: %q is not a prefix of this address family", what, m.Prefix)
	}
	if m.Range < 0 || m.Range > 65535 {
		return fmt.Errorf("segment-routing mpls %s %s: range must be 1-65535", what, m.Prefix)
	}
	if m.Index > mplsLabelMax || m.Absolute && m.Index < mplsLabelMin {
		return fmt.Errorf("segment-routing mpls %s %s: %d is not a label or an index", what, m.Prefix, m.Index)
	}
	if _, ok := srNthPrefix(p, m.count()-1); !ok {
		return fmt.Errorf("segment-routing mpls %s %s: range %d runs past the last address", what, m.Prefix, m.Range)
	}
	return nil
}

func (c *Config) validateSR() error {
	for _, in := range c.igpInstances() {
		if in.VRF != "" && (in.OSPF != nil && in.OSPF.SR != nil || in.ISIS != nil && in.ISIS.SR != nil ||
			slices.ContainsFunc(in.ospf6s(), func(o *OSPF6Config) bool { return o.SR != nil && !o.v3 })) {
			return fmt.Errorf("vrf %s: segment routing runs in the default table's IGPs only", in.VRF)
		}
	}
	if err := c.srTE().validate(); err != nil {
		return err
	}
	m := c.srMPLS()
	if m == nil {
		return nil
	}
	if err := m.GlobalBlock.validate("global-block"); err != nil {
		return err
	}
	if err := m.LocalBlock.validate("local-block"); err != nil {
		return err
	}
	if m.LocalBlock != nil && m.global().overlaps(m.local()) {
		return fmt.Errorf("segment-routing mpls: the local block %s overlaps the global block %s", m.local(), m.global())
	}
	for _, v6 := range []bool{false, true} {
		seen := map[string]bool{}
		for _, e := range m.af(v6).Connected {
			if err := e.validate("connected-prefix-sid-map", v6); err != nil {
				return err
			}
			if seen[e.Prefix] {
				return fmt.Errorf("segment-routing mpls connected-prefix-sid-map: %s is there twice", e.Prefix)
			}
			seen[e.Prefix] = true
		}
	}
	seen := map[string]bool{}
	for _, e := range m.Mapping {
		if err := e.validate("prefix-sid-map", isV6Text(e.Prefix)); err != nil {
			return err
		}
		if seen[e.Prefix] {
			return fmt.Errorf("segment-routing mpls prefix-sid-map: %s is there twice", e.Prefix)
		}
		seen[e.Prefix] = true
	}
	return nil
}

func isV6Text(prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	return err == nil && p.Addr().Is6()
}

// ---------------------------------------------------------------- compiled form

// srMapping is one entry of a connected map or a mapping server.
type srMapping struct {
	Prefix netip.Prefix
	Index  uint32
	Range  uint32
	Pref   uint8  // of the mapping server that advertised it
	Node   string // that server
	Attach bool   // the prefix is attached to the advertising router (IS-IS A flag)
}

// srNet is the network part of p as a number.
func srNet(p netip.Prefix) (hi, lo uint64) {
	b := p.Addr().As16()
	hi, lo = binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	if p.Addr().Is4() {
		hi, lo = 0, lo&0xffffffff
	}
	n := p.Addr().BitLen() - p.Bits()
	if n >= 64 {
		return 0, hi >> (n - 64)
	}
	return hi >> n, lo>>n | hi<<(64-n) // a shift by 64 gives 0
}

// srNthPrefix is the n-th prefix after p of the same length.
func srNthPrefix(p netip.Prefix, n uint32) (netip.Prefix, bool) {
	b := p.Addr().AsSlice()
	carry := uint64(n)
	host := len(b)*8 - p.Bits()
	carry <<= host % 8
	for i := len(b) - 1 - host/8; i >= 0 && carry > 0; i-- {
		carry += uint64(b[i])
		b[i] = byte(carry)
		carry >>= 8
	}
	if carry > 0 {
		return p, false
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(a, p.Bits()), true
}

// srPrefixDistance is how many prefixes of the same length lie between base and p.
func srPrefixDistance(base, p netip.Prefix) (uint32, bool) {
	if base.Bits() != p.Bits() || base.Addr().Is4() != p.Addr().Is4() || p.Addr().Less(base.Addr()) {
		return 0, false
	}
	h1, l1 := srNet(base)
	h2, l2 := srNet(p)
	lo, borrow := bits.Sub64(l2, l1, 0)
	hi, _ := bits.Sub64(h2, h1, borrow)
	return uint32(lo), hi == 0 && lo <= 0xffffffff
}

// find returns the index m gives p.
func (m srMapping) find(p netip.Prefix) (uint32, bool) {
	d, ok := srPrefixDistance(m.Prefix, p)
	if !ok || d >= max(m.Range, 1) {
		return 0, false
	}
	return m.Index + d, true
}

// srParams is what the IGPs and the label computation read. It never changes once
// published.
type srParams struct {
	Global       SRBlock
	Local        SRBlock
	HasLocal     bool
	Preferred    [2]bool // IPv4, IPv6
	ExplicitNull [2]bool
	Connected    []srMapping
	Mapping      []srMapping
	Dropped      []string // configured lines that cannot be used, and why
	// for flexible algorithms (flexalgo_config.go): SIDs per algorithm, and delay and
	// shared risk link groups per interface
	Flex  map[uint8][]srMapping
	Delay map[string]uint32
	SRLG  map[string][]uint32
}

func famIndex(v6 bool) int {
	if v6 {
		return 1
	}
	return 0
}

func compileSR(c *SRMPLSConfig) *srParams {
	p := &srParams{Global: c.global(), Local: c.local(), HasLocal: !c.global().overlaps(c.local())}
	for _, v6 := range []bool{false, true} {
		af := c.af(v6)
		p.Preferred[famIndex(v6)], p.ExplicitNull[famIndex(v6)] = af.Preferred, af.ExplicitNull
		for _, e := range af.Connected {
			if m, ok := p.conv("connected-prefix-sid-map", e); ok {
				p.Connected = append(p.Connected, m)
			}
		}
	}
	for _, e := range c.Mapping {
		if m, ok := p.conv("prefix-sid-map", e); ok {
			p.Mapping = append(p.Mapping, m)
		}
	}
	return p
}

// conv compiles an entry; one that does not fit the global block is dropped with a reason.
func (p *srParams) conv(what string, e SRMap) (srMapping, bool) {
	pfx, err := netip.ParsePrefix(e.Prefix)
	if err != nil {
		return srMapping{}, false
	}
	m := srMapping{Prefix: pfx, Index: e.Index, Range: e.count(), Pref: srDefaultPreference}
	if e.Absolute {
		if e.Index < p.Global.Lo {
			p.Dropped = append(p.Dropped, fmt.Sprintf("%s %s: label %d is outside the global block %s", what, e.Prefix, e.Index, p.Global))
			return m, false
		}
		m.Index -= p.Global.Lo
	}
	if uint64(m.Index)+uint64(m.Range) > uint64(p.Global.size()) {
		p.Dropped = append(p.Dropped, fmt.Sprintf("%s %s: index %d range %d does not fit the global block %s", what, e.Prefix, m.Index, m.Range, p.Global))
		return m, false
	}
	return m, true
}

// connected returns the index of one of our own prefixes.
func (p *srParams) connected(pfx netip.Prefix) (uint32, bool) {
	if p == nil {
		return 0, false
	}
	for _, m := range p.Connected {
		if i, ok := m.find(pfx); ok {
			return i, true
		}
	}
	return 0, false
}

// srLabelConflicts lists the configured labels inside a block: the VRFs' VPN labels
// and an "mpls label range" that lies inside it. They are read from the configuration, so that a
// boot and a live change decide alike whatever starts first.
func (c *Config) srLabelConflicts(b SRBlock, vrfLabels map[string]uint32) []string {
	var out []string
	if m := c.MPLS; m != nil && (m.LabelMin != 0 || m.LabelMax != 0) {
		lo, hi := m.labelRange()
		if lo >= b.Lo && hi <= b.Hi { // nothing left for the dynamic labels; otherwise they go around the block
			out = append(out, fmt.Sprintf("mpls label range %d %d", lo, hi))
		}
	}
	for n, l := range vrfLabels {
		if l >= b.Lo && l <= b.Hi {
			out = append(out, fmt.Sprintf("label %d of vrf %s", l, n))
		}
	}
	slices.Sort(out)
	return out
}

// srIfaces lists the interfaces of the IGPs that run segment routing, as far as the
// configuration tells: neighbors send labelled packets there.
func (c *Config) srIfaces() []string {
	if !c.srWanted() {
		return nil
	}
	set := map[string]bool{}
	add := func(name, addr string, passive bool) {
		if passive {
			return
		}
		for _, ic := range c.Interfaces {
			if ic.VRF == "" && addr != "" && slices.ContainsFunc(ic.Addresses, func(s string) bool {
				p, err := netip.ParsePrefix(s)
				return err == nil && p.Addr().String() == addr
			}) {
				name = ic.Name
			}
		}
		if name != "" {
			set[name] = true
		}
	}
	if o := c.OSPF; o != nil && o.SR.on() {
		for _, i := range o.Interfaces {
			add(i.Name, i.Address, i.Passive || i.Inactive || o.passiveByDefault(i.Name, i.Address))
		}
		for _, n := range o.Networks {
			np, err := netip.ParsePrefix(n.Prefix)
			for _, ic := range c.Interfaces {
				for _, s := range ic.Addresses {
					if p, e := netip.ParsePrefix(s); err == nil && e == nil && ic.VRF == "" && np.Contains(p.Addr()) {
						add(ic.Name, "", o.passiveByDefault(ic.Name, p.Addr().String()))
					}
				}
			}
		}
	}
	for _, o := range c.srOSPF6() {
		for _, i := range o.Interfaces {
			add(i.Name, "", i.Passive || i.Inactive || o.passiveByDefault(i.Name, i.Name))
		}
	}
	if i := c.ISIS; i != nil && i.SR.on() {
		for _, x := range i.Interfaces {
			add(x.Name, x.Address, x.Passive)
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		if !loopbackRE.MatchString(n) && n != "lo" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}
