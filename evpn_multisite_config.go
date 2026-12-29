package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Bridge domains with several sides (evpn_multisite.go): the configuration, and what of it
// can run.
//
//	bridge-domain 10
//	 member eth2
//	 member vni 10100            VXLAN, with the route targets of "l2vpn evpn" / vni 10100
//	 member evpn-instance 10     EVPN over MPLS
//	 member vfi V                pseudowires in the split horizon group of the instance
//	                             (seamless migration, RFC 8560)
//	 member access-vfi V         pseudowires as a side of their own
//	evpn multisite border-gateway 100
//
// Everything a bridge domain has as VNI, instance and pseudowires is bridged together, with
// two rules: a frame that came in over MPLS (an instance or a pseudowire) does not leave
// over MPLS, and one from a VTEP does not go to another VTEP.

const multisiteMaxID = 1<<48 - 1

// gwPlan is a VNI that is a member of a bridge domain.
type gwPlan struct {
	VNI uint32
	BD  int
	ACs []string
	EVI uint32 // the instance over MPLS, if it runs
	PWs bool   // it has a VFI
	// evpn_sites.go: of a VNI of our fabric, the one of another that it is joined to; of that
	// one, the VNI of ours
	Far, Home uint32
}

// multisiteESI is the interconnect Ethernet segment of a site: type 3, with the site number
// for the system MAC address, the same as NX-OS makes.
func multisiteESI(site uint64) esiID {
	if site == 0 {
		return esiID{}
	}
	var mac [6]byte
	for i := range mac {
		mac[i] = byte(site >> (40 - 8*i))
	}
	return esiType3(mac[:], 0x309)
}

// bridgeOfVNI is the bridge domain a VNI is a member of.
func (c *Config) bridgeOfVNI(vni uint32) *BridgeDomainConfig {
	if c.L2VPN == nil || vni == 0 {
		return nil
	}
	for i := range c.L2VPN.BridgeDomains {
		if c.L2VPN.BridgeDomains[i].VNI == vni {
			return &c.L2VPN.BridgeDomains[i]
		}
	}
	return nil
}

// evpnVNIs are the VNIs as the EVPN instance runs them: one in a bridge domain uses its
// bridge. The ports come with SetGateways, so that they change in place.
func (c *Config) evpnVNIs() []EVPNVNIConf {
	out := slices.Clone(c.EVPN.VNIs)
	far, _ := c.stitches()
	for i := range out {
		out[i].Stitch = far[out[i].VNI]
		if b := c.bridgeOfVNI(out[i].VNI); b != nil {
			out[i].BD, out[i].Bridge = b.ID, l2BridgeName(b.ID)
		}
	}
	return out
}

// planGateways lists the VNIs in bridge domains.
func planGateways(c *Config) (out []gwPlan) {
	if c.EVPN == nil || c.L2VPN == nil {
		return nil
	}
	ev, _ := planEVPNMPLS(c)
	far, _ := c.stitches()
	for _, v := range c.EVPN.VNIs {
		b := c.bridgeOfVNI(v.VNI)
		if b == nil {
			continue
		}
		p := gwPlan{VNI: v.VNI, BD: b.ID, ACs: slices.Clone(b.Interfaces), PWs: b.VFI != ""}
		if ev != nil && slices.ContainsFunc(ev.EVIs, func(x evInstPlan) bool { return x.Bridge == b.ID }) {
			p.EVI = uint32(b.EVPNInstance)
		}
		if s := far[v.VNI]; s != nil {
			p.Far = s.VNI
		}
		out = append(out, p)
	}
	return out
}

// vniBridges: a bridge domain has a VNI and no running instance over MPLS, so that the
// pseudowire manager makes its bridge.
func (c *Config) vniBridges() bool {
	return slices.ContainsFunc(planGateways(c), func(p gwPlan) bool { return p.EVI == 0 })
}

// manySides says why a bridge domain needs the kernel's bridge ("": it does not).
func (c *Config) manySides(b *BridgeDomainConfig) string {
	switch {
	case b.VNI != 0:
		return fmt.Sprintf("vni %d is bridged with the other members (EVPN multi-site)", b.VNI)
	case b.VFI != "" && b.EVPNInstance != 0:
		return "pseudowires and an EVPN instance in one bridge domain (RFC 8560)"
	}
	return ""
}

// onlySite: there is nothing but "evpn multisite border-gateway", so no "l2vpn evpn" block.
func (e *EVPNConfig) onlySite() bool {
	return e.Site != 0 && e.VTEP == "" && e.RouterID == "" && len(e.VNIs)+len(e.Segments)+len(e.Instances) == 0 &&
		e.DelayRestore == nil && e.MACHold == nil && e.MACDuplication == nil && e.IPDuplication == nil
}

func (c *Config) validateMultisite() error {
	if e := c.EVPN; e != nil && e.Site > multisiteMaxID {
		return fmt.Errorf("evpn multisite border-gateway %d: want 1-%d", e.Site, uint64(multisiteMaxID))
	}
	if c.EVPN != nil {
		for i := range c.EVPN.VNIs {
			if err := c.EVPN.VNIs[i].checkStitch(); err != nil {
				return err
			}
		}
	}
	if c.L2VPN == nil {
		return nil
	}
	vnis := map[uint32]int{}
	for i := range c.L2VPN.BridgeDomains {
		b := &c.L2VPN.BridgeDomains[i]
		user := fmt.Sprintf("bridge-domain %d", b.ID)
		if b.AccessVFI && b.VFI != "" && b.EVPNInstance != 0 {
			return fmt.Errorf("%s: an access-vfi and an evpn-instance cannot be in one bridge-domain; \"member vfi\" puts the pseudowires in the split horizon group of the instance", user)
		}
		if b.VNI == 0 {
			continue
		}
		if b.VNI > 0xffffff {
			return fmt.Errorf("%s: vni %d is outside 1-16777215", user, b.VNI)
		}
		if o, dup := vnis[b.VNI]; dup {
			return fmt.Errorf("vni %d is a member of bridge-domain %d and %d", b.VNI, o, b.ID)
		}
		vnis[b.VNI] = b.ID
		for _, n := range b.Interfaces {
			port := n
			if parent, _, sub := subInterface(n); sub {
				port = parent
			}
			if c.L2 == nil {
				break
			}
			if j := slices.IndexFunc(c.L2.Ports, func(p L2Port) bool { return p.Name == port }); j >= 0 && c.L2.Ports[j].EthernetSegment != 0 {
				return fmt.Errorf("%s: interface %s is on an ethernet segment, which a bridge-domain with a vni cannot have", user, n)
			}
		}
		if c.EVPN == nil {
			continue
		}
		for _, v := range c.EVPN.VNIs {
			if v.VNI == b.VNI && (len(v.Ports) > 0 || v.Bridge != "") {
				return fmt.Errorf("%s: vni %d has a bridge or access ports of its own: they belong into the bridge-domain", user, b.VNI)
			}
		}
	}
	return nil
}

// multisiteIdle says why a bridge domain with a VNI does not join its sides.
func (c *Config) multisiteIdle(b *BridgeDomainConfig) string {
	switch {
	case c.EVPN == nil || !slices.ContainsFunc(c.EVPN.VNIs, func(v EVPNVNIConf) bool { return v.VNI == b.VNI }):
		return fmt.Sprintf("vni %d is not configured (l2vpn evpn, vni %d)", b.VNI, b.VNI)
	case c.BGP == nil:
		return "no router bgp"
	case c.EVPN.VTEP == "":
		return "no vtep source"
	}
	if _, idle := c.stitches(); idle[b.VNI] != "" {
		return "stitching: " + idle[b.VNI]
	}
	if b.EVPNInstance != 0 {
		p, idle := planEVPNMPLS(c)
		if p == nil || !slices.ContainsFunc(p.EVIs, func(x evInstPlan) bool { return x.Bridge == b.ID }) {
			for _, i := range idle {
				if i.ID == b.EVPNInstance {
					return fmt.Sprintf("evpn-instance %d: %s", i.ID, i.Why)
				}
			}
			return fmt.Sprintf("evpn-instance %d is not configured", b.EVPNInstance)
		}
	}
	if b.VFI != "" {
		if v := c.L2VPN.vfi(b.VFI); v != nil {
			if why := c.L2VPN.incomplete(v, true); why != "" {
				return "vfi " + b.VFI + ": " + why
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- grammar

// evpnGlobalNode is "evpn multisite border-gateway SITE" (NX-OS).
func evpnGlobalNode() *cliNode {
	return kw("evpn", "Ethernet VPN",
		kw("multisite", "Bridge domains that join a VXLAN fabric to MPLS or to another fabric",
			kw("border-gateway", "This router is one of the border gateways of a site: only one of them forwards for a bridge domain",
				param("<1-281474976710655>", "Site number, the same on every gateway between the same two sides").set(func(b *iosB, t []string) error {
					b.evpnConf().Site = uint64(atoi64(t[3]))
					return nil
				}))))
}

// bridgeSideNodes are the members of a bridge domain that make it a gateway.
func bridgeSideNodes(bd func(func(d *BridgeDomainConfig, t []string)) func(b *iosB, t []string) error) []*cliNode {
	return []*cliNode{
		kw("access-vfi", "A VPLS instance as a side of its own, next to a VNI (at most one VFI)",
			param("WORD", "VFI name").set(bd(func(d *BridgeDomainConfig, t []string) { d.VFI, d.AccessVFI = t[2], true }))),
		kw("vni", "A VNI of EVPN over VXLAN (at most one)",
			param("<1-16777215>", "VNI (l2vpn evpn, vni)").set(bd(func(d *BridgeDomainConfig, t []string) { d.VNI = uint32(atoi(t[2])) }))),
	}
}

// ---------------------------------------------------------------- the probe frame

// A gateway that joins two sides says so with a frame on each of them. It goes to a link
// local group address, which no bridge passes on: only the routers that a VTEP or PE floods
// to directly receive it, and no host.

const (
	gwEtherType = 0x88b5 // IEEE 802 local experimental
	gwMagic     = "bgpr-ms1"
	gwFrameLen  = 60
)

var gwGroup = [6]byte{0x01, 0x80, 0xc2, 0, 0, 0x0e}

const (
	gwSideX = iota // toward VTEPs, with two fabrics those of the other one
	gwSideM        // toward PEs, with two fabrics the VTEPs of ours
)

type gwProbe struct {
	Site   uint64 // 0: not configured as one of several gateways
	Router netip.Addr
	VTEP   netip.Addr
	Side   uint8 // where it was sent
	Bye    bool  // it has stopped joining them
}

// gwProbeMAC is the source address of a gateway's probes.
func gwProbeMAC(router netip.Addr) [6]byte {
	a := router.As4()
	return [6]byte{0x06, 0x4d, 0x53, a[1], a[2], a[3]}
}

// isProbeMAC: a bridge learns the source address of the probes of another gateway.
func isProbeMAC(mac string) bool { return strings.HasPrefix(mac, "06:4d:53:") }

func (p *gwProbe) frame() []byte {
	src := gwProbeMAC(p.Router)
	b := append(append(append([]byte{}, gwGroup[:]...), src[:]...), gwEtherType>>8, gwEtherType&0xff)
	b = append(b, gwMagic...)
	b = append(b, p.Side, byte(b2i(p.Bye)))
	for i := 5; i >= 0; i-- {
		b = append(b, byte(p.Site>>(8*i)))
	}
	r, v := p.Router.As4(), p.VTEP.As16()
	b = append(append(b, r[:]...), v[:]...)
	return append(b, make([]byte, gwFrameLen-len(b))...)
}

func parseProbe(b []byte) (p gwProbe, ok bool) {
	const at = 14 + len(gwMagic)
	if len(b) < at+28 || b[12] != gwEtherType>>8 || b[13] != gwEtherType&0xff || string(b[14:at]) != gwMagic || b[at] > gwSideM {
		return p, false
	}
	p.Side, p.Bye = b[at], b[at+1] != 0
	for _, x := range b[at+2 : at+8] {
		p.Site = p.Site<<8 | uint64(x)
	}
	p.Router = netip.AddrFrom4([4]byte(b[at+8 : at+12]))
	p.VTEP = netip.AddrFrom16([16]byte(b[at+12 : at+28])).Unmap()
	return p, true
}
