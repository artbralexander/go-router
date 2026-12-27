package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// L2VPNConfig configures Ethernet pseudowires (EoMPLS, RFC 4447/4448) and VPLS
// (RFC 4761, 4762, 6074) over the MPLS core that the mpls section builds, and
// pseudowires over IP (L2TPv3, l2tp_config.go), which need no MPLS.
type L2VPNConfig struct {
	// RouterID identifies this PE in BGP auto-discovery and FEC 129 (default:
	// the LDP router ID).
	RouterID      string               `json:"router_id,omitempty"`
	Classes       []PWClassConfig      `json:"pseudowire_classes,omitempty"`
	Xconnects     []XconnectConfig     `json:"xconnects,omitempty"`
	VFIs          []VFIConfig          `json:"vfis,omitempty"`
	BridgeDomains []BridgeDomainConfig `json:"bridge_domains,omitempty"`
	L2TPClasses   []L2TPClassConfig    `json:"l2tp_classes,omitempty"` // l2tp_config.go
}

// PWClassConfig holds pseudowire settings shared by several pseudowires.
type PWClassConfig struct {
	Name string `json:"name"`
	// ControlWord: "" negotiates it (RFC 4447 section 6.1, offered when the
	// dataplane supports it), "include" requires it, "exclude" never uses it.
	ControlWord string `json:"control_word,omitempty"`
	// VCType is "ethernet" (PW type 5, the default) or "vlan" (type 4: the
	// attachment circuit's VLAN tag is carried on the pseudowire).
	VCType string `json:"vc_type,omitempty"`
	// NoStatusTLV signals faults by withdrawing the label instead of with the
	// PW Status TLV (RFC 4447 section 5.4.3).
	NoStatusTLV bool `json:"no_status_tlv,omitempty"`
	// Encap "l2tpv3" makes it a class of L2TPv3 pseudowires; "" is MPLS.
	Encap string `json:"encapsulation,omitempty"`
	PWL2TPConfig
}

// XconnectConfig is a point-to-point pseudowire between an attachment circuit
// (a port or VLAN subinterface) and a remote PE.
type XconnectConfig struct {
	Interface string `json:"interface"`
	Peer      string `json:"peer"`
	VCID      uint32 `json:"vc_id"`
	Class     string `json:"pw_class,omitempty"`
	// MTU is the MTU signalled to the peer, which must match (default 1500).
	MTU int `json:"mtu,omitempty"`
	// Encap "l2tpv3": over IP, with the settings of Class. "" is MPLS.
	Encap string `json:"encapsulation,omitempty"`
	// Manual: an L2TPv3 session with configured IDs, not signalled.
	Manual *L2TPManual `json:"l2tp_manual,omitempty"`
}

// VFIConfig is a VPLS instance: a full mesh of pseudowires to the other PEs of
// the VPN, joined to a bridge domain.
type VFIConfig struct {
	Name  string `json:"name"`
	VPNID uint32 `json:"vpn_id"`
	// Members are manually configured neighbors (LDP signalling, FEC 128 with
	// VC ID = VPN ID, RFC 4762).
	Members []VFIMember `json:"members,omitempty"`
	// Autodiscovery finds the other PEs through BGP (AFI 25, SAFI 65):
	// "ldp" signals the pseudowires with LDP FEC 129 (RFC 6074, RFC 4762);
	// "bgp" signals them with BGP label blocks (RFC 4761).
	Autodiscovery string `json:"autodiscovery,omitempty"`
	// RD defaults to ASN:VPN-ID, the route targets to ASN:VPN-ID both ways.
	RD       string   `json:"rd,omitempty"`
	ImportRT []string `json:"import_rt,omitempty"`
	ExportRT []string `json:"export_rt,omitempty"`
	// VPLSID is the AGI of FEC 129 (default ASN:VPN-ID); BGP-AD with LDP only.
	VPLSID string `json:"vpls_id,omitempty"`
	// VEID and VERange are the VE ID of this site and the label block size;
	// BGP signalling only (default range 10).
	VEID    uint16 `json:"ve_id,omitempty"`
	VERange uint16 `json:"ve_range,omitempty"`
	// ControlWord: as in a pseudowire class. With BGP signalling it is
	// advertised in the Layer2 Info community, and both sides must agree.
	ControlWord string `json:"control_word,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
}

// VFIMember is a manually configured VPLS neighbor.
type VFIMember struct {
	Peer  string `json:"peer"`
	Class string `json:"pw_class,omitempty"`
	Encap string `json:"encapsulation,omitempty"` // as in XconnectConfig
}

// BridgeDomainConfig joins attachment circuits and at most one VFI into one
// learning bridge.
type BridgeDomainConfig struct {
	ID         int      `json:"id"`
	Interfaces []string `json:"interfaces,omitempty"`
	VFI        string   `json:"vfi,omitempty"`
	// EVPNInstance is the EVPN instance over MPLS of the bridge (evpn_mpls_config.go).
	EVPNInstance int `json:"evpn_instance,omitempty"`
	// VNI is a VNI of EVPN over VXLAN bridged with the rest; AccessVFI has the VFI as a side
	// of its own (evpn_multisite_config.go).
	VNI       uint32 `json:"vni,omitempty"`
	AccessVFI bool   `json:"access_vfi,omitempty"`
	// MACAging is the MAC address ageing time in seconds (default 300).
	MACAging int `json:"mac_aging,omitempty"`
	// NoMACWithdraw stops LDP MAC withdrawal (RFC 4762 section 6.1) when an
	// attachment circuit goes down.
	NoMACWithdraw bool `json:"no_mac_withdraw,omitempty"`
}

const (
	l2vpnDefaultMTU     = 1500
	l2vpnDefaultAging   = 300
	l2vpnDefaultVERange = 10
	l2vpnMaxVEID        = 16383
)

func (c *L2VPNConfig) class(name string) PWClassConfig {
	for _, k := range c.Classes {
		if k.Name == name {
			return k
		}
	}
	return PWClassConfig{}
}

func (c *L2VPNConfig) vfi(name string) *VFIConfig {
	for i := range c.VFIs {
		if c.VFIs[i].Name == name {
			return &c.VFIs[i]
		}
	}
	return nil
}

// bridgeOf returns the bridge domain a VFI belongs to.
// incomplete says why a VFI cannot run yet, or "" when it can. As on IOS, a VFI
// is entered a line at a time and every line is applied, so a VFI without its VPN
// ID, its bridge-domain, router bgp or its VE ID is accepted and stays down.
func (c *L2VPNConfig) incomplete(v *VFIConfig, bgp bool) string {
	switch {
	case v.VPNID == 0:
		return "no vpn id"
	case c.bridgeOf(v.Name) == nil:
		return "not a member of any bridge-domain"
	case v.Autodiscovery != "" && !bgp:
		return "autodiscovery bgp needs router bgp"
	case v.Autodiscovery == "bgp" && v.VEID == 0:
		return "no ve id (signaling bgp)"
	}
	return ""
}

func (c *L2VPNConfig) bridgeOf(vfi string) *BridgeDomainConfig {
	for i := range c.BridgeDomains {
		if c.BridgeDomains[i].VFI == vfi {
			return &c.BridgeDomains[i]
		}
	}
	return nil
}

// routerIDOf is the PE address of BGP auto-discovery and FEC 129.
func (c *L2VPNConfig) routerIDOf(cfg *Config) netip.Addr {
	if a, err := netip.ParseAddr(c.RouterID); err == nil {
		return a
	}
	if cfg.MPLS != nil {
		return cfg.MPLS.lsrID(cfg.routerID)
	}
	return cfg.routerID
}

func (v *VFIConfig) mtu() int {
	if v.MTU != 0 {
		return v.MTU
	}
	return l2vpnDefaultMTU
}

func (v *VFIConfig) veRange() uint16 {
	if v.VERange != 0 {
		return v.VERange
	}
	return l2vpnDefaultVERange
}

func (v *VFIConfig) rd(asn uint32) string {
	if v.RD != "" {
		return v.RD
	}
	return fmt.Sprintf("%d:%d", asn, v.VPNID)
}

func (v *VFIConfig) rts(asn uint32) (imp, exp []string) {
	imp, exp = v.ImportRT, v.ExportRT
	def := fmt.Sprintf("%d:%d", asn, v.VPNID)
	if len(imp) == 0 {
		imp = []string{def}
	}
	if len(exp) == 0 {
		exp = []string{def}
	}
	return
}

func (v *VFIConfig) vplsID(asn uint32) string {
	if v.VPLSID != "" {
		return v.VPLSID
	}
	return fmt.Sprintf("%d:%d", asn, v.VPNID)
}

func (b *BridgeDomainConfig) aging() int {
	if b.MACAging != 0 {
		return b.MACAging
	}
	return l2vpnDefaultAging
}

func (x *XconnectConfig) mtu() int {
	if x.MTU != 0 {
		return x.MTU
	}
	return l2vpnDefaultMTU
}

func validControlWord(s string) error {
	switch s {
	case "", "include", "exclude":
		return nil
	}
	return fmt.Errorf("control word %q: want include or exclude", s)
}

func validPWMTU(n int) error {
	if n != 0 && (n < 64 || n > 9216) {
		return fmt.Errorf("mtu %d out of range 64-9216", n)
	}
	return nil
}

// validateL2VPN checks the l2vpn section against the rest of the configuration.
func (c *Config) validateL2VPN() error {
	l := c.L2VPN
	if l == nil {
		return nil
	}
	if err := l.settleL2TP(); err != nil { // before the check: it settles the encapsulation
		return err
	}
	// a bridge domain alone needs none either: EVPN has its labels from BGP
	if c.MPLS == nil && l.usesMPLS() {
		return fmt.Errorf("l2vpn: needs MPLS (mpls ip on the core interfaces and an LDP router ID)")
	}
	if l.RouterID != "" {
		if a, err := netip.ParseAddr(l.RouterID); err != nil || !a.Is4() {
			return fmt.Errorf("l2vpn router-id %q: want an IPv4 address", l.RouterID)
		}
	}
	classes := map[string]bool{}
	for _, k := range l.Classes {
		if k.Name == "" || strings.ContainsAny(k.Name, " \t") {
			return fmt.Errorf("pseudowire-class %q: bad name", k.Name)
		}
		if classes[k.Name] {
			return fmt.Errorf("pseudowire-class %s defined twice", k.Name)
		}
		classes[k.Name] = true
		if err := validControlWord(k.ControlWord); err != nil {
			return fmt.Errorf("pseudowire-class %s: %w", k.Name, err)
		}
		switch k.VCType {
		case "", "ethernet", "vlan":
		default:
			return fmt.Errorf("pseudowire-class %s: vc type %q: want ethernet or vlan", k.Name, k.VCType)
		}
	}
	peer := func(s string) error {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("neighbor %q: want an IPv4 address", s)
		}
		return nil
	}
	ac := map[string]string{} // attachment circuit -> its user
	useAC := func(name, user string) error {
		if err := validIfname(name); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		if prev, ok := ac[name]; ok {
			return fmt.Errorf("interface %s is attached to both %s and %s", name, prev, user)
		}
		if c.MPLS != nil && contains(c.MPLS.Interfaces, name) {
			return fmt.Errorf("%s: interface %s is a core interface (mpls ip)", user, name)
		}
		ac[name] = user
		return nil
	}
	pws := map[string]string{}
	usePW := func(peer string, id uint32, user string) error {
		k := fmt.Sprintf("%s:%d", peer, id)
		if prev, ok := pws[k]; ok {
			return fmt.Errorf("%s: pseudowire to %s with VC ID %d is also used by %s", user, peer, id, prev)
		}
		pws[k] = user
		return nil
	}
	for _, x := range l.Xconnects {
		user := "xconnect on " + x.Interface
		if err := useAC(x.Interface, user); err != nil {
			return err
		}
		if err := peer(x.Peer); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		if x.VCID == 0 {
			return fmt.Errorf("%s: VC ID must be 1-4294967295", user)
		}
		if x.Class != "" && !classes[x.Class] {
			return fmt.Errorf("%s: pseudowire-class %s is not defined", user, x.Class)
		}
		if isPWEther(x.Interface) && l.class(x.Class).VCType == "vlan" {
			return fmt.Errorf("%s: vc type vlan needs a VLAN subinterface; a pw-ether interface sends untagged frames", user)
		}
		if err := validPWMTU(x.MTU); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		if err := x.validL2TP(l, user); err != nil {
			return err
		}
		if err := usePW(x.Peer, x.VCID, user); err != nil {
			return err
		}
	}
	vfis := map[string]bool{}
	vpnIDs := map[uint32]string{}
	for i := range l.VFIs {
		v := &l.VFIs[i]
		user := "vfi " + v.Name
		if v.Name == "" || strings.ContainsAny(v.Name, " \t") {
			return fmt.Errorf("vfi %q: bad name", v.Name)
		}
		if vfis[v.Name] {
			return fmt.Errorf("%s defined twice", user)
		}
		vfis[v.Name] = true
		if v.VPNID != 0 {
			if prev, ok := vpnIDs[v.VPNID]; ok {
				return fmt.Errorf("%s: vpn id %d is also used by vfi %s", user, v.VPNID, prev)
			}
			vpnIDs[v.VPNID] = v.Name
		}
		if err := validControlWord(v.ControlWord); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		if err := validPWMTU(v.MTU); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		for _, m := range v.Members {
			if err := peer(m.Peer); err != nil {
				return fmt.Errorf("%s: %w", user, err)
			}
			if m.Class != "" && !classes[m.Class] {
				return fmt.Errorf("%s: pseudowire-class %s is not defined", user, m.Class)
			}
			if v.VPNID == 0 {
				continue // no pseudowire until the vpn id is set
			}
			if err := usePW(m.Peer, v.VPNID, user); err != nil {
				return err
			}
		}
		switch v.Autodiscovery {
		case "":
			if v.RD != "" || len(v.ImportRT)+len(v.ExportRT) > 0 || v.VPLSID != "" || v.VEID != 0 || v.VERange != 0 {
				return fmt.Errorf("%s: rd, route-target, vpls-id and ve settings need autodiscovery bgp", user)
			}
			continue
		case "ldp", "bgp":
		default:
			return fmt.Errorf("%s: autodiscovery signaling %q: want ldp or bgp", user, v.Autodiscovery)
		}
		asn := uint32(0)
		if c.BGP != nil {
			asn = c.BGP.ASN
		}
		if _, err := parseRD(v.rd(asn)); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		imp, exp := v.rts(asn)
		if _, err := parseRTs(imp, exp); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
		if v.Autodiscovery == "ldp" {
			if v.VEID != 0 || v.VERange != 0 {
				return fmt.Errorf("%s: ve id and ve range are for signaling bgp", user)
			}
			if _, err := parseRouteTarget(v.vplsID(asn)); err != nil {
				return fmt.Errorf("%s: vpls-id: %w", user, err)
			}
			continue
		}
		if v.VPLSID != "" {
			return fmt.Errorf("%s: vpls-id is for signaling ldp", user)
		}
		if v.VEID > l2vpnMaxVEID {
			return fmt.Errorf("%s: ve id out of range 1-%d", user, l2vpnMaxVEID)
		}
		if v.VERange != 0 && (v.VERange < 2 || v.VERange > 100) {
			return fmt.Errorf("%s: ve range %d out of range 2-100", user, v.VERange)
		}
	}
	bds := map[int]bool{}
	inBD := map[string]int{}
	for _, b := range l.BridgeDomains {
		user := fmt.Sprintf("bridge-domain %d", b.ID)
		if b.ID < 1 || b.ID > 16384 {
			return fmt.Errorf("%s: id out of range 1-16384", user)
		}
		if bds[b.ID] {
			return fmt.Errorf("%s defined twice", user)
		}
		bds[b.ID] = true
		for _, n := range b.Interfaces {
			if isPWEther(n) {
				return fmt.Errorf("%s: %s ends a pseudowire in the router and cannot be a bridge-domain member", user, n)
			}
			if err := useAC(n, user); err != nil {
				return err
			}
		}
		if b.VFI != "" {
			if !vfis[b.VFI] {
				return fmt.Errorf("%s: vfi %s is not defined", user, b.VFI)
			}
			if prev, ok := inBD[b.VFI]; ok {
				return fmt.Errorf("vfi %s is a member of bridge-domain %d and %d", b.VFI, prev, b.ID)
			}
			inBD[b.VFI] = b.ID
		}
		if b.MACAging != 0 && (b.MACAging < 10 || b.MACAging > 1000000) {
			return fmt.Errorf("%s: mac aging-time %d out of range 10-1000000", user, b.MACAging)
		}
	}
	if err := c.validateEVPNBridges(); err != nil {
		return err
	}
	// a configured port cannot also be a layer 2 bridge port or a WAN
	if c.L2 != nil {
		for _, p := range c.L2.Ports {
			if user, ok := ac[p.Name]; ok && !evpnACPort(p) {
				return fmt.Errorf("%s: interface %s is also a switch port", user, p.Name)
			}
		}
	}
	return nil
}

// l2vpnBGPFamilies reports whether a VFI needs the l2vpn vpls address family.
func (c *L2VPNConfig) needsBGP() bool {
	return c != nil && slices.ContainsFunc(c.VFIs, func(v VFIConfig) bool { return v.Autodiscovery != "" })
}
