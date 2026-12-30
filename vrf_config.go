package main

import (
	"fmt"
	"net/netip"
)

// VRFConfig is a VRF: a Linux VRF device with its own routing table, the
// interfaces in it, its static routes and BGP (CE neighbors, network,
// redistribute), and how its routes are exchanged with other PEs:
// BGP/MPLS VPN (VPNv4/VPNv6, needs rd) and/or EVPN type-5 (needs vni).
type VRFConfig struct {
	Name         string   `json:"name"`
	num          int      // 1 + its number, which gives the default table and label (vrf_number.go)
	Table        uint32   `json:"table,omitempty"` // kernel table (default: by number, vrf_number.go)
	RD           string   `json:"rd,omitempty"`    // route distinguisher; enables VPNv4/VPNv6 export
	RouteTargets []string `json:"route_targets,omitempty"`
	ImportRT     []string `json:"import_rt,omitempty"`
	ExportRT     []string `json:"export_rt,omitempty"`
	VNI          uint32   `json:"vni,omitempty"` // L3VNI: EVPN type-5 routes, symmetric IRB
	// "vni N fabric-external" and its route targets: the other fabrics of a border gateway
	// (evpn_fabricvni.go)
	VNIExternal          uint32        `json:"vni_external,omitempty"`
	RouteTargetsExternal []string      `json:"route_targets_external,omitempty"`
	ImportRTExternal     []string      `json:"import_rt_external,omitempty"`
	ExportRTExternal     []string      `json:"export_rt_external,omitempty"`
	HostRoutes           bool          `json:"evpn_host_routes,omitempty"` // "evpn host-routes": install type-2 host routes (evpn_irb_config.go)
	Label                uint32        `json:"label,omitempty"`            // MPLS VPN label (default: by number)
	ImportMap            string        `json:"import_map,omitempty"`
	ExportMap            string        `json:"export_map,omitempty"`
	SNMPContext          string        `json:"snmp_context,omitempty"` // "snmp context NAME" (snmp_vacm.go)
	StaticRoutes         []StaticRoute `json:"static_routes,omitempty"`
	BGP                  *VRFBGPConfig `json:"bgp,omitempty"`
	WG                   *VRFWGConf    `json:"wireguard_overlay,omitempty"` // WireGuard mesh (wgmesh_config.go)
	// IGP instances whose interfaces and routes are this VRF's (igp_vrf.go)
	OSPF  *OSPFConfig  `json:"ospf,omitempty"`
	OSPF6 *OSPF6Config `json:"ospf6,omitempty"`
	ISIS  *ISISConfig  `json:"isis,omitempty"`
	RIP   *RIPConfig   `json:"rip,omitempty"` // rip_config.go
	RIPng *RIPConfig   `json:"ripng,omitempty"`
	Babel *BabelConfig `json:"babel,omitempty"` // babel_config.go
	// Multicast routing in the VRF (pim_unit.go)
	PIM *PIMConfig `json:"pim,omitempty"`
	// PIM6 has the IPv6 instance's global settings; interface lines are in Config.PIM6.
	PIM6 *PIMConfig `json:"pim6,omitempty"`
	// "address-family ipv4|ipv6" of the definition: multicast VPN (mvpn_config.go)
	MVPN  *MVPNConfig `json:"mvpn,omitempty"`
	MVPN6 *MVPNConfig `json:"mvpn6,omitempty"`
}

// VRFBGPConfig is "address-family ipv4|ipv6 vrf NAME" under router bgp.
type VRFBGPConfig struct {
	Networks        []string          `json:"networks,omitempty"`
	Redistribute    []string          `json:"redistribute,omitempty"`
	Neighbors       []NeighborConfig  `json:"neighbors,omitempty"`
	NetworkRouteMap map[string]string `json:"network_route_maps,omitempty"`
	RedistRouteMap  map[string]string `json:"redistribute_route_maps,omitempty"`
	Distance        *BGPDistance      `json:"distance,omitempty"` // distance bgp in the VRF's address families
	// options of the VRF's address families and backdoor networks (bgp_afopts.go)
	AFOptions map[string]BGPAFOptions `json:"af_options,omitempty"`
	Backdoor  []string                `json:"backdoor_networks,omitempty"`
	SRv6      map[string]VRFSRv6      `json:"srv6,omitempty"` // ipv4, ipv6: the locator of the VRF's SID (srv6_config.go)
}

// vrfParams are the effective (defaulted, parsed) settings of a VRF.
type vrfParams struct {
	table          uint32
	label          uint32
	rd             routeDist // VPN RD (zero: no VPN export)
	vpn            bool
	evpnRD         routeDist
	importRT       map[uint64]bool
	exportRT       []uint64
	evpnImportRT   map[uint64]bool
	evpnExportRT   []uint64
	evpnRTsDefault bool
	fabric         *vrfFabric // toward other fabrics, nil without a second L3VNI (evpn_fabricvni.go)
}

// l3vniNames are the devices created for the L3VNI of a VRF.
func l3vniNames(vni uint32) (bridge, vxlan string) {
	return fmt.Sprintf("l3br%d", vni), fmt.Sprintf("l3vx%d", vni)
}

func parseRTs(list ...[]string) ([]uint64, error) {
	var out []uint64
	seen := map[uint64]bool{}
	for _, l := range list {
		for _, s := range l {
			rt, err := parseRouteTarget(s)
			if err != nil {
				return nil, err
			}
			if !seen[rt] {
				seen[rt] = true
				out = append(out, rt)
			}
		}
	}
	return out, nil
}

// params derives the effective settings of the VRF.
func (v *VRFConfig) params(asn uint32, routerID netip.Addr) (*vrfParams, error) {
	p := &vrfParams{table: v.tableID(), label: v.labelID()}
	imp, err := parseRTs(v.RouteTargets, v.ImportRT)
	if err != nil {
		return nil, err
	}
	exp, err := parseRTs(v.RouteTargets, v.ExportRT)
	if err != nil {
		return nil, err
	}
	p.importRT = map[uint64]bool{}
	for _, rt := range imp {
		p.importRT[rt] = true
	}
	p.exportRT = exp
	if v.RD != "" {
		if p.rd, err = parseRD(v.RD); err != nil {
			return nil, err
		}
		p.vpn = true
	}
	if v.VNI != 0 {
		// EVPN: RD defaults to router-id:VNI, route targets to ASN:VNI (FRR "auto")
		p.evpnRD = p.rd
		if v.RD == "" {
			p.evpnRD = rdIP(routerID, uint16(v.VNI))
		}
		p.evpnImportRT, p.evpnExportRT = p.importRT, p.exportRT
		if len(imp) == 0 && len(exp) == 0 {
			rt, err := parseRouteTarget(fmt.Sprintf("%d:%d", asn, v.VNI))
			if err != nil {
				return nil, err
			}
			p.evpnImportRT, p.evpnExportRT, p.evpnRTsDefault = map[uint64]bool{rt: true}, []uint64{rt}, true
		}
	}
	p.fabric, err = v.fabric(asn, routerID, p)
	return p, err
}

// validateVRFs checks the VRF definitions and every reference to them.
func (c *Config) validateVRFs() error {
	c.numberVRFs(nil) // also those that other sections added
	names := map[string]bool{}
	tables := map[uint32]string{}
	labels := map[uint32]string{}
	params := map[string]*vrfParams{}
	vnis := map[uint32]bool{}
	if c.EVPN != nil {
		for _, v := range c.EVPN.VNIs {
			vnis[v.VNI] = true
		}
	}
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		if err := validIfname(v.Name); err != nil {
			return fmt.Errorf("vrf: %w", err)
		}
		if names[v.Name] || v.Name == "default" || v.Name == "main" {
			return fmt.Errorf("vrf %s: duplicate or reserved name", v.Name)
		}
		names[v.Name] = true
		p, err := v.params(max(asn, 1), c.routerID)
		if err != nil {
			return fmt.Errorf("vrf %s: %w", v.Name, err)
		}
		if p.table >= 253 && p.table <= 255 || tables[p.table] != "" {
			return fmt.Errorf("vrf %s: table %d is reserved or used by vrf %s", v.Name, p.table, tables[p.table])
		}
		tables[p.table], params[v.Name] = v.Name, p
		if p.label < 16 || p.label > 1048575 || labels[p.label] != "" {
			return fmt.Errorf("vrf %s: label %d is reserved, out of range or used by vrf %s", v.Name, p.label, labels[p.label])
		}
		labels[p.label] = v.Name
		if v.VNI != 0 {
			for _, vni := range []uint32{v.VNI, v.externalVNI()} {
				if vni > 16777215 || vnis[vni] {
					return fmt.Errorf("vrf %s: vni %d out of range or already used", v.Name, vni)
				}
				vnis[vni] = vni != 0
			}
			if c.EVPN == nil || c.EVPN.VTEP == "" {
				return fmt.Errorf("vrf %s: vni (EVPN type-5) needs \"l2vpn evpn\" with a vtep source address", v.Name)
			}
		}
		if (p.vpn || v.VNI != 0) && c.BGP == nil {
			return fmt.Errorf("vrf %s: rd/vni need router bgp", v.Name)
		}
		for j, sr := range v.StaticRoutes {
			if err := sr.check(); err != nil {
				return fmt.Errorf("vrf %s static route %d: %w", v.Name, j, err)
			}
		}
		if b := v.BGP; b != nil {
			if c.BGP == nil {
				return fmt.Errorf("vrf %s: bgp needs router bgp", v.Name)
			}
			if err := b.Distance.validate(); err != nil {
				return fmt.Errorf("vrf %s: %w", v.Name, err)
			}
			for _, n := range b.Networks {
				if _, err := netip.ParsePrefix(n); err != nil {
					return fmt.Errorf("vrf %s: bad network %q", v.Name, n)
				}
			}
			for _, r := range b.Redistribute {
				if !contains([]string{"connected", "static", "ospf", "ospf6", "isis", "rip", "ripng", "eigrp", "eigrp6", "babel"}, r) {
					return fmt.Errorf("vrf %s: can redistribute connected, static, ospf, ospf6, isis, rip, ripng, eigrp, eigrp6 or babel, not %q", v.Name, r)
				}
			}
			if err := c.checkInterfaceNeighbors(v.Name, b.Neighbors); err != nil { // bgp_unnum.go
				return err
			}
			for j := range b.Neighbors {
				n := &b.Neighbors[j]
				if len(n.Families) == 0 && len(n.Deactivated) == 0 {
					n.Families = []string{"ipv4", "ipv6"}
				}
				for k, f := range n.Families {
					n.Families[k] = canonFamily(f)
				}
				for _, f := range n.Deactivated {
					if f = canonFamily(f); f != "ipv4" && f != "ipv6" || hasFamily(n.Families, f) {
						return fmt.Errorf("vrf %s: neighbor %s: cannot deactivate %s", v.Name, n.Address, f)
					}
				}
				if _, err := n.key(); err != nil || !n.hasRemoteAS() {
					return fmt.Errorf("vrf %s: neighbor %q needs an address (or \"neighbor IFNAME interface\") and remote-as", v.Name, n.Address)
				}
				where := fmt.Sprintf("vrf %s: neighbor %s", v.Name, n.Address)
				if n.meshPeer() {
					return fmt.Errorf("%s: mesh transport belongs to global BGP", where)
				}
				if n.RemoteAS != 0 && n.RemoteASType != "" {
					return fmt.Errorf("%s: remote_as and remote_as_type are mutually exclusive", where)
				}
				if err := checkNeighbor(where, *n); err != nil {
					return err
				}
				if err := c.BGP.checkPeerRole(where, c.BGP.resolveAS(*n)); err != nil {
					return err
				}
				for _, f := range n.Families {
					if f != "ipv4" && f != "ipv6" {
						return fmt.Errorf("vrf %s: neighbor %s: only ipv4/ipv6 unicast in a vrf", v.Name, n.Address)
					}
				}
			}
		}
	}
	if err := checkFabricRDs(params); err != nil {
		return err
	}
	for _, ic := range c.Interfaces {
		if ic.GRE != nil && ic.GRE.VRF != "" && !names[ic.GRE.VRF] {
			return fmt.Errorf("interface %s: undefined tunnel vrf %q", ic.Name, ic.GRE.VRF)
		}
		if ic.VRF != "" && !names[ic.VRF] {
			return fmt.Errorf("interface %s: vrf %q is not defined", ic.Name, ic.VRF)
		}
	}
	for _, p := range c.PPPoE {
		if p.VRF != "" && !names[p.VRF] {
			return fmt.Errorf("pppoe %s: undefined vrf %q", p.Interface, p.VRF)
		}
	}
	return nil
}

// vrfOf is interfaceVRF, also knowing the VRF of a PPPoE client's device.
func (c *Config) vrfOf(name string) string {
	for _, p := range c.PPPoE {
		if p.Device == name && p.VRF != "" {
			return p.VRF
		}
	}
	return c.interfaceVRF(name)
}

func (c *Config) interfaceVRF(name string) string {
	for _, ic := range c.Interfaces {
		if ic.Name == name {
			return ic.VRF
		}
	}
	return ""
}

// dialDevice says whether pppd makes and configures a device: a PPPoE dialer, or a
// template of PPP sessions, which has no device of its own (vpdn.go).
func (c *Config) dialDevice(name string) bool {
	return c.dialDevicePPPoE(name) || c.pppTemplate(name)
}

func (c *Config) dialDevicePPPoE(name string) bool {
	for _, p := range c.PPPoE {
		if p.Role == "client" && p.Device == name {
			return true
		}
	}
	return false
}

// vrfBGPConfig builds the BGP instance configuration of a VRF.
func (c *Config) vrfBGPConfig(v *VRFConfig) *BGPConfig {
	bc := &BGPConfig{ASN: c.BGP.ASN, HoldTime: c.BGP.HoldTime, ConnectRetry: c.BGP.ConnectRetry, GracefulShutdown: c.BGP.GracefulShutdown}
	// graceful restart covers the VRF instances too (bgp_grrestart.go)
	bc.GracefulRestart, bc.RestartTime, bc.StalePathTime = c.BGP.GracefulRestart, c.BGP.RestartTime, c.BGP.StalePathTime
	if b := v.BGP; b != nil {
		bc.Networks, bc.Redistribute = b.Networks, b.Redistribute
		bc.NetworkRouteMap, bc.RedistRouteMap = b.NetworkRouteMap, b.RedistRouteMap
		bc.Distance = b.Distance
		bc.Backdoor = b.Backdoor
		bc.AFOptions = b.AFOptions
		for _, n := range b.Neighbors {
			n.Families, n.Deactivated = vrfFamilies(n), nil
			bc.Neighbors = append(bc.Neighbors, n)
		}
	}
	bc.AFOptions = c.vrfAFOptions(bc.AFOptions) // bgp_afopts.go
	bc.SuppressFIBPending, bc.AIGPIgnore, bc.SlowPeer = c.BGP.SuppressFIBPending, c.BGP.AIGPIgnore, c.BGP.SlowPeer
	bc.ASPathMultipathRelax = c.BGP.ASPathMultipathRelax
	off := false
	bc.DefaultIPv4Unicast = &off // Families is resolved: empty means no family (bgp_af.go)
	return bc
}
