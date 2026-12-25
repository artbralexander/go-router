package main

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
)

// IOS XE style configuration of pseudowires and VPLS:
//
//	l2vpn router-id 10.0.0.1
//	pseudowire-class PW
//	 encapsulation mpls                 (or l2tpv3: ios_l2tp.go)
//	 control-word
//	 vc type vlan
//	 no status
//	l2vpn vfi context CUST
//	 vpn id 100
//	 member 10.0.0.2 encapsulation mpls pw-class PW
//	 autodiscovery bgp signaling ldp
//	  rd 65000:100
//	  route-target 65000:100
//	  vpls-id 65000:100
//	bridge-domain 100
//	 member eth2
//	 member vfi CUST
//	 mac aging-time 600
//	 no mac withdrawal
//	interface eth3
//	 xconnect 10.0.0.2 200 encapsulation mpls pw-class PW mtu 1500
//
// and "address-family l2vpn vpls" under router bgp (ios.go).

const (
	modePWClass = "config-pw-class"
	modeVFI     = "config-vfi"
	modeVFIAD   = "config-vfi-autodiscovery"
	modeBDomain = "config-bdomain"
)

func init() {
	modePrompt[modePWClass] = "config-pw-class"
	modePrompt[modeVFI] = "config-vfi"
	modePrompt[modeVFIAD] = "config-vfi-autodiscovery"
	modePrompt[modeBDomain] = "config-bdomain"
}

func (b *iosB) l2vpn() *L2VPNConfig {
	if b.c.L2VPN == nil {
		b.c.L2VPN = &L2VPNConfig{}
	}
	return b.c.L2VPN
}

func (b *iosB) pwClassDef(name string) *PWClassConfig {
	l := b.l2vpn()
	for i := range l.Classes {
		if l.Classes[i].Name == name {
			return &l.Classes[i]
		}
	}
	l.Classes = append(l.Classes, PWClassConfig{Name: name})
	return &l.Classes[len(l.Classes)-1]
}

func (b *iosB) vfiDef(name string) *VFIConfig {
	l := b.l2vpn()
	if v := l.vfi(name); v != nil {
		return v
	}
	l.VFIs = append(l.VFIs, VFIConfig{Name: name})
	return &l.VFIs[len(l.VFIs)-1]
}

func (b *iosB) bdomainDef(id int) *BridgeDomainConfig {
	l := b.l2vpn()
	for i := range l.BridgeDomains {
		if l.BridgeDomains[i].ID == id {
			return &l.BridgeDomains[i]
		}
	}
	l.BridgeDomains = append(l.BridgeDomains, BridgeDomainConfig{ID: id})
	return &l.BridgeDomains[len(l.BridgeDomains)-1]
}

func l2vpnU32(s string) (uint32, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err
}

// addL2VPNGrammar adds the pseudowire and VPLS commands to the grammar.
func addL2VPNGrammar(g map[string]*cliNode) {
	// global: l2vpn router-id, l2vpn vfi context, pseudowire-class, bridge-domain
	l2 := childNamed(g[modeGlobal], "l2vpn")
	l2.children = append(l2.children, l2vpnXDPNode(),
		kw("router-id", "PE address of BGP auto-discovery and FEC 129 (default: the LDP router ID)",
			param("A.B.C.D", "Router ID").set(func(b *iosB, t []string) error { b.l2vpn().RouterID = t[2]; return nil })),
		kw("vfi", "VPLS virtual forwarding instance",
			kw("context", "Configure a VFI",
				param("WORD", "VFI name").enter(modeVFI).set(func(b *iosB, t []string) error {
					b.l2vfi = t[3]
					b.vfiDef(t[3])
					return nil
				}))))
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("pseudowire-class", "Pseudowire settings shared by several pseudowires",
			param("WORD", "Class name").enter(modePWClass).set(func(b *iosB, t []string) error {
				b.pwClass = t[1]
				b.pwClassDef(t[1])
				return nil
			})),
		kw("bridge-domain", "Bridge joining attachment circuits and a VFI",
			param("<1-16384>", "Bridge domain ID").enter(modeBDomain).set(func(b *iosB, t []string) error {
				b.bdomain = atoi(t[1])
				b.bdomainDef(b.bdomain)
				return nil
			})))

	// pseudowire-class NAME
	cls := func(f func(k *PWClassConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.pwClassDef(b.pwClass), t); return nil }
	}
	cw := func(t []string) string {
		if t[0] == "no" {
			return "exclude"
		}
		return "include"
	}
	g[modePWClass] = kw("", "",
		kw("encapsulation", "Pseudowire encapsulation",
			kw("mpls", "MPLS (the default)").set(cls(func(k *PWClassConfig, _ []string) { k.Encap = "" })).key(1),
			kw("l2tpv3", "L2TPv3, over an IP core (l2tp_config.go)").set(cls(func(k *PWClassConfig, _ []string) { k.Encap = "l2tpv3" })).key(1)),
		kw("control-word", "Require the control word (\"no\": never use it)").negatable().set(cls(func(k *PWClassConfig, t []string) { k.ControlWord = cw(t) })),
		kw("vc", "Virtual circuit settings",
			kw("type", "Pseudowire type",
				kw("ethernet", "Ethernet port (type 5, the default)").set(cls(func(k *PWClassConfig, _ []string) { k.VCType = "ethernet" })).key(2),
				kw("vlan", "Ethernet VLAN (type 4)").set(cls(func(k *PWClassConfig, _ []string) { k.VCType = "vlan" })).key(2))),
		kw("status", "Signal faults with the PW Status TLV (\"no\": withdraw the label instead)").negatable().set(cls(func(k *PWClassConfig, t []string) { k.NoStatusTLV = t[0] == "no" })),
	).with(l2tpPWClassNodes(cls)...)
	addL2TPGrammar(g)

	// interface: xconnect A.B.C.D VCID encapsulation mpls [pw-class NAME] [mtu N],
	// encapsulation l2tpv3 [manual] pw-class NAME [mtu N], or pw-class NAME [mtu N]
	// with the encapsulation of the class
	xc := func(b *iosB, t []string) error {
		name, _ := ifRef(b.iface)
		if name == "" {
			return fmt.Errorf("xconnect needs an interface name, not an address")
		}
		id, err := l2vpnU32(t[2])
		if err != nil {
			return err
		}
		x := XconnectConfig{Interface: name, Peer: t[1], VCID: id}
		for i := 3; i+1 < len(t); i += 2 {
			switch t[i] {
			case "encapsulation":
				x.Encap = t[i+1]
			case "manual":
				x.Manual = &L2TPManual{}
				i-- // a word without a value
			case "pw-class":
				x.Class = t[i+1]
			case "mtu":
				x.MTU = atoi(t[i+1])
			}
		}
		l := b.l2vpn()
		l.Xconnects = slices.DeleteFunc(l.Xconnects, func(o XconnectConfig) bool { return o.Interface == name })
		l.Xconnects = append(l.Xconnects, x)
		// in the order the interface blocks are rendered, so that a round trip keeps it
		sort.SliceStable(l.Xconnects, func(i, j int) bool { return ifaceLess(l.Xconnects[i].Interface, l.Xconnects[j].Interface) })
		return nil
	}
	xcMTU := kw("mtu", "MTU signalled to the peer (default 1500)", param("<64-9216>", "Bytes").set(xc).key(1))
	xcManualMTU := kw("mtu", "MTU of the attachment circuit (default 1500)", param("<64-9216>", "Bytes").enter(modeXconn).set(xc).key(1))
	g[modeIf].children = append(g[modeIf].children,
		kw("xconnect", "Cross-connect this port to a pseudowire",
			param("A.B.C.D", "Remote PE",
				param("<1-4294967295>", "VC ID",
					kw("encapsulation", "Pseudowire encapsulation",
						kw("mpls", "MPLS",
							kw("pw-class", "Pseudowire class", param("WORD", "Class name", xcMTU).set(xc).key(1)),
							xcMTU).set(xc).key(1),
						kw("l2tpv3", "L2TPv3 over IP",
							kw("pw-class", "Pseudowire class", param("WORD", "Class name", xcMTU).set(xc).key(1)),
							kw("manual", "Session IDs and cookies configured here, no signalling",
								kw("pw-class", "Pseudowire class", param("WORD", "Class name", xcManualMTU).enter(modeXconn).set(xc).key(1))))),
					kw("pw-class", "Pseudowire class, which gives the encapsulation", param("WORD", "Class name", xcMTU).set(xc).key(1))))))

	// l2vpn vfi context NAME
	vfi := func(f func(v *VFIConfig, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.vfiDef(b.l2vfi), t) }
	}
	member := vfi(func(v *VFIConfig, t []string) error {
		m := VFIMember{Peer: t[1], Encap: t[3]}
		if len(t) > 5 {
			m.Class = t[5]
		}
		v.Members = slices.DeleteFunc(v.Members, func(o VFIMember) bool { return o.Peer == m.Peer })
		v.Members = append(v.Members, m)
		return nil
	})
	ad := func(sig string) func(b *iosB, t []string) error {
		return vfi(func(v *VFIConfig, _ []string) error {
			if v.Autodiscovery != "" && v.Autodiscovery != sig {
				return fmt.Errorf("vfi %s already uses signaling %s (remove it with \"no autodiscovery\" first)", v.Name, v.Autodiscovery)
			}
			v.Autodiscovery = sig
			return nil
		})
	}
	g[modeVFI] = kw("", "",
		kw("vpn", "VPN settings",
			kw("id", "VPN ID, the same on every PE of the VPN",
				param("<1-4294967295>", "VPN ID").set(vfi(func(v *VFIConfig, t []string) (err error) {
					v.VPNID, err = l2vpnU32(t[2])
					return err
				})))),
		kw("member", "Neighbor PE signalled with LDP (FEC 128, VC ID = VPN ID) or L2TPv3",
			param("A.B.C.D", "Neighbor PE",
				kw("encapsulation", "Pseudowire encapsulation",
					kw("mpls", "MPLS",
						kw("pw-class", "Pseudowire class", param("WORD", "Class name").set(member).key(2).many()),
					).set(member).key(2).many(),
					kw("l2tpv3", "L2TPv3 over IP",
						kw("pw-class", "Pseudowire class", param("WORD", "Class name").set(member).key(2).many()))))),
		kw("mtu", "MTU signalled to the other PEs (default 1500)",
			param("<64-9216>", "Bytes").set(vfi(func(v *VFIConfig, t []string) error { v.MTU = atoi(t[1]); return nil }))),
		kw("control-word", "Require the control word (\"no\": never use it)").negatable().set(vfi(func(v *VFIConfig, t []string) error {
			v.ControlWord = cw(t)
			return nil
		})),
		kw("autodiscovery", "Find the other PEs automatically",
			kw("bgp", "BGP auto-discovery (address-family l2vpn vpls)",
				kw("signaling", "How the pseudowires are signalled",
					kw("ldp", "LDP with FEC 129 (RFC 6074)").enter(modeVFIAD).set(ad("ldp")),
					kw("bgp", "BGP label blocks (RFC 4761)").enter(modeVFIAD).set(ad("bgp"))))),
	)

	// autodiscovery bgp signaling ldp|bgp
	rt := func(imp, exp bool) func(b *iosB, t []string) error {
		return vfi(func(v *VFIConfig, t []string) error {
			x := t[len(t)-1]
			if imp {
				v.ImportRT = appendUnique(v.ImportRT, x)
			}
			if exp {
				v.ExportRT = appendUnique(v.ExportRT, x)
			}
			return nil
		})
	}
	rtVal := func(f func(b *iosB, t []string) error) *cliNode {
		return param("ASN:NN", "Route target").set(f).many()
	}
	g[modeVFIAD] = kw("", "",
		kw("rd", "Route distinguisher (default ASN:VPN-ID)",
			param("RD", "ASN:NN or A.B.C.D:NN").set(vfi(func(v *VFIConfig, t []string) error { v.RD = t[1]; return nil }))),
		kw("route-target", "Route targets (default ASN:VPN-ID both ways)",
			rtVal(rt(true, true)),
			kw("both", "Import and export", rtVal(rt(true, true))),
			kw("import", "Import only", rtVal(rt(true, false))),
			kw("export", "Export only", rtVal(rt(false, true)))),
		kw("vpls-id", "AGI of FEC 129 (signaling ldp; default ASN:VPN-ID)",
			param("ASN:NN", "VPLS ID").set(vfi(func(v *VFIConfig, t []string) error { v.VPLSID = t[1]; return nil }))),
		kw("ve", "VPLS edge (signaling bgp)",
			kw("id", "This site's VE ID, unique in the VPN",
				param("<1-16383>", "VE ID").set(vfi(func(v *VFIConfig, t []string) error { v.VEID = uint16(atoi(t[2])); return nil }))),
			kw("range", "Label block size (default 10)",
				param("<2-100>", "Labels").set(vfi(func(v *VFIConfig, t []string) error { v.VERange = uint16(atoi(t[2])); return nil })))),
	)

	// bridge-domain ID
	addEVPNInstanceGrammar(g)
	bd := func(f func(d *BridgeDomainConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.bdomainDef(b.bdomain), t); return nil }
	}
	g[modeBDomain] = kw("", "",
		kw("member", "Attach to the bridge domain",
			kw("vfi", "A VPLS instance (at most one)",
				param("WORD", "VFI name").set(bd(func(d *BridgeDomainConfig, t []string) { d.VFI, d.AccessVFI = t[2], false }))),
			kw("evpn-instance", "An EVPN instance over MPLS (at most one)",
				param("<1-65535>", "Instance number (l2vpn evpn instance)").set(bd(func(d *BridgeDomainConfig, t []string) { d.EVPNInstance = atoi(t[2]) }))),
			interfaceParam("Attachment circuit (port or VLAN subinterface)").set(bd(func(d *BridgeDomainConfig, t []string) {
				d.Interfaces = appendUnique(d.Interfaces, t[1])
			})).many()).with(bridgeSideNodes(bd)...),
		kw("mac", "MAC address table",
			kw("aging-time", "Ageing time of learned addresses (default 300)",
				param("<10-1000000>", "Seconds").set(bd(func(d *BridgeDomainConfig, t []string) { d.MACAging = atoi(t[2]) }))),
			kw("withdrawal", "Send LDP MAC withdrawal when an attachment circuit goes down (\"no\": do not)").negatable().set(bd(func(d *BridgeDomainConfig, t []string) {
				d.NoMACWithdraw = t[0] == "no"
			}))),
	)

	// router bgp / address-family l2vpn vpls: neighbor X suppress-signaling-protocol ldp
	for _, p := range childNamed(g[modeBGPAF], "neighbor").children {
		p.children = append(slices.Clip(p.children),
			kw("suppress-signaling-protocol", "Signalling to leave out",
				kw("ldp", "LDP (accepted for IOS compatibility: each VFI chooses its signalling)").set(func(b *iosB, _ []string) error {
					if b.bgpAF != "vpls" {
						return fmt.Errorf("suppress-signaling-protocol applies to address-family l2vpn vpls")
					}
					return nil
				})))
	}
}

// renderL2VPN prints the global L2VPN blocks. The xconnect lines go in the
// interface blocks (l2vpnInterfaceLines).
func renderL2VPN(w func(depth int, f string, a ...any), sep func(), l *L2VPNConfig) {
	if l == nil {
		return
	}
	cwLine := func(depth int, s string) {
		switch s {
		case "include":
			w(depth, "control-word")
		case "exclude":
			w(depth, "no control-word")
		}
	}
	if l.RouterID != "" {
		w(0, "l2vpn router-id %s", l.RouterID)
		sep()
	}
	renderL2TPClasses(w, sep, l)
	for _, k := range l.Classes {
		w(0, "pseudowire-class %s", k.Name)
		w(1, "encapsulation %s", encapName(k.Encap))
		for _, line := range l2tpPWClassLines(&k) {
			w(1, "%s", line)
		}
		cwLine(1, k.ControlWord)
		if k.VCType != "" {
			w(1, "vc type %s", k.VCType)
		}
		if k.NoStatusTLV {
			w(1, "no status")
		}
		sep()
	}
	for _, v := range l.VFIs {
		w(0, "l2vpn vfi context %s", v.Name)
		if v.VPNID != 0 {
			w(1, "vpn id %d", v.VPNID)
		}
		if v.MTU != 0 {
			w(1, "mtu %d", v.MTU)
		}
		cwLine(1, v.ControlWord)
		for _, m := range v.Members {
			if m.Class != "" {
				w(1, "member %s encapsulation %s pw-class %s", m.Peer, encapName(m.Encap), m.Class)
			} else {
				w(1, "member %s encapsulation %s", m.Peer, encapName(m.Encap))
			}
		}
		if v.Autodiscovery != "" {
			w(1, "autodiscovery bgp signaling %s", v.Autodiscovery)
			if v.RD != "" {
				w(2, "rd %s", v.RD)
			}
			for _, x := range v.ImportRT {
				if slices.Contains(v.ExportRT, x) {
					w(2, "route-target %s", x)
				} else {
					w(2, "route-target import %s", x)
				}
			}
			for _, x := range v.ExportRT {
				if !slices.Contains(v.ImportRT, x) {
					w(2, "route-target export %s", x)
				}
			}
			if v.VPLSID != "" {
				w(2, "vpls-id %s", v.VPLSID)
			}
			if v.VEID != 0 {
				w(2, "ve id %d", v.VEID)
			}
			if v.VERange != 0 {
				w(2, "ve range %d", v.VERange)
			}
		}
		sep()
	}
	for _, d := range l.BridgeDomains {
		w(0, "bridge-domain %d", d.ID)
		if d.MACAging != 0 {
			w(1, "mac aging-time %d", d.MACAging)
		}
		if d.NoMACWithdraw {
			w(1, "no mac withdrawal")
		}
		for _, n := range d.Interfaces {
			w(1, "member %s", n)
		}
		if d.VNI != 0 {
			w(1, "member vni %d", d.VNI)
		}
		if d.VFI != "" {
			w(1, "member %s %s", map[bool]string{false: "vfi", true: "access-vfi"}[d.AccessVFI], d.VFI)
		}
		if d.EVPNInstance != 0 {
			w(1, "member evpn-instance %d", d.EVPNInstance)
		}
		sep()
	}
}

func encapName(s string) string {
	if s == "" {
		return "mpls"
	}
	return s
}

// l2vpnInterfaceLines returns the xconnect line of each attachment circuit, with those
// below it.
func l2vpnInterfaceLines(l *L2VPNConfig) (ifaces []string, lines [][]string) {
	if l == nil {
		return nil, nil
	}
	for _, x := range l.Xconnects {
		line := fmt.Sprintf("xconnect %s %d encapsulation %s", x.Peer, x.VCID, encapName(x.Encap))
		if x.Manual != nil {
			line += " manual"
		}
		if x.Class != "" {
			line += " pw-class " + x.Class
		}
		if x.MTU != 0 {
			line += fmt.Sprintf(" mtu %d", x.MTU)
		}
		block := []string{line}
		for _, s := range l2tpManualLines(x.Manual) {
			block = append(block, " "+s)
		}
		ifaces, lines = append(ifaces, x.Interface), append(lines, block)
	}
	return ifaces, lines
}
