package main

import "slices"

// IOS-style configuration of MPLS and LDP:
//
//	mpls label range 100 199999
//	mpls ldp router-id 10.0.0.1
//	mpls ldp neighbor 10.0.0.2 targeted
//	mpls forwarding backend hybrid
//	interface eth1
//	 mpls ip
//	 mpls forwarding backend linux

func (b *iosB) mpls() *MPLSConfig {
	if b.c.MPLS == nil {
		b.c.MPLS = &MPLSConfig{}
	}
	return b.c.MPLS
}

func (b *iosB) ldpNeighbor(addr string) *LDPNeighbor {
	m := b.mpls()
	for i := range m.Neighbors {
		if m.Neighbors[i].Address == addr {
			return &m.Neighbors[i]
		}
	}
	m.Neighbors = append(m.Neighbors, LDPNeighbor{Address: addr})
	return &m.Neighbors[len(m.Neighbors)-1]
}

// mplsGlobal is the global "mpls ..." command tree.
func mplsGlobal() *cliNode {
	num := func(help string, set func(m *MPLSConfig, v int)) *cliNode {
		return param("<1-65535>", help).set(func(b *iosB, t []string) error {
			set(b.mpls(), atoi(t[len(t)-1]))
			return nil
		})
	}
	flag := func(word, help string, set func(m *MPLSConfig)) *cliNode {
		return kw(word, help).set(func(b *iosB, _ []string) error { set(b.mpls()); return nil })
	}
	return kw("mpls", "Multiprotocol Label Switching",
		kw("forwarding", "How labelled packets are forwarded",
			mplsBackendNode(func(b *iosB, v string) { b.mpls().Backend = v }),
			kw("xdp-mode", "Where the XDP fast path runs (ebpf-xdp)",
				kw("auto", "In the driver if it can, else the generic hook").set(func(b *iosB, _ []string) error { b.mpls().XDPMode = "auto"; return nil }).key(3),
				kw("native", "Only in the driver").set(func(b *iosB, _ []string) error { b.mpls().XDPMode = "native"; return nil }).key(3),
				kw("generic", "Only in the kernel's generic XDP hook").set(func(b *iosB, _ []string) error { b.mpls().XDPMode = "generic"; return nil }).key(3)),
			kw("entries", "Size of the fast path's label table",
				param("<1024-1048576>", "Labels").set(func(b *iosB, t []string) error { b.mpls().AccelEntries = atoi(t[3]); return nil }).key(3))),
		kw("ip", "MPLS forwarding",
			kw("propagate-ttl", "Copy the IP TTL into labels (\"no\" hides the core from traceroute)").negatable().set(func(b *iosB, t []string) error {
				b.mpls().NoPropagateTTL = t[0] == "no"
				return nil
			})),
		kw("label", "Label properties",
			kw("range", "Labels LDP allocates",
				param("<16-1048575>", "Lowest label",
					param("<16-1048575>", "Highest label").set(func(b *iosB, t []string) error {
						m := b.mpls()
						m.LabelMin, m.LabelMax = uint32(atoi(t[3])), uint32(atoi(t[4]))
						return nil
					})))),
		kw("ldp", "Label Distribution Protocol",
			kw("router-id", "LDP identifier",
				param("A.B.C.D", "LSR ID").set(func(b *iosB, t []string) error { b.mpls().RouterID = t[3]; return nil })),
			kw("holdtime", "Session keepalive hold time", num("Seconds", func(m *MPLSConfig, v int) { m.Holdtime = v })),
			ldpIGPSyncGlobal(), // ldp_igp_sync.go
			ldpProtGrammar(),   // session protection (ldp_protect.go)
			flag("explicit-null", "Advertise label 0 instead of implicit null for our networks", func(m *MPLSConfig) { m.ExplicitNull = true }),
			kw("discovery", "Neighbor discovery",
				kw("transport-address", "Address of LDP sessions",
					param("A.B.C.D", "Transport address").set(func(b *iosB, t []string) error { b.mpls().TransportAddress = t[4]; return nil })),
				kw("hello", "Link hellos",
					kw("interval", "Time between hellos", num("Seconds", func(m *MPLSConfig, v int) { m.HelloInterval = v })),
					kw("holdtime", "Adjacency hold time", num("Seconds", func(m *MPLSConfig, v int) { m.HelloHoldtime = v }))),
				kw("targeted-hello", "Targeted (multihop) hellos",
					flag("accept", "Answer targeted hellos from any router", func(m *MPLSConfig) { m.AcceptTargeted = true }),
					kw("holdtime", "Targeted adjacency hold time", num("Seconds", func(m *MPLSConfig, v int) { m.TargetHoldtime = v })))),
			kw("label", "Label allocation (sub-mode, as IOS XE)", ldpLabelAllocate()).enter(modeLDPLabel).set(func(*iosB, []string) error { return nil }), // ldp_label.go
			kw("neighbor", "Per-neighbor settings",
				param("A.B.C.D", "Neighbor LSR ID",
					flag2("targeted", "Send targeted hellos to form a multihop session", func(b *iosB, t []string) { b.ldpNeighbor(t[3]).Targeted = true }),
					kw("password", "TCP MD5 password",
						param("WORD", "Password").set(func(b *iosB, t []string) error {
							b.ldpNeighbor(t[3]).Password = t[5]
							return nil
						}))))))
}

func flag2(word, help string, set func(b *iosB, t []string)) *cliNode {
	return kw(word, help).set(func(b *iosB, t []string) error { set(b, t); return nil })
}

// mplsBackendNode is "backend linux|ebpf-tc|ebpf-xdp|hybrid|vpp".
func mplsBackendNode(set func(b *iosB, v string)) *cliNode {
	n := kw("backend", "Forwarding backend (eBPF and VPP backends are experimental)")
	for _, c := range []struct{ word, help string }{
		{mplsBackendLinux, "The kernel's MPLS forwarding (default)"},
		{mplsBackendTC, "eBPF at tc ingress: label swaps, the rest in the kernel"},
		{mplsBackendXDP, "eBPF in XDP: swaps and pops, the rest in the kernel"},
		{mplsBackendHybrid, "Native XDP where the driver supports it, else tc"},
		{mplsBackendVPP, "VPP's MPLS FIB, on dataplane vpp ports"},
	} {
		w := c.word
		n.children = append(n.children, kw(w, c.help).set(func(b *iosB, _ []string) error { set(b, w); return nil }).key(3))
	}
	return n
}

// mplsInterface is "mpls ip" and "mpls forwarding backend" in interface mode.
func mplsInterface() *cliNode {
	return kw("mpls", "MPLS on this interface",
		kw("ip", "Run LDP and accept labelled packets").set(func(b *iosB, _ []string) error {
			name, _ := ifRef(b.iface)
			m := b.mpls()
			if !slices.Contains(m.Interfaces, name) {
				m.Interfaces = append(m.Interfaces, name)
			}
			return nil
		}),
		kw("forwarding", "How labelled packets arriving here are forwarded",
			mplsBackendNode(func(b *iosB, v string) {
				name, _ := ifRef(b.iface)
				m := b.mpls()
				m.IfBackends = slices.DeleteFunc(m.IfBackends, func(x MPLSIfBackend) bool { return x.Name == name })
				m.IfBackends = append(m.IfBackends, MPLSIfBackend{Name: name, Backend: v})
			})),
		kw("bgp", "MPLS over BGP",
			kw("forwarding", "Accept labelled packets from BGP neighbors here, without LDP (mpls_bgp.go)").set(func(b *iosB, _ []string) error {
				name, _ := ifRef(b.iface)
				if !slices.Contains(b.c.MPLSBGPForwarding, name) {
					b.c.MPLSBGPForwarding = append(b.c.MPLSBGPForwarding, name)
				}
				return nil
			})),
		ldpIGPSyncInterface()) // ldp_igp_sync.go
}

func renderMPLS(w func(depth int, f string, a ...any), sep func(), m *MPLSConfig) {
	if m == nil {
		return
	}
	n := 0
	line := func(f string, a ...any) { n++; w(0, f, a...) }
	if m.NoPropagateTTL {
		line("no mpls ip propagate-ttl")
	}
	if m.Backend != "" {
		line("mpls forwarding backend %s", m.Backend)
	}
	if m.XDPMode != "" {
		line("mpls forwarding xdp-mode %s", m.XDPMode)
	}
	if m.AccelEntries != 0 {
		line("mpls forwarding entries %d", m.AccelEntries)
	}
	if m.LabelMin != 0 || m.LabelMax != 0 {
		lo, hi := m.labelRange()
		line("mpls label range %d %d", lo, hi)
	}
	if m.RouterID != "" {
		line("mpls ldp router-id %s", m.RouterID)
	}
	num := func(cmd string, v int) {
		if v != 0 {
			line("%s %d", cmd, v)
		}
	}
	if m.TransportAddress != "" {
		line("mpls ldp discovery transport-address %s", m.TransportAddress)
	}
	num("mpls ldp discovery hello interval", m.HelloInterval)
	num("mpls ldp discovery hello holdtime", m.HelloHoldtime)
	num("mpls ldp discovery targeted-hello holdtime", m.TargetHoldtime)
	if m.AcceptTargeted {
		line("mpls ldp discovery targeted-hello accept")
	}
	num("mpls ldp holdtime", m.Holdtime)
	if m.ExplicitNull {
		line("mpls ldp explicit-null")
	}
	if m.IGPSyncHolddown != 0 { // ldp_igp_sync.go
		line("mpls ldp igp sync holddown %d", m.IGPSyncHolddown)
	}
	if m.HostRoutesOnly || m.LabelAlloc != nil {
		renderLDPLabel(line, w, m) // ldp_label.go
	}
	renderLDPProt(line, m) // ldp_protect.go
	for _, nb := range m.Neighbors {
		if nb.Targeted {
			line("mpls ldp neighbor %s targeted", nb.Address)
		}
		if nb.Password != "" {
			line("mpls ldp neighbor %s password %s", nb.Address, nb.Password)
		}
	}
	if n > 0 {
		sep()
	}
}
