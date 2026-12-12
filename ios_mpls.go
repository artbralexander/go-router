package main

import "slices"

// IOS-style configuration of MPLS and LDP:
//
//	mpls label range 100 199999
//	mpls ldp router-id 10.0.0.1
//	mpls ldp neighbor 10.0.0.2 targeted
//	interface eth1
//	 mpls ip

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
			kw("label", "Label allocation",
				kw("allocate", "Which prefixes get labels",
					kw("global", "The default table",
						flag("host-routes", "Only /32 prefixes", func(m *MPLSConfig) { m.HostRoutesOnly = true })))),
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

// mplsInterface is "mpls ip" in interface mode.
func mplsInterface() *cliNode {
	return kw("mpls", "MPLS on this interface",
		kw("ip", "Run LDP and accept labelled packets").set(func(b *iosB, _ []string) error {
			name, _ := ifRef(b.iface)
			m := b.mpls()
			if !slices.Contains(m.Interfaces, name) {
				m.Interfaces = append(m.Interfaces, name)
			}
			return nil
		}))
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
	if m.HostRoutesOnly {
		line("mpls ldp label allocate global host-routes")
	}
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
