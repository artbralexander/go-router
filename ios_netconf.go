package main

// IOS XE grammar of NETCONF (netconf.go):
//
//	netconf-yang
//	netconf-yang ssh port N
//	netconf-yang feature candidate-datastore

func (b *iosB) netconf() *NetconfConfig {
	if b.c.Netconf == nil {
		b.c.Netconf = &NetconfConfig{}
	}
	return b.c.Netconf
}

func addNetconfGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("netconf-yang", "NETCONF over SSH (needs ip ssh server and a user)",
			kw("ssh", "SSH", kw("port", "TCP port that takes NETCONF only (default 830)",
				param("<1-65535>", "Port").set(func(b *iosB, t []string) error { b.netconf().Port = atoi(t[3]); return nil }))),
			kw("feature", "Optional parts",
				kw("candidate-datastore", "Changes are collected in a candidate and take effect with <commit>").set(func(b *iosB, _ []string) error {
					b.netconf().Candidate = true
					return nil
														}))).
			set(func(b *iosB, _ []string) error { b.netconf().Enabled = true; return nil }).many()) // many: typed after its options, it keeps them
}

func renderNetconf(w func(depth int, f string, a ...any), sep func(), c *Config) {
	n := c.Netconf
	if n == nil || *n == (NetconfConfig{}) {
		return
	}
	if n.Enabled {
		w(0, "netconf-yang")
	}
	if n.Port != 0 {
		w(0, "netconf-yang ssh port %d", n.Port)
	}
	if n.Candidate {
		w(0, "netconf-yang feature candidate-datastore")
	}
	sep()
}
