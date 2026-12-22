package main

// Grammar and rendering of "config sync ..." under "redundancy" (cfgsync.go):
//
//	redundancy
//	 config sync interface IFNAME peer ADDRESS
//	 config sync key WORD
//	 config sync port <1-65535>
//	 config sync source vrrp-master [group WORD] | local | peer
//	 config sync include SECTION
//	 config sync exclude SECTION
//	 config sync manual

import (
	"fmt"
	"net/netip"
	"slices"
)

func (b *iosB) cfgSync() *CfgSyncConfig {
	h := b.redundancy()
	if h.ConfigSync == nil {
		h.ConfigSync = &CfgSyncConfig{}
	}
	return h.ConfigSync
}

// cfgSyncGrammar is the "config" keyword of the redundancy mode (from redundancyGrammar).
func cfgSyncGrammar() *cliNode {
	set := func(f func(s *CfgSyncConfig, v string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.cfgSync(), t[len(t)-1]); return nil }
	}
	link := func(b *iosB, t []string) error {
		a, err := netip.ParseAddr(t[5])
		if err != nil {
			return fmt.Errorf("bad peer address %q", t[5])
		}
		s := b.cfgSync()
		s.Interface, s.Peer = t[3], a.String()
		return nil
	}
	sections := func(on bool, f func(s *CfgSyncConfig, v string)) []*cliNode {
		var out []*cliNode
		for _, s := range csSections {
			if s.on == on {
				out = append(out, kw(s.name, s.help).set(set(f)).many())
			}
		}
		return out
	}
	return kw("config", "Configuration",
		kw("sync", "Synchronise shared parts of the configuration with the other router of an HA pair",
			kw("interface", "The link the routers synchronise over (its VRF is used)",
				interfaceParam("Interface name",
					kw("peer", "The other router",
						param("A.B.C.D", "Peer IPv4 address").set(link).key(3),
						param("X:X::X", "Peer IPv6 address").set(link).key(3)))),
			kw("key", "Key that authenticates the routers to each other (TLS); the same on both",
				param("WORD", "16-128 characters").set(set(func(s *CfgSyncConfig, v string) { s.Key = v }))),
			kw("port", "TCP port",
				param("<1-65535>", "Port (default 3781)").set(set(func(s *CfgSyncConfig, v string) {
					if s.Port = atoi(v); s.Port == csDefaultPort {
						s.Port = 0
					}
				}))),
			kw("source", "Whose changes are copied to the other router",
				kw("vrrp-master", "The router that is VRRP master (default)",
					kw("group", "Only the groups of a VRRP sync group count",
						param("WORD", "Sync group name").set(set(func(s *CfgSyncConfig, v string) { s.Source, s.Group = "", v })).key(3)),
				).set(set(func(s *CfgSyncConfig, _ string) { s.Source, s.Group = "", "" })).key(3),
				kw("local", "This router (the other one needs \"source peer\")").set(set(func(s *CfgSyncConfig, v string) { s.Source, s.Group = v, "" })).key(3),
				kw("peer", "The other router (which needs \"source local\")").set(set(func(s *CfgSyncConfig, v string) { s.Source, s.Group = v, "" })).key(3)),
			kw("include", "Synchronise a section that is not by default", sections(false, func(s *CfgSyncConfig, v string) { s.Include = appendUnique(s.Include, v) })...),
			kw("exclude", "Do not synchronise a section that is by default", sections(true, func(s *CfgSyncConfig, v string) { s.Exclude = appendUnique(s.Exclude, v) })...),
			kw("manual", "Send nothing until \"redundancy config-sync push\" or \"pull\"").set(set(func(s *CfgSyncConfig, _ string) { s.Manual = true })),
		))
}

func renderCfgSync(s *CfgSyncConfig, w func(depth int, f string, a ...any)) {
	if s.Interface != "" {
		w(1, "config sync interface %s peer %s", s.Interface, s.Peer)
	}
	if s.Key != "" {
		w(1, "config sync key %s", s.Key)
	}
	if s.Port != 0 {
		w(1, "config sync port %d", s.Port)
	}
	if s.Source != "" {
		w(1, "config sync source %s", s.Source)
	} else if s.Group != "" {
		w(1, "config sync source vrrp-master group %s", s.Group)
	}
	for _, n := range slices.Sorted(slices.Values(s.Include)) {
		w(1, "config sync include %s", n)
	}
	for _, n := range slices.Sorted(slices.Values(s.Exclude)) {
		w(1, "config sync exclude %s", n)
	}
	if s.Manual {
		w(1, "config sync manual")
	}
}
