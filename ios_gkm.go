package main

// IOS grammar and rendering of GETVPN (gkm_config.go):
//
//	crypto gkm group BRANCHES
//	 identity number 1234
//	 server local
//	  gikev2 MEMBERS
//	  address ipv4 192.0.2.10
//	  rekey retransmit 3 number 10
//	  authorization address ipv4 SITES
//	  sa ipsec 1
//	   profile GETVPN
//	   match address ipv4 PRIVATE
//
//	crypto gkm group BRANCHES
//	 identity number 1234
//	 server address ipv4 192.0.2.10
//	 client protocol gikev2 KS
//	crypto map WAN gkm fail-close
//	 match address MANAGEMENT
//	crypto map WAN 10 gkm
//	 set group BRANCHES
//	interface GigabitEthernet0/0
//	 crypto map WAN

import (
	"errors"
	"slices"
	"strings"
)

const (
	modeGKMGroup     = "config-gkm-group"
	modeGKMServer    = "gkm-local-server"
	modeGKMSA        = "gkm-sa-ipsec"
	modeGKMMap       = "config-crypto-map-gkm"
	modeGKMFailClose = "crypto-map-fail-close"
)

func (b *iosB) gkmGroup() *GKMGroup { return &b.crypto().GKMGroups[b.ipsec.gkm] }

func (b *iosB) gkmServer() *GKMServer {
	g := b.gkmGroup()
	if g.Server == nil {
		g.Server = &GKMServer{}
	}
	return g.Server
}

// gkmMapNode is "gkm" behind a map's name and number; at is the index of the name.
func gkmMapNode(at int, v6 bool) *cliNode {
	return kw("gkm", "The traffic of a GETVPN group (G-IKEv2)").enter(modeGKMMap).set(func(b *iosB, t []string) error {
		if v6 {
			return errors.New("GETVPN is for IPv4")
		}
		i := b.cryptoMapAt(t[at], false)
		m := &b.crypto().CryptoMaps[i]
		b.ipsec.cmap = iosCMap{idx: i, entry: m.entryAt(atoi(t[at+1]))}
		b.mapEntry().GKM = true
		return nil
	}).key(at + 2)
}

func gkmFailCloseNode(at int, v6 bool) *cliNode {
	return kw("gkm", "Settings of a map for a GETVPN group", kw("fail-close", "What passes while the router has no key (on by default)").
		enter(modeGKMFailClose).set(func(b *iosB, t []string) error {
		if v6 {
			return errors.New("GETVPN is for IPv4")
		}
		i := b.cryptoMapAt(t[at], false)
		b.ipsec.cmap = iosCMap{idx: i}
		if m := &b.crypto().CryptoMaps[i]; m.FailClose == nil {
			m.FailClose = &GKMFailClose{}
		}
		return nil
	}))
}

func addGKMGrammar(g map[string]*cliNode, crypto *cliNode) {
	modePrompt[modeGKMGroup], modePrompt[modeGKMServer], modePrompt[modeGKMSA] = modeGKMGroup, modeGKMServer, modeGKMSA
	modePrompt[modeGKMMap], modePrompt[modeGKMFailClose] = "config-crypto-map", modeGKMFailClose
	crypto.children = append(crypto.children, kw("gkm", "Group key management: GETVPN with G-IKEv2",
		kw("group", "A group of routers with common keys", param("WORD", "Group name").enter(modeGKMGroup).set(func(b *iosB, t []string) error {
			b.ipsec.gkm = enterNamed(&b.crypto().GKMGroups, t[3], func(g GKMGroup) string { return g.Name }, func(n string) GKMGroup { return GKMGroup{Name: n} })
			return nil
		}))))

	grp := func(f func(g *GKMGroup, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.gkmGroup(), t); return nil }
	}
	g[modeGKMGroup] = kw("", "",
		kw("identity", "Which group, for the key server and all members",
			kw("number", "Number", param("<0-2147483647>", "Number").set(grp(func(g *GKMGroup, t []string) {
				n := atoi(t[2])
				g.Number, g.Address = &n, ""
			})).key(1)),
			kw("address", "Address", kw("ipv4", "IPv4", param("A.B.C.D", "Address").set(grp(func(g *GKMGroup, t []string) {
				g.Number, g.Address = nil, t[3]
			})).key(1)))),
		kw("server", "The key server",
			kw("address", "Another router; repeat for more, asked in this order", kw("ipv4", "IPv4", param("A.B.C.D", "Address").set(grp(func(g *GKMGroup, t []string) {
				g.Servers = appendUnique(g.Servers, t[3])
			})).many())),
			kw("local", "This router").enter(modeGKMServer).set(func(b *iosB, _ []string) error { b.gkmServer(); return nil })),
		kw("client", "The member's side", kw("protocol", "How it registers (there is no GDOI)", kw("gikev2", "G-IKEv2, RFC 9838",
			param("WORD", "crypto ikev2 profile name").set(grp(func(g *GKMGroup, t []string) { g.Profile = t[3] }))))))

	srv := func(f func(s *GKMServer, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.gkmServer(), t); return nil }
	}
	retransmit := srv(func(s *GKMServer, t []string) {
		if s.Retransmit = atoi(t[2]); len(t) > 4 {
			s.Number = atoi(t[4])
		} else {
			s.Number = 0
		}
	})
	ids := identNodes(2, true, func(b *iosB, id string) error {
		s := b.gkmServer()
		s.AuthIDs = appendUnique(s.AuthIDs, id)
		return nil
	})
	for _, n := range ids {
		manyAll(n)
	}
	g[modeGKMServer] = kw("", "",
		kw("gikev2", "Who may connect, and the router's own identity", param("WORD", "crypto ikev2 profile name").set(srv(func(s *GKMServer, t []string) { s.Profile = t[1] }))),
		kw("address", "The address members register at", kw("ipv4", "IPv4", param("A.B.C.D", "An address of this router").set(srv(func(s *GKMServer, t []string) { s.Address = t[2] })))),
		kw("rekey", "Sending new keys",
			kw("transport", "How", kw("unicast", "To each member by itself, with acknowledgment (the only way)").set(srv(func(s *GKMServer, _ []string) { s.Unicast = true }))),
			kw("retransmit", "When a member does not acknowledge", param("<1-60>", "Seconds between transmissions (3)",
				kw("number", "How often", param("<1-30>", "Retransmissions (10)").set(retransmit).key(2))).set(retransmit).key(2))),
		kw("authorization", "Who may be a member, of those that the profile accepts",
			kw("address", "By the address it comes from", kw("ipv4", "IPv4", param("WORD", "Standard access list").set(srv(func(s *GKMServer, t []string) { s.AuthList = t[3] })))),
			kw("identity", "By its authenticated identity; repeat for more", ids...)),
		kw("client", "Members", kw("limit", "At most this many", param("<1-10000>", "Members (1000)").set(srv(func(s *GKMServer, t []string) { s.Limit = atoi(t[2]) })))),
		kw("sa", "What the group protects", kw("ipsec", "With IPsec", param("<1-100>", "Sequence").enter(modeGKMSA).set(func(b *iosB, t []string) error {
			s, n := b.gkmServer(), atoi(t[2])
			i := slices.IndexFunc(s.SAs, func(x GKMSA) bool { return x.Seq >= n })
			if i < 0 {
				i = len(s.SAs)
			}
			if i == len(s.SAs) || s.SAs[i].Seq != n {
				s.SAs = slices.Insert(s.SAs, i, GKMSA{Seq: n})
			}
			b.ipsec.gkmSA = i
			return nil
		}))))

	sa := func(f func(s *GKMSA, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(&b.gkmServer().SAs[b.ipsec.gkmSA], t); return nil }
	}
	g[modeGKMSA] = kw("", "",
		kw("profile", "Algorithms and lifetime of the keys", param("WORD", "crypto ipsec profile name").set(sa(func(s *GKMSA, t []string) { s.Profile = t[1] }))),
		kw("match", "Which traffic", kw("address", "What an access list permits", kw("ipv4", "IPv4", param("WORD", "Extended access list").
			set(sa(func(s *GKMSA, t []string) { s.List = t[3] }))))))

	entry := func(f func(e *CryptoMapEntry, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.mapEntry(), t); return nil }
	}
	g[modeGKMMap] = kw("", "",
		kw("description", "Description of the entry", param("LINE", "Text").set(entry(func(e *CryptoMapEntry, t []string) { e.Description = t[1] }))),
		kw("match", "Exceptions of this router", kw("address", "What an access list denies stays in clear", param("WORD", "Extended access list").
			set(entry(func(e *CryptoMapEntry, t []string) { e.List = t[2] })))),
		kw("set", "Set values", kw("group", "The group", param("WORD", "crypto gkm group name").set(entry(func(e *CryptoMapEntry, t []string) { e.Group = t[2] })))))

	closed := func(f func(x *GKMFailClose, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(b.crypto().CryptoMaps[b.ipsec.cmap.idx].FailClose, t); return nil }
	}
	g[modeGKMFailClose] = kw("", "",
		kw("match", "Exceptions", kw("address", "What an access list denies passes in clear until the router has registered", param("WORD", "Extended access list").
			set(closed(func(x *GKMFailClose, t []string) { x.List = t[2] })))),
		kw("activate", "Let nothing else pass without a key (the default); \"no activate\" lets it pass in clear").negatable().set(closed(func(x *GKMFailClose, t []string) {
			on := t[0] != "no"
			x.Activate = &on
		})))
}

// ---------------------------------------------------------------- rendering

func renderGKM(c *IPsecConfig, w func(int, string, ...any), sep func()) {
	for _, g := range c.GKMGroups {
		w(0, "crypto gkm group %s", g.Name)
		if s := g.identityText(); s != "" {
			w(1, "identity %s", strings.Replace(s, "address ", "address ipv4 ", 1))
		}
		for _, s := range g.Servers {
			w(1, "server address ipv4 %s", s)
		}
		if g.Profile != "" {
			w(1, "client protocol gikev2 %s", g.Profile)
		}
		if s := g.Server; s != nil {
			w(1, "server local")
			if s.Profile != "" {
				w(2, "gikev2 %s", s.Profile)
			}
			if s.Address != "" {
				w(2, "address ipv4 %s", s.Address)
			}
			if s.Unicast {
				w(2, "rekey transport unicast")
			}
			switch {
			case s.Number != 0:
				w(2, "rekey retransmit %d number %d", orInt(s.Retransmit, gkmDefRetry), s.Number)
			case s.Retransmit != 0:
				w(2, "rekey retransmit %d", s.Retransmit)
			}
			if s.AuthList != "" {
				w(2, "authorization address ipv4 %s", s.AuthList)
			}
			for _, id := range s.AuthIDs {
				w(2, "authorization identity %s", ikeIdentText(id))
			}
			if s.Limit != 0 {
				w(2, "client limit %d", s.Limit)
			}
			for _, x := range s.SAs {
				w(2, "sa ipsec %d", x.Seq)
				if x.Profile != "" {
					w(3, "profile %s", x.Profile)
				}
				if x.List != "" {
					w(3, "match address ipv4 %s", x.List)
				}
			}
		}
		sep()
	}
}

func renderGKMFailClose(m CryptoMap, w func(int, string, ...any), sep func()) {
	x := m.FailClose
	if x == nil {
		return
	}
	w(0, "%s gkm fail-close", m.words())
	if x.List != "" {
		w(1, "match address %s", x.List)
	}
	if x.Activate != nil {
		w(1, "%sactivate", map[bool]string{false: "no "}[*x.Activate])
	}
	sep()
}

func renderGKMEntry(m CryptoMap, e CryptoMapEntry, w func(int, string, ...any), sep func()) {
	w(0, "%s %d gkm", m.words(), e.Seq)
	if e.Description != "" {
		w(1, "description %s", e.Description)
	}
	if e.List != "" {
		w(1, "match address %s", e.List)
	}
	if e.Group != "" {
		w(1, "set group %s", e.Group)
	}
	sep()
}
