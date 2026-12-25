package main

// "show crypto map" (GET /api/crypto/map) and its part of "clear crypto sa".

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

func (c *cliCtx) showCryptoMaps(iface, tag string) error {
	var list []CryptoMapStatus
	if err := c.get("/api/crypto/map", &list); err != nil {
		return err
	}
	n := 0
	for _, m := range list {
		if tag != "" && m.Name != tag || iface != "" && !slices.Contains(m.Interfaces, linuxName(iface)) {
			continue
		}
		n++
		c.showCryptoMap(m)
	}
	if n == 0 {
		switch {
		case iface != "":
			fmt.Fprintf(c.out, "No crypto map is on %s\n", iface)
		case tag != "":
			fmt.Fprintf(c.out, "No crypto map %s\n", tag)
		default:
			fmt.Fprintln(c.out, "No crypto maps are configured")
		}
	}
	return nil
}

func (c *cliCtx) showCryptoMap(m CryptoMapStatus) {
	fam, list := "IPv4", "Extended IP access list"
	if m.IPv6 {
		fam, list = "IPv6", "IPv6 access list"
	}
	p := func(format string, a ...any) { fmt.Fprintf(c.out, format+"\n", a...) }
	for _, e := range m.Entries {
		if e.Group != "" {
			p("Crypto Map %s %q %d gkm", fam, m.Name, e.Seq)
			p("        Group: %s (show crypto gkm)", e.Group)
			if e.List != "" {
				p("        Left in clear by this router: what access list %s denies", e.List)
			}
			continue
		}
		if e.DynamicMap != "" {
			p("Crypto Map %s %q %d ipsec-isakmp dynamic %s (entry %d)", fam, m.Name, e.Seq, e.DynamicMap, e.DynamicSeq)
		} else {
			p("Crypto Map %s %q %d ipsec-isakmp", fam, m.Name, e.Seq)
		}
		if e.Description != "" {
			p("        Description: %s", e.Description)
		}
		if e.Incomplete != "" {
			p("        WARNING: this entry is incomplete: %s", e.Incomplete)
		}
		for _, x := range e.Peers {
			p("        Peer = %s", x)
		}
		p("        IKEv2 Profile: %s", orStr(e.Profile, "none"))
		if e.List == "" {
			p("        No matching address list set.")
		} else {
			p("        %s %s", list, e.List)
			for _, l := range e.Lines {
				p("            %s", l)
			}
		}
		if e.DynamicMap != "" {
			p("        Current peer: any that the profile accepts")
		} else {
			p("        Current peer: %s", orStr(e.Current, "0.0.0.0"))
		}
		life := fmt.Sprintf("%d seconds", e.Lifetime)
		if e.Kilobytes > 0 {
			life = fmt.Sprintf("%d kilobytes/%s", e.Kilobytes, life)
		}
		p("        Security association lifetime: %s", life)
		if e.IdleTime > 0 {
			p("        Security association idletime: %d seconds", e.IdleTime)
		}
		if e.PFS != 0 {
			p("        PFS (Y/N): Y, DH group: group%d", e.PFS)
		} else {
			p("        PFS (Y/N): N")
		}
		p("        Transform sets={ %s }", strings.Join(e.Transforms, ", "))
		if e.Reverse != "" {
			p("        Reverse Route Injection Enabled%s", map[bool]string{true: " (static)"}[e.Reverse == "static"])
		}
		for _, f := range e.Flows {
			who := ""
			if f.Peer != "" {
				who = ", peer " + f.Peer
			}
			if f.PeerID != "" {
				who += " (" + f.PeerID + ")"
			}
			p("        Traffic %s to %s: %s, %d SAs%s, packets in %d out %d", f.Local, f.Remote, f.State, f.SAs, who, f.Packets[0], f.Packets[1])
		}
	}
	if len(m.Interfaces) == 0 {
		p("        Interfaces using crypto map %s: none, so it does nothing", m.Name)
	} else {
		p("        Interfaces using crypto map %s:", m.Name)
		for _, i := range m.Interfaces {
			p("                %s", displayName(i, c.cisco))
		}
		if !slices.ContainsFunc(m.Entries, func(e CryptoMapEntryStatus) bool { return e.Group != "" }) {
			p("        Local address: %s (%s)", orStr(m.Local, "none, the protected traffic is dropped"), displayName(m.LocalIface, c.cisco))
		}
	}
	if m.Problem != "" {
		p("        Problem: %s", m.Problem)
	}
	p("")
}

func cryptoMapShowNode() *cliNode {
	return kw("map", "Crypto maps, their peers and the state of their traffic",
		kw("interface", "Of one interface", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showCryptoMaps(a[0], "") })),
		kw("tag", "One map", param("WORD", "Crypto map name").do(func(c *cliCtx, a []string) error { return c.showCryptoMaps("", a[0]) })),
	).do(func(c *cliCtx, _ []string) error { return c.showCryptoMaps("", "") })
}

func cryptoMapClearNodes() []*cliNode {
	do := func(key string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			return c.post("/api/crypto/ipsec/clear?" + url.Values{"what": {"sa"}, key: {a[0]}}.Encode())
		}
	}
	return []*cliNode{
		kw("map", "Of a crypto map", param("WORD", "Crypto map name").do(do("map"))),
		kw("peer", "With one peer", param("A.B.C.D", "Address").do(do("peer")), param("X:X::X", "IPv6 address").do(do("peer")))}
}
