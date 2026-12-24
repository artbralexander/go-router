package main

// "show ip nhrp", "show dmvpn" and "clear ip nhrp" (GET /api/nhrp, POST /api/nhrp/clear,
// nhrp_run.go), in IOS's layout.

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"text/tabwriter"
	"time"
)

func nhrpShowNode() *cliNode {
	return kw("nhrp", "NHRP mappings and shortcuts (DMVPN)",
		kw("brief", "One line per mapping").do(func(c *cliCtx, _ []string) error { return c.showNHRP(true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showNHRP(false) })
}

func dmvpnShowNode() *cliNode {
	return kw("dmvpn", "DMVPN peers per tunnel").do(func(c *cliCtx, _ []string) error {
		var st []nhrpStatus
		if err := c.get("/api/nhrp", &st); err != nil {
			return err
		}
		renderDMVPN(c.out, st, c.cisco)
		return nil
	})
}

func nhrpClearNode() *cliNode {
	run := func(c *cliCtx, a []string) error {
		path := "/api/nhrp/clear"
		if len(a) > 0 {
			path += "?interface=" + linuxName(a[len(a)-1])
		}
		return c.post(path)
	}
	return kw("nhrp", "Drop learned NHRP mappings and shortcuts, register again",
		interfaceParam("Only this tunnel").do(run)).do(run)
}

func (c *cliCtx) showNHRP(brief bool) error {
	var st []nhrpStatus
	if err := c.get("/api/nhrp", &st); err != nil {
		return err
	}
	if brief {
		w := c.tab()
		fmt.Fprintln(w, "Target\tVia\tNBMA\tMode\tIntfc\tExpires")
		for _, s := range st {
			for _, e := range s.Entries {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Address, nhrpVia(e), dashIf(e.NBMA), e.Type, displayName(s.Interface, c.cisco), nhrpExpires(e.Expires))
			}
		}
		return w.Flush()
	}
	renderNHRP(c.out, st, c.cisco)
	return nil
}

func dashIf(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func nhrpVia(e nhrpEntryView) string {
	if e.Via != "" {
		return e.Via
	}
	p, err := netip.ParsePrefix(e.Address)
	if err != nil {
		return e.Address
	}
	return p.Addr().String()
}

func nhrpExpires(s int) string {
	if s == 0 {
		return "never"
	}
	return nhrpHMS(time.Duration(s) * time.Second)
}

func nhrpHMS(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
}

func nhrpAge(created string) string {
	t, err := time.Parse(time.RFC3339, created)
	if err != nil {
		return "00:00:00"
	}
	return nhrpHMS(time.Since(t))
}

// renderNHRP prints the mappings as IOS "show ip nhrp" does.
func renderNHRP(w io.Writer, st []nhrpStatus, cisco bool) {
	if len(st) == 0 {
		fmt.Fprintln(w, "No NHRP tunnels")
		return
	}
	for _, s := range st {
		for _, e := range s.Entries {
			fmt.Fprintf(w, "%s via %s\n", e.Address, nhrpVia(e))
			exp := "never expire"
			if e.Expires != 0 {
				exp = "expire " + nhrpExpires(e.Expires)
			}
			fmt.Fprintf(w, "   %s created %s, %s\n", displayName(s.Interface, cisco), nhrpAge(e.Created), exp)
			fmt.Fprintf(w, "   Type: %s\n", e.Type)
			if e.IPsec != "" {
				fmt.Fprintf(w, "   IPsec: %s\n", e.IPsec)
			}
			if e.NBMA != "" {
				fmt.Fprintf(w, "   NBMA address: %s\n", e.NBMA)
			}
		}
	}
}

// renderDMVPN prints one line per peer, as IOS "show dmvpn" does.
func renderDMVPN(w io.Writer, st []nhrpStatus, cisco bool) {
	fmt.Fprintln(w, "Legend: Attrb --> S - Static, D - Dynamic, T1 - Route Installed")
	fmt.Fprintln(w, strings.Repeat("=", 74))
	if len(st) == 0 {
		fmt.Fprintln(w, "\nNo NHRP tunnels")
		return
	}
	for _, s := range st {
		type peer struct {
			nbma, addr, state, updn, attr string
			ents                          int
		}
		var peers []*peer
		byNBMA := map[string]*peer{}
		for _, e := range s.Entries {
			if e.Type == "shortcut" {
				if p := byNBMA[e.NBMA]; p != nil {
					p.ents++
					if !strings.Contains(p.attr, "T1") {
						p.attr += " T1"
					}
				}
				continue
			}
			attr := "D"
			if e.Type == "static" || e.Type == "nhs" {
				attr = "S"
			}
			state := "UP"
			for _, n := range s.NHS {
				if n.Address == nhrpVia(e) && n.State != "up" {
					state = "NHRP"
				}
			}
			if e.IPsec == "down" || e.Type == nhrpViaHub {
				state = "IPSEC" // no SA, nhrp_secure.go
			}
			p := &peer{nbma: e.NBMA, addr: nhrpVia(e), state: state, updn: nhrpAge(e.Created), attr: attr, ents: 1}
			if e.Created == "" {
				p.updn = "never"
			}
			peers = append(peers, p)
			byNBMA[e.NBMA] = p
		}
		role := map[string]string{"hub": "Hub", "spoke": "Spoke", "hub and spoke": "Hub/Spoke"}[s.Role]
		fmt.Fprintf(w, "\nInterface: %s, IPv4 NHRP Details\n", displayName(s.Interface, cisco))
		fmt.Fprintf(w, "Type:%s, NHRP Peers:%d,\n", role, len(peers))
		if s.Mapped != "" {
			fmt.Fprintf(w, "NBMA address: %s, behind a NAT that shows %s\n", s.NBMA, s.Mapped)
		}
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 0, 1, ' ', tabwriter.AlignRight)
		fmt.Fprintln(tw, " # Ent\tPeer NBMA Addr\tPeer Tunnel Add\tState\tUpDn Tm\tAttrb\t")
		fmt.Fprintln(tw, " -----\t---------------\t---------------\t-----\t--------\t-----\t")
		for _, p := range peers {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t\n", p.ents, p.nbma, p.addr, p.state, p.updn, p.attr)
		}
		_ = tw.Flush()
	}
}

// tunnelDestText is the far end column of "show tunnel".
func tunnelDestText(t tunnelStatus) string {
	switch {
	case len(t.Peers) > 0:
		return strings.Join(t.Peers, ",")
	case t.Group != "":
		return t.Group
	case t.Runtime != nil && t.Runtime.Resolved != "":
		return t.Destination + "=" + t.Runtime.Resolved
	case t.Access != nil && t.Access.Remote != "" && t.Access.Remote != t.Destination:
		return strings.TrimPrefix(t.Destination+"="+t.Access.Remote, "=")
	}
	return t.Destination
}

// tunnelExtraLines are the notes under "show tunnel": VNI, keepalive and resolution.
func tunnelExtraLines(t tunnelStatus) []string {
	var out []string
	if t.VNI != 0 {
		out = append(out, fmt.Sprintf("vni %d, udp port %d", t.VNI, t.Port))
	}
	if t.Keepalive != nil {
		l := fmt.Sprintf("keepalive %d seconds, %d retries", t.Keepalive.Period, t.Keepalive.Retries)
		if rt := t.Runtime; rt != nil && rt.KeepaliveUp != nil {
			state := "down"
			if *rt.KeepaliveUp {
				state = "up"
			}
			l += fmt.Sprintf(": %s, %d sent, %d answered, %d missed in a row", state, rt.KeepaliveSent, rt.KeepaliveRcvd, rt.KeepaliveMiss)
		}
		out = append(out, l)
	}
	if rt := t.Runtime; rt != nil {
		if rt.ResolveError != "" {
			out = append(out, "destination not resolved: "+rt.ResolveError)
		}
		if !rt.LineProtocolUp {
			out = append(out, "line protocol down")
		}
	}
	if t.Access != nil {
		out = append(out, t.Access.lines()...) // v6access.go
	}
	return out
}

// tunnelDetailLines are the tunnel lines of "show interfaces TunnelN", as IOS prints them.
func (c *cliCtx) tunnelDetailLines(name string) []string {
	var rep tunnelsReport
	if err := c.get("/api/tunnels", &rep); err != nil {
		return nil
	}
	for _, t := range rep.Tunnels {
		if linuxName(t.Interface) != linuxName(name) {
			continue
		}
		out := []string{fmt.Sprintf("  Tunnel source %s, destination %s", dashIf(t.Source), dashIf(tunnelDestText(t))),
			fmt.Sprintf("  Tunnel protocol/transport %s (%s), dataplane %s", strings.ToUpper(t.Mode), t.Kind, t.Dataplane)}
		if t.Key != nil {
			out = append(out, fmt.Sprintf("  Tunnel key %d", *t.Key))
		}
		ttl := "inherited"
		if t.TTL != 0 {
			ttl = fmt.Sprint(t.TTL)
		}
		out = append(out, "  Tunnel TTL "+ttl)
		for _, l := range tunnelExtraLines(t) {
			out = append(out, "  "+strings.ToUpper(l[:1])+l[1:])
		}
		return out
	}
	return nil
}
