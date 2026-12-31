package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// ============================================================================
// FRR / Cisco style "show" output: routing table with every candidate route
// (selected ">" and FIB "*" flags), route detail, summaries, BGP tables with
// status codes and per-prefix path detail, and "| include" style filters.
// ============================================================================

var routeCodes = map[string]string{
	"connected": "C", "static": "S", "bgp": "B", "ospf": "O", "ospf6": "O", "isis": "i", "babel": "A", "dhcp": "D", "kernel": "K",
	"rip": "R", "ripng": "R", // rip.go
	"eigrp": "D", "eigrp6": "D", // eigrp.go; the letter is IOS's, which has none for DHCP
	"leak":   "V", // routing: leaked from another VRF on this router (vrfleak.go)
	ownProto: "L", // this router's address in another VRF (vrf_own.go)

	"dhcp6-pd":  "D", // DHCP area: a delegated prefix (dhcp6_route.go)
	protoPPPoE:  "P", // home-router area: a PPPoE client's default route (pppoe_route.go)
	"nhrp":      "H", // tunnels area: an NHRP shortcut (nhrp.go)
	protoAccess: "N", // tunnels area: the way back into 464XLAT and MAP interfaces, 6rd prefixes (v6access.go)
	protoLISP:   "l", // what a proxy ITR attracts (lisp_dp.go)
	protoIKEv2:  "U", // IPsec: a pool of VPN clients (ipsec_access.go)
	srv6Proto:   "s", // the SIDs of an SRv6 locator of this router (srv6.go)
	protoSub:    "U", // a subscriber's Framed-Route (subscriber.go)
	protoPPP:    "U", // a PPP user's Framed-Route or delegated prefix (ppp_aaa_run.go)
}

const routeLegend = `Codes: K - kernel route, C - connected, S - static, D - EIGRP or DHCP,
       B - BGP, O - OSPF, i - IS-IS, R - RIP, A - Babel, V - leaked from a VRF, P - PPPoE,
       L - this router's own address in another VRF, U - routes of VPN clients, PPP users and subscribers,
       N - 464XLAT, MAP and 6rd, l - LISP proxy ITR, s - SRv6 locator,
       > - selected route, * - FIB route, r - rejected route
`

// fmtAge renders a duration the way FRR does: hh:mm:ss below a day, then 1d02h03m / 2w3d04h.
func fmtAge(since time.Time, now time.Time) string {
	if since.IsZero() {
		return ""
	}
	d := now.Sub(since)
	if d < 0 {
		d = 0
	}
	switch {
	case d < 24*time.Hour:
		s := int(d / time.Second)
		return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
	case d < 7*24*time.Hour:
		h := int(d / time.Hour)
		return fmt.Sprintf("%dd%02dh%02dm", h/24, h%24, int(d/time.Minute)%60)
	default:
		h := int(d / time.Hour)
		return fmt.Sprintf("%dw%dd%02dh", h/(24*7), h/24%7, h%24)
	}
}

func famOf(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func (c *cliCtx) rib(fam string) ([]RIBEntry, error) {
	var all []RIBEntry
	if err := c.get("/api/rib", &all); err != nil {
		return nil, err
	}
	out := all[:0]
	for _, e := range all {
		if famOf(e.Prefix) == fam {
			out = append(out, e)
		}
	}
	return out, nil
}

func routeFlags(e RIBEntry) string {
	f := routeCodes[e.Proto]
	if f == "" {
		f = "?"
	}
	if e.Selected {
		f += ">"
	} else {
		f += " "
	}
	if e.FIB {
		f += "*"
	} else {
		f += " "
	}
	return f
}

func (c *cliCtx) routeLine(e RIBEntry) string {
	age := fmtAge(e.Since, c.now())
	if e.Type != "" { // a static discard route (static.go)
		leak := ""
		if e.LeakFrom != "" { // leaked from another VRF (vrfleak.go)
			leak = " (vrf " + e.LeakFrom + ")"
		}
		return fmt.Sprintf("%s %s [%d/%d] is directly connected, %s%s, %s", routeFlags(e), e.Prefix, e.Distance, e.Metric, staticDiscard[e.Type], leak, age)
	}
	if e.Proto == "connected" || (e.Proto == "static" || e.Proto == protoPPPoE || e.Proto == protoIKEv2 || e.Proto == protoPPP || e.Proto == protoAccess || e.Proto == protoLISP) && !e.NextHop.IsValid() && len(e.Alt) == 0 {
		return fmt.Sprintf("%s %s is directly connected, %s, %s", routeFlags(e), e.Prefix, orDash(e.Iface), age)
	}
	via := "unknown"
	if e.NextHop.IsValid() {
		via = e.NextHop.String()
	}
	if !e.NextHop.IsValid() && e.Iface != "" {
		via = "directly connected"
	}
	if e.Iface != "" {
		via += ", " + e.Iface
	}
	if e.LeakFrom != "" { // leaked from another VRF (vrfleak.go), as FRR shows it
		via += " (vrf " + e.LeakFrom + ")"
	}
	if e.Weight > 1 || len(e.Alt) > 0 && slices.ContainsFunc(e.Alt, func(p PathNH) bool { return p.Weight > 1 }) {
		via += fmt.Sprintf(", weight %d", max(e.Weight, 1))
	}
	switch e.Encap {
	case "mpls":
		via += " (vrf default), label " + labelsText(e.Labels)
	case "srv6": // srv6_vrf.go
		via += " (vrf default), sid " + e.SID.String()
	case "vxlan":
		via += fmt.Sprintf(" onlink, vni %d", e.VNI)
	case "":
		if len(e.Labels) > 0 {
			via += ", label " + labelsText(e.Labels)
		}
	}
	if age != "" {
		via += ", " + age
	}
	line := fmt.Sprintf("%s %s [%d/%d] via %s", routeFlags(e), e.Prefix, e.Distance, e.Metric, via)
	for _, p := range e.Alt {
		alt := p.Addr.String()
		if !p.Addr.IsValid() {
			alt = "directly connected"
		}
		if p.Iface != "" {
			alt += ", " + p.Iface
		}
		if p.Weight > 1 || e.Weight > 1 {
			alt += fmt.Sprintf(", weight %d", max(p.Weight, 1))
		}
		if len(p.Labels) > 0 {
			alt += ", label " + labelsText(p.Labels)
		}
		if p.SID.IsValid() {
			alt += ", sid " + p.SID.String()
		}
		if age != "" {
			alt += ", " + age
		}
		col := len(routeFlags(e)) + 1 + len(e.Prefix.String()) + len(fmt.Sprintf(" [%d/%d]", e.Distance, e.Metric)) + 1
		line += "\n  *" + strings.Repeat(" ", max(1, col-3)) + "via " + alt
	}
	if b := backupText(e); b != "" {
		line += "\n   " + b
	}
	return line
}

// backupText describes the backup next hop of a selected route (rib_pic.go).
func backupText(e RIBEntry) string {
	b := e.Backup
	if b == nil || !e.Selected {
		return ""
	}
	s := "Backup via " + b.NextHop.String()
	if e.BackupIface != "" {
		s += ", " + e.BackupIface
	}
	if len(b.Labels) > 0 {
		s += ", label " + labelsText(b.Labels)
	}
	if e.BackupActive {
		s += ", in use"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// showRoutes prints the routing table; proto filters to one protocol.
func (c *cliCtx) showRoutes(fam, proto string) error {
	es, err := c.rib(fam)
	if err != nil {
		return err
	}
	fmt.Fprint(c.out, routeLegend)
	fmt.Fprintln(c.out)
	gw := "Gateway of last resort is not set"
	for _, e := range es {
		if e.Prefix.Bits() == 0 && e.Selected {
			nh := e.NextHop
			if !nh.IsValid() { // out of an interface, or discarded: 0.0.0.0, as on IOS
				nh = e.Prefix.Addr()
			}
			gw = fmt.Sprintf("Gateway of last resort is %s to network %s", nh, e.Prefix)
		}
	}
	fmt.Fprintln(c.out, gw)
	fmt.Fprintln(c.out)
	for _, e := range es {
		if proto != "" && e.Proto != proto {
			continue
		}
		fmt.Fprintln(c.out, c.routeLine(e))
	}
	return nil
}

// showRouteDetail prints "show ip route A.B.C.D" (longest match) or "... A.B.C.D/M" (exact).
func (c *cliCtx) showRouteDetail(fam, arg string) error {
	es, err := c.rib(fam)
	if err != nil {
		return err
	}
	var target netip.Prefix
	if p, err := netip.ParsePrefix(arg); err == nil {
		target = p.Masked()
	} else if a, err := netip.ParseAddr(arg); err == nil {
		for _, e := range es {
			if e.Selected && e.Prefix.Contains(a) && (!target.IsValid() || e.Prefix.Bits() > target.Bits()) {
				target = e.Prefix
			}
		}
	} else {
		return fmt.Errorf("bad address %q", arg)
	}
	found := false
	for _, e := range es {
		if e.Prefix != target {
			continue
		}
		if !found {
			fmt.Fprintf(c.out, "Routing entry for %s\n", e.Prefix)
			found = true
		}
		state := ""
		if e.Selected {
			state = ", best"
		}
		fmt.Fprintf(c.out, "  Known via \"%s\", distance %d, metric %d%s\n", e.Proto, e.Distance, e.Metric, state)
		if age := fmtAge(e.Since, c.now()); age != "" {
			fmt.Fprintf(c.out, "  Last update %s ago\n", age)
		}
		fib := " "
		if e.FIB {
			fib = "*"
		}
		if e.Tag != 0 || e.Name != "" { // static route labels (static.go)
			fmt.Fprintf(c.out, "  Tag %d, name %s\n", e.Tag, orDash(e.Name))
		}
		if e.Type != "" {
			fmt.Fprintf(c.out, "  %s directly connected, %s\n\n", fib, staticDiscard[e.Type])
		} else if e.Proto == "connected" || !e.NextHop.IsValid() && e.Iface != "" && len(e.Alt) == 0 {
			leak := ""
			if e.LeakFrom != "" {
				leak = " (vrf " + e.LeakFrom + ")"
			}
			fmt.Fprintf(c.out, "  %s directly connected, %s%s\n\n", fib, orDash(e.Iface), leak)
		} else {
			hop := func(a netip.Addr, ifn string, weight int, labels []uint32) {
				s := "directly connected"
				if a.IsValid() {
					s = a.String()
				}
				s += ", via " + orDash(ifn)
				if weight > 1 {
					s += fmt.Sprintf(", weight %d", weight)
				}
				if len(labels) > 0 {
					s += ", label " + labelsText(labels)
				}
				fmt.Fprintf(c.out, "  %s %s\n", fib, s)
			}
			hop(e.NextHop, e.Iface, int(e.Weight), e.Labels)
			for _, p := range e.Alt {
				hop(p.Addr, p.Iface, int(p.Weight), p.Labels)
			}
			if b := backupText(e); b != "" {
				fmt.Fprintf(c.out, "    %s\n", b)
			}
			if e.Selected && e.Color != 0 {
				fmt.Fprintf(c.out, "    %s\n", c.colorText(e.Color, e.NextHop, e.SID)) // cli_srte.go
			}
			fmt.Fprintln(c.out)
		}
	}
	if !found {
		fmt.Fprintln(c.out, "% Network not in table")
	}
	return nil
}

func (c *cliCtx) showRouteSummary(fam string) error {
	es, err := c.rib(fam)
	if err != nil {
		return err
	}
	type cnt struct{ rib, fib int }
	per := map[string]*cnt{}
	for _, e := range es {
		x := per[e.Proto]
		if x == nil {
			x = &cnt{}
			per[e.Proto] = x
		}
		if e.Selected {
			x.rib++
		}
		if e.FIB {
			x.fib++
		}
	}
	w := c.tab()
	fmt.Fprintln(w, "Route Source\tRoutes\tFIB")
	tr, tf := 0, 0
	for _, p := range sortedKeys(per) {
		fmt.Fprintf(w, "%s\t%d\t%d\n", p, per[p].rib, per[p].fib)
		tr += per[p].rib
		tf += per[p].fib
	}
	fmt.Fprintln(w, "------\t\t")
	fmt.Fprintf(w, "Totals\t%d\t%d\n", tr, tf)
	return w.Flush()
}

// ---------------------------------------------------------------- BGP

var famTitle = map[string]string{"ipv4-flowspec": "IPv4 FlowSpec", "ipv6-flowspec": "IPv6 FlowSpec", "rtfilter": "Route Target Filter", "ipv4-labeled-unicast": "IPv4 Labeled Unicast", "ipv6-labeled-unicast": "IPv6 Labeled Unicast", "ipv4-unicast": "IPv4 Unicast", "ipv6-unicast": "IPv6 Unicast", "l2vpn-evpn": "L2VPN EVPN",
	"ipv4-vpn": "IPv4 VPN", "ipv6-vpn": "IPv6 VPN", "ipv4-multicast": "IPv4 Multicast", "ipv6-multicast": "IPv6 Multicast"}

type bgpSys struct {
	RouterID string
	ASN      uint32
}

func (c *cliCtx) bgpSystem() bgpSys {
	var s bgpSys
	_ = c.get("/api/system", &s)
	return s
}

// showBGPSummary prints one FRR-style summary block per address family
// (fams empty = every family with at least one neighbor).
func (c *cliCtx) showBGPSummary(fams ...string) error {
	var ns []BGPNeighborStatus
	if err := c.get("/api/bgp/neighbors", &ns); err != nil {
		return err
	}
	var rib []BGPRouteStatus
	_ = c.get("/api/bgp/rib", &rib)
	sys := c.bgpSystem()
	if len(fams) == 0 {
		fams = []string{"ipv4-unicast", "ipv6-unicast", "ipv4-labeled-unicast", "ipv6-labeled-unicast", "ipv4-multicast", "ipv6-multicast", "ipv4-vpn", "ipv6-vpn", "rtfilter", "ipv4-flowspec", "ipv6-flowspec", "l2vpn-evpn", "l2vpn-vpls", "link-state", "ipv4-mvpn", "ipv6-mvpn", "ipv4-sr-policy", "ipv6-sr-policy"}
	}
	printed := false
	for _, fam := range fams {
		var peers []BGPNeighborStatus
		for _, n := range ns {
			if contains(n.Families, fam) || contains(n.Configured, fam) {
				peers = append(peers, n)
			}
		}
		if len(peers) == 0 {
			continue
		}
		if printed {
			fmt.Fprintln(c.out)
		}
		printed = true
		paths := 0
		for _, r := range rib {
			if r.Family == fam || (r.Labels != "" && r.Family == strings.Replace(fam, "-labeled-unicast", "-unicast", 1)) {
				paths++
			}
		}
		fmt.Fprintf(c.out, "%s Summary:\n", famTitle[fam])
		fmt.Fprintf(c.out, "BGP router identifier %s, local AS number %d vrf-id 0\n", sys.RouterID, sys.ASN)
		fmt.Fprintf(c.out, "BGP table has %d paths\n", paths)
		fmt.Fprintf(c.out, "Peers %d\n\n", len(peers))
		w := c.tab()
		fmt.Fprintln(w, "Neighbor\tV\tAS\tMsgRcvd\tMsgSent\tUp/Down\tState/PfxRcd\tPfxSnt\tDesc")
		for _, n := range peers {
			state, snt := n.State, ""
			if n.State == "Established" {
				state = fmt.Sprint(n.PfxRcvd[fam])
				snt = fmt.Sprint(n.PfxSent[fam])
				if !contains(n.Families, fam) {
					state, snt = "NoNeg", ""
				}
			}
			up := "never"
			if n.Uptime != "" {
				if d, err := time.ParseDuration(n.Uptime); err == nil {
					up = fmtAge(c.now().Add(-d), c.now())
				}
			}
			fmt.Fprintf(w, "%s\t4\t%d\t%d\t%d\t%s\t%s\t%s\t%s\n", n.Address, n.RemoteAS, n.MsgIn, n.MsgOut, up, state, snt, orDash(n.Description))
		}
		w.Flush()
		fmt.Fprintf(c.out, "\nTotal number of neighbors %d\n", len(peers))
	}
	if !printed {
		fmt.Fprintln(c.out, "% No BGP neighbors found")
	}
	return nil
}

func (c *cliCtx) showBGPNeighbors(addr string) error {
	var ns []BGPNeighborStatus
	if err := c.get("/api/bgp/neighbors", &ns); err != nil {
		return err
	}
	sys := c.bgpSystem()
	found := false
	for _, n := range ns {
		if addr != "" && !sameNeighbor(n.Address, addr) {
			continue
		}
		found = true
		link := "external"
		if n.Type == "confed" {
			link = "external (confederation member)"
		}
		if n.Type == "ibgp" {
			link = "internal"
		}
		local := strconv.FormatUint(uint64(sys.ASN), 10)
		if n.LocalAS != 0 { // "local-as": the AS this neighbor sees
			local = strconv.FormatUint(uint64(n.LocalAS), 10)
			if n.LocalASNoPrepend {
				local += " no-prepend"
			}
			if n.LocalASReplace {
				local += " replace-as"
			}
		}
		if u := n.Unnumbered; u != nil { // as FRR prints it
			fmt.Fprintf(c.out, "BGP neighbor on %s: %s, remote AS %d, local AS %s, %s link\n", n.Address, orStr(u.Address, "none"), n.RemoteAS, local, link)
		} else {
			fmt.Fprintf(c.out, "BGP neighbor is %s, remote AS %d, local AS %s, %s link\n", n.Address, n.RemoteAS, local, link)
		}
		if n.Description != "" {
			fmt.Fprintf(c.out, " Description: %s\n", n.Description)
		}
		if n.PeerGroup != "" {
			fmt.Fprintf(c.out, " Member of peer-group %s for session parameters\n", n.PeerGroup)
		}
		rid := n.RouterID
		if rid == "" {
			rid = "0.0.0.0"
		}
		fmt.Fprintf(c.out, "  BGP version 4, remote router ID %s, local router ID %s\n", rid, sys.RouterID)
		fmt.Fprintf(c.out, "  BGP state = %s", n.State)
		if n.Uptime != "" {
			fmt.Fprintf(c.out, ", up for %s", n.Uptime)
		}
		fmt.Fprintln(c.out)
		if n.RouteRefresh {
			fmt.Fprintln(c.out, "  Neighbor capabilities:\n    Route refresh: advertised and received")
		}
		if len(n.AddPath) > 0 {
			fmt.Fprintln(c.out, "    AddPath:")
			var ks []string
			for k := range n.AddPath {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				fmt.Fprintf(c.out, "      %s: %s negotiated\n", famTitle[k], n.AddPath[k])
			}
		}
		if n.InboundRefused != "" { // bgp_listen.go
			fmt.Fprintf(c.out, "  Incoming connections are refused: %s\n", n.InboundRefused)
		}
		c.showUnnumbered(n.Unnumbered) // cli_unnum.go
		c.showNeighborTemplates(n)     // bgp_template.go
		c.showNeighborGR(n.GR)         // cli_bgpgr.go
		c.showNeighborRole(n.Role)     // bgp_role.go
		c.showNeighborORF(n.ORF)       // bgp_orf.go
		fmt.Fprintln(c.out, "  Message statistics:")
		fmt.Fprintf(c.out, "    Total messages: %d received, %d sent\n", n.MsgIn, n.MsgOut)
		if n.Malformed > 0 || n.Discarded > 0 {
			fmt.Fprintf(c.out, "    Malformed updates: %d treated as withdrawn, %d attributes discarded\n", n.Malformed, n.Discarded)
		}
		c.showNeighborSlow(n.Slow) // bgp_slowpeer.go
		if n.Oversize > 0 {
			fmt.Fprintf(c.out, "    Routes not advertised (attributes too large for a message): %d\n", n.Oversize)
		}
		if n.PrefixSIDIgnored {
			fmt.Fprintf(c.out, "    Prefix SIDs of this neighbor are ignored: it is outside of the segment routing domain (neighbor %s prefix-sid)\n", n.Address)
		}
		if n.LSIgnored > 0 {
			fmt.Fprintf(c.out, "    Malformed link-state routes ignored: %d\n", n.LSIgnored)
		}
		fmt.Fprintf(c.out, "  Address families configured: %s\n", orNone(n.Configured))
		if n.State == "Established" {
			fmt.Fprintf(c.out, "  Address families negotiated: %s\n", orNone(n.Families))
		}
		fams := n.Families
		if len(fams) == 0 {
			fams = n.Configured
		}
		for _, f := range fams {
			fmt.Fprintf(c.out, "\n For address family: %s\n", famTitle[f])
			if n.SoftIn {
				fmt.Fprintln(c.out, "  Inbound soft reconfiguration allowed")
			}
			if contains(n.Families, f) {
				if n.SoftIn {
					fmt.Fprintf(c.out, "  %d prefixes received (before inbound policy)\n", n.AdjIn[f])
				}
				fmt.Fprintf(c.out, "  %d accepted prefixes, %d advertised prefixes\n", n.PfxRcvd[f], n.PfxSent[f])
			} else {
				fmt.Fprintln(c.out, "  Not negotiated")
			}
		}
		if n.LastError != "" {
			fmt.Fprintf(c.out, "\n  Last reset: %s\n", n.LastError)
		}
		fmt.Fprintln(c.out)
	}
	if !found {
		fmt.Fprintf(c.out, "%% No such neighbor %s\n", addr)
	}
	return nil
}

func bgpStatus(r BGPRouteStatus, rejected bool) string {
	st := "*"
	if r.Inaccessible {
		st = " " // not valid: the next hop is unreachable
	}
	if r.Best {
		st += ">"
	} else if r.Backup {
		st += "b" // bgp_pic.go
	} else if r.BestExternal {
		st += "x" // bgp_bestext.go
	} else {
		st += " "
	}
	if r.Internal {
		st += "i"
	}
	if rejected {
		st = "r" + st[1:]
	}
	return st
}

// showBGP prints the BGP table of one family; from limits to paths learned
// from that neighbor ("show ip bgp neighbors A routes").
func (c *cliCtx) showBGP(fam, from string) error {
	if fam == "link-state" {
		return c.showBGPLS("", from, false) // cli_bgpls.go
	}
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	return c.showBGPTable(fam, from, rib, from != "")
}

// showBGPAdj shows a neighbor's Adj-RIB-In (received-routes, before inbound
// policy) or Adj-RIB-Out (advertised-routes, as sent).
func (c *cliCtx) showBGPAdj(fam, addr, kind string) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/"+kind+"?neighbor="+url.QueryEscape(addr), &rib); err != nil {
		if strings.Contains(err.Error(), "soft reconfiguration") {
			fmt.Fprintf(c.out, "%% %s\n", err)
			return nil
		}
		return err
	}
	if kind == "received" {
		for i := range rib {
			rib[i].Best = false // status "*" only: these are pre-policy routes
		}
	}
	if err := c.showBGPTable(fam, "", rib, true); err != nil {
		return err
	}
	n := 0
	for _, r := range rib {
		if r.Family == fam {
			n++
		}
	}
	fmt.Fprintf(c.out, "\nTotal number of prefixes %d\n", n)
	return nil
}

// showBGPTable prints the routes of one family. For the routes exchanged with one neighbor
// (nbr), VPN families show the label and the extended communities instead of the weight:
// whether the other side uses a VPN route depends on its route targets.
func (c *cliCtx) showBGPTable(fam, from string, rib []BGPRouteStatus, nbr bool) error {
	if fam == "link-state" {
		c.showBGPLSTable(slices.DeleteFunc(rib, func(r BGPRouteStatus) bool { return r.Family != fam })) // cli_bgpls.go
		return nil
	}
	// A best BGP path that lost to another protocol in the routing table is "r" (RIB-failure).
	// That applies to unicast paths only, checked against the table of the instance shown.
	// VPN paths are never installed as they are (they are imported into VRFs), and a VPN
	// prefix without its RD says nothing about any one table, so VPN families never show "r".
	selected := map[string]string{}
	vpn := strings.HasSuffix(fam, "-vpn")
	if fam != "l2vpn-evpn" && !vpn {
		var all []RIBEntry
		if c.get("/api/rib", &all) == nil {
			for _, e := range all {
				if e.Selected {
					selected[e.Prefix.String()] = e.Proto
				}
			}
		}
	}
	sys := c.bgpSystem()
	vrf := "vrf id 0"
	if c.vrf != "" {
		vrf = "vrf " + c.vrf
	}
	fmt.Fprintf(c.out, "BGP table version is 0, local router ID is %s, %s\n", sys.RouterID, vrf)
	fmt.Fprintf(c.out, "Default local pref 100, local AS %d\n", sys.ASN)
	fmt.Fprintln(c.out, "Status codes:  * valid, > best, i internal, r RIB-failure, b backup, x best-external")
	fmt.Fprintln(c.out, "Origin codes:  i - IGP, e - EGP, ? - incomplete")
	fmt.Fprintln(c.out)
	var rows []BGPRouteStatus
	for _, r := range rib {
		if r.Family == fam && (from == "" || sameNeighbor(r.From, from)) {
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Prefix == rows[j].Prefix && rows[i].Best && !rows[j].Best })
	if vpn { // grouped by route distinguisher
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].RD < rows[j].RD })
	}
	var buf bytes.Buffer
	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	rdLines := map[int]string{} // header row index -> "Route Distinguisher" line (kept out of the columns)
	lineNo := 1
	if fam == "l2vpn-evpn" {
		fmt.Fprintln(w, "   \tNetwork\tNext Hop\tLabel\tPath\tExtended Communities")
	} else if vpn && nbr {
		fmt.Fprintln(w, "   \tNetwork\tNext Hop\tLabel\tMetric\tLocPrf\tPath\tExtended Communities")
	} else {
		fmt.Fprintln(w, "   \tNetwork\tNext Hop\tMetric\tLocPrf\tWeight\tPath")
	}
	prefixes := map[string]bool{}
	last, lastRD := "", ""
	for _, r := range rows {
		if vpn && (r.RD != lastRD || last == "") {
			rdLines[lineNo] = "Route Distinguisher: " + r.RD
			fmt.Fprintln(w, "\t\t\t\t\t\t")
			lineNo++
			lastRD, last = r.RD, ""
		}
		prefixes[r.RD+" "+r.Prefix] = true
		weight := strconv.FormatUint(uint64(r.Weight), 10)
		pfx := r.Prefix
		if pfx == last {
			pfx = ""
		}
		last = r.Prefix
		path := strings.TrimSpace(r.ASPath + " " + r.Origin)
		if r.LeakedFrom != "" { // leaked from another local VRF (vrfleak_bgp.go), as FRR marks it
			r.NextHop += "@" + r.LeakedFrom
		}
		// Paths this router originates (redistributed, network) and paths leaked from
		// another local VRF are never installed by BGP: the route they come from forwards.
		rejected := r.Best && r.From != "local" && r.LeakedFrom == "" && selected[r.Prefix] != "" && selected[r.Prefix] != "bgp"
		if fam == "l2vpn-evpn" {
			if r.Gateway != "" {
				r.ExtComm = strings.TrimSpace(r.ExtComm + " GW:" + r.Gateway)
			}
			fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\t%s\n", bgpStatus(r, false), pfx, r.NextHop, r.Labels, path, r.ExtComm)
		} else if vpn && nbr {
			fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", bgpStatus(r, false), pfx, r.NextHop, r.Labels, r.MED, r.LocalPref, path, r.ExtComm)
		} else {
			fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\t%s\t%s\n", bgpStatus(r, rejected), pfx, r.NextHop, r.MED, r.LocalPref, weight, path)
		}
		lineNo++
	}
	w.Flush()
	for i, l := range strings.SplitAfter(buf.String(), "\n") {
		if rd, ok := rdLines[i]; ok {
			l = rd + "\n"
		}
		fmt.Fprint(c.out, l)
	}
	fmt.Fprintf(c.out, "\nDisplayed %d routes and %d total paths\n", len(prefixes), len(rows))
	return nil
}

// showBGPPrefix prints every path for one prefix (exact, or longest match for an address).
func (c *cliCtx) showBGPPrefix(fam, arg string) error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	target := ""
	if p, err := netip.ParsePrefix(arg); err == nil {
		target = p.Masked().String()
	} else if a, err := netip.ParseAddr(arg); err == nil {
		best := -1
		for _, r := range rib {
			if p, err := netip.ParsePrefix(r.Prefix); err == nil && r.Family == fam && p.Contains(a) && p.Bits() > best {
				target, best = r.Prefix, p.Bits()
			}
		}
	} else {
		return fmt.Errorf("bad address %q", arg)
	}
	var paths []BGPRouteStatus
	for _, r := range rib {
		if r.Family == fam && r.Prefix == target {
			paths = append(paths, r)
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(c.out, "% Network not in table")
		return nil
	}
	sort.SliceStable(paths, func(i, j int) bool { return paths[i].Best && !paths[j].Best })
	sys := c.bgpSystem()
	fmt.Fprintf(c.out, "BGP routing table entry for %s\n", target)
	fmt.Fprintf(c.out, "Paths: (%d available, best #1)\n", len(paths))
	origins := map[string]string{"i": "IGP", "e": "EGP", "?": "incomplete"}
	for _, r := range paths {
		as := r.ASPath
		if as == "" {
			as = "Local"
		}
		fmt.Fprintf(c.out, "  %s\n", as)
		from, id := r.From, r.PeerID
		if from == "local" {
			from, id = "0.0.0.0", sys.RouterID
		}
		nh := r.NextHop
		if r.Inaccessible {
			nh += " (inaccessible)"
		} else if r.IGPMetric != 0 {
			nh += fmt.Sprintf(" (metric %d)", r.IGPMetric)
		}
		fmt.Fprintf(c.out, "    %s from %s (%s)\n", nh, from, orDash(id))
		attrs := []string{"Origin " + origins[r.Origin]}
		if r.Validation != "" {
			attrs = append(attrs, "RPKI "+r.Validation)
		}
		if r.ASPA != "" {
			attrs = append(attrs, "ASPA "+r.ASPA)
		}
		if r.MED != "" {
			attrs = append(attrs, "metric "+r.MED)
		}
		if r.LocalPref != "" {
			attrs = append(attrs, "localpref "+r.LocalPref)
		}
		if r.Weight != 0 {
			attrs = append(attrs, "weight "+strconv.FormatUint(uint64(r.Weight), 10))
		}
		switch {
		case r.From == "local":
			attrs = append(attrs, "valid", "sourced", "local")
		case r.Internal:
			attrs = append(attrs, "valid", "internal")
		default:
			attrs = append(attrs, "valid", "external")
		}
		if r.Inaccessible { // as on IOS: a path with an unreachable next hop is not valid
			attrs = slices.DeleteFunc(attrs, func(s string) bool { return s == "valid" })
		}
		if r.Stale {
			attrs = append(attrs, "stale") // kept for a restarting neighbor, as FRR shows it
		}
		if r.Best && r.BestReason != "" {
			attrs = append(attrs, "best ("+r.BestReason+")") // as FRR shows it
		} else if r.Best {
			attrs = append(attrs, "best")
		}
		if r.Multipath {
			attrs = append(attrs, "multipath")
		}
		if r.Backup {
			attrs = append(attrs, "backup")
		}
		if r.BestExternal {
			attrs = append(attrs, "best-external")
		}
		fmt.Fprintf(c.out, "      %s\n", strings.Join(attrs, ", "))
		if r.AIGP != nil {
			fmt.Fprintf(c.out, "      Accumulated IGP metric (AIGP): %d\n", *r.AIGP)
		}
		if r.DomainPath != "" {
			fmt.Fprintf(c.out, "      Domain path: %s\n", r.DomainPath)
		}
		if r.Best && r.FIB != "" { // bgp_fibpending.go
			fmt.Fprintf(c.out, "      Not advertised: installation in the forwarding table %s\n", r.FIB)
		}
		if r.OTC != 0 {
			fmt.Fprintf(c.out, "      Only to customer: %d\n", r.OTC)
		}
		if r.Comm != "" {
			fmt.Fprintf(c.out, "      Community: %s\n", r.Comm)
		}
		if r.ExtComm != "" {
			fmt.Fprintf(c.out, "      Extended Community: %s\n", r.ExtComm)
		}
		if r.LargeComm != "" {
			fmt.Fprintf(c.out, "      Large Community: %s\n", r.LargeComm)
		}
		if r.SID != "" { // srv6_bgp.go
			fmt.Fprintf(c.out, "      SRv6 SID: %s%s\n", r.SID, map[bool]string{true: " (" + r.SIDBehavior + ")"}[r.SIDBehavior != ""])
		}
		if r.Labels != "" {
			fmt.Fprintf(c.out, "      Label: %s\n", r.Labels)
		}
		if r.PrefixSID != nil { // bgp_prefixsid.go
			for _, l := range r.PrefixSID.lines() {
				fmt.Fprintf(c.out, "      %s\n", l)
			}
		}
		if r.Gateway != "" {
			fmt.Fprintf(c.out, "      Gateway in the VRF: %s\n", r.Gateway)
		}
		if r.RD != "" {
			fmt.Fprintf(c.out, "      Route Distinguisher: %s\n", r.RD)
		}
		if r.Imported != "" {
			fmt.Fprintf(c.out, "      Imported from %s\n", r.Imported)
		}
		if r.Age != "" {
			fmt.Fprintf(c.out, "      Last update: %s ago\n", r.Age)
		}
	}
	return nil
}

// ---------------------------------------------------------------- output filters

// splitPipe separates "command | include foo" into the command and its filter.
func splitPipe(line string) (string, string, string, error) {
	i := strings.Index(line, " | ")
	if i < 0 {
		return line, "", "", nil
	}
	cmd, rest := line[:i], strings.TrimSpace(line[i+3:])
	op, arg, _ := strings.Cut(rest, " ")
	arg = strings.TrimSpace(arg)
	for _, f := range []string{"include", "exclude", "begin", "section", "count"} {
		if op != "" && strings.HasPrefix(f, op) {
			if f != "count" && arg == "" {
				return "", "", "", fmt.Errorf("%% Incomplete command.")
			}
			return cmd, f, arg, nil
		}
	}
	return "", "", "", fmt.Errorf("%% Invalid output modifier %q (include, exclude, begin, section, count)", op)
}

// applyFilter post-processes command output like IOS "| include" etc.
// The argument is a regular expression, as on Cisco.
func applyFilter(out []byte, op, arg string) (string, error) {
	var re *regexp.Regexp
	if op != "count" {
		var err error
		if re, err = regexp.Compile(arg); err != nil {
			return "", fmt.Errorf("%% Invalid regular expression: %v", err)
		}
	}
	lines := strings.SplitAfter(string(out), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var b strings.Builder
	switch op {
	case "include", "exclude":
		for _, l := range lines {
			if re.MatchString(strings.TrimRight(l, "\n")) == (op == "include") {
				b.WriteString(l)
			}
		}
	case "begin":
		on := false
		for _, l := range lines {
			on = on || re.MatchString(l)
			if on {
				b.WriteString(l)
			}
		}
	case "section":
		// a matching unindented line and the indented lines below it
		in := false
		for _, l := range lines {
			indented := strings.HasPrefix(l, " ")
			if !indented {
				in = re.MatchString(l)
			}
			if in || (indented && re.MatchString(l)) {
				b.WriteString(l)
			}
		}
	case "count":
		n := 0
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				n++
			}
		}
		fmt.Fprintf(&b, "Number of lines which match regexp = %d\n", n)
	}
	return b.String(), nil
}

// runFiltered executes a command with its output captured for a filter.
func (c *cliCtx) runFiltered(f func() error, op, arg string) error {
	orig := c.out
	var buf bytes.Buffer
	c.out = &buf
	err := f()
	c.out = orig
	res, ferr := applyFilter(buf.Bytes(), op, arg)
	if ferr != nil {
		fmt.Fprintln(c.out, ferr)
		return ferr
	}
	fmt.Fprint(c.out, res)
	return err
}

// ---------------------------------------------------------------- routing policy

func (c *cliCtx) policyConfig() (*PolicyConfig, error) {
	// the running configuration; /api/config/raw is the startup file, which is IOS
	// text unless it was written as JSON
	var cfg Config
	if err := c.get("/api/config", &cfg); err != nil {
		if err := c.get("/api/config/raw", &cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Policy == nil {
		return &PolicyConfig{}, nil
	}
	return cfg.Policy, nil
}

func (c *cliCtx) showRouteMap(name string) error {
	p, err := c.policyConfig()
	if err != nil {
		return err
	}
	found := false
	var pbr *PBRStatus // routing: policy routing counters (cli_pbr.go)
	if st := new(PBRStatus); c.get("/api/pbr", st) == nil {
		pbr = st
	}
	for _, n := range sortedKeys(p.RouteMaps) {
		if name != "" && n != name {
			continue
		}
		found = true
		for _, e := range bySeq(p.RouteMaps[n], func(e RouteMapEntry) int { return e.Seq }) {
			fmt.Fprintf(c.out, "route-map: %s, %s, sequence %d\n", n, e.Action, e.Seq)
			var match, set []string
			for _, l := range routeMapLines(e) {
				switch {
				case strings.HasPrefix(l, "match "):
					match = append(match, strings.TrimPrefix(l, "match "))
				case strings.HasPrefix(l, "set "):
					set = append(set, strings.TrimPrefix(l, "set "))
				}
			}
			fmt.Fprintln(c.out, "  Match clauses:")
			for _, l := range match {
				fmt.Fprintf(c.out, "    %s\n", l)
			}
			fmt.Fprintln(c.out, "  Set clauses:")
			for _, l := range set {
				fmt.Fprintf(c.out, "    %s\n", l)
			}
			fmt.Fprintln(c.out, "  Call clause:")
			if e.Call != "" {
				fmt.Fprintf(c.out, "    Call %s\n", e.Call)
			}
			fmt.Fprintln(c.out, "  Action:")
			switch {
			case e.OnMatch == "next":
				fmt.Fprintln(c.out, "    Continue to next entry")
			case strings.HasPrefix(e.OnMatch, "goto "):
				fmt.Fprintf(c.out, "    Goto %s\n", strings.TrimPrefix(e.OnMatch, "goto "))
			default:
				fmt.Fprintln(c.out, "    Exit routemap")
			}
			if pk, by, ok := pbrMatches(pbr, n, e.Seq); ok {
				fmt.Fprintf(c.out, "  Policy routing matches: %d packets, %d bytes\n", pk, by)
			}
		}
	}
	if name != "" && !found {
		fmt.Fprintf(c.out, "%% route-map %s not found\n", name)
	}
	return nil
}

func (c *cliCtx) showPrefixList(v6 bool, name string) error {
	p, err := c.policyConfig()
	if err != nil {
		return err
	}
	lists, fam := p.PrefixLists, "ip"
	if v6 {
		lists, fam = p.PrefixLists6, "ipv6"
	}
	for _, n := range sortedKeys(lists) {
		if name != "" && n != name {
			continue
		}
		fmt.Fprintf(c.out, "%s prefix-list %s: %d entries\n", fam, n, len(lists[n]))
		for _, e := range bySeq(lists[n], func(e PrefixListEntry) int { return e.Seq }) {
			line := fmt.Sprintf("   seq %d %s %s", e.Seq, e.Action, e.Prefix)
			if e.GE != 0 {
				line += fmt.Sprintf(" ge %d", e.GE)
			}
			if e.LE != 0 {
				line += fmt.Sprintf(" le %d", e.LE)
			}
			fmt.Fprintln(c.out, line)
		}
	}
	return nil
}

func (c *cliCtx) showCommList(kind, name string) error {
	p, err := c.policyConfig()
	if err != nil {
		return err
	}
	title := map[string]string{"community-list": "Community", "large-community-list": "Large community", "extcommunity-list": "Extended community"}[kind]
	if kind == "as-path" {
		for _, n := range sortedKeys(p.ASPathLists) {
			if name != "" && n != name {
				continue
			}
			fmt.Fprintf(c.out, "AS path access list %s\n", n)
			for _, e := range bySeq(p.ASPathLists[n], func(e ASPathEntry) int { return e.Seq }) {
				fmt.Fprintf(c.out, "    %s %s\n", e.Action, e.Regex)
			}
		}
		return nil
	}
	lists := map[string]map[string]*CommList{"community-list": p.CommunityLists, "large-community-list": p.LargeCommLists, "extcommunity-list": p.ExtCommLists}[kind]
	for _, n := range sortedKeys(lists) {
		if name != "" && n != name {
			continue
		}
		l := lists[n]
		typ := "standard"
		if l.Expanded {
			typ = "expanded"
		}
		fmt.Fprintf(c.out, "%s %s list %s\n", title, typ, n)
		for _, e := range bySeq(l.Entries, func(e CommListEntry) int { return e.Seq }) {
			v := e.Regex
			if !l.Expanded {
				v = strings.Join(e.Values, " ")
			}
			fmt.Fprintf(c.out, "    %s %s\n", e.Action, v)
		}
	}
	return nil
}

func labelsText(ls []uint32) string {
	var out []string
	for _, l := range ls {
		out = append(out, strconv.FormatUint(uint64(l), 10))
	}
	return strings.Join(out, "/")
}

// showVRF lists the VRFs ("show vrf") or describes each ("show vrf detail").
func (c *cliCtx) showVRF(detail bool) error {
	var vs []VRFStatus
	if err := c.get("/api/vrfs", &vs); err != nil {
		return err
	}
	if len(vs) == 0 {
		fmt.Fprintln(c.out, "% No VRFs configured")
		return nil
	}
	if !detail {
		w := c.tab()
		fmt.Fprintln(w, "Name\tTable\tDefault RD\tL3VNI\tLabel\tInterfaces")
		for _, v := range vs {
			vni, label := "", ""
			if v.VNI != 0 {
				vni = strconv.FormatUint(uint64(v.VNI), 10)
				if v.Fabric != nil {
					vni += fmt.Sprintf(", %d", v.Fabric.VNI)
				}
			}
			if v.Label != 0 {
				label = strconv.FormatUint(uint64(v.Label), 10)
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\n", v.Name, v.Table, orDash(v.RD), orDash(vni), orDash(label), strings.Join(v.Interfaces, ","))
		}
		return w.Flush()
	}
	for i, v := range vs {
		if i > 0 {
			fmt.Fprintln(c.out)
		}
		fmt.Fprintf(c.out, "VRF %s; table %d\n", v.Name, v.Table)
		if len(v.Interfaces) > 0 {
			fmt.Fprintf(c.out, "  Interfaces: %s\n", strings.Join(v.Interfaces, ", "))
		}
		if v.RD != "" {
			fmt.Fprintf(c.out, "  RD %s, VPN label %d\n", v.RD, v.Label)
		}
		if v.VNI != 0 {
			fmt.Fprintf(c.out, "  L3VNI %d, EVPN RD %s, router MAC %s\n", v.VNI, v.EVPNRD, v.RouterMAC)
		}
		c.showVRFFabric(v.Fabric)
		if len(v.ImportRT) > 0 {
			fmt.Fprintf(c.out, "  Import route-targets: %s\n", strings.Join(v.ImportRT, " "))
		}
		if len(v.ExportRT) > 0 {
			fmt.Fprintf(c.out, "  Export route-targets: %s\n", strings.Join(v.ExportRT, " "))
		}
		fmt.Fprintf(c.out, "  Routes: %d selected, %d imported paths, %d BGP neighbors\n", v.Routes, v.Imported, v.Neighbors)
	}
	return nil
}

// showDampened lists routes with a flap history, FRR's "dampened-paths" layout.
func (c *cliCtx) showDampened(fam string) error {
	var ps []DampenedPath
	if err := c.get("/api/bgp/dampened", &ps); err != nil {
		return err
	}
	var buf strings.Builder
	w := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, " \tNetwork\tFrom\tReuse\tPenalty\tFlaps")
	n := 0
	for _, p := range ps {
		if p.Family != fam {
			continue
		}
		mark := " "
		if p.Damped {
			mark = "d"
		}
		reuse := p.Reuse
		if reuse == "" {
			reuse = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\n", mark, p.Prefix, p.Peer, reuse, p.Penalty, p.Flaps)
		n++
	}
	w.Flush()
	if n == 0 {
		fmt.Fprintln(c.out, "No flap-dampened routes")
		return nil
	}
	fmt.Fprint(c.out, buf.String())
	return nil
}
