package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Show commands for pseudowires and VPLS. Everything comes from GET /api/l2vpn
// (L2VPNStatus); "show bgp l2vpn vpls" reads the BGP table like the other families.

func init() { famTitle["l2vpn-vpls"] = "L2VPN VPLS" }

// l2vpnShowNode is "show l2vpn ...".
func l2vpnShowNode() *cliNode {
	return kw("l2vpn", "L2VPN pseudowires and VPLS",
		l2vpnEVPNShowNode(), // evpn_mpls_unit.go
		kw("atom", "Point-to-point and VPLS pseudowires",
			atomVCNode()),
		kw("vfi", "VPLS instances",
			kw("name", "One VFI",
				param("WORD", "VFI name").do(func(c *cliCtx, a []string) error { return c.showL2VPNVFI(a[len(a)-1]) })),
		).do(func(c *cliCtx, _ []string) error { return c.showL2VPNVFI("") }),
		kw("core", "Hook of the decapsulation on each core interface").do(func(c *cliCtx, _ []string) error { return c.showL2VPNCore() }),
		kw("mac", "MAC addresses learned in the bridge domains").do(func(c *cliCtx, _ []string) error { return c.showL2VPNMACs(0) }),
	).do(func(c *cliCtx, _ []string) error { return c.showL2VPNSummary() })
}

// atomVCNode is "vc [detail]", under "show l2vpn atom" and "show mpls l2transport".
func atomVCNode() *cliNode {
	return kw("vc", "Pseudowires (virtual circuits)",
		kw("detail", "Labels or L2TPv3 session, transport, negotiation and counters").do(func(c *cliCtx, _ []string) error { return c.showL2VPNVC(true) }),
	).do(func(c *cliCtx, _ []string) error { return c.showL2VPNVC(false) })
}

// l2transportShowNode is "show mpls l2transport vc [detail]" (the classic IOS name).
func l2transportShowNode() *cliNode {
	return kw("l2transport", "Pseudowires (same as show l2vpn atom)", atomVCNode())
}

// bridgeDomainShowNode is "show bridge-domain [ID [mac]]".
func bridgeDomainShowNode() *cliNode {
	return kw("bridge-domain", "L2VPN bridge domains",
		param("<1-16384>", "Bridge domain ID",
			kw("mac", "Learned MAC addresses").do(func(c *cliCtx, a []string) error { return c.showL2VPNMACs(atoi(a[0])) }),
		).do(func(c *cliCtx, a []string) error { return c.showBridgeDomains(atoi(a[0])) }),
	).do(func(c *cliCtx, _ []string) error { return c.showBridgeDomains(0) })
}

// bgpVPLSNode is "show bgp l2vpn vpls [summary]".
func bgpVPLSNode() *cliNode {
	return kw("vpls", "Virtual Private LAN Service",
		kw("summary", "Summary of BGP neighbor status").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary("l2vpn-vpls") }),
	).do(func(c *cliCtx, _ []string) error { return c.showBGPVPLS() })
}

// withL2VPN fetches the status; an unconfigured L2VPN is a message, not an error.
func (c *cliCtx) withL2VPN(macs bool, f func(st *L2VPNStatus) error) error {
	path := "/api/l2vpn"
	if macs {
		path += "?macs=1"
	}
	var st L2VPNStatus
	if err := c.get(path, &st); err != nil {
		if strings.Contains(err.Error(), "not configured") {
			fmt.Fprintln(c.out, "% L2VPN is not configured")
			return nil
		}
		return err
	}
	return f(&st)
}

func l2UpDown(up bool) string {
	if up {
		return "UP"
	}
	return "DOWN"
}

// pwLocalEnd names a pseudowire's local end: its attachment circuit or its VFI.
func pwLocalEnd(p L2VPNPWStatus) (intf, circuit string) {
	if p.Kind == "vfi" {
		return "VFI " + p.Owner, "vfi"
	}
	circuit = "Ethernet"
	if i := strings.LastIndex(p.Owner, "."); i > 0 {
		circuit = "Eth VLAN " + p.Owner[i+1:]
	}
	return p.Owner, circuit
}

func l2LabelText(l uint32) string {
	if l == 0 {
		return "unassigned"
	}
	return strconv.FormatUint(uint64(l), 10)
}

func (c *cliCtx) showL2VPNVC(detail bool) error {
	return c.withL2VPN(false, func(st *L2VPNStatus) error {
		if len(st.Pseudowires) == 0 {
			fmt.Fprintln(c.out, "% No pseudowires")
			return nil
		}
		if !detail {
			w := c.tab()
			fmt.Fprintln(w, "Local intf\tLocal circuit\tDest address\tVC ID\tStatus")
			fmt.Fprintln(w, "----------\t-------------\t------------\t-----\t------")
			for _, p := range st.Pseudowires {
				intf, circuit := pwLocalEnd(p)
				id := strconv.FormatUint(uint64(p.VCID), 10)
				if p.RemoteVE != 0 {
					id += fmt.Sprintf(" (VE %d)", p.RemoteVE)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", intf, circuit, p.Peer, id, l2UpDown(p.Up))
			}
			return w.Flush()
		}
		for i, p := range st.Pseudowires {
			if i > 0 {
				fmt.Fprintln(c.out)
			}
			c.pwDetail(p)
		}
		return nil
	})
}

func (c *cliCtx) pwDetail(p L2VPNPWStatus) {
	o := c.out
	intf, circuit := pwLocalEnd(p)
	fmt.Fprintf(o, "Local interface: %s, %s, pseudowire %s (device %s)\n", intf, circuit, p.ID, p.Device)
	if p.BridgeDomain != 0 {
		fmt.Fprintf(o, "  Bridge-domain: %d\n", p.BridgeDomain)
	}
	fmt.Fprintf(o, "  Destination address: %s, VC ID: %d, VC status: %s\n", p.Peer, p.VCID, strings.ToLower(l2UpDown(p.Up)))
	if p.RemoteVE != 0 {
		fmt.Fprintf(o, "  Remote VE ID: %d\n", p.RemoteVE)
	}
	if !p.Up && p.Reason != "" {
		fmt.Fprintf(o, "  Down reason: %s\n", p.Reason)
	}
	if x := p.L2TP; x != nil {
		pwL2TPDetail(o, x)
	}
	_, l2tp := pwEncap(p)
	stack := []string{}
	for _, l := range p.Transport {
		stack = append(stack, strconv.FormatUint(uint64(l), 10))
	}
	if p.RemoteLabel != 0 {
		stack = append(stack, strconv.FormatUint(uint64(p.RemoteLabel), 10))
	}
	if !l2tp {
		fmt.Fprintf(o, "    Output interface: %s, imposed label stack {%s}\n", orDash(p.OutIf), strings.Join(stack, " "))
		fmt.Fprintf(o, "    Next hop: %s\n", orDash(p.NextHop))
	}
	if !p.Since.IsZero() {
		fmt.Fprintf(o, "  Last status change time: %s\n", fmtAge(p.Since, c.now()))
	}
	sig := map[string]string{"ldp": "LDP", "bgp": "BGP", pwSignalL2TP: "L2TPv3", pwSignalL2TPManual: "none (manual)"}[p.Signal]
	if sig == "" {
		sig = p.Signal
	}
	fmt.Fprintf(o, "  Signaling protocol: %s", sig)
	if p.FEC != "" {
		fmt.Fprintf(o, ", %s", p.FEC)
	}
	fmt.Fprintln(o)
	if p.LocalStatus != "" || p.RemoteStatus != "" {
		tlv := "not supported"
		if p.StatusTLV {
			tlv = "supported"
		}
		fmt.Fprintf(o, "    Status TLV (remote): %s\n", tlv)
		fmt.Fprintf(o, "    Local status: %s, remote status: %s\n", orDash(p.LocalStatus), orDash(p.RemoteStatus))
	}
	if p.Released != "" {
		fmt.Fprintf(o, "    Label released by the peer: %s\n", p.Released)
	}
	if !l2tp {
		fmt.Fprintf(o, "    MPLS VC labels: local %s, remote %s\n", l2LabelText(p.LocalLabel), l2LabelText(p.RemoteLabel))
	}
	remoteMTU := "-"
	if p.RemoteMTU != 0 {
		remoteMTU = strconv.Itoa(int(p.RemoteMTU))
	}
	fmt.Fprintf(o, "    MTU: local %d, remote %s\n", p.MTU, remoteMTU)
	if l2tp {
		fmt.Fprintf(o, "    PW type: %s\n", p.Type)
	} else {
		fmt.Fprintf(o, "    PW type: local %s, remote %s\n", p.Type, orDash(p.RemoteType))
		fmt.Fprintf(o, "    Control word: %s\n", map[bool]string{true: "on", false: "off"}[p.CW])
	}
	if p.RemoteDesc != "" {
		fmt.Fprintf(o, "    Remote interface description: %s\n", p.RemoteDesc)
	}
	if p.RemoteVCCV != "" {
		fmt.Fprintf(o, "    Remote VCCV: %s\n", p.RemoteVCCV)
	}
	if k := p.Counters; k != nil {
		fmt.Fprintln(o, "  VC statistics:")
		fmt.Fprintf(o, "    transit packet totals: receive %d, send %s\n", k.RxPackets, k.sent(k.TxPackets))
		fmt.Fprintf(o, "    transit byte totals:   receive %d, send %s\n", k.RxBytes, k.sent(k.TxBytes))
		fmt.Fprintf(o, "    transit packet drops:  receive %d, send %d, no neighbour %d\n", k.RxDropped, k.TxDropped, k.TxNoNeigh)
	}
}

var vfiModeText = map[string]string{"manual": "LDP (manual members)", "bgp-ad-ldp": "BGP auto-discovery, LDP signalling", "bgp": "BGP signalling"}

func (c *cliCtx) showL2VPNVFI(name string) error {
	return c.withL2VPN(false, func(st *L2VPNStatus) error {
		o, n := c.out, 0
		for _, v := range st.VFIs {
			if name != "" && v.Name != name {
				continue
			}
			if n > 0 {
				fmt.Fprintln(o)
			}
			n++
			state := "down"
			if v.PWsUp > 0 {
				state = "up"
			}
			fmt.Fprintf(o, "VFI name: %s, state: %s, type: multipoint, signaling: %s\n", v.Name, state, orDash(vfiModeText[v.Mode]))
			if v.Incomplete != "" {
				fmt.Fprintf(o, "  Not active: %s\n", v.Incomplete)
			}
			bd := "-"
			if v.BridgeDomain != 0 {
				bd = strconv.Itoa(v.BridgeDomain)
			}
			fmt.Fprintf(o, "  VPN ID: %d, bridge-domain: %s\n", v.VPNID, bd)
			if v.RD != "" {
				fmt.Fprintf(o, "  RD: %s\n", v.RD)
				fmt.Fprintf(o, "  Import RT: %s\n", strings.Join(v.ImportRT, " "))
				fmt.Fprintf(o, "  Export RT: %s\n", strings.Join(v.ExportRT, " "))
			}
			if v.VPLSID != "" {
				fmt.Fprintf(o, "  VPLS-ID: %s\n", v.VPLSID)
			}
			if v.VEID != 0 {
				fmt.Fprintf(o, "  VE ID: %d, VE range: %d\n", v.VEID, v.VERange)
				fmt.Fprintf(o, "  Label blocks (offset/size labels): %s\n", orDash(strings.Join(v.Blocks, ", ")))
			}
			fmt.Fprintf(o, "  Pseudowires: %d, %d up\n", v.PWs, v.PWsUp)
			var pws []L2VPNPWStatus
			for _, p := range st.Pseudowires {
				if p.Kind == "vfi" && p.Owner == v.Name {
					pws = append(pws, p)
				}
			}
			if len(pws) == 0 {
				continue
			}
			w := c.tab()
			fmt.Fprintln(w, "  Neighbor\tRemote VE\tLocal label\tRemote label\tState\tReason")
			for _, p := range pws {
				ve := "-"
				if p.RemoteVE != 0 {
					ve = strconv.Itoa(int(p.RemoteVE))
				}
				reason := ""
				if !p.Up {
					reason = p.Reason
				}
				fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%s\n", p.Peer, ve, l2LabelText(p.LocalLabel), l2LabelText(p.RemoteLabel), l2UpDown(p.Up), reason)
			}
			w.Flush()
		}
		if n == 0 {
			if name != "" {
				fmt.Fprintf(o, "%% No VFI named %s\n", name)
			} else {
				fmt.Fprintln(o, "% No VFIs")
			}
		}
		return nil
	})
}

func (c *cliCtx) showBridgeDomains(id int) error {
	return c.withL2VPN(false, func(st *L2VPNStatus) error {
		o, n := c.out, 0
		for _, b := range st.BridgeDomains {
			if id != 0 && b.ID != id {
				continue
			}
			if n > 0 {
				fmt.Fprintln(o)
			}
			n++
			var pws []L2VPNPWStatus
			up := 0
			for _, p := range st.Pseudowires {
				if p.Kind == "vfi" && p.BridgeDomain == b.ID {
					pws = append(pws, p)
					if p.Up {
						up++
					}
				}
			}
			fmt.Fprintf(o, "Bridge-domain %d (%d ports in all), device %s\n", b.ID, len(b.Interfaces)+len(pws), b.Device)
			withdraw := "disabled"
			if b.MACWithdraw {
				withdraw = "enabled"
			}
			fmt.Fprintf(o, "Aging-Timer: %d second(s), MAC withdrawal: %s\n", b.Aging, withdraw)
			for _, a := range b.Interfaces {
				fmt.Fprintf(o, "    %s (%s)\n", a.Name, strings.ToLower(l2UpDown(a.Up)))
			}
			if b.VFI != "" {
				fmt.Fprintf(o, "    vfi %s: %d pseudowires, %d up\n", b.VFI, len(pws), up)
				for _, p := range pws {
					fmt.Fprintf(o, "      pseudowire %s, VC ID %d (%s)\n", p.Peer, p.VCID, strings.ToLower(l2UpDown(p.Up)))
				}
			}
		}
		if n == 0 {
			if id != 0 {
				fmt.Fprintf(o, "%% Bridge-domain %d is not configured\n", id)
			} else {
				fmt.Fprintln(o, "% No bridge domains")
			}
		}
		return nil
	})
}

func (c *cliCtx) showL2VPNMACs(id int) error {
	return c.withL2VPN(true, func(st *L2VPNStatus) error {
		w, n := c.tab(), 0
		fmt.Fprintln(w, "Bridge-domain\tMAC address\tVLAN\tPort\tAge")
		for _, b := range st.BridgeDomains {
			if id != 0 && b.ID != id {
				continue
			}
			macs := append([]L2VPNMAC(nil), b.MACs...)
			sort.SliceStable(macs, func(i, j int) bool { return macs[i].MAC < macs[j].MAC })
			for _, m := range macs {
				vlan, port, age := "-", m.Port, "-"
				if m.VLAN != 0 {
					vlan = strconv.Itoa(m.VLAN)
				}
				if m.Local {
					port += " (local)"
				} else {
					age = strconv.Itoa(m.Age)
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", b.ID, m.MAC, vlan, port, age)
				n++
			}
		}
		w.Flush()
		fmt.Fprintf(c.out, "\nTotal MAC addresses: %d\n", n)
		return nil
	})
}

func (c *cliCtx) showL2VPNSummary() error {
	return c.withL2VPN(false, func(st *L2VPNStatus) error {
		o := c.out
		fmt.Fprintf(o, "L2VPN router ID %s", st.RouterID)
		if !st.LastSync.IsZero() {
			fmt.Fprintf(o, ", last sync %s ago", fmtAge(st.LastSync, c.now()))
		}
		fmt.Fprintln(o)
		type count struct{ up, down int }
		kinds := map[string]*count{"xconnect": {}, "vfi": {}}
		for _, p := range st.Pseudowires {
			k := kinds[p.Kind]
			if k == nil {
				k = &count{}
				kinds[p.Kind] = k
			}
			if p.Up {
				k.up++
			} else {
				k.down++
			}
		}
		names := make([]string, 0, len(kinds))
		for k := range kinds {
			names = append(names, k)
		}
		sort.Strings(names)
		w := c.tab()
		fmt.Fprintln(w, "Pseudowires\tUp\tDown")
		for _, k := range names {
			fmt.Fprintf(w, "%s\t%d\t%d\n", k, kinds[k].up, kinds[k].down)
		}
		w.Flush()
		fmt.Fprintf(o, "VFIs: %d, bridge domains: %d, VPLS routes in BGP: %d\n", len(st.VFIs), len(st.BridgeDomains), len(st.Routes))
		if len(st.Errors) > 0 {
			keys := make([]string, 0, len(st.Errors))
			for k := range st.Errors {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintln(o, "Dataplane errors:")
			for _, k := range keys {
				fmt.Fprintf(o, "  %s: %s\n", k, st.Errors[k])
			}
		}
		return nil
	})
}

// showBGPVPLS prints the l2vpn vpls table: auto-discovery routes (RD, PE) and
// label blocks (RD, VE ID, offset) with their label range.
func (c *cliCtx) showBGPVPLS() error {
	var rib []BGPRouteStatus
	if err := c.get("/api/bgp/rib", &rib); err != nil {
		return err
	}
	sys := c.bgpSystem()
	fmt.Fprintf(c.out, "BGP table version is 0, local router ID is %s, vrf id 0\n", sys.RouterID)
	fmt.Fprintf(c.out, "Default local pref 100, local AS %d\n", sys.ASN)
	fmt.Fprintln(c.out, "Status codes:  * valid, > best, i internal")
	fmt.Fprintln(c.out, "Origin codes:  i - IGP, e - EGP, ? - incomplete")
	fmt.Fprintln(c.out)
	var rows []BGPRouteStatus
	for _, r := range rib {
		if r.Family == "l2vpn-vpls" {
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Prefix != rows[j].Prefix {
			return rows[i].Prefix < rows[j].Prefix
		}
		return rows[i].Best && !rows[j].Best
	})
	w := c.tab()
	fmt.Fprintln(w, "   \tNetwork\tNext Hop\tLabels\tPath\tExtended Communities")
	prefixes := map[string]bool{}
	last := ""
	for _, r := range rows {
		pfx := r.Prefix
		if pfx == last {
			pfx = ""
		}
		last = r.Prefix
		prefixes[r.Prefix] = true
		path := strings.TrimSpace(r.ASPath + " " + r.Origin)
		fmt.Fprintf(w, " %s\t%s\t%s\t%s\t%s\t%s\n", bgpStatus(r, false), pfx, r.NextHop, orDash(r.Labels), path, r.ExtComm)
	}
	w.Flush()
	fmt.Fprintf(c.out, "\nDisplayed %d routes and %d total paths\n", len(prefixes), len(rows))
	return nil
}
