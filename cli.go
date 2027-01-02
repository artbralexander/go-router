package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"
	"unicode"
)

// ============================================================================
// Cisco-style CLI. Talks to the daemon over its HTTP API.
//
//   bgprouter cli                       interactive
//   bgprouter cli -c "show ip bgp"      one command (repeat -c for several)
//
// Words may be abbreviated to any unique prefix ("sh ip b su"); "?" lists
// the possible completions at that point.
// ============================================================================

type cliNode struct {
	interfaceArg bool // complete this parameter from the daemon inventory
	vrfArg       bool // complete this parameter with the VRF names
	newIface     bool // ...and offer the types of interface that can be created

	word     string // literal keyword, or a parameter placeholder like "A.B.C.D" / "WORD"
	param    bool
	help     string
	children []*cliNode
	run      func(c *cliCtx, args []string) error

	// configuration grammar (ios.go)
	apply  func(b *iosB, toks []string) error // interprets a canonical config line
	mode   string                             // the line enters this sub-mode
	multi  bool                               // several lines may coexist (ip route, neighbor activate, ...)
	keyLen int                                // tokens identifying the setting a new line replaces (0 = up to the last keyword)
	neg    bool                               // "no <line>" is itself stored as a config line (no ip routing)
	fold   bool                               // a keyword with capitals (jitterAvg) that may be typed in either case
	pref   bool                               // wins an ambiguous abbreviation, as IOS's "sh log" is show logging
}

type cliCtx struct {
	mcast6    bool // a multicast command about IPv6 (cli_pim6.go)
	candidate *cfgSession
	mgmt      cliMgmt // configuration sessions, locks and confirmed commits (cli_cfgmgmt.go)

	applied  string // what the last config POST applied without a restart ("policy")
	api      string
	out      io.Writer
	host     string
	clock    func() time.Time
	readLine func(prompt string) (string, error) // input for configure terminal
	pending  func() bool                         // more input is already waiting (a paste or a script)
	idle     time.Duration                       // exec-timeout of this line (interactive only)
	restore  func()                              // puts the terminal back before an idle exit
	cisco    bool                                // "interface-naming cisco": show and accept IOS interface names
	priv     int                                 // session privilege from /api/system/session (0: not asked, full)
	cur      *cliNode                            // grammar of the current mode (nil = exec)
	eigrpAS  int                                 // AS named in "show eigrp address-family" (0: any)
	vrf      string                              // VRF of the running show command ("" = default)
	// capture runs a command and returns its output (tests replace it; nil = exec).
	capture func(name string, args ...string) ([]byte, error)
	line    string // the command line being run (diagnostics read their options from it)
	// ports lists the interfaces for an editor inside the daemon (cfgmerge.go; nil: the API)
	ports func() ([]ifaceView, error)
	body  io.Reader // standard input of "bgprouter cli -c", for "api post" (cli_api.go)
	// hosted: this CLI runs inside the daemon for a restricted session (cli_host.go)
	hosted *hostedCLI
	editor *lineEditor   // the terminal, nil for scripts
	remote *hostedClient // the session in the daemon that this terminal is attached to (cli_attach.go)
}

// apiPath adds the current VRF to an API path.
// refreshNaming reads the interface naming scheme from the router.
func (c *cliCtx) refreshNaming() {
	var sys map[string]any
	if c.get("/api/system", &sys) == nil {
		n, _ := sys["interface_naming"].(string)
		c.cisco = n == namingCisco
	}
}

// kernelQuery turns interface names typed in IOS form (GigabitEthernet0/0/1) in a request's
// query into the kernel's names (eth1), which is what the API speaks.
func kernelQuery(path string) string {
	i := strings.Index(path, "?")
	if i < 0 {
		return path
	}
	q, err := url.ParseQuery(path[i+1:])
	if err != nil {
		return path
	}
	for k, vs := range q {
		for j, v := range vs {
			vs[j] = linuxName(v)
		}
		q[k] = vs
	}
	return path[:i] + "?" + q.Encode()
}

func (c *cliCtx) apiPath(path string) string {
	path = kernelQuery(path)
	if c.vrf == "" {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "vrf=" + url.QueryEscape(c.vrf)
}

// inVRF makes a copy of a command subtree whose leading argument is a VRF
// name: the commands run with c.vrf set and see their usual arguments.
func inVRF(nodes ...*cliNode) []*cliNode {
	var out []*cliNode
	for _, n := range nodes {
		cp := *n
		if n.run != nil {
			run := n.run
			cp.run = func(c *cliCtx, a []string) error {
				c.vrf = a[0]
				defer func() { c.vrf = "" }()
				return run(c, a[1:])
			}
		}
		cp.children = inVRF(n.children...)
		out = append(out, &cp)
	}
	return out
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func (c *cliCtx) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// paramValid checks a token against a parameter placeholder.
func paramValid(word, tok string) bool {
	switch word {
	case "IFNAME":
		// an interface name, never something that could be a mistyped address
		_, err := netip.ParseAddr(tok)
		return err != nil && strings.IndexFunc(tok, unicode.IsLetter) >= 0 && validIfname(tok) == nil
	case "A.B.C.D":
		a, err := netip.ParseAddr(tok)
		return err == nil && a.Is4()
	case "A.B.C.D/M":
		p, err := netip.ParsePrefix(tok)
		return err == nil && p.Addr().Is4()
	case "X:X::X":
		a, err := netip.ParseAddr(tok)
		return err == nil && a.Is6()
	case "X:X::X/M":
		p, err := netip.ParsePrefix(tok)
		return err == nil && p.Addr().Is6()
	case "HOSTNAME": // a DNS name, never an address (tunnels area, tunnel_l2.go)
		return validDNSName(tok)
	case "EIGRP-NAME": // a number is the AS of classic mode (ios_eigrp.go)
		return !isDigits(tok) && validProcessName(tok)
	case "PREFIX-NAME": // a general prefix (sixrd.go)
		return !strings.ContainsAny(tok, "/:")
	case "PEER-GROUP":
		_, err := netip.ParseAddr(tok)
		return err != nil
	case "H.H.H":
		_, err := net.ParseMAC(tok)
		return err == nil
	case "ASN:NN":
		_, err := parseRouteTarget(tok)
		return err == nil
	case "DOMAIN-ID": // evpn_border.go
		_, err := parseDomainID(tok)
		return err == nil
	case "RD":
		_, err := parseRD(tok)
		return err == nil
	case "PERCENT": // storm.go
		_, err := parseStormLevel("", tok)
		return err == nil
	case "RATE[k|m|g]":
		_, err := parseStormLevel("bps", tok)
		return err == nil
	}
	if strings.HasPrefix(word, "<") && strings.HasSuffix(word, ">") {
		if lo, hi, ok := signedRange(word); ok {
			v, err := strconv.ParseInt(tok, 10, 64)
			return err == nil && v >= lo && v <= hi
		}
		lo, hi, ok := strings.Cut(word[1:len(word)-1], "-")
		if !ok {
			return true
		}
		v, err := strconv.ParseUint(tok, 10, 64)
		l, _ := strconv.ParseUint(lo, 10, 64)
		h, _ := strconv.ParseUint(hi, 10, 64)
		return err == nil && v >= l && v <= h
	}
	return true
}

// signedRange reads "<-7-1>", a range that starts below zero.
func signedRange(word string) (lo, hi int64, ok bool) {
	rest, neg := strings.CutPrefix(word, "<-")
	if !neg {
		return 0, 0, false
	}
	l, h, _ := strings.Cut(strings.TrimSuffix(rest, ">"), "-")
	lo, err1 := strconv.ParseInt("-"+l, 10, 64)
	hi, err2 := strconv.ParseInt(h, 10, 64)
	return lo, hi, err1 == nil && err2 == nil
}

func kw(word, help string, children ...*cliNode) *cliNode {
	return &cliNode{word: word, help: help, children: children}
}

func param(word, help string, children ...*cliNode) *cliNode {
	return &cliNode{word: word, param: true, help: help, children: children}
}

func (n *cliNode) do(f func(c *cliCtx, args []string) error) *cliNode { n.run = f; return n }

func cliTree() *cliNode {
	routeCmds := func(fam string) []*cliNode {
		addr, pfx := "A.B.C.D", "A.B.C.D/M"
		if fam == "ipv6" {
			addr, pfx = "X:X::X", "X:X::X/M"
		}
		out := []*cliNode{
			param(addr, "Network in the routing table (longest match)").do(func(c *cliCtx, a []string) error { return c.showRouteDetail(fam, a[0]) }),
			param(pfx, "Exact prefix").do(func(c *cliCtx, a []string) error { return c.showRouteDetail(fam, a[0]) }),
			kw("summary", "Summary of all routes").do(func(c *cliCtx, _ []string) error { return c.showRouteSummary(fam) }),
			repairPathsNode(fam), // igp_frr_show.go
		}
		for _, p := range []string{"connected", "static", "bgp", "ospf", "isis", "rip", "eigrp", "babel", "dhcp", "pppoe"} {
			p := p
			proto := p
			if fam == "ipv6" && p == "ospf" {
				proto = "ospf6"
			}
			if fam == "ipv6" && p == "rip" {
				proto = "ripng"
			}
			if fam == "ipv6" && p == "eigrp" {
				proto = "eigrp6"
			}
			out = append(out, kw(p, strings.ToUpper(p[:1])+p[1:]+" routes").do(func(c *cliCtx, _ []string) error { return c.showRoutes(fam, proto) }))
			if p == "ospf" && fam == "ipv4" { // the IPv4 address family of OSPFv3
				out[len(out)-1].preferred()
				out = append(out, kw("ospfv3", "OSPFv3 routes").do(func(c *cliCtx, _ []string) error { return c.showRoutes(fam, "ospf6") }))
			}
		}
		return out
	}
	bgpFamily := func(fam string) []*cliNode {
		addr, pfx := "A.B.C.D", "A.B.C.D/M"
		if fam == "ipv6-unicast" || fam == "ipv6-vpn" || fam == "ipv6-multicast" {
			addr, pfx = "X:X::X", "X:X::X/M"
		}
		out := []*cliNode{kw("summary", "Summary of BGP neighbor status",
			kw("slow", "Neighbors whose output queue does not drain").do(func(c *cliCtx, _ []string) error { return c.showBGPSlow() }), // bgp_slowpeer.go
		).do(func(c *cliCtx, _ []string) error { return c.showBGPSummary(fam) })}
		if fam == "ipv4-unicast" || fam == "ipv6-unicast" {
			out = append(out, kw("dampened-paths", "Display paths suppressed due to dampening").do(func(c *cliCtx, _ []string) error { return c.showDampened(fam) }),
				kw("flap-statistics", "Display flap statistics of routes").do(func(c *cliCtx, _ []string) error { return c.showDampened(fam) }))
		}
		if fam != "l2vpn-evpn" {
			out = append(out,
				param(addr, "Network in the BGP routing table (longest match)").do(func(c *cliCtx, a []string) error { return c.showBGPPrefix(fam, a[0]) }),
				param(pfx, "Exact prefix", bgpLongerPrefixes(fam)).do(func(c *cliCtx, a []string) error { return c.showBGPPrefix(fam, a[0]) }))
			out = append(out, bgpShowFilters(fam)...) // protocols area (cli_protocols.go)
		}
		return out
	}
	neighbors := func(fam string) *cliNode {
		nbr := func(word, help string) *cliNode {
			return param(word, help,
				kw("routes", "Routes learned from the neighbor (after inbound policy)").do(func(c *cliCtx, a []string) error { return c.showBGP(fam, a[0]) }),
				kw("received-routes", "Routes received before inbound policy (soft-reconfiguration inbound)").do(func(c *cliCtx, a []string) error { return c.showBGPAdj(fam, a[0], "received") }),
				kw("advertised-routes", "Routes advertised to the neighbor (after outbound policy)").do(func(c *cliCtx, a []string) error { return c.showBGPAdj(fam, a[0], "advertised") }),
				kw("received", "What the neighbor sent besides routes", // bgp_orf.go
					kw("prefix-filter", "Prefix-list received as an outbound route filter").do(func(c *cliCtx, a []string) error { return c.showReceivedORF(a[0]) })),
			).do(func(c *cliCtx, a []string) error { return c.showBGPNeighbors(a[0]) })
		}
		return kw("neighbors", "Detailed information on BGP neighbor connections",
			nbr("A.B.C.D", "Neighbor address"), nbr("X:X::X", "IPv6 neighbor address"), ifaceNeighbor(nbr("IFNAME", "Interface of an unnumbered neighbor")),
		).do(func(c *cliCtx, _ []string) error { return c.showBGPNeighbors("") })
	}
	running := func(c *cliCtx, _ []string) error { return c.showRunning() }
	// vrfNode builds "vrf NAME <commands>" from a fresh copy of the commands
	// (sub is a holder node: its children and run become the VRF's).
	vrfNode := func(sub func() *cliNode) *cliNode {
		h := sub()
		name := param("WORD", "VRF name", h.children...).do(h.run)
		return kw("vrf", "Specify a VRF", inVRF(name)...)
	}
	prefixList := func(v6 bool) *cliNode {
		return kw("prefix-list", "Build a prefix list",
			param("WORD", "Name of a prefix list").do(func(c *cliCtx, a []string) error { return c.showPrefixList(v6, a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showPrefixList(v6, "") })
	}
	commList := func(kind, help string) *cliNode {
		return kw(kind, help,
			param("WORD", "List name").do(func(c *cliCtx, a []string) error { return c.showCommList(kind, a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showCommList(kind, "") })
	}
	return languardCLI(aaaCLI(ifaceCLI(kw("", "", // AAA area: show users, clear line (cli_aaa.go)
		kw("show", "Show running system information",
			kw("version", "System hardware and software status").do(func(c *cliCtx, _ []string) error { return c.showVersion() }),
			kw("install", "What is installed beside the system image", kw("patch", "Fixes of the running kernel").do(func(c *cliCtx, _ []string) error { return c.showPatches() })),
			kw("boot", "System image slots").do(func(c *cliCtx, _ []string) error { return c.showBoot() }),
			kw("software", "System software",
				kw("authenticity", "Keys that sign system images").do(func(c *cliCtx, _ []string) error { return c.showAuthenticity() })),
			kw("running-config", "Current operating configuration",
				kw("interface", "Show interface configuration",
					interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showRunningInterface(a[0]) })),
			).do(running),
			kw("tech-support", "Show system information for Tech-Support", techArchiveNode()).do(func(c *cliCtx, _ []string) error { return c.showTechSupport() }),
			kw("logging", "Show the contents of logging buffers", loggingShowNodes()...).do(func(c *cliCtx, _ []string) error { return c.showLoggingFull(200) }).preferred(),
			kw("startup-config", "Contents of startup configuration").do(func(c *cliCtx, _ []string) error { return c.showStartup() }),
		).with(cfgMgmtShowNodes()...).with(systemShowNodes()...).with(monitoringShowNodes()...).with(eemShowNodes()...).with(callHomeShowNodes()...).with(historyShowNode()).with(telemetryShowNodes()...).with(netconfShowNode(), gnmiShowNode()).with(portSecShowNodes()...).with(monitorShowNode(), stormShowNode(), oamShowNode(), vpcShowNode(), errDisableShowNode(), cdpShowNode(), udldShowNode()).with(dot1xShowNodes()...).with(subscriberShowNode()).with(macsecShowNodes()...).with(parserShowNode()).with(sflowShowNodes()...).with(ptpShowNode()).with(consistencyShowNodes()...).with( // archive, commit history, locks: cli_cfgmgmt.go
			kw("interfaces", "Interface status and configuration",
				kw("brief", "Brief summary").do(func(c *cliCtx, _ []string) error { return c.showInterfaces() }),
				kw("status", "Line status",
					kw("err-disabled", "Ports shut down by a protection feature").do(func(c *cliCtx, _ []string) error { return c.showErrDisabledPorts() }),
				).do(func(c *cliCtx, _ []string) error { return c.showInterfacesStatus() }),
				kw("private-vlan", "Private VLANs", kw("mapping", "Secondary VLANs mapped to VLAN interfaces").do(func(c *cliCtx, _ []string) error { return c.showPrivateVLANMapping() })),
				kw("description", "Interface description").do(func(c *cliCtx, _ []string) error { return c.showInterfacesDescription() }),
				kw("switchport", "Show interface switchport information",
					interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showSwitchport(a[0]) }),
				).do(func(c *cliCtx, _ []string) error { return c.showSwitchport("") }),
				interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showInterfaceDetail(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showInterfaceDetail("") }),
			kw("vlan", "VTP VLAN status",
				kw("brief", "VTP all VLAN status in brief").do(func(c *cliCtx, _ []string) error { return c.showVLAN(true, 0) }),
				kw("id", "VTP VLAN status by VLAN id", param("<1-4094>", "VLAN id").do(func(c *cliCtx, a []string) error {
					n, _ := strconv.Atoi(a[0])
					return c.showVLAN(false, n)
				})),
				kw("private-vlan", "Private VLANs, their ports and what was kept apart").do(func(c *cliCtx, _ []string) error { return c.showPrivateVLAN() }),
			).do(func(c *cliCtx, _ []string) error { return c.showVLAN(false, 0) }),
			stpShowNode(), // cli_stp.go
			kw("mac", "MAC configuration",
				kw("address-table", "MAC forwarding table",
					kw("vlan", "VLAN keyword", param("<1-4094>", "VLAN id").do(func(c *cliCtx, a []string) error {
						n, _ := strconv.Atoi(a[0])
						return c.showMACTable(n, "", "")
					})),
					kw("interface", "Interface keyword", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showMACTable(0, a[0], "") })),
					kw("dynamic", "Dynamic entries").do(func(c *cliCtx, _ []string) error { return c.showMACTable(0, "", "dynamic") }),
					kw("static", "Static entries").do(func(c *cliCtx, _ []string) error { return c.showMACTable(0, "", "static") }),
					macAddressNode(), // diagnostics (cli_diag.go)
				).do(func(c *cliCtx, _ []string) error { return c.showMACTable(0, "", "") }),
			),
			kw("etherchannel", "EtherChannel information",
				kw("summary", "One-line summary per channel-group").do(func(c *cliCtx, _ []string) error { return c.showEtherchannel() }),
				kw("detail", "Bonding mode, link monitoring and member state").do(func(c *cliCtx, _ []string) error { return c.showEtherchannelDetail() }), // interfaces area
			).do(func(c *cliCtx, _ []string) error { return c.showEtherchannel() }),
			kw("crypto", "Encryption information",
				kw("key", "Keys in the key store",
					kw("wireguard", "WireGuard keys").do(func(c *cliCtx, _ []string) error { return c.showWireGuardKeys() }),
					pkiMyPubKeyNode()), // PKI (cli_pki.go)
				ipsecShowNodes()[0], ipsecShowNodes()[1], ipsecShowNodes()[2], cryptoMapShowNode(), gkmShowNode(), // IPsec (cli_ipsec.go, cli_cmap.go)
				pkiShowNodes()),
			kw("wireguard", "WireGuard information", wireGuardShowNode(),
				kw("mesh", "Check local site advertisement", kw("paths", "Show WireGuard path health and AllowedIPs").do(func(c *cliCtx, _ []string) error { return c.showWGPaths() }), kw("relay", "Show the relay of this anchor: ports, limits, pairs").do(func(c *cliCtx, _ []string) error { return c.showWGRelay() }), kw("sites", "Show every known site with certificate expiry").do(func(c *cliCtx, _ []string) error { return c.showWGSites() })).do(func(c *cliCtx, _ []string) error { return c.showWGMesh() })).do(func(c *cliCtx, _ []string) error { return c.showWireGuard("") }),
			kw("pppoe", "PPPoE workers and kernel sessions",
				kw("server", "PPPoE server", kw("sessions", "Subscriber sessions: user, address, MAC, uptime").do(func(c *cliCtx, _ []string) error { return c.showPPPSessions() }))).do(showPPPoE), // pppoe_server.go

			kw("tunnel", "Tunnel interfaces and TCP MSS clamping", sixrdShowNode()).do(func(c *cliCtx, _ []string) error { return c.showTunnels() }), // tunnels area (cli_tunnel.go)
			dmvpnShowNode(), // tunnels area (cli_nhrp.go)
			kw("processes", "Router components and their health", processNodes()...).do(func(c *cliCtx, _ []string) error { return c.showProcesses() }),
			kw("lldp", "LLDP information",
				kw("neighbors", "LLDP neighbor information",
					kw("detail", "Show detailed information").do(func(c *cliCtx, _ []string) error { return c.showLLDPNeighbors(true, "") }),
					interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showLLDPNeighbors(false, a[0]) }),
				).do(func(c *cliCtx, _ []string) error { return c.showLLDPNeighbors(false, "") }),
			).do(func(c *cliCtx, _ []string) error { return c.showLLDP() }),
			kw("bridge", "Bridge Forwarding/Filtering Database").do(func(c *cliCtx, _ []string) error { return c.showBridge() }),
			kw("clock", "Display the system clock",
				kw("detail", "Display detailed information").do(func(c *cliCtx, _ []string) error { return c.showClock(true) }),
			).do(func(c *cliCtx, _ []string) error { return c.showClock(false) }), // system area (cli_system.go)
			kw("arp", "ARP table").do(func(c *cliCtx, _ []string) error { return c.runLocal("ip", "-4", "neighbor", "show") }),
			lispShowNode(), // cli_lisp.go
			kw("ip", "IP information",
				rsvpShowNode(), explicitPathsShowNode(), // cli_te.go
				lispIPShowNode("ipv4"),
				ddnsShowNode(),
				nhrpShowNode(),   // tunnels area (cli_nhrp.go)
				dnssecShowNode(), // dns_dnssec_api.go
				kw("interface", "IP interface status and configuration",
					kw("brief", "Brief summary of IP status and configuration").do(func(c *cliCtx, _ []string) error { return c.showInterfaces() }),
					interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showIPInterface(a[0]) }),
				).do(func(c *cliCtx, _ []string) error { return c.showIPInterface("") }),
				ipVRFShowNode(), // cli_consistency.go
				kw("http", "Web UI", kw("server", "HTTP server", kw("status", "Address, security and the VRFs it answers in").do(func(c *cliCtx, _ []string) error { return c.showIPHTTP() }))),
				kw("ssh", "Information on SSH").do(func(c *cliCtx, _ []string) error { return c.showIPSSH() }),
				kw("protocols", "IP routing protocol process parameters and statistics").do(func(c *cliCtx, _ []string) error { return c.showIPProtocols() }),
				ipSLAShowNode(), staticShowNode("ipv4"), pbrShowNode(false), // routing area (cli_track.go, cli_static.go)
				cefNodes("ipv4"),                                                                                       // diagnostics (diag_route.go)
				pimShowNodes(vrfNode)[0], pimShowNodes(vrfNode)[1], pimShowNodes(vrfNode)[2], pimShowNodes(vrfNode)[3], // cli_pim.go
				msdpShowNode(vrfNode),
				kw("arp", "IP ARP table").do(func(c *cliCtx, _ []string) error { return c.runLocal("ip", "-4", "neighbor", "show") }),
				kw("route", "IP routing table", append(routeCmds("ipv4"), vrfNode(func() *cliNode {
					return kw("", "", routeCmds("ipv4")...).do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv4", "") })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv4", "") }),
				kw("bgp", "BGP information", append(bgpFamily("ipv4-unicast"), neighbors("ipv4-unicast"), vrfNode(func() *cliNode {
					return kw("", "", append(bgpFamily("ipv4-unicast"), neighbors("ipv4-unicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") })
				}))...).
					do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
				eigrpShowNode(false), // eigrp_status.go
				kw("rip", "RIP information", append(ripShowNodes(false), vrfNode(func() *cliNode { // rip_status.go
					return kw("", "", ripShowNodes(false)...).do(func(c *cliCtx, _ []string) error { return c.showRIPSummary(false) })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showRIPSummary(false) }),
				kw("ospf", "OSPF information", append(flexShowNodes("ospf", append(ospfShowNodes(), srIGPShowNode("ospf"))), vrfNode(func() *cliNode { // instances in VRFs (igp_vrf.go)
					return kw("", "", ospfShowNodes()...).do(func(c *cliCtx, _ []string) error { return c.showOSPF() })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showOSPF() }),
				dhcpShowNode(),
				udpForwardShowNode(), // services (udp_forward.go)
				prefixList(false),
				aclShowNode("access-lists", "ip"), // firewall (cli_fw.go)
				natShowNode(),
				nbarShowNode(), // nbar_unit.go
			),
			utdShowNode(), // intrusion detection (cli_utd.go)
			kw("bfd", "Bidirectional Forwarding Detection",
				kw("peers", "BFD peers",
					kw("brief", "Brief peer list").do(func(c *cliCtx, _ []string) error { return c.showBFDBrief() }),
					kw("counters", "Packet and event counters").do(func(c *cliCtx, _ []string) error { return c.showBFDCounters() }),
				).do(func(c *cliCtx, _ []string) error { return c.showBFDPeers("") }),
				kw("peer", "One BFD peer",
					param("WORD", "Peer address").do(func(c *cliCtx, t []string) error { return c.showBFDPeers(t[len(t)-1]) })),
			),
			kw("ipv6", "IPv6 information",
				lispIPShowNode("ipv6"),
				pim6ShowNodes(vrfNode)[0], pim6ShowNodes(vrfNode)[1], pim6ShowNodes(vrfNode)[2], pim6ShowNodes(vrfNode)[3], // cli_pim6.go
				dhcp6ShowNode(),     // DHCP area: bindings, statistics, relay (cli_dhcp6pd.go)
				localPoolShowNode(), // DHCP area: ipv6 local pool
				kw("interface", "IPv6 interface status and configuration", // iface_ipv6.go
					kw("brief", "Brief summary of IPv6 status and configuration",
						kw("vrf", "Interfaces in one VRF", param("WORD", "VRF name").do(func(c *cliCtx, a []string) error { return c.showIPv6InterfaceBrief(a[0]) })),
					).do(func(c *cliCtx, _ []string) error { return c.showIPv6InterfaceBrief("") }),
					kw("vrf", "Interfaces in one VRF", param("WORD", "VRF name").do(func(c *cliCtx, a []string) error { return c.showIPv6Interface("", a[0]) })),
					interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showIPv6Interface(a[0], "") }),
				).do(func(c *cliCtx, _ []string) error { return c.showIPv6Interface("", "") }),
				kw("neighbors", "IPv6 neighbor table").do(func(c *cliCtx, _ []string) error { return c.runLocal("ip", "-6", "neighbor", "show") }),
				prefixList(true),
				aclShowNode("access-list", "ipv6"), // firewall (cli_fw.go)
				kw("route", "IPv6 routing table", append(routeCmds("ipv6"), vrfNode(func() *cliNode {
					return kw("", "", routeCmds("ipv6")...).do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv6", "") })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showRoutes("ipv6", "") }),
				eigrpShowNode(true), // eigrp_status.go
				kw("rip", "RIPng information", append(ripShowNodes(true), vrfNode(func() *cliNode { // rip_status.go
					return kw("", "", ripShowNodes(true)...).do(func(c *cliCtx, _ []string) error { return c.showRIPSummary(true) })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showRIPSummary(true) }),
				kw("ospf", "OSPFv3 information", append(flexShowNodes("ospf6", ospf6ShowNodes()), vrfNode(func() *cliNode {
					return kw("", "", ospf6ShowNodes()...).do(func(c *cliCtx, _ []string) error { return c.showOSPF6() })
				}))...).do(func(c *cliCtx, _ []string) error { return c.showOSPF6() }),
				kw("ra", "Router advertisement status").do(func(c *cliCtx, _ []string) error { return c.showRA() }),
				staticShowNode("ipv6"), pbrShowNode(true), // routing area (cli_static.go, cli_pbr.go)
				cefNodes("ipv6"), // diagnostics (diag_route.go)
			),
			ospfv3ShowNode(), // cli_ospfv3.go
			kw("bgp", "BGP information",
				kw("summary", "Summary of BGP neighbor status (all address families)").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary() }),
				kw("all", "All address families", kw("summary", "Summary of BGP neighbor status per address family").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary() })),
				neighbors("ipv4-unicast"), bgpPeerGroupShowNode(),
				bgpVPNShow("vpnv4", "ipv4-vpn", neighbors), bgpVPNShow("vpnv6", "ipv6-vpn", neighbors), // cli_mpls.go
				kw("ipv4", "Address family",
					kw("unicast", "Address Family modifier", append(bgpFamily("ipv4-unicast"), neighbors("ipv4-unicast"), bgpLabelsNode("ipv4-unicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
					kw("flowspec", "Flow Specification", kw("summary", "FlowSpec summary").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary("ipv4-flowspec") })).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-flowspec", "") }), bgpMVPNNode(famMVPN4), bgpSRPolicyNode(famSRPol4), kw("multicast", "Address Family modifier", append(bgpFamily("ipv4-multicast"), neighbors("ipv4-multicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-multicast", "") }),
					kw("vpn", "VPN Address Family modifier", append(bgpFamily("ipv4-vpn"), neighbors("ipv4-vpn"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-vpn", "") }),
				).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
				kw("ipv6", "Address family",
					kw("unicast", "Address Family modifier", append(bgpFamily("ipv6-unicast"), neighbors("ipv6-unicast"), bgpLabelsNode("ipv6-unicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-unicast", "") }),
					kw("flowspec", "Flow Specification", kw("summary", "FlowSpec summary").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary("ipv6-flowspec") })).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-flowspec", "") }), bgpMVPNNode(famMVPN6), bgpSRPolicyNode(famSRPol6), kw("multicast", "Address Family modifier", append(bgpFamily("ipv6-multicast"), neighbors("ipv6-multicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-multicast", "") }),
					kw("vpn", "VPN Address Family modifier", append(bgpFamily("ipv6-vpn"), neighbors("ipv6-vpn"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-vpn", "") }),
				).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-unicast", "") }),
				vrfNode(func() *cliNode {
					return kw("", "",
						kw("summary", "Summary of BGP neighbor status").do(func(c *cliCtx, _ []string) error { return c.showBGPSummary("ipv4-unicast", "ipv6-unicast") }),
						neighbors("ipv4-unicast"), bgpPeerGroupShowNode(),
						kw("ipv4", "Address family",
							kw("unicast", "Address Family modifier", append(bgpFamily("ipv4-unicast"), neighbors("ipv4-unicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
						).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
						kw("ipv6", "Address family",
							kw("unicast", "Address Family modifier", append(bgpFamily("ipv6-unicast"), neighbors("ipv6-unicast"))...).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-unicast", "") }),
						).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv6-unicast", "") }),
					).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") })
				}),
				kw("l2vpn", "Layer 2 VPN address family",
					kw("evpn", "Ethernet VPN", bgpFamily("l2vpn-evpn")...).do(func(c *cliCtx, _ []string) error { return c.showBGP("l2vpn-evpn", "") }),
					bgpVPLSNode(),
				),
				bgpLSShowNode(neighbors), // cli_bgpls.go
				commList("community-list", "List community-list"),
				commList("large-community-list", "List large-community list"),
				commList("extcommunity-list", "List extended-community list"),
				kw("as-path-access-list", "List AS path access lists",
					param("WORD", "AS path access list name").do(func(c *cliCtx, a []string) error { return c.showCommList("as-path", a[0]) }),
				).do(func(c *cliCtx, _ []string) error { return c.showCommList("as-path", "") }),
			).do(func(c *cliCtx, _ []string) error { return c.showBGP("ipv4-unicast", "") }),
			trackShowNode(), // routing area (cli_track.go)
			kw("vrf", "VRF information",
				kw("detail", "Detailed VRF information").do(func(c *cliCtx, _ []string) error { return c.showVRF(true) }),
				vrfLeaksShowNode(), // protocols area (cli_vrfleak.go)
			).do(func(c *cliCtx, _ []string) error { return c.showVRF(false) }),
			kw("route-map", "route-map information",
				param("WORD", "route-map name").do(func(c *cliCtx, a []string) error { return c.showRouteMap(a[0]) }),
			).do(func(c *cliCtx, _ []string) error { return c.showRouteMap("") }),
			kw("firewall", "Firewall and NAT ruleset", fwAccelShowNode(), fwExplainNode(), fwShadowedNode()).do(func(c *cliCtx, _ []string) error { return c.showFirewall() }),
			objectGroupShowNode(), // firewall (cli_fw.go)
			addrListShowNode(),    // firewall: address lists (cli_addrlist.go)
			kw("tftp-server", "TFTP server files and statistics").do(func(c *cliCtx, _ []string) error { return c.showTFTP() }), // tftp.go
			// sysctl.go
			kw("sysctl", "Configured kernel parameters and their values").do(func(c *cliCtx, _ []string) error { return c.showSysctl() }),
			aclShowNode("access-lists", ""), zoneShowNodes()[0], zoneShowNodes()[1],
			qosPolicyMapShow(zoneShowNodes()[2]), qosClassMapShow(), // QoS area (cli_qos.go)
			nat64ShowNode(),
			nat66ShowNode(),
			conntrackShowNode(),
			kw("wan", "Internet uplink status", wanShowNodes()...).do(func(c *cliCtx, _ []string) error { return c.showKV("/api/wan") }),
			vrrpShowNode(),     // HA (cli_ha.go)
			standbyShowNode(),  // HSRP (cli_hsrp.go)
			keyChainShowNode(), // protocols area (keychain.go)
			// HA (cli_redundancy.go)
			redundancyShowNode(),
			dnsShowNode(),
			hostsShowNode(),
			dhcpShowNode(),
			srShowNode(), // cli_sr.go
			kw("mpls", "MPLS information", append(append(mplsShowNodes(), mplsFwdShowNodes()...), l2transportShowNode(), teShowNode())...),
			vppShowNode(),
			l2vpnShowNode(),
			mvpnShowNode(),                     // mvpn_unit.go
			l2tpShowNode(), xconnectShowNode(), // cli_l2tp.go
			vpdnShowNode(), // cli_vpdn.go
			pppShowNode(),  // ppp_aaa_unit.go
			bridgeDomainShowNode(),
			fabricShowNode(), // cli_evpn_irb.go
			kw("evpn", "EVPN information",
				arpCacheShowNode(), evpnDuplicateShowNode(), multisiteShowNode(),
				esShowNode("es"), esEVIShowNode(), l2NHShowNode(), // multihoming (cli_evpn_mh.go)
				kw("vni", "VNI information").do(func(c *cliCtx, _ []string) error { return c.showEVPNVNI() }),
				kw("mac", "MAC addresses", kw("vni", "VNI", kw("all", "All VNIs").do(func(c *cliCtx, _ []string) error { return c.showEVPNMAC() }))).do(func(c *cliCtx, _ []string) error { return c.showEVPNMAC() }),
			),
			kw("isis", "IS-IS information", append(flexShowNodes("isis", append(isisShowNodes(), srIGPShowNode("isis", isisSRv6ShowNode()))), vrfNode(func() *cliNode { return kw("", "", isisShowNodes()...) }))...),
			eigrpFamilyShowNode(), // eigrp_status.go
			kw("babel", "Babel information", append(babelShowNodes(), vrfNode(func() *cliNode { // babel_status.go
				return kw("", "", babelShowNodes()...).do(func(c *cliCtx, _ []string) error { return c.showBabel() })
			}))...).do(func(c *cliCtx, _ []string) error { return c.showBabel() }),
		).with(diagShowNodes()...), // diagnostics (cli_diag.go)
		kw("configure", "Enter configuration mode",
			kw("terminal", "Configure from the terminal", configureTerminalNodes()...).do(func(c *cliCtx, _ []string) error { return c.configure() }),
		).with(configureNodes()...).do(func(c *cliCtx, _ []string) error { return c.configure() }),
		rollbackNode(), eraseNode(), moreNode(), archiveExecNode(), // cli_cfgmgmt.go
		cryptoNode(),
		teExecNode(),         // cli_te.go
		redundancyExecNode(), // HA (cli_cfgsync.go)
		kw("write", "Write running configuration to memory",
			kw("memory", "Write to NV memory").do(func(c *cliCtx, _ []string) error { return c.writeMemory() }),
			kw("erase", "Erase the startup configuration").do(func(c *cliCtx, _ []string) error { return c.eraseStartup() }),
		).do(func(c *cliCtx, _ []string) error { return c.writeMemory() }),
		kw("copy", "Copy from one file to another",
			kw("running-config", "Copy from current system configuration",
				kw("startup-config", "Copy to startup configuration").do(func(c *cliCtx, _ []string) error { return c.writeMemory() }),
				copyRunningFile(),
			),
			copyStartupNode(),
			param("WORD", "Image to copy: http(s)://..., usb:NAME, cdrom:NAME or a path; or a configuration file",
				kw("running-config", "Merge the file into the running configuration").do(func(c *cliCtx, a []string) error { return c.copyConfig(a[0], "running-config") }),
				kw("startup-config", "Make the file the startup configuration").do(func(c *cliCtx, a []string) error { return c.copyConfig(a[0], "startup-config") }),
				param("WORD", "flash: or flash:NAME").do(func(c *cliCtx, a []string) error { return c.copyFile(a) })),
		),
		kw("clear", "Reset functions",
			clearConfigLockNode(),
			cfgSyncClearNode(), // HA (cli_cfgsync.go)
			pppoeClearNode(),   // PPPoE server (cli_pki.go)
			// port security (cli_portsec.go)
			portSecClearNode(),
			mkaClearNode(),        // MACsec (cli_macsec.go)
			subscriberClearNode(), // subscriber_show.go
			dot1xClearNode(),      // port access control (cli_dot1x.go)
			errDisableClearNode(), // errdisable.go
			cdpClearNode(),        // cdp.go
			oamClearNode(),        // Ethernet OAM (cli_cfm.go)
			stpClearNode(),
			ipsecClearNode(), // IPsec (cli_ipsec.go)
			evpnClearNode(),  // cli_evpn_irb.go
			evpnMcastClearNode(),
			babelClearNode(), // babel_status.go
			isisClearNode(),  // isis_opts.go
			l2tpClearNode(),  // cli_l2tp.go
			vpdnClearNode(),  // cli_vpdn.go
			kw("ip", "IP",
				kw("bgp", "Clear BGP connections", clearTargets()...),
				dhcpClearNode(),
				natClearNode(),
				nbarClearNode(), // nbar_unit.go
				nhrpClearNode(), // tunnels area (cli_nhrp.go)
				ospfClearNode(), // ospf_show.go
				lispClearCacheNode("ipv4"),
				msdpClearNode(),
				eigrpClearNode(false), // eigrp_status.go
			),
			kw("ipv6", "IPv6", clearIPv6ACLNode(), dhcp6ClearNode(), clearIPv6OSPFNode(), eigrpClearNode(true), lispClearCacheNode("ipv6")), // firewall (cli_fw.go), DHCP area
			clearACLNodes()[0], clearACLNodes()[1],
			ospfv3ClearNode(), // cli_ospfv3.go
			lispClearNode(),   // cli_lisp.go
			dnsClearNode(),
			nat66ClearNode(),
			meshClearNode(), // wgmesh_enroll_mesh.go
			objectGroupClearNode(),
			conntrackClearNode(),
			loggingClearNode(), // system area (cli_system.go)
			callHomeClearNode(),
			historyClearNode(),
			utdClearNode(),
		),
		clockExecNode(),
		ptpExecNode(), // cli_ptp.go
		ciscoTop()[0], ciscoTop()[1],
		kw("terminal", "Set terminal line parameters", kw("length", "Set number of lines on a screen", param("<0-512>", "Number of lines").do(func(*cliCtx, []string) error { return nil }))),
		ligNode(), // cli_lisp.go
		apiNode(), // tools over SSH (cli_api.go)
		kw("exit", "Exit from the EXEC").do(func(*cliCtx, []string) error { return errExit }),
		kw("quit", "Exit from the EXEC").do(func(*cliCtx, []string) error { return errExit }),
	).with(systemCommands()...).with(diagExecNodes()...).with(eemExecNodes()...).with(addrListExecNode(), utdExecNode(), dnsBlockExecNode(), dot1xExecNode()).with(callHomeExecNodes()...).with(udldResetNode())))) // LAN guard: cli_languard.go // event manager: cli_eem.go // interfaces area (cli_iface.go); diagnostics (cli_diag.go)
}

var errExit = errors.New("exit")

// ---------------------------------------------------------------- parser

type cliError struct {
	msg string
	pos int // byte offset in the line for the '^' marker, -1 if none
}

func (e *cliError) Error() string { return e.msg }

func matchChildren(n *cliNode, tok string) []*cliNode {
	var exact, prefix, params []*cliNode
	for _, ch := range n.children {
		switch {
		case ch.param:
			if ch.word == "*" {
				if tok == "*" {
					exact = append(exact, ch)
				}
				continue
			}
			if paramValid(ch.word, tok) {
				params = append(params, ch)
			}
		case ch.word == tok, ch.fold && strings.EqualFold(ch.word, tok):
			exact = append(exact, ch)
		case ch.fold && len(tok) <= len(ch.word) && strings.EqualFold(ch.word[:len(tok)], tok):
			prefix = append(prefix, ch)
		case strings.HasPrefix(ch.word, strings.ToLower(tok)):
			prefix = append(prefix, ch)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	if len(prefix) > 1 {
		for _, p := range prefix {
			if p.pref {
				return []*cliNode{p}
			}
		}
	}
	if len(prefix) > 0 {
		return prefix
	}
	return params
}

type token struct {
	s   string
	pos int
}

func tokenize(line string) []token {
	var out []token
	i := 0
	for i < len(line) {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		start := i
		for i < len(line) && line[i] != ' ' {
			i++
		}
		if i > start {
			out = append(out, token{line[start:i], start})
		}
	}
	return out
}

// parse resolves a command line to a node and its parameter arguments.
func parse(root *cliNode, line string) (*cliNode, []string, error) {
	n, _, args, err := parseCanon(root, line, false)
	return n, args, err
}

// parseCanon resolves a line against a grammar. canon is the line with every
// keyword expanded to its full form; args holds just the parameter values.
// With partial, an incomplete command is accepted ("no neighbor 1.2.3.4").
func parseCanon(root *cliNode, line string, partial bool) (*cliNode, []string, []string, error) {
	toks := tokenize(line)
	n := root
	var args, canon []string
	for _, t := range toks {
		m := matchChildren(n, t.s)
		switch {
		case len(m) == 0:
			if err := noIKEv1(canon, t.s); err != nil {
				return nil, nil, nil, err
			}
			return nil, nil, nil, &cliError{"% Invalid input detected at '^' marker.", t.pos}
		case len(m) > 1:
			return nil, nil, nil, &cliError{fmt.Sprintf("%% Ambiguous command:  \"%s\"", strings.TrimSpace(line)), -1}
		}
		n = m[0]
		if n.param && n.word == "LINE" { // free text: the rest of the line
			rest := strings.TrimSpace(line[t.pos:])
			args = append(args, rest)
			canon = append(canon, rest)
			break
		}
		if n.param {
			args = append(args, t.s)
			canon = append(canon, t.s)
		} else {
			canon = append(canon, n.word)
		}
	}
	if n.run == nil && n.apply == nil && !(partial && n != root) {
		return nil, nil, nil, &cliError{"% Incomplete command.", -1}
	}
	return n, canon, args, nil
}

// help lists completions for a line ending in "?".
func help(root *cliNode, line string) []string {
	partial := ""
	if !strings.HasSuffix(line, " ") && line != "" {
		toks := tokenize(line)
		partial = toks[len(toks)-1].s
		line = line[:toks[len(toks)-1].pos]
	}
	n := root
	for _, t := range tokenize(line) {
		m := matchChildren(n, t.s)
		if len(m) != 1 {
			return []string{"% Unrecognized command"}
		}
		n = m[0]
	}
	var out []string
	w := 0
	for _, ch := range n.children {
		if partial == "" || strings.HasPrefix(strings.ToLower(ch.word), strings.ToLower(partial)) {
			w = max(w, len(ch.word))
		}
	}
	for _, ch := range n.children {
		if partial == "" || strings.HasPrefix(strings.ToLower(ch.word), strings.ToLower(partial)) {
			out = append(out, fmt.Sprintf("  %-*s  %s", w, ch.word, ch.help))
		}
	}
	for _, ch := range n.children {
		if ch.newIface {
			for _, s := range newInterfaceTypes {
				if strings.HasPrefix(strings.ToLower(s.name), strings.ToLower(partial)) {
					out = append(out, fmt.Sprintf("  %-*s  %s", w, s.name, s.help))
				}
			}
		}
	}
	if (n.run != nil || n.apply != nil) && partial == "" {
		out = append(out, fmt.Sprintf("  %-*s", w, "<cr>"))
	}
	return out
}

// ---------------------------------------------------------------- driver

func runCLI(args []string) int {
	api := apiAddress()
	var cmds []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-c":
			if i+1 < len(args) {
				cmds = append(cmds, args[i+1])
				i++
			}
		case "-a", "--api":
			if i+1 < len(args) {
				api = args[i+1]
				i++
			}
		}
	}
	c := &cliCtx{api: api, out: os.Stdout, host: "router"}
	netconf := len(cmds) == 1 && cmds[0] == ncShellCommand // sshd's subsystem (netconf_unit.go)
	if netconf {
		c.out = os.Stderr // only NETCONF may be on standard output
	}
	if !c.aaaStart() { // AAA area: exec authorization and accounting (cli_aaa.go)
		return 1
	}
	defer c.aaaStop()
	if netconf {
		return c.runNetconfSession(os.Stdin, os.Stdout)
	}
	if cliAAA.hosted.Load() { // roles: the daemon runs this user's CLI (cli_attach.go)
		return c.runAttached(cmds)
	}
	c.refreshNaming()
	var sys map[string]any
	if err := c.get("/api/system", &sys); err == nil {
		if h, ok := sys["hostname"].(string); ok && h != "" {
			c.host = h
		}
	}
	root := cliTree()
	if len(cmds) > 0 {
		// -c commands are a script: "configure terminal" consumes the following ones
		c.readLine = func(string) (string, error) {
			if len(cmds) == 0 {
				return "", io.EOF
			}
			l := cmds[0]
			cmds = cmds[1:]
			return l, nil
		}
		c.pending = func() bool { return len(cmds) > 0 }
		c.body = os.Stdin
		return c.script(root)
	}
	fd := int(os.Stdin.Fd())
	if restore, err := makeRaw(fd); err == nil {
		restore()
		fmt.Fprintf(c.out, "\n%s - bgprouter CLI. Type '?' for help, Tab to complete.\n\n", c.host)
		c.idle = c.startSession() // system area (cli_system.go)
		c.restore = restore
		return c.interactive(root, fd)
	}
	// piped input: one command per line, no prompts
	sc := bufio.NewScanner(os.Stdin)
	c.readLine = func(string) (string, error) {
		if !sc.Scan() {
			return "", io.EOF
		}
		return sc.Text(), nil
	}
	c.pending = func() bool { return true } // piped input: apply when it ends
	return c.script(root)
}

// script runs commands from c.readLine until EOF; the exit status is 1 if any failed.
func (c *cliCtx) script(root *cliNode) int {
	rc := 0
	for {
		line, err := c.readLine("")
		if err != nil {
			return rc
		}
		if strings.HasSuffix(line, "?") {
			for _, l := range help(root, strings.TrimSuffix(line, "?")) {
				fmt.Fprintln(c.out, l)
			}
			continue
		}
		if err := c.exec(root, line); errors.Is(err, errExit) {
			return rc
		} else if err != nil {
			rc = 1
		}
	}
}

// interactive runs the CLI on a terminal with full line editing.
func (c *cliCtx) interactive(root *cliNode, fd int) int {
	var last atomic.Int64
	last.Store(sinceStart(time.Now()))
	idleWatch(&last, c.idle, c.out, c.restore)
	ed := newLineEditor(activityReader{os.Stdin, &last}, c.out)
	ed.raw = func() (func(), error) { return makeRaw(fd) }
	ed.width = func() int { return termWidth(int(os.Stdout.Fd())) }
	c.attachEditor(ed, root)
	if home, err := os.UserHomeDir(); err == nil {
		ed.loadHistory(filepath.Join(home, ".bgprouter_history"))
	}
	for {
		line, err := ed.ReadLine(c.host + c.promptChar() + " ")
		if err != nil {
			return 0
		}
		if err := c.exec(root, line); errors.Is(err, errExit) {
			return 0
		}
	}
}

// attachEditor wires help, completion and Ctrl-Z to the current mode.
func (c *cliCtx) attachEditor(ed *lineEditor, root *cliNode) {
	cur := func() *cliNode {
		if c.cur != nil {
			return c.cur
		}
		return root
	}
	ed.help = func(line string) []string {
		if c.remote != nil {
			return c.remote.help(line)
		}
		return help(cur(), line)
	}
	ed.complete = func(line string) (string, []string) {
		if c.remote != nil {
			return c.remote.complete(line)
		}
		return completeWithInterfaces(cur(), line, c.interfaceNames, c.vrfNames)
	}
	ed.ctrlZ = func() string {
		if c.cur != nil || c.remote != nil && c.remote.at.Config {
			return "end"
		}
		return ""
	}
	c.readLine = ed.ReadLine
	c.editor = ed
	c.pending = func() bool { return ed.in.Buffered() > 0 }
}

// complete extends the last (partial) word of line to the longest unambiguous
// keyword prefix, adding a space once the word is complete. When the word is
// ambiguous it returns line unchanged plus the candidate keywords.
func complete(root *cliNode, line string) (string, []string) {
	return completeWithInterfaces(root, line, nil)
}
func completeWithInterfaces(root *cliNode, line string, names func() []string, vrfs ...func() []string) (string, []string) {
	base, partial := line, ""
	if line != "" && !strings.HasSuffix(line, " ") {
		toks := tokenize(line)
		last := toks[len(toks)-1]
		base, partial = line[:last.pos], last.s
	}
	n := root
	for _, t := range tokenize(base) {
		m := matchChildren(n, t.s)
		if len(m) != 1 {
			return line, nil
		}
		n = m[0]
	}
	lp := strings.ToLower(partial)
	var cands []string
	var interfaces, stems bool
	for _, ch := range n.children {
		interfaces = interfaces || ch.interfaceArg
		stems = stems || ch.newIface
		if ch.param {
			continue
		}
		word := strings.ToLower(ch.word) // "Null0" and "HTTP" can be typed in either case
		if word == lp && lp != "" {
			return base + ch.word + " ", nil // exact keyword wins, as in parse
		}
		if strings.HasPrefix(word, lp) {
			cands = append(cands, ch.word)
		}
	}
	if interfaces && names != nil {
		for _, name := range names() {
			if interfacePrefix(name, lp) {
				cands = append(cands, name)
			}
		}
	}
	if len(vrfs) > 0 && slices.ContainsFunc(n.children, func(ch *cliNode) bool { return ch.vrfArg }) {
		for _, name := range vrfs[0]() {
			if strings.HasPrefix(name, partial) {
				cands = append(cands, name)
			}
		}
	}
	if stems && len(cands) == 0 { // an existing interface wins; its type stem is for a new one
		for _, s := range newInterfaceTypes {
			if strings.HasPrefix(strings.ToLower(s.name), lp) {
				cands = append(cands, s.name)
			}
		}
	}
	sort.Strings(cands)
	cands = slices.Compact(cands)
	switch len(cands) {
	case 0:
		return line, nil
	case 1:
		if slices.ContainsFunc(newInterfaceTypes, func(s ifaceType) bool { return s.name == cands[0] }) {
			return base + cands[0], nil // the number comes next
		}
		return base + cands[0] + " ", nil
	}
	lcp := cands[0]
	for _, w := range cands[1:] {
		for !strings.HasPrefix(w, lcp) {
			lcp = lcp[:len(lcp)-1]
		}
	}
	if len(lcp) > len(lp) {
		return base + lcp, cands
	}
	return line, cands
}

func (c *cliCtx) exec(root *cliNode, line string) error {
	if strings.TrimSpace(line) == "" {
		return nil
	}
	cmd, op, arg, perr := splitPipe(line)
	if perr != nil {
		fmt.Fprintln(c.out, perr)
		return perr
	}
	if op != "" {
		return c.runFiltered(func() error { return c.exec(root, cmd) }, op, arg)
	}
	line = c.nameLine(cmd) // gi0/0/1 and eth1 both mean what the router calls the port
	c.line = line
	if c.hosted != nil { // roles: what the session cannot use does not exist (cli_host.go)
		root = c.hosted.execTree(root, line)
	}
	n, canon, args, err := parseCanon(root, line, false)
	if err == nil && c.hosted != nil {
		var done func()
		if done, err = c.hosted.admit(root, canon); err == nil {
			defer done()
			c.line = strings.Join(canon, " ") // in full: abbreviations were resolved without the hidden words
		}
	}
	if err != nil {
		var ce *cliError
		if errors.As(err, &ce) && ce.pos >= 0 {
			fmt.Fprintf(c.out, "%s\n%s^\n", line, strings.Repeat(" ", ce.pos))
		}
		fmt.Fprintln(c.out, err)
		return err
	}
	if err := c.aaaAuthorize(line, "exec"); err != nil { // AAA area: command authorization (cli_aaa.go)
		fmt.Fprintf(c.out, "%% %v\n", err)
		return err
	}
	if err := n.run(c, args); err != nil {
		if !errors.Is(err, errExit) && !errors.Is(err, errAnswered) {
			fmt.Fprintf(c.out, "%% %v\n", err)
		}
		return err
	}
	return nil
}

func (c *cliCtx) get(path string, v any) error {
	cl, base := c.client(cliTimeout)
	resp, err := cl.Get(base + c.apiPath(path))
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(b)))
	}
	if c.cisco { // interface names come back as GigabitEthernet0/0/1
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		return json.Unmarshal(ifaceJSONToCisco(b), v)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func (c *cliCtx) post(path string) error {
	cl, base := c.client(cliTimeout)
	req, err := http.NewRequest(http.MethodPost, base+c.apiPath(path), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(b)))
	}
	return nil
}

func (c *cliCtx) tab() *tabwriter.Writer { return tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0) }

// ---------------------------------------------------------------- show commands

func (c *cliCtx) showVersion() error {
	var sys struct {
		Hostname, RouterID, Version, Uptime, GoVersion string
		Protocols                                      []string
	}
	if err := c.get("/api/system", &sys); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "bgprouter Software, Version %s (%s)\n", sys.Version, sys.GoVersion)
	fmt.Fprintf(c.out, "%s uptime is %s\n", sys.Hostname, sys.Uptime)
	var boot BootStatus
	if c.get("/api/system/boot", &boot) == nil {
		fmt.Fprintf(c.out, "System image %s, running from slot %s\n", boot.Versions[boot.Slot], boot.Slot)
	}
	fmt.Fprintf(c.out, "Router ID %s\n", sys.RouterID)
	fmt.Fprintf(c.out, "Routing protocols enabled: %s\n", strings.Join(sys.Protocols, ", "))
	c.showVersionSystem() // system area (cli_system.go)
	return nil
}

type ifaceView struct {
	Physical bool `json:"physical"`

	Name  string   `json:"name"`
	Index int      `json:"index"`
	Up    bool     `json:"up"`
	MTU   int      `json:"mtu"`
	MAC   string   `json:"mac"`
	Addrs []string `json:"addrs"`
	Oper  string   `json:"oper,omitempty"` // kernel operstate: up, down, unknown, ...
	// packet counters from the kernel (Linux)
	RxPackets uint64 `json:"rx_packets,omitempty"`
	RxBytes   uint64 `json:"rx_bytes,omitempty"`
	RxErrors  uint64 `json:"rx_errors,omitempty"`
	RxDropped uint64 `json:"rx_dropped,omitempty"`
	TxPackets uint64 `json:"tx_packets,omitempty"`
	TxBytes   uint64 `json:"tx_bytes,omitempty"`
	TxErrors  uint64 `json:"tx_errors,omitempty"`
	TxDropped uint64 `json:"tx_dropped,omitempty"`
	// interfaces area (iface_stats.go): error counters, link settings, rates, history
	RxCRCErrors    uint64 `json:"rx_crc_errors,omitempty"`
	RxFrameErrors  uint64 `json:"rx_frame_errors,omitempty"`
	RxOverErrors   uint64 `json:"rx_over_errors,omitempty"`
	RxMulticast    uint64 `json:"rx_multicast,omitempty"`
	Collisions     uint64 `json:"collisions,omitempty"`
	Speed          int    `json:"speed,omitempty"` // Mb/s, when the driver reports it
	Duplex         string `json:"duplex,omitempty"`
	Autoneg        bool   `json:"autoneg,omitempty"`
	LinkNote       string `json:"link_note,omitempty"` // a link setting that is not in effect, and why
	InBitsPerSec   uint64 `json:"in_bps,omitempty"`    // five-minute averages
	OutBitsPerSec  uint64 `json:"out_bps,omitempty"`
	InPktsPerSec   uint64 `json:"in_pps,omitempty"`
	OutPktsPerSec  uint64 `json:"out_pps,omitempty"`
	Cleared        bool   `json:"cleared,omitempty"`          // "clear counters" was used
	ClearedSecs    int64  `json:"cleared_secs,omitempty"`     // since then
	Flaps          int    `json:"flaps,omitempty"`            // link down events seen
	LinkChanged    bool   `json:"link_changed,omitempty"`     // a link change was seen since the router started
	LastChangeSecs int64  `json:"last_change_secs,omitempty"` // since then
	// show ipv6 interface (iface_ipv6.go): the VRF from the configuration, the kernel's IPv6 state
	VRF  string     `json:"vrf,omitempty"`
	IPv6 *ifaceIPv6 `json:"ipv6,omitempty"`
}

func (c *cliCtx) showInterfaces() error {
	var ifs []ifaceView
	if err := c.get("/api/interfaces", &ifs); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Interface\tIP-Address\tStatus\tProtocol\tMTU")
	for _, i := range ifs {
		st := "down"
		if i.Up {
			st = "up"
		}
		addr := "unassigned"
		if len(i.Addrs) > 0 {
			addr = i.Addrs[0]
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", i.Name, addr, st, st, i.MTU)
		for _, a := range i.Addrs[min(1, len(i.Addrs)):] {
			fmt.Fprintf(w, "\t%s\t\t\t\n", a)
		}
	}
	return w.Flush()
}

type routeView struct {
	Route
	Iface string `json:"interface"`
}

func (c *cliCtx) showOSPF() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, " Routing Process \"ospf\" with ID %s\n", st.RouterID)
	role := ""
	switch {
	case st.ABR && st.ASBR:
		role = " It is an area border and autonomous system boundary router"
	case st.ABR:
		role = " It is an area border router"
	case st.ASBR:
		role = " It is an autonomous system boundary router"
	}
	if role != "" {
		fmt.Fprintf(c.out, "%s\n", role)
	}
	ospfQoLLines(c.out, st.DefaultOriginate, st.MaxMetric) // protocols area (ios_protocols.go)
	ospfPELines(c, st.PE)                                  // ospf_pe.go
	ospf2OptLines(c, st.Options)                           // ospf2_opts.go
	igpGRLines(c.out, st.GR)                               // ios_igpgr.go
	ospfSPFLines(c, st.SPF)                                // ospf_throttle.go
	if len(st.Areas) == 0 {
		fmt.Fprintf(c.out, " Area %s: %d interfaces, %d neighbors, %d LSAs, %d routes\n",
			st.Area, len(st.Interfaces), len(st.Neighbors), len(st.LSDB), len(st.Routes))
		return nil
	}
	fmt.Fprintf(c.out, " %d neighbors, %d LSAs, %d routes\n", len(st.Neighbors), len(st.LSDB), len(st.Routes))
	for _, a := range st.Areas {
		fmt.Fprintf(c.out, "  Area %s (%s): %d interfaces", a.ID, a.Type, a.Interfaces)
		if a.Ranges > 0 {
			fmt.Fprintf(c.out, ", %d ranges", a.Ranges)
		}
		fmt.Fprintln(c.out)
	}
	return nil
}

func (c *cliCtx) showOSPFInterfaces(only string) error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	for _, i := range st.Interfaces {
		if only != "" && !strings.EqualFold(i.Name, c.nameLine(only)) {
			continue
		}
		if c.ospfDownIface(i, orStr(i.Area, st.Area)) {
			continue
		}
		fmt.Fprintf(c.out, "%s is up, line protocol is up\n", i.Name)
		if i.Unnumbered { // as IOS prints an unnumbered interface
			fmt.Fprintf(c.out, "  Interface is unnumbered, using address %s, Interface ID %d, Area %s\n", strings.TrimSuffix(i.Address, "/32"), i.IfIndex, orStr(i.Area, st.Area))
		} else {
			fmt.Fprintf(c.out, "  Internet Address %s, Area %s\n", i.Address, orStr(i.Area, st.Area))
		}
		fmt.Fprintf(c.out, "  Process ID 1, Router ID %s, Network Type %s, Cost: %d\n", st.RouterID, strings.ToUpper(i.Type), i.Cost)
		fmt.Fprintf(c.out, "  State %s", i.State)
		if i.DR != "" {
			fmt.Fprintf(c.out, ", Designated Router %s", i.DR)
		}
		if i.BDR != "" {
			fmt.Fprintf(c.out, ", Backup Designated router %s", i.BDR)
		}
		fmt.Fprintln(c.out)
		if i.Hello != "" {
			fmt.Fprintf(c.out, "  Transmit Delay is %d sec, Priority %d\n", i.Delay, i.Priority)
			fmt.Fprintf(c.out, "  Timer intervals configured, Hello %s, Dead %s, Retransmit %s\n", i.Hello, i.Dead, i.Rxmt)
		}
		fmt.Fprintf(c.out, "  Neighbor Count is %d\n", i.Nbrs)
		if i.Options != "" { // ospf2_opts.go
			fmt.Fprintf(c.out, "  Options: %s\n", i.Options)
		}
		if i.Auth != "" { // ospf_keychain.go
			fmt.Fprintf(c.out, "  %s\n", i.Auth)
		}
		if i.LDPSync != "" { // ldp_igp_sync.go
			fmt.Fprintf(c.out, "  %s\n", i.LDPSync)
		}
	}
	return nil
}

func (c *cliCtx) showOSPFDatabase() error {
	var st OSPFStatus
	if err := c.get("/api/ospf", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\n            OSPF Router with ID (%s)\n", st.RouterID)
	asScope := func(t uint8) bool { return t == lsaExternal || t == lsaOpaqueAS }
	type group struct {
		t    uint8
		area string
	}
	groups := map[group][]OSPFLSAStatus{}
	for _, l := range st.LSDB {
		area := l.Area
		if area == "" && !asScope(l.Type) {
			area = st.Area // an older status without per-LSA areas
		}
		g := group{l.Type, area}
		groups[g] = append(groups[g], l)
	}
	var gs []group
	for g := range groups {
		gs = append(gs, g)
	}
	sort.Slice(gs, func(i, j int) bool { // area by area, AS-external LSAs last
		a, b := gs[i], gs[j]
		if asScope(a.t) != asScope(b.t) {
			return asScope(b.t)
		}
		if a.area != b.area {
			return a.area < b.area
		}
		return a.t < b.t
	})
	for _, g := range gs {
		area := " (Area " + g.area + ")"
		if asScope(g.t) {
			area = ""
		}
		fmt.Fprintf(c.out, "\n                %s%s\n\n", ospfLSATitles[g.t], area)
		w := c.tab()
		fmt.Fprintln(w, "Link ID\tADV Router\tAge\tSeq#\tChecksum")
		for _, l := range groups[g] {
			fmt.Fprintf(w, "%s\t%s\t%d\t0x%s\t0x%s\n", l.ID, l.Adv, l.Age, l.Seq, l.Checksum)
		}
		w.Flush()
	}
	return nil
}

// clearTargets is "* | A.B.C.D | X:X::X | IFNAME" followed by "[soft [in|out] | in | out]".
func clearTargets() []*cliNode {
	modes := func(target func(a []string) string) []*cliNode {
		do := func(mode string) func(c *cliCtx, a []string) error {
			return func(c *cliCtx, a []string) error { return c.clearBGP(target(a), mode) }
		}
		return []*cliNode{
			kw("soft", "Soft reconfig inbound and outbound updates (no session reset)",
				kw("in", "Re-apply inbound policy (stored routes or route refresh)").do(do("in")),
				kw("out", "Resend the Adj-RIB-Out with the current outbound policy").do(do("out")),
			).do(do("soft")),
			kw("in", "Soft reconfig inbound update",
				kw("prefix-filter", "Send the inbound prefix-list to the neighbor (capability orf)").do(do("prefix-filter")), // bgp_orf.go
			).do(do("in")),
			kw("slow", "Forget that the neighbor was a slow peer").do(do("slow")), // bgp_slowpeer.go
			kw("out", "Soft reconfig outbound update").do(do("out")),
		}
	}
	all := func([]string) string { return "*" }
	first := func(a []string) string { return a[0] }
	return []*cliNode{
		param("*", "Clear all peers", modes(all)...).do(func(c *cliCtx, _ []string) error { return c.clearBGP("*", "") }),
		param("A.B.C.D", "BGP neighbor address to clear", modes(first)...).do(func(c *cliCtx, a []string) error { return c.clearBGP(a[0], "") }),
		param("X:X::X", "BGP IPv6 neighbor to clear", modes(first)...).do(func(c *cliCtx, a []string) error { return c.clearBGP(a[0], "") }),
		interfaceNameParam("Interface of an unnumbered neighbor to clear", modes(first)...).do(func(c *cliCtx, a []string) error { return c.clearBGP(a[0], "") }),
	}
}

func (c *cliCtx) clearBGP(target, mode string) error {
	q := "/api/bgp/clear?neighbor=" + url.QueryEscape(target)
	if mode != "" {
		q += "&mode=" + mode
	}
	if err := c.post(q); err != nil {
		return err
	}
	switch mode {
	case "slow":
		fmt.Fprintf(c.out, "%% Slow peer state cleared for %s\n", target)
		return nil
	case "prefix-filter":
		fmt.Fprintf(c.out, "%% Prefix-list sent to %s, sessions kept\n", target)
		return nil
	}
	if mode == "" {
		fmt.Fprintf(c.out, "%% Resetting BGP session(s) for %s\n", target)
	} else {
		fmt.Fprintf(c.out, "%% Soft reconfiguration (%s) for %s, sessions kept\n", map[string]string{"soft": "in and out", "in": "inbound", "out": "outbound"}[mode], target)
	}
	return nil
}

func (c *cliCtx) showEVPNVNI() error {
	var vs []EVPNVNIStatus
	if err := c.get("/api/evpn", &vs); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "VNI\tType\tVxLAN IF\tBridge\t# MACs\t# Remote VTEPs\tRD\tImport RT\tExport RT")
	for _, v := range vs {
		typ := "L2"
		if v.StitchedTo != 0 { // evpn_sites.go
			typ = fmt.Sprintf("L2, joined to %d", v.StitchedTo)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\n", v.VNI, typ, v.VXLAN, v.Bridge, len(v.LocalMACs)+len(v.RemoteMACs),
			len(v.RemoteVTEPs), v.RD, strings.Join(v.ImportRT, ","), strings.Join(v.ExportRT, ","))
	}
	w.Flush()
	for _, v := range vs {
		if len(v.RemoteVTEPs) > 0 {
			fmt.Fprintf(c.out, "VNI %d remote VTEPs (ingress replication): %s\n", v.VNI, strings.Join(v.RemoteVTEPs, ", "))
		}
	}
	return nil
}

func (c *cliCtx) showEVPNMAC() error {
	var vs []EVPNVNIStatus
	if err := c.get("/api/evpn", &vs); err != nil {
		return err
	}
	for _, v := range vs {
		fmt.Fprintf(c.out, "\nVNI %d #MACs (local and remote) %d\n\n", v.VNI, len(v.LocalMACs)+len(v.RemoteMACs))
		w := c.tab()
		fmt.Fprintln(w, "MAC\tType\tIntf/Remote VTEP")
		for _, m := range v.LocalMACs {
			fmt.Fprintf(w, "%s\tlocal\t%s\n", m, v.Bridge)
		}
		var rm []string
		for m := range v.RemoteMACs {
			rm = append(rm, m)
		}
		sort.Strings(rm)
		for _, m := range rm {
			fmt.Fprintf(w, "%s\tremote\t%s\n", m, v.RemoteMACs[m])
		}
		w.Flush()
	}
	return nil
}

func (c *cliCtx) showFirewall() error {
	var s string
	if err := c.get("/api/firewall", &s); err != nil {
		return err
	}
	fmt.Fprint(c.out, s)
	return nil
}

// showKV prints a JSON object as aligned "key: value" lines.
func (c *cliCtx) showKV(path string) error {
	var m map[string]any
	if err := c.get(path, &m); err != nil {
		return err
	}
	w := c.tab()
	for _, k := range sortedKeys(m) {
		v := m[k]
		switch x := v.(type) {
		case []any:
			parts := make([]string, len(x))
			for i, e := range x {
				parts[i] = fmt.Sprint(e)
			}
			v = strings.Join(parts, ", ")
		case map[string]any:
			parts := make([]string, 0, len(x))
			for _, kk := range sortedKeys(x) {
				parts = append(parts, fmt.Sprintf("%s=%v", kk, x[kk]))
			}
			v = strings.Join(parts, " ")
		}
		fmt.Fprintf(w, "  %s:\t%v\n", strings.ReplaceAll(k, "_", " "), v)
	}
	return w.Flush()
}
