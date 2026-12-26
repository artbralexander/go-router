package main

// TCP MSS clamping per interface, as on IOS: "ip tcp adjust-mss N" and "ipv6 tcp
// adjust-mss N" lower the MSS option of TCP SYNs forwarded through the interface, in
// both directions, to N. It lives in its own nftables table (inet bgprouter_mss),
// replaced as a whole with one script. Also here: what VPP does with the tunnel modes
// and settings it cannot carry.

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const tcpMSSTable = "bgprouter_mss"

// IOS ranges: IPv4 500-1460; IPv6 down to what the minimum MTU (1280) leaves.
const (
	tcpMSSMin4, tcpMSSMax4 = 500, 1460
	tcpMSSMin6, tcpMSSMax6 = 1220, 1440
)

func validateTCPMSS(c *Config) error {
	for _, ic := range c.Interfaces {
		if ic.TCPAdjustMSS == 0 && ic.TCPAdjustMSS6 == 0 {
			continue
		}
		if ic.TCPAdjustMSS != 0 && (ic.TCPAdjustMSS < tcpMSSMin4 || ic.TCPAdjustMSS > tcpMSSMax4) {
			return fmt.Errorf("interface %s: ip tcp adjust-mss must be %d-%d", ic.Name, tcpMSSMin4, tcpMSSMax4)
		}
		if ic.TCPAdjustMSS6 != 0 && (ic.TCPAdjustMSS6 < tcpMSSMin6 || ic.TCPAdjustMSS6 > tcpMSSMax6) {
			return fmt.Errorf("interface %s: ipv6 tcp adjust-mss must be %d-%d", ic.Name, tcpMSSMin6, tcpMSSMax6)
		}
		if err := validIfname(ic.Name); err != nil {
			return fmt.Errorf("interface %s: tcp adjust-mss: %w", ic.Name, err)
		}
	}
	return nil
}

func addTCPMSSGrammar(g map[string]*cliNode) {
	set := func(v6 bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			ic := b.ifConf(b.iface)
			if v6 {
				ic.TCPAdjustMSS6 = atoi(t[3])
			} else {
				ic.TCPAdjustMSS = atoi(t[3])
			}
			return nil
		}
	}
	node := func(v6 bool) *cliNode {
		lo, hi := tcpMSSMin4, tcpMSSMax4
		if v6 {
			lo, hi = tcpMSSMin6, tcpMSSMax6
		}
		return kw("tcp", "TCP settings",
			kw("adjust-mss", "Clamp the MSS of TCP SYNs forwarded through the interface",
				param(fmt.Sprintf("<%d-%d>", lo, hi), "Maximum segment size in bytes").set(set(v6)).key(3)))
	}
	for _, c := range g[modeIf].children {
		switch c.word {
		case "ip":
			c.children = append(c.children, node(false))
		case "ipv6":
			c.children = append(c.children, node(true))
		}
	}
}

func tcpMSSLines(ic InterfaceConf) []string {
	var out []string
	if ic.TCPAdjustMSS != 0 {
		out = append(out, "ip tcp adjust-mss "+strconv.Itoa(ic.TCPAdjustMSS))
	}
	if ic.TCPAdjustMSS6 != 0 {
		out = append(out, "ipv6 tcp adjust-mss "+strconv.Itoa(ic.TCPAdjustMSS6))
	}
	return out
}

// tcpMSSScript replaces the table with the clamping rules; "" when nothing is clamped.
// A rule only lowers an MSS: a SYN that asks for less keeps its value.
func tcpMSSScript(c *Config) string {
	var rules []string
	for _, ic := range c.Interfaces {
		for _, f := range []struct {
			fam string
			mss int
		}{{"ipv4", ic.TCPAdjustMSS}, {"ipv6", ic.TCPAdjustMSS6}} {
			if f.mss == 0 {
				continue
			}
			for _, dir := range []string{"in", "out"} {
				match := "iifname"
				if dir == "out" {
					match = "oifname"
				}
				rules = append(rules, fmt.Sprintf("    meta nfproto %s %s %s tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d counter comment %s",
					f.fam, match, nftQuote(ic.Name), f.mss, f.mss, nftQuote(ic.Name+" "+f.fam+" "+dir)))
			}
		}
	}
	if len(rules) == 0 {
		return ""
	}
	return "table inet " + tcpMSSTable + "\ndelete table inet " + tcpMSSTable + "\ntable inet " + tcpMSSTable + " {\n" +
		"  chain forward {\n    type filter hook forward priority mangle; policy accept;\n" +
		strings.Join(rules, "\n") + "\n  }\n}\n"
}

const tcpMSSClear = "table inet " + tcpMSSTable + "\ndelete table inet " + tcpMSSTable + "\n"

// tcpMSSLoad runs an nft script; tests replace it.
var tcpMSSLoad = runNft

// tcpMSSApply loads the configuration's rules, or removes the table.
func tcpMSSApply(c *Config) error {
	script := tcpMSSScript(c)
	if script == "" {
		if _, err := exec.LookPath("nft"); err == nil {
			if err := tcpMSSLoad(tcpMSSClear); err != nil {
				slog.Debug("no TCP MSS table to remove", "err", err)
			}
		}
		return nil
	}
	if err := tcpMSSLoad(script); err != nil {
		return fmt.Errorf("tcp adjust-mss: %w", err)
	}
	return nil
}

// startTCPMSS is the tcp-mss unit: it loads the rules, and removes them when it stops.
func (r *Router) startTCPMSS(c *Config) error {
	if err := tcpMSSApply(c); err != nil {
		return err
	}
	delete(r.st.stops, "tcp-mss")
	if tcpMSSScript(c) != "" {
		r.onStop("tcp-mss", func() {
			if err := tcpMSSLoad(tcpMSSClear); err != nil {
				slog.Warn("tcp adjust-mss cleanup", "err", err)
			}
		})
	}
	return nil
}

// tcpMSSCounter is one clamping rule's counter.
type tcpMSSCounter struct {
	Interface string `json:"interface"`
	Family    string `json:"family"`    // ipv4 or ipv6
	Direction string `json:"direction"` // in or out
	MSS       int    `json:"mss"`
	Packets   uint64 `json:"packets"`
}

var tcpMSSRuleRE = regexp.MustCompile(`maxseg size set (\d+) counter packets (\d+) bytes \d+ comment "([^"]+) (ipv[46]) (in|out)"`)

// parseTCPMSSCounters reads "nft list table inet bgprouter_mss".
func parseTCPMSSCounters(out string) []tcpMSSCounter {
	var cs []tcpMSSCounter
	for _, m := range tcpMSSRuleRE.FindAllStringSubmatch(out, -1) {
		mss, _ := strconv.Atoi(m[1])
		n, _ := strconv.ParseUint(m[2], 10, 64)
		cs = append(cs, tcpMSSCounter{Interface: m[3], Family: m[4], Direction: m[5], MSS: mss, Packets: n})
	}
	return cs
}

func tcpMSSCounters() ([]tcpMSSCounter, error) {
	out, err := exec.Command("nft", "list", "table", "inet", tcpMSSTable).CombinedOutput()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(string(out)))
	}
	return parseTCPMSSCounters(string(out)), nil
}

// tunnelKernelReason says why the kernel, not VPP, must carry a tunnel interface:
// VPP carries GRE over IPv4 only, and clamps no MSS.
func tunnelKernelReason(ic InterfaceConf) string {
	switch {
	case ic.GRE != nil && ic.GRE.Mode == modeMPLSTE:
		return "a label switched path: its routes carry the packets" // te_rib.go
	case ic.GRE != nil && isIPsecMode(ic.GRE.Mode):
		return "tunnel mode " + ic.GRE.mode().words + " (IPsec runs in the kernel)" // ipsec_run.go
	case ic.GRE.access():
		return "tunnel mode " + ic.GRE.mode().words + " (runs in the kernel)" // v6access.go
	case ic.GRE.greProtected():
		return ic.GRE.kernelOnly() // ipsec_gre.go
	case ic.GRE != nil && ic.GRE.Mode != "":
		return "tunnel mode " + ic.GRE.mode().words + " (VPP carries GRE over IPv4 only)"
	case ic.GRE != nil && ic.GRE.kernelOnly() != "": // tunnels area, wave B (tunnel_fw.go)
		return ic.GRE.kernelOnly()
	case ic.TCPAdjustMSS != 0 || ic.TCPAdjustMSS6 != 0:
		return "tcp adjust-mss"
	}
	return ""
}

// tunnelVPPModes puts in kernel mode the VPP ports with MSS clamping, and the ports
// whose address is the source of a tunnel the kernel must carry: VPP would take the
// tunnel's packets for itself, or drop them in a tunnel plugin.
func tunnelVPPModes(c *Config, set func(name, why string)) {
	for _, ic := range c.Interfaces {
		if ic.TCPAdjustMSS != 0 || ic.TCPAdjustMSS6 != 0 {
			set(ic.Name, "tcp adjust-mss")
		}
		why := tunnelKernelReason(ic)
		if ic.GRE == nil || why == "" || ic.GRE.Mode == modeMPLSTE {
			continue
		}
		if ic.GRE.access() { // both the port the address is on and the one towards the provider
			for _, p := range []string{ic.GRE.Source, accessUplinkName(c, ic.GRE.Source)} {
				if _, err := netip.ParseAddr(p); err != nil {
					set(p, "source of "+ic.Name+": "+why)
				}
			}
		}
		src, err := ic.GRE.resolveSource(c.Interfaces)
		if err != nil {
			if isIPsecMode(ic.GRE.Mode) { // an address from DHCP or PPP
				set(ic.GRE.Source, "source of "+ic.Name+": "+why)
			}
			continue
		}
		if src == "" { // GENEVE: the port towards the destination (tunnel_fw.go)
			geneveVPPPorts(c, ic, why, set)
			continue
		}
		sa, err := netip.ParseAddr(src)
		if err != nil {
			continue
		}
		for _, p := range c.Interfaces {
			if p.VRF != ic.GRE.VRF {
				continue
			}
			for _, a := range p.Addresses {
				if pfx, err := netip.ParsePrefix(a); err == nil && pfx.Addr() == sa {
					set(p.Name, "source of "+ic.Name+": "+why)
				}
			}
		}
	}
}

// vppValidateTunnelOptions refuses settings VPP cannot honour on a tunnel it carries.
func vppValidateTunnelOptions(ic InterfaceConf, modes map[string]string) error {
	if m, ok := modes[ic.Name]; !ok || m != "" {
		return nil
	}
	if g := ic.GRE; g != nil && g.TOS != 0 {
		return errors.New("dataplane vpp: interface " + ic.Name + ": VPP does not set the TOS of a GRE tunnel it carries: remove \"tunnel tos\", or use a tunnel source that is not on a VPP port")
	}
	if ic.WireGuard != nil && (ic.TCPAdjustMSS != 0 || ic.TCPAdjustMSS6 != 0) {
		return errors.New("dataplane vpp: interface " + ic.Name + ": VPP clamps no MSS on a WireGuard tunnel it carries: remove \"tcp adjust-mss\"")
	}
	return nil
}
