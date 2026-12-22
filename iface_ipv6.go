package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// "show ipv6 interface [brief | IF | vrf NAME]": the IOS view of an interface's IPv6
// state. The daemon adds the kernel's IPv6 settings to /api/interfaces (ifaceView.IPv6,
// read from /proc on Linux) and the interface's VRF from the configuration; the router
// advertisement lines come from /api/ra. On the VPP dataplane the ports are the kernel's
// linux-cp mirrors, which carry the same addresses, so the view is the same.

// ifaceIPv6 is the kernel's IPv6 state of one interface.
type ifaceIPv6 struct {
	Disabled     bool     `json:"disabled,omitempty"`     // net.ipv6.conf.IF.disable_ipv6
	DADTransmits int      `json:"dad_transmits"`          // net.ipv6.conf.IF.dad_transmits
	ReachableMS  int      `json:"reachable_ms,omitempty"` // net.ipv6.neigh.IF.base_reachable_time_ms
	RetransMS    int      `json:"retrans_ms,omitempty"`   // net.ipv6.neigh.IF.retrans_time_ms
	Groups       []string `json:"groups,omitempty"`       // joined multicast groups (/proc/net/igmp6)
	Forwarding   bool     `json:"forwarding,omitempty"`   // net.ipv6.conf.IF.forwarding
	AcceptRA     bool     `json:"accept_ra,omitempty"`    // net.ipv6.conf.IF.accept_ra (> 0)
	MTU6         int      `json:"mtu6,omitempty"`         // net.ipv6.conf.IF.mtu, when it differs from the link MTU
}

// parseIGMP6 reads /proc/net/igmp6: "IDX NAME GROUP-HEX USERS FLAGS TIMER" per line.
func parseIGMP6(text string) map[string][]string {
	out := map[string][]string{}
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || len(f[2]) != 32 {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil {
			continue
		}
		a := netip.AddrFrom16([16]byte(b))
		out[f[1]] = append(out[f[1]], a.String())
	}
	return out
}

func readIGMP6() map[string][]string {
	if runtime.GOOS != "linux" {
		return nil
	}
	b, err := os.ReadFile("/proc/net/igmp6")
	if err != nil {
		return nil
	}
	return parseIGMP6(string(b))
}

// readIfaceIPv6 reads an interface's IPv6 sysctls; nil where the kernel has no IPv6
// (or the system no /proc).
func readIfaceIPv6(name string, groups []string) *ifaceIPv6 {
	if runtime.GOOS != "linux" {
		return nil
	}
	conf := "/proc/sys/net/ipv6/conf/" + name + "/"
	neigh := "/proc/sys/net/ipv6/neigh/" + name + "/"
	num := func(path string) (int, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		return n, err == nil
	}
	dis, ok := num(conf + "disable_ipv6")
	if !ok {
		return nil
	}
	v := &ifaceIPv6{Disabled: dis != 0, Groups: groups}
	v.DADTransmits, _ = num(conf + "dad_transmits")
	v.ReachableMS, _ = num(neigh + "base_reachable_time_ms")
	v.RetransMS, _ = num(neigh + "retrans_time_ms")
	fwd, _ := num(conf + "forwarding")
	ra, _ := num(conf + "accept_ra")
	v.Forwarding, v.AcceptRA = fwd != 0, ra > 0
	v.MTU6, _ = num(conf + "mtu")
	return v
}

// ipv6Addrs splits an interface's IPv6 addresses into link-local and the rest.
func (i ifaceView) ipv6Addrs() (linkLocal, global []netip.Prefix) {
	for _, a := range i.Addrs {
		p, err := netip.ParsePrefix(a)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			continue
		}
		if p.Addr().IsLinkLocalUnicast() {
			linkLocal = append(linkLocal, p)
		} else {
			global = append(global, p)
		}
	}
	return linkLocal, global
}

// ipv6Enabled: IOS lists an interface under "show ipv6 interface" once it has IPv6.
func (i ifaceView) ipv6Enabled() bool {
	if i.IPv6 != nil && i.IPv6.Disabled {
		return false
	}
	ll, gl := i.ipv6Addrs()
	return len(ll)+len(gl) > 0
}

func (c *cliCtx) ipv6Interfaces(name, vrf string) ([]ifaceView, error) {
	ifs, err := c.interfaces(name)
	if err != nil {
		return nil, err
	}
	if vrf == "" {
		return ifs, nil
	}
	out := ifs[:0]
	for _, i := range ifs {
		if i.VRF == vrf {
			out = append(out, i)
		}
	}
	return out, nil
}

func (c *cliCtx) showIPv6InterfaceBrief(vrf string) error {
	ifs, err := c.ipv6Interfaces("", vrf)
	if err != nil {
		return err
	}
	for _, i := range ifs {
		st, proto := i.state()
		fmt.Fprintf(c.out, "%-22s [%s/%s]\n", i.Name, st, proto)
		ll, gl := i.ipv6Addrs()
		if !i.ipv6Enabled() {
			fmt.Fprintln(c.out, "    unassigned")
			continue
		}
		for _, p := range append(ll, gl...) {
			fmt.Fprintf(c.out, "    %s\n", p.Addr())
		}
	}
	return nil
}

// showIPv6Interface prints one interface, or every interface with IPv6 (in vrf, if given).
func (c *cliCtx) showIPv6Interface(name, vrf string) error {
	ifs, err := c.ipv6Interfaces(name, vrf)
	if err != nil {
		return err
	}
	var ras []RAStatus
	_ = c.get("/api/ra", &ras) // no RA daemon, or an older daemon: no RA lines
	ra := map[string]*RAStatus{}
	for k := range ras {
		ra[ras[k].Interface] = &ras[k]
	}
	for _, i := range ifs {
		if name == "" && !i.ipv6Enabled() {
			continue
		}
		writeIPv6Interface(c, i, ra[i.Name])
	}
	return nil
}

func writeIPv6Interface(c *cliCtx, i ifaceView, ra *RAStatus) {
	w := c.out
	st, proto := i.state()
	fmt.Fprintf(w, "%s is %s, line protocol is %s\n", i.Name, st, proto)
	if i.VRF != "" {
		fmt.Fprintf(w, "  VPN Routing/Forwarding %q\n", i.VRF)
	}
	if i.IPv6 != nil && i.IPv6.Disabled {
		fmt.Fprintln(w, "  IPv6 is disabled (net.ipv6.conf disable_ipv6)")
		return
	}
	ll, gl := i.ipv6Addrs()
	if len(ll)+len(gl) == 0 {
		fmt.Fprintln(w, "  IPv6 is not enabled: the interface has no IPv6 address")
		return
	}
	lla := "unassigned"
	if len(ll) > 0 {
		lla = ll[0].Addr().String()
	}
	fmt.Fprintf(w, "  IPv6 is enabled, link-local address is %s\n", lla)
	for _, p := range ll[min(1, len(ll)):] {
		fmt.Fprintf(w, "  Additional link-local address %s\n", p.Addr())
	}
	if len(gl) == 0 {
		fmt.Fprintln(w, "  No global unicast address is configured")
	} else {
		fmt.Fprintln(w, "  Global unicast address(es):")
		for _, p := range gl {
			fmt.Fprintf(w, "    %s, subnet is %s\n", p.Addr(), p.Masked())
		}
	}
	if v := i.IPv6; v != nil && len(v.Groups) > 0 {
		fmt.Fprintln(w, "  Joined group address(es):")
		for _, g := range v.Groups {
			fmt.Fprintf(w, "    %s\n", g)
		}
	}
	mtu := i.MTU
	if i.IPv6 != nil && i.IPv6.MTU6 > 0 {
		mtu = i.IPv6.MTU6
	}
	fmt.Fprintf(w, "  MTU is %d bytes\n", mtu)
	if v := i.IPv6; v != nil {
		if v.DADTransmits > 0 {
			fmt.Fprintf(w, "  ND DAD is enabled, number of DAD attempts: %d\n", v.DADTransmits)
		} else {
			fmt.Fprintln(w, "  ND DAD is disabled")
		}
		if v.ReachableMS > 0 {
			fmt.Fprintf(w, "  ND reachable time is %d milliseconds\n", v.ReachableMS)
		}
		if v.RetransMS > 0 {
			fmt.Fprintf(w, "  ND retransmit interval is %d milliseconds\n", v.RetransMS)
		}
	}
	writeIPv6RALines(c, ra)
	if v := i.IPv6; v != nil && v.AcceptRA && !v.Forwarding {
		fmt.Fprintln(w, "  Accepting router advertisements (host mode)")
	}
}

func writeIPv6RALines(c *cliCtx, ra *RAStatus) {
	w := c.out
	if ra == nil {
		fmt.Fprintln(w, "  ND router advertisements are not sent (no \"ipv6 nd ra\" on this interface)")
		return
	}
	switch ra.Suppress {
	case "all":
		fmt.Fprintln(w, "  ND RAs are suppressed (all)")
		return
	case "periodic":
		fmt.Fprintln(w, "  ND RAs are suppressed (periodic), solicited advertisements are sent")
	default:
		every := ra.Interval
		if d, err := time.ParseDuration(ra.Interval); err == nil {
			every = strconv.Itoa(int(d/time.Second)) + " seconds"
		}
		fmt.Fprintf(w, "  ND router advertisements are sent every %s\n", every)
	}
	if ra.MinInterval != "" {
		if d, err := time.ParseDuration(ra.MinInterval); err == nil {
			fmt.Fprintf(w, "  ND router advertisements minimum interval is %d seconds\n", int(d/time.Second))
		}
	}
	fmt.Fprintf(w, "  ND router advertisements live for %d seconds\n", ra.Lifetime)
	pref := "Medium"
	if ra.Preference != "" {
		pref = strings.ToUpper(ra.Preference[:1]) + ra.Preference[1:]
	}
	fmt.Fprintf(w, "  ND advertised default router preference is %s\n", pref)
	if ra.Managed {
		fmt.Fprintln(w, "  Hosts use DHCP to obtain routable addresses.")
	} else {
		fmt.Fprintln(w, "  Hosts use stateless autoconfig for addresses.")
	}
	if ra.Other {
		fmt.Fprintln(w, "  Hosts use DHCP to obtain other configuration.")
	}
	for _, p := range ra.Prefixes {
		fmt.Fprintf(w, "  ND advertised prefix %s\n", p)
	}
	for _, d := range ra.RDNSS {
		fmt.Fprintf(w, "  ND advertised DNS server %s\n", d)
	}
}
