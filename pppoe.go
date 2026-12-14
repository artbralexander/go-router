package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

type PPPoEConfig struct {
	VRF          string `json:"vrf,omitempty"`
	RejectDNS    bool   `json:"reject_dns,omitempty"`
	Interface    string `json:"interface"`
	Role         string `json:"role"`
	Device       string `json:"device,omitempty"`
	Username     string `json:"username,omitempty"`
	IPv6         bool   `json:"ipv6,omitempty"`
	PDPool       string `json:"pd_pool,omitempty"`
	PDLength     int    `json:"pd_length,omitempty"`
	IPv6Pool     string `json:"ipv6_pool,omitempty"`
	DefaultRoute bool   `json:"default_route,omitempty"`
	Local        string `json:"local,omitempty"`
	First        string `json:"first,omitempty"`
	Sessions     int    `json:"sessions,omitempty"`
	// MTU is the session MTU, taken from the "mtu" of the dialer (client) or of the
	// port (server) by pppSessions; 0 means 1492.
	MTU int `json:"-"`
}

func (p PPPoEConfig) sessionMTU() int {
	if p.MTU != 0 {
		return p.MTU
	}
	return pppoeMTU
}

var pppoeInterface = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")
var pppoeUser = regexp.MustCompile("^[a-zA-Z0-9_@.+-]{1,128}$")

// Resolve dial interface settings on a copy so rendering and editing the
// interface never leaves a second, stale VRF on the PPPoE command.
func (c *Config) pppSessions() ([]PPPoEConfig, error) {
	entries := append([]PPPoEConfig(nil), c.PPPoE...)
	mtus := map[string]int{}
	for _, ic := range c.Interfaces {
		mtus[ic.Name] = ic.MTU
	}
	for i := range entries {
		p := &entries[i]
		if p.Role != "client" {
			if m := mtus[p.Interface]; m != 0 {
				p.MTU = m - pppoeOverhead
			}
			continue
		}
		p.MTU = mtus[p.Device]
		if m := mtus[p.Interface]; p.MTU == 0 && m != 0 && m-pppoeOverhead < pppoeMTU {
			p.MTU = m - pppoeOverhead
		}
		for _, ic := range c.Interfaces {
			if ic.Name != p.Device {
				continue
			}
			if ic.GRE != nil || ic.WireGuard != nil || len(ic.Addresses) > 0 || (ic.VRF != "" && p.VRF != "" && ic.VRF != p.VRF) {
				return nil, fmt.Errorf("pppoe: conflicting settings on %s", p.Device)
			}
			if ic.VRF != "" {
				p.VRF = ic.VRF
			}
		}
	}
	return entries, validatePPPoE(entries)
}

func validatePPPoE(entries []PPPoEConfig) error {
	names := map[string]bool{}
	addresses := map[netip.Addr]bool{}
	var pools []netip.Prefix
	defaults := map[string]bool{}
	for _, p := range entries {
		if !pppoeInterface.MatchString(p.Interface) || names[p.Interface] {
			return fmt.Errorf("pppoe: invalid or duplicate interface %q", p.Interface)
		}
		names[p.Interface] = true
		switch p.Role {
		case "client":
			if p.IPv6Pool != "" || p.PDPool != "" || p.PDLength != 0 {
				return fmt.Errorf("pppoe client %s: pools are server-only", p.Interface)
			}
			if !pppoeInterface.MatchString(p.Device) || names[p.Device] || !pppoeUser.MatchString(p.Username) || p.Local != "" || p.First != "" || p.Sessions != 0 || defaults[p.VRF] && p.DefaultRoute {
				return fmt.Errorf("pppoe client %s: check device, username and default route", p.Interface)
			}
			names[p.Device] = true
			defaults[p.VRF] = defaults[p.VRF] || p.DefaultRoute
		case "server":
			if p.RejectDNS || p.Username != "" || p.Device != "" || p.DefaultRoute || p.Sessions < 1 || p.Sessions > 4096 {
				return fmt.Errorf("pppoe server %s: expected local, first and 1-4096 sessions", p.Interface)
			}
			if p.IPv6 {
				return fmt.Errorf("pppoe server %s: configure ipv6_pool to enable IPv6", p.Interface)
			}
			if p.PDPool != "" || p.PDLength != 0 {
				if p.IPv6Pool == "" || p.PDPool == "" || p.PDLength < 32 || p.PDLength > 64 {
					return fmt.Errorf("pppoe server %s: PD requires IPv6, a separate pool and a length from 32 to 64", p.Interface)
				}
			}
			for _, block := range []struct {
				network string
				bits    int
			}{{p.IPv6Pool, 64}, {p.PDPool, p.PDLength}} {
				if block.network == "" {
					continue
				}
				pool, err := netip.ParsePrefix(block.network)
				if err != nil || !pool.Addr().Is6() || pool.Addr().Is4In6() || !pool.Addr().IsGlobalUnicast() || pool != pool.Masked() || pool.String() != block.network {
					return fmt.Errorf("pppoe server %s: expected a canonical IPv6 unicast network", p.Interface)
				}
				if pool.Bits() > block.bits || uint64(p.Sessions) > uint64(1)<<(block.bits-pool.Bits()) {
					return fmt.Errorf("pppoe server %s: %s needs a /%d per session", p.Interface, pool, block.bits)
				}
				for _, other := range pools {
					if pool.Overlaps(other) {
						return fmt.Errorf("pppoe server %s: overlapping IPv6 pools", p.Interface)
					}
				}
				pools = append(pools, pool)
			}
			local, _ := netip.ParseAddr(p.Local)
			first, _ := netip.ParseAddr(p.First)
			for i, ip := 0, local; i <= p.Sessions; i++ {
				if !ip.Is4() || !ip.IsGlobalUnicast() || addresses[ip] {
					return fmt.Errorf("pppoe server %s: invalid or overlapping addresses", p.Interface)
				}
				addresses[ip] = true
				if i == 0 {
					ip = first
				} else {
					ip = ip.Next()
				}
			}
		default:
			return fmt.Errorf("pppoe: expected client or server")
		}
	}
	return nil
}

// The renderer prints global concentrators first, then clients in interface
// order. Canonicalize that order for JSON and legacy one-line clients too.
func (c *Config) normalizePPPoE() error {
	if _, err := c.pppSessions(); err != nil {
		return err
	}
	sort.SliceStable(c.PPPoE, func(i, j int) bool {
		a, b := c.PPPoE[i], c.PPPoE[j]
		if a.Role != b.Role {
			return a.Role == "server"
		}
		return ifaceLess(a.Device, b.Device)
	})
	for i := range c.PPPoE {
		p := &c.PPPoE[i]
		if p.Role == "client" && p.VRF != "" {
			c.ensureInterface(p.Device).VRF = p.VRF
			p.VRF = ""
		}
	}
	return nil
}

func (p PPPoEConfig) serverLine() string {
	s := fmt.Sprintf("pppoe server %s %s %s %d", p.Interface, p.Local, p.First, p.Sessions)
	if p.IPv6Pool != "" {
		s += " ipv6 " + p.IPv6Pool
		if p.PDPool != "" {
			s += fmt.Sprintf(" pd %s %d", p.PDPool, p.PDLength)
		}
	}
	if p.VRF != "" {
		s += " vrf " + p.VRF
	}
	return s
}

func (p PPPoEConfig) clientLines() []string {
	lines := []string{"source interface " + p.Interface, "ppp chap hostname " + p.Username}
	if p.IPv6 {
		lines = append(lines, "ppp ipv6")
	}
	if p.DefaultRoute {
		lines = append(lines, "ppp default-route")
	}
	if p.RejectDNS {
		lines = append(lines, "ppp reject-dns")
	}
	return lines
}

func pppoeInterfaceGrammar() []*cliNode {
	apply := func(f func(*PPPoEConfig, string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			if b.dialers == nil {
				b.dialers = map[string]int{}
			}
			i, ok := b.dialers[b.iface]
			if !ok {
				i = len(b.c.PPPoE)
				b.dialers[b.iface] = i
				b.c.PPPoE = append(b.c.PPPoE, PPPoEConfig{Role: "client", Device: b.iface})
			}
			f(&b.c.PPPoE[i], t[len(t)-1])
			return nil
		}
	}
	return []*cliNode{
		kw("source", "PPPoE transport", kw("interface", "Ethernet or VLAN port", interfaceParam("Source interface").set(apply(func(p *PPPoEConfig, v string) { p.Interface = v })))),
		kw("ppp", "PPP client options",
			kw("chap", "CHAP authentication", kw("hostname", "Local CHAP identity", param("WORD", "Username").set(apply(func(p *PPPoEConfig, v string) { p.Username = v })))),
			kw("ipv6", "Negotiate IPv6CP and accept SLAAC").set(apply(func(p *PPPoEConfig, _ string) { p.IPv6 = true })),
			kw("default-route", "Install negotiated defaults").set(apply(func(p *PPPoEConfig, _ string) { p.DefaultRoute = true })),
			kw("reject-dns", "Ignore provider DNS").set(apply(func(p *PPPoEConfig, _ string) { p.RejectDNS = true }))),
	}
}

func pppoeGrammar() *cliNode {
	apply := func(b *iosB, t []string) error {
		p := PPPoEConfig{Role: t[1], Interface: t[2]}
		if len(t) >= 7 && t[len(t)-2] == "vrf" {
			p.VRF = t[len(t)-1]
			t = t[:len(t)-2]
		}
		if p.Role == "client" {
			if len(t) > 5 && t[len(t)-1] == "reject-dns" {
				p.RejectDNS = true
				t = t[:len(t)-1]
			}
			p.Device = t[3]
			p.Username = t[4]
			p.IPv6 = len(t) > 5 && t[5] == "ipv6"
			p.DefaultRoute = t[len(t)-1] == "default-route" && len(t) > 5
		} else {
			p.Local = t[3]
			p.First = t[4]
			p.Sessions = atoi(t[5])
			if len(t) == 11 {
				p.PDPool = t[9]
				p.PDLength = atoi(t[10])
			}
			if len(t) >= 8 {
				p.IPv6Pool = t[7]
			}
		}
		b.c.PPPoE = append(b.c.PPPoE, p)
		return nil
	}
	vrf := kw("vrf", "Routing table for PPP sessions", param("WORD", "VRF name").set(apply).many().key(3))
	reject := kw("reject-dns", "Ignore provider DNS", vrf).set(apply).many().key(3)
	route := kw("default-route", "Request a default route", reject, vrf).set(apply).many().key(3)
	v6 := kw("ipv6", "Negotiate IPv6CP and accept SLAAC", route, reject, vrf).set(apply).many().key(3)
	user := param("WORD", "CHAP username", v6, route, reject, vrf).set(apply).many().key(3)
	pd := kw("pd", "DHCPv6 prefix delegation", param("WORD", "Delegation pool", param("<32-64>", "Delegated prefix length", vrf).set(apply).many().key(3)))
	pool := param("WORD", "IPv6 pool with one /64 per session", pd, vrf).set(apply).many().key(3)
	count := param("<1-4096>", "Maximum sessions", kw("ipv6", "Advertise IPv6 prefixes", pool), vrf).set(apply).many().key(3)
	return kw("pppoe", "PPP over Ethernet",
		kw("client", "Dial a concentrator", interfaceParam("Ethernet interface", param("WORD", "PPP device name", user))),
		kw("server", "Accept subscribers", interfaceParam("Ethernet interface", param("A.B.C.D", "Local address", param("A.B.C.D", "First subscriber address", count)))))
}

type pppoeWorker struct {
	config  PPPoEConfig
	running atomic.Bool
}

type pppoeView struct {
	Interface string
	Role      string
	Running   bool
	Sessions  []string
}

func pppoeStatus(workers []*pppoeWorker) []pppoeView {
	rows := []pppoeView{}
	if len(workers) == 0 {
		return rows
	}
	lines := strings.Split(kernelPPPoE(), "\n")
	for _, w := range workers {
		v := pppoeView{Interface: w.config.Interface, Role: w.config.Role, Running: w.running.Load()}
		for _, l := range lines {
			f := strings.Fields(l)
			if len(f) == 3 && f[0] != "Id" && f[2] == v.Interface {
				v.Sessions = append(v.Sessions, f[0]+" "+f[1])
			}
		}
		rows = append(rows, v)
	}
	return rows
}

func showPPPoE(c *cliCtx, _ []string) error {
	var rows []pppoeView
	if err := c.get("/api/pppoe", &rows); err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.out, "PPPoE is not configured")
	}
	for _, v := range rows {
		fmt.Fprintf(c.out, "%s %s running=%t sessions=%d\n", v.Interface, v.Role, v.Running, len(v.Sessions))
		for _, s := range v.Sessions {
			fmt.Fprintln(c.out, "  session", s)
		}
	}
	return nil
}
