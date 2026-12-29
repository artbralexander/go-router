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
	// PPPoE server options and the client's own secret (pppoe_server.go)
	Pool           string `json:"pool,omitempty"`                    // ip local pool instead of first and sessions
	Auth           string `json:"authentication,omitempty"`          // chap (default), pap and ms-chap-v2, in order
	MaxPerMAC      int    `json:"max_sessions_per_mac,omitempty"`    // pppoe-server -x
	IdleTimeout    int    `json:"idle_timeout,omitempty"`            // seconds (pppd idle)
	SessionTimeout int    `json:"session_timeout_minutes,omitempty"` // minutes (pppd maxconnect)
	ACName         string `json:"ac_name,omitempty"`
	ServiceName    string `json:"service_name,omitempty"`
	Password       string `json:"password,omitempty"`   // client: ppp chap password
	VPDNGroup      string `json:"vpdn_group,omitempty"` // sessions go to an L2TP network server (vpdn.go)
	PPPLists              // aaa method lists (ppp_aaa.go)
	poolAddrs      []netip.Addr
	aaa            bool         // the daemon admits the users, by its method lists (pppSessions, vpdnTemplate)
	line           *pppLineConn // run time: how pppd asks it
	relay          string       // run time: the program that takes pppd's place (vpdn_run.go)
	DNS            []string     `json:"-"` // name servers for the clients (Virtual-Template)
	// MTU is the session MTU, taken from the "mtu" of the dialer (client) or of the
	// port (server) by pppSessions; 0 means 1492.
	MTU int `json:"-"`
	// pppdDefault: pppd installs the default route itself, because "no fib-install"
	// keeps the RIB from writing to the kernel (pppoe_route.go).
	pppdDefault bool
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
		if err := c.resolvePool(p); err != nil { // pppoe_server.go
			return nil, err
		}
		if p.Role != "client" {
			if m := mtus[p.Interface]; m != 0 {
				p.MTU = m - pppoeOverhead
			}
			p.aaa = p.VPDNGroup == "" && c.pppUsesAAA(p.PPPLists)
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
			if p.VPDNGroup != "" {
				if p.Local != "" || p.First != "" || p.Pool != "" || p.Sessions != 0 || p.IPv6Pool != "" || p.PDPool != "" || p.VRF != "" || p.Auth != "" || p.PPPLists != (PPPLists{}) || p.IdleTimeout != 0 || p.SessionTimeout != 0 {
					return fmt.Errorf("pppoe server %s: with vpdn-group the network server at the other end of the tunnel has the addresses, users and timeouts", p.Interface)
				}
				continue
			}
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
			subs := p.subscriberAddrs() // first and sessions, or the pool (pppoe_server.go)
			if len(subs) != p.Sessions {
				return fmt.Errorf("pppoe server %s: invalid or overlapping addresses", p.Interface)
			}
			for _, ip := range append([]netip.Addr{local}, subs...) {
				if !ip.Is4() || !ip.IsGlobalUnicast() || addresses[ip] {
					return fmt.Errorf("pppoe server %s: invalid or overlapping addresses", p.Interface)
				}
				addresses[ip] = true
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
	if p.Pool != "" { // pppoe_server.go
		s = fmt.Sprintf("pppoe server %s %s pool %s", p.Interface, p.Local, p.Pool)
	}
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
	if p.Password != "" { // pppoe_server.go
		lines = append(lines, "ppp chap password 0 "+p.Password)
	}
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
			kw("chap", "CHAP authentication", kw("hostname", "Local CHAP identity", param("WORD", "Username").set(apply(func(p *PPPoEConfig, v string) { p.Username = v }))),
				kw("password", "Secret for CHAP and PAP (else /etc/ppp/chap-secrets)", // pppoe_server.go
					kw("0", "The password follows unencrypted", param("WORD", "The password").set(apply(func(p *PPPoEConfig, v string) { p.Password = v }))),
					param("WORD", "The password").set(apply(func(p *PPPoEConfig, v string) { p.Password = v })))),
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
			// the server's option lines may have made the entry already (pppoe_server.go)
			s := b.pppServer(p.Interface)
			s.VRF, s.Local = p.VRF, t[3]
			s.First, s.Sessions, s.Pool, s.IPv6Pool, s.PDPool, s.PDLength = "", 0, "", "", "", 0
			i := 6
			if t[4] == "pool" {
				s.Pool = t[5]
			} else {
				s.First, s.Sessions = t[4], atoi(t[5])
			}
			for ; i < len(t); i++ {
				switch {
				case t[i] == "ipv6" && i+1 < len(t):
					s.IPv6Pool = t[i+1]
					i++
				case t[i] == "pd" && i+2 < len(t):
					s.PDPool, s.PDLength = t[i+1], atoi(t[i+2])
					i += 2
				}
			}
			return nil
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
	sessDir string // where the ip-up script records sessions (pppoe_server.go)
	spec    string // of the program and its files (live_hold.go)
	dir     string // its files
	// the same of the program a live upgrade handed over, while that runs
	keptSess string
	kept     atomic.Bool
}

func (w *pppoeWorker) sessions() string {
	if w.kept.Load() {
		return w.keptSess
	}
	return w.sessDir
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
