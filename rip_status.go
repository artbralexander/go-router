package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// State of RIP and RIPng for the API (/api/rip, /api/ripng) and the show commands, and the
// firewall rule they need.

type RIPStatus struct {
	Protocol   string           `json:"protocol"` // rip or ripng
	VRF        string           `json:"vrf,omitempty"`
	Name       string           `json:"name,omitempty"` // RIPng process
	Version    int              `json:"version,omitempty"`
	Timers     RIPTimers        `json:"timers"`
	NextUpdate int              `json:"next_update_seconds"`
	Distance   int              `json:"distance"`
	MaxPaths   int              `json:"maximum_paths"`
	Updates    uint64           `json:"updates"`
	Triggered  uint64           `json:"triggered_updates"`
	Redist     []string         `json:"redistribute,omitempty"`
	NoMetric   []string         `json:"redistribute_without_metric,omitempty"` // not advertised for want of one
	Interfaces []RIPIfaceStatus `json:"interfaces"`
	Neighbors  []RIPNbrStatus   `json:"neighbors"`
	Routes     []RIPRouteStatus `json:"routes"`
}

type RIPIfaceStatus struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	Passive   bool     `json:"passive,omitempty"`
	Send      []int    `json:"send_version"`
	Receive   []int    `json:"receive_version"`
	Auth      string   `json:"authentication,omitempty"`
	KeyChain  string   `json:"key_chain,omitempty"`
	Split     string   `json:"split_horizon"` // on, off or poison
	Rx        uint64   `json:"updates_received"`
	Tx        uint64   `json:"updates_sent"`
	Bad       uint64   `json:"messages_ignored"`
	Error     string   `json:"error,omitempty"`
}

type RIPNbrStatus struct {
	Address   string    `json:"address"`
	Interface string    `json:"interface"`
	Version   int       `json:"version"`
	Distance  int       `json:"distance"`
	LastHeard time.Time `json:"last_heard"`
	BadPkts   uint64    `json:"bad_packets"`
	BadRoutes uint64    `json:"bad_routes"`
}

type RIPRouteStatus struct {
	Prefix  string          `json:"prefix"`
	Source  string          `json:"source"` // rip, connected, default or the redistributed protocol
	Metric  uint32          `json:"metric"`
	Tag     uint16          `json:"tag,omitempty"`
	State   string          `json:"state"` // active, holddown or flushing
	Expires int             `json:"expires_seconds,omitempty"`
	Paths   []RIPPathStatus `json:"paths,omitempty"`
}

type RIPPathStatus struct {
	NextHop   string `json:"next_hop"`
	From      string `json:"from"`
	Interface string `json:"interface"`
	Age       int    `json:"age_seconds"`
}

func (r *RIP) Status() RIPStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	secs := func(d time.Duration) int { return int(max(d, 0) / time.Second) }
	c := &r.cfg.Conf
	st := RIPStatus{Protocol: r.cfg.proto(), VRF: r.vrf, Name: c.Name, Version: c.Version, Timers: r.cfg.timerConf(),
		NextUpdate: secs(r.nextUpdate.Sub(now)), Distance: int(r.cfg.distanceOf(netip.Addr{}, netip.Prefix{})), MaxPaths: r.cfg.maxPaths(),
		Updates: r.updates, Triggered: r.flashes, Redist: c.Redistribute, NoMetric: slices.Sorted(maps.Keys(r.noMet)),
		Interfaces: []RIPIfaceStatus{}, Neighbors: []RIPNbrStatus{}, Routes: []RIPRouteStatus{}}
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		i := r.ifs[n]
		s := RIPIfaceStatus{Name: n, Passive: i.passive, Send: r.cfg.sendVersions(i.conf), Receive: r.cfg.recvVersions(i.conf),
			KeyChain: i.conf.KeyChain, Auth: map[int]string{ripAuthText: "text", ripAuthMD5: "md5"}[i.conf.authMode()],
			Split: "off", Rx: i.rxUpdates, Tx: i.txUpdates, Bad: i.rxBad, Error: i.openErr}
		if r.cfg.poison(i.conf) {
			s.Split = "poison"
		} else if r.cfg.splitHorizon(i.conf) {
			s.Split = "on"
		}
		l := i.V4
		if r.cfg.NG {
			s.Receive = s.Send
			l = i.V6
			if i.LL.IsValid() {
				s.Addresses = append(s.Addresses, i.LL.String())
			}
		}
		for _, p := range l {
			s.Addresses = append(s.Addresses, p.String())
		}
		st.Interfaces = append(st.Interfaces, s)
	}
	for k, n := range r.nbrs {
		st.Neighbors = append(st.Neighbors, RIPNbrStatus{k.addr.String(), k.ifn, n.version, int(r.cfg.distanceOf(k.addr, netip.Prefix{})), n.heard, n.badPkts, n.badRtes})
	}
	slices.SortFunc(st.Neighbors, func(a, b RIPNbrStatus) int {
		return strings.Compare(a.Interface+" "+a.Address, b.Interface+" "+b.Address)
	})
	ps := slices.Collect(maps.Keys(r.table))
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if prefixLess(a, b) {
			return -1
		}
		return btoi(prefixLess(b, a))
	})
	for _, p := range ps {
		e := r.table[p]
		s := RIPRouteStatus{Prefix: p.String(), Source: r.cfg.proto(), Metric: e.metric, State: "active"}
		switch {
		case e.local != nil:
			s.Source, s.Tag = e.local.Kind, e.local.Tag
		case e.dead:
			s.State, s.Expires = "flushing", secs(e.dieAt.Sub(now))
			if now.Before(e.holdUntil) {
				s.State = "holddown"
			}
		default:
			s.Tag = e.paths[0].Tag
			s.Expires = secs(r.cfg.timers().invalid - now.Sub(lastHeard(e)))
			for _, h := range e.paths {
				s.Paths = append(s.Paths, RIPPathStatus{h.NextHop.String(), h.From.String(), h.If, secs(now.Sub(h.Heard))})
			}
		}
		st.Routes = append(st.Routes, s)
	}
	return st
}

func (d *dvIGP) protocols() []string {
	var out []string
	if d.rip != nil {
		out = append(out, "rip")
	}
	if d.ripng != nil {
		out = append(out, "ripng")
	}
	if d.eigrp != nil {
		out = append(out, "eigrp")
	}
	if d.eigrp6 != nil {
		out = append(out, "eigrp6")
	}
	return out
}

func (r *Router) ripAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	serve := func(path string, pick func(*dvIGP) *RIP) {
		mux.HandleFunc(path, func(w http.ResponseWriter, req *http.Request) {
			p, vrf := igpFor(r, req, pick(&r.dvIGP), func(h *vrfIGP) *RIP { return pick(&h.dv) })
			if p == nil {
				http.Error(w, igpNotConfigured(strings.TrimPrefix(path, "/api/"), vrf), 404)
				return
			}
			js(w, p.Status())
		})
	}
	serve("/api/rip", func(d *dvIGP) *RIP { return d.rip })
	serve("/api/ripng", func(d *dvIGP) *RIP { return d.ripng })
}

// rip opens the RIP ports. Which interfaces "network" statements cover shows only at run
// time, so the rule leaves out the WAN alone, unless a statement names its address.
func (a *allowList) rip() {
	for _, vrf := range a.c.routingTables() {
		if run := ripRunOf(a.c, vrf, false); run != nil {
			from := a.notWAN()
			if wan := a.wanWith(vrf, run.covers); from != "" && len(wan) > 0 {
				a.add("rip", "%smeta nfproto ipv4 udp dport %d", a.ifaces(wan), ripPort)
			}
			a.add("rip", "%smeta nfproto ipv4 udp dport %d", from, ripPort)
		}
		if run := ripRunOf(a.c, vrf, true); run != nil {
			a.add("ripng", "%smeta nfproto ipv6 udp dport %d", a.ifaces(slices.Sorted(maps.Keys(run.Ifaces))), ripngPort)
		}
	}
}

// wanWith lists the WAN interfaces of a table with an IPv4 address that covers accepts.
func (a *allowList) wanWith(vrf string, covers func(netip.Addr) bool) (wan []string) {
	if a.c.Firewall == nil {
		return nil
	}
	for _, ic := range a.c.Interfaces {
		if slices.Contains(a.c.Firewall.WAN, ic.Name) && ic.VRF == vrf && slices.ContainsFunc(ic.Addresses, func(s string) bool {
			p, err := netip.ParsePrefix(s)
			return err == nil && p.Addr().Is4() && covers(p.Addr())
		}) {
			wan = append(wan, ic.Name)
		}
	}
	return wan
}

// ---- show commands

func ripShowNodes(ng bool) []*cliNode {
	if ng {
		return []*cliNode{
			kw("database", "RIPng database").do(func(c *cliCtx, _ []string) error { return c.showRIPDatabase(true) }),
			kw("neighbors", "RIPng neighbors").do(func(c *cliCtx, _ []string) error { return c.showRIPNeighbors(true) }),
			kw("interface", "RIPng interfaces").do(func(c *cliCtx, _ []string) error { return c.showRIPInterfaces(true) }),
		}
	}
	return []*cliNode{
		kw("database", "IPv4 RIP database").do(func(c *cliCtx, _ []string) error { return c.showRIPDatabase(false) }),
		kw("neighbors", "RIP neighbors").do(func(c *cliCtx, _ []string) error { return c.showRIPNeighbors(false) }),
		kw("interface", "RIP interfaces").do(func(c *cliCtx, _ []string) error { return c.showRIPInterfaces(false) }),
	}
}

func (c *cliCtx) ripStatus(ng bool) (st RIPStatus, err error) {
	path := "/api/rip"
	if ng {
		path = "/api/ripng"
	}
	return st, c.get(path, &st)
}

func (c *cliCtx) showRIPDatabase(ng bool) error {
	st, err := c.ripStatus(ng)
	if err != nil {
		return err
	}
	if ng {
		fmt.Fprintf(c.out, "RIP process \"%s\"%s, local RIB\n", st.Name, vrfNote(st.VRF))
	}
	for _, r := range st.Routes {
		tag := ""
		if r.Tag != 0 {
			tag = fmt.Sprintf(", tag %d", r.Tag)
		}
		switch {
		case r.State != "active":
			state := "possibly down"
			if r.State == "flushing" {
				state = "unreachable"
			}
			fmt.Fprintf(c.out, "%-20s is %s, %s for %d s\n", r.Prefix, state, r.State, r.Expires)
		case r.Source == "connected":
			fmt.Fprintf(c.out, "%-20s directly connected\n", r.Prefix)
		case r.Source == "default":
			fmt.Fprintf(c.out, "%-20s default-information originate, metric %d\n", r.Prefix, r.Metric)
		case len(r.Paths) == 0:
			fmt.Fprintf(c.out, "%-20s redistributed from %s\n%20s [%d]%s\n", r.Prefix, r.Source, "", r.Metric, tag)
		default:
			fmt.Fprintf(c.out, "%s\n", r.Prefix)
			for _, p := range r.Paths {
				fmt.Fprintf(c.out, "    [%d] via %s, %s, %s%s\n", r.Metric, p.NextHop, clockOf(p.Age), p.Interface, tag)
			}
		}
	}
	return nil
}

func (c *cliCtx) showRIPNeighbors(ng bool) error {
	st, err := c.ripStatus(ng)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-26s %-14s %-8s %-9s %-12s %-8s %s\n", "Neighbor", "Interface", "Version", "Distance", "Last update", "Bad pkts", "Bad routes")
	for _, n := range st.Neighbors {
		fmt.Fprintf(c.out, "%-26s %-14s %-8d %-9d %-12s %-8d %d\n", n.Address, n.Interface, n.Version, n.Distance, fmtAge(n.LastHeard, c.clock()), n.BadPkts, n.BadRoutes)
	}
	return nil
}

func (c *cliCtx) showRIPInterfaces(ng bool) error {
	st, err := c.ripStatus(ng)
	if err != nil {
		return err
	}
	for _, i := range st.Interfaces {
		note := ""
		if i.Passive {
			note = ", passive (sends no updates)"
		}
		fmt.Fprintf(c.out, "%s, %s%s\n", i.Name, strings.Join(i.Addresses, ", "), note)
		if !ng {
			fmt.Fprintf(c.out, "  Send version %s, receive version %s\n", versionWords(i.Send), versionWords(i.Receive))
			if i.Auth != "" {
				fmt.Fprintf(c.out, "  Authentication %s, key-chain %s\n", i.Auth, i.KeyChain)
			}
		}
		fmt.Fprintf(c.out, "  Split horizon is %s\n", map[string]string{"on": "enabled", "off": "disabled", "poison": "enabled, with poisoned reverse"}[i.Split])
		fmt.Fprintf(c.out, "  Updates received %d, sent %d, messages ignored %d\n", i.Rx, i.Tx, i.Bad)
		if i.Error != "" {
			fmt.Fprintf(c.out, "  Socket: %s\n", i.Error)
		}
	}
	return nil
}

func clockOf(s int) string { return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60) }

// showRIPSummary is "show ipv6 rip" and "show ip rip".
func (c *cliCtx) showRIPSummary(ng bool) error {
	st, err := c.ripStatus(ng)
	if err != nil {
		return err
	}
	c.ripProtocolLines(st)
	return nil
}

// ripProtocolLines is a protocol's part of "show ip protocols", in the words of IOS.
func (c *cliCtx) ripProtocolLines(st RIPStatus) {
	out, t := c.out, st.Timers
	if st.Protocol == "ripng" {
		fmt.Fprintf(out, "RIP process \"%s\"%s, port 521, multicast-group FF02::9\n", st.Name, vrfNote(st.VRF))
	} else {
		fmt.Fprintf(out, "Routing Protocol is \"rip\"%s\n", vrfNote(st.VRF))
	}
	fmt.Fprintf(out, "  Sending updates every %d seconds, next due in %d seconds\n", t.Update, st.NextUpdate)
	fmt.Fprintf(out, "  Invalid after %d seconds, hold down %d, flushed after %d\n", t.Invalid, t.Holddown, t.Flush)
	fmt.Fprintf(out, "  Periodic updates %d, triggered updates %d\n", st.Updates, st.Triggered)
	if len(st.Redist) > 0 {
		fmt.Fprintf(out, "  Redistributing: %s\n", strings.Join(st.Redist, ", "))
	}
	if len(st.NoMetric) > 0 {
		fmt.Fprintf(out, "  Not advertised, no metric is set: routes from %s\n", strings.Join(st.NoMetric, ", "))
	}
	if st.Protocol == "rip" {
		v := "Default version control: send version 1, receive any version"
		if st.Version != 0 {
			v = fmt.Sprintf("Default version control: send version %d, receive version %d", st.Version, st.Version)
		}
		fmt.Fprintf(out, "  %s\n    %-20s %-5s %-5s %s\n", v, "Interface", "Send", "Recv", "Key-chain")
		for _, i := range st.Interfaces {
			if !i.Passive {
				fmt.Fprintf(out, "    %-20s %-5s %-5s %s\n", i.Name, versionWords(i.Send), versionWords(i.Receive), i.KeyChain)
			}
		}
		var passive []string
		for _, i := range st.Interfaces {
			if i.Passive {
				passive = append(passive, i.Name)
			}
		}
		if len(passive) > 0 {
			fmt.Fprintf(out, "  Passive Interface(s): %s\n", strings.Join(passive, ", "))
		}
	} else {
		var ifs []string
		for _, i := range st.Interfaces {
			ifs = append(ifs, i.Name)
		}
		fmt.Fprintf(out, "  Interfaces: %s\n", strings.Join(ifs, ", "))
	}
	fmt.Fprintf(out, "  Maximum path: %d\n  Routing Information Sources:\n    %-26s %-9s %s\n", st.MaxPaths, "Gateway", "Distance", "Last Update")
	for _, n := range st.Neighbors {
		fmt.Fprintf(out, "    %-26s %-9d %s\n", n.Address, n.Distance, fmtAge(n.LastHeard, c.clock()))
	}
	fmt.Fprintf(out, "  Distance: (default is %d)\n", st.Distance)
}

// ripProtocols prints the running instances for "show ip protocols"; it reports whether
// there was one.
func (c *cliCtx) ripProtocols(cfg *Config) bool {
	any := false
	save := c.vrf
	defer func() { c.vrf = save }()
	for _, vrf := range cfg.routingTables() {
		for _, ng := range []bool{false, true} {
			if ripRunOf(cfg, vrf, ng) == nil {
				continue
			}
			c.vrf = vrf
			if st, err := c.ripStatus(ng); err == nil {
				any = true
				c.ripProtocolLines(st)
			}
		}
	}
	return any
}
