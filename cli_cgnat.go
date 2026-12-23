package main

// Carrier-grade NAT (cgnat.go): "show ip nat cgn", "show ip nat port-blocks", the
// endpoints they read and the metrics.

import (
	"cmp"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CGNStatus is "show ip nat cgn".
type CGNStatus struct {
	Active              bool              `json:"active"`
	EndpointIndependent bool              `json:"endpoint_independent"`
	Pools               []CGNPoolStatus   `json:"pools"`
	Deterministic       []CGNDetStatus    `json:"deterministic"`
	Limits              []CGNLimitStatus  `json:"limits"`
	Dropped             CGNDropped        `json:"dropped"`
	SharedMappings      uint64            `json:"shared_mappings"` // outside ports two inside ports have; see docs/cgnat.md
	Syslog              bool              `json:"syslog"`
	Exports             []CGNExportStatus `json:"exports,omitempty"`
	LogRecords          uint64            `json:"log_records"`
	LogLost             uint64            `json:"log_lost"`
	Connections         int               `json:"connections"` // followed for the blocks, limits and the log
	Events              uint64            `json:"events"`
	EventsLost          uint64            `json:"events_lost"` // ends of connections found by comparing
	Error               string            `json:"error,omitempty"`
}

// CGNPoolStatus is a pool that gives out addresses and port blocks.
type CGNPoolStatus struct {
	Name          string `json:"name"`
	Addresses     int    `json:"addresses"`
	Limit         int    `json:"limit"` // subscribers per address
	SetSize       int    `json:"set_size,omitempty"`
	MaxSets       int    `json:"max_sets,omitempty"`
	Subscribers   int    `json:"subscribers"`
	MaxPerAddress int    `json:"max_subscribers_per_address"` // on the address that has most
	Connections   int    `json:"connections"`
	Blocks        int    `json:"blocks,omitempty"`
	BlocksUsed    int    `json:"blocks_used,omitempty"`
	Allocated     uint64 `json:"allocated"` // blocks, since the router started
	Released      uint64 `json:"released"`
	Refused       uint64 `json:"refused"` // requests of new subscribers with no address left
	Quota         uint64 `json:"quota"`   // times a subscriber had all its blocks in use
	Exhausted     uint64 `json:"exhausted"`
}

// CGNDetStatus is a deterministic statement.
type CGNDetStatus struct {
	Statement  string `json:"statement"`
	Hosts      int    `json:"hosts"`
	Addresses  int    `json:"addresses"`
	PerAddress int    `json:"hosts_per_address"`
	SetSize    int    `json:"set_size"`
}

// CGNLimitStatus is one "ip nat translation max-entries" line of hosts and VRFs.
type CGNLimitStatus struct {
	What    string `json:"what"`
	Max     int    `json:"max"`
	Now     *int   `json:"now,omitempty"` // of a VRF
	Refused uint64 `json:"refused,omitempty"`
}

// CGNDropped counts new connections that were not translated.
type CGNDropped struct {
	NoBlock   uint64 `json:"no_block"` // first packets that waited for a block, or found none
	Portless  uint64 `json:"portless"` // protocols without ports
	HostLimit uint64 `json:"host_limit"`
	VRFLimit  uint64 `json:"vrf_limit"`
}

// CGNExportStatus is a collector.
type CGNExportStatus struct {
	CGNExport
	Packets uint64 `json:"packets"`
	Records uint64 `json:"records"`
	Errors  uint64 `json:"errors"`
	Error   string `json:"error,omitempty"`
}

// CGNPortBlock is a line of "show ip nat port-blocks".
type CGNPortBlock struct {
	Inside        netip.Addr `json:"inside"`
	VRF           string     `json:"vrf,omitempty"`
	Pool          string     `json:"pool"`
	Global        netip.Addr `json:"global"`
	First         int        `json:"first,omitempty"` // 0: paired address without a block
	Last          int        `json:"last,omitempty"`
	Deterministic bool       `json:"deterministic,omitempty"`
	Current       bool       `json:"current,omitempty"` // new connections use it
	Since         *time.Time `json:"since,omitempty"`
	Connections   int        `json:"connections"`
	PortsUsed     int        `json:"ports_used"` // of the protocol that uses most
}

// cgnCountersFn reads the counters of the table's rules; tests replace it.
var cgnCountersFn = func(into map[string]uint64) error {
	// -t: without the elements, of which there may be a million
	b, err := exec.Command("nft", "-j", "-t", "list", "table", "ip", cgnTable).Output()
	if err != nil {
		return nil // there is no such table
	}
	return parseNftCounters(b, into)
}

func (g *cgnEngine) status(counters map[string]uint64) CGNStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.plan
	st := CGNStatus{Active: !p.empty(), EndpointIndependent: p.EIM, Pools: []CGNPoolStatus{}, Deterministic: []CGNDetStatus{}, Limits: []CGNLimitStatus{},
		Syslog: p.Syslog, Connections: len(g.conns), Events: g.events, EventsLost: g.lost, Error: g.kernelErr}
	for k, n := range counters {
		switch {
		case !strings.HasPrefix(k, "cgn "):
		case strings.HasSuffix(k, " miss"):
			st.Dropped.NoBlock += n
		case strings.HasSuffix(k, " portless"):
			st.Dropped.Portless += n
		case k == "cgn host-limit":
			st.Dropped.HostLimit += n
		case strings.HasPrefix(k, "cgn vrf-limit "):
			st.Dropped.VRFLimit += n
		case k == "cgn shared":
			st.SharedMappings += n
		}
	}
	for _, pp := range p.Pools {
		x := g.pools[pp.Name]
		s := CGNPoolStatus{Name: pp.Name, Addresses: len(pp.Addrs), Limit: pp.Limit, SetSize: pp.Size, Subscribers: len(x.subs),
			Allocated: x.allocated, Released: x.released, Refused: x.misses, Quota: x.quota, Exhausted: x.exhausted}
		for a := range x.nsubs {
			s.MaxPerAddress = max(s.MaxPerAddress, x.nsubs[a])
			s.Blocks += x.per
			s.BlocksUsed += x.per - x.free[a]
		}
		if pp.blocks() {
			s.MaxSets = pp.MaxSets
		}
		for _, sub := range x.subs {
			s.Connections += sub.conns
		}
		st.Pools = append(st.Pools, s)
	}
	for _, v := range p.Views {
		if d := v.Det; d != nil {
			st.Deterministic = append(st.Deterministic, CGNDetStatus{Statement: (&DetNAT{Prefix: d.In.String(), Pool: v.Pool, VRF: v.VRF}).line(),
				Hosts: d.Hosts(), Addresses: len(d.Outs), PerAddress: d.Ratio, SetSize: d.Size})
		}
	}
	for _, l := range p.ZoneLimits {
		n := g.zoneConns[l.Zone]
		st.Limits = append(st.Limits, CGNLimitStatus{What: "vrf " + l.VRF, Max: l.Max, Now: &n, Refused: counters[fmt.Sprintf("cgn vrf-limit %d", l.Zone)]})
	}
	g.logger.status(&st)
	return st
}

func (l *cgnLogger) status(st *CGNStatus) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st.LogRecords, st.LogLost = l.written, l.lost
	for _, x := range l.cfg.exports {
		s := CGNExportStatus{CGNExport: x}
		if e := l.exps[x]; e != nil {
			s.Packets, s.Records, s.Errors, s.Error = e.packets, e.records, e.errors, e.lastErr
		}
		st.Exports = append(st.Exports, s)
	}
}

// portBlocks answers who has which ports. inside and global may be invalid (any), port 0
// (any). Deterministic hosts are only listed when an address is given: each has its ports
// all the time.
func (g *cgnEngine) portBlocks(inside, global netip.Addr, port int, vrf string) []CGNPortBlock {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []CGNPortBlock{}
	want := func(b CGNPortBlock) bool {
		return (!inside.IsValid() || b.Inside == inside) && (!global.IsValid() || b.Global == global) &&
			(port == 0 || b.First == 0 || b.First <= port && port <= b.Last) &&
			(vrf == "" || b.VRF == vrf || vrf == "default" && b.VRF == "")
	}
	add := func(b CGNPortBlock) {
		if want(b) {
			out = append(out, b)
		}
	}
	for _, name := range sortedKeys(g.pools) {
		p := g.pools[name]
		for k, s := range p.subs {
			l := CGNPortBlock{Inside: k.addr(), VRF: g.plan.Zones[k.zone], Pool: name, Global: p.plan.Addrs[s.addr], Connections: s.conns}
			if p.per == 0 {
				since := s.since
				l.Since, l.Current = &since, true
				add(l)
				continue
			}
			for _, b := range s.blocks {
				x := l
				since := b.since
				x.Global, x.Since, x.Current, x.Connections, x.PortsUsed = p.plan.Addrs[b.addr], &since, b == s.cur, b.conns, int(b.most())
				x.First, x.Last = p.ports(b)
				add(x)
			}
		}
	}
	for _, v := range g.plan.Views {
		d := v.Det
		if d == nil {
			continue
		}
		host := func(in netip.Addr) {
			if a, lo, hi, ok := d.Outside(in); ok {
				add(CGNPortBlock{Inside: in, VRF: v.VRF, Pool: v.Pool, Global: a, First: lo, Last: hi, Deterministic: true, Current: true})
			}
		}
		switch {
		case inside.IsValid():
			host(inside)
		case global.IsValid():
			for n := range d.Ratio {
				if in, ok := d.Inside(global, cgnFirstPort+n*d.Size); ok {
					host(in)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b CGNPortBlock) int {
		return cmp.Or(cmp.Compare(a.VRF, b.VRF), a.Inside.Compare(b.Inside), a.Global.Compare(b.Global), cmp.Compare(a.First, b.First))
	})
	return out
}

// GET /api/nat/cgn
func (r *Router) apiCGN(w http.ResponseWriter, _ *http.Request) {
	counters, err := natCountersSinceClear()
	st := cgn.status(counters)
	if err != nil && st.Error == "" {
		st.Error = "rule counters: " + err.Error()
	}
	if f := r.config().Firewall; f != nil && f.CGN != nil {
		st.Limits = append(f.CGN.hostLimits(), st.Limits...)
	}
	apiJSON(w, st)
}

func (g *CGNConfig) hostLimits() []CGNLimitStatus {
	var out []CGNLimitStatus
	if g.AllHostMax > 0 {
		out = append(out, CGNLimitStatus{What: "all-host", Max: g.AllHostMax})
	}
	for _, h := range g.HostMax {
		out = append(out, CGNLimitStatus{What: "host " + h.Host, Max: h.Entries})
	}
	return out
}

// GET /api/nat/port-blocks?inside=&global=&port=&vrf=
func (r *Router) apiCGNBlocks(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	var in, global netip.Addr
	for key, to := range map[string]*netip.Addr{"inside": &in, "global": &global} {
		if s := q.Get(key); s != "" {
			a, ok := ipv4Addr(s)
			if !ok {
				http.Error(w, key+": not an IPv4 address", 400)
				return
			}
			*to = a
		}
	}
	port := 0
	if s := q.Get("port"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 || !global.IsValid() {
			http.Error(w, "port: 1-65535, with global", 400)
			return
		}
		port = n
	}
	apiJSON(w, cgn.portBlocks(in, global, port, q.Get("vrf")))
}

// ---------------------------------------------------------------- show commands

func cgnShowNodes() []*cliNode {
	blocks := func(keys ...string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{}
			for i, k := range keys {
				q.Set(k, a[i])
			}
			return c.showCGNBlocks(q)
		}
	}
	vrf := func(keys ...string) *cliNode {
		return kw("vrf", "Of one VRF, or \"default\"", vrfNameParam("VRF name").do(blocks(append(keys, "vrf")...)))
	}
	return []*cliNode{
		kw("cgn", "Carrier-grade NAT: pools, port blocks, limits and the log").do(func(c *cliCtx, _ []string) error { return c.showCGN() }),
		kw("port-blocks", "Which subscriber has which outside address and ports",
			kw("inside", "The blocks of a subscriber", param("A.B.C.D", "Inside local address", vrf("inside")).do(blocks("inside"))),
			kw("global", "The subscribers on an outside address", param("A.B.C.D", "Inside global address",
				kw("port", "The subscriber that has a port", param("<1-65535>", "Port").do(blocks("global", "port")))).do(blocks("global"))),
			vrf()).do(blocks()),
	}
}

func (c *cliCtx) showCGN() error {
	var st CGNStatus
	if err := c.get("/api/nat/cgn", &st); err != nil {
		return err
	}
	if !st.Active {
		fmt.Fprintln(c.out, "Carrier-grade NAT is not in use")
		return nil
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "Error: %s\n", st.Error)
	}
	fmt.Fprintf(c.out, "Mapping and filtering: %s\n", map[bool]string{true: "endpoint-independent", false: "dependent on the outside host"}[st.EndpointIndependent])
	for _, p := range st.Pools {
		fmt.Fprintf(c.out, "Pool %s: %d addresses, up to %d subscribers on each\n", p.Name, p.Addresses, p.Limit)
		fmt.Fprintf(c.out, "  Subscribers: %d (at most %d on one address), %d connections\n", p.Subscribers, p.MaxPerAddress, p.Connections)
		if p.SetSize > 0 {
			fmt.Fprintf(c.out, "  Port blocks: %d ports each, up to %d per subscriber; %d of %d in use\n", p.SetSize, p.MaxSets, p.BlocksUsed, p.Blocks)
			fmt.Fprintf(c.out, "    allocated %d, released %d\n", p.Allocated, p.Released)
			fmt.Fprintf(c.out, "    subscriber had all its blocks in use: %d times; no free block on its address: %d times\n", p.Quota, p.Exhausted)
		} else {
			fmt.Fprintln(c.out, "  Port blocks: none (bpa is not configured)")
		}
		fmt.Fprintf(c.out, "  Refused for want of an address: %d requests\n", p.Refused)
	}
	for _, d := range st.Deterministic {
		fmt.Fprintf(c.out, "Deterministic: %s\n", d.Statement)
		fmt.Fprintf(c.out, "  %d hosts on %d addresses: %d hosts on each, %d ports for each host\n", d.Hosts, d.Addresses, d.PerAddress, d.SetSize)
	}
	if len(st.Limits) > 0 {
		fmt.Fprintln(c.out, "Limits (max-entries):")
		for _, l := range st.Limits {
			now := ""
			if l.Now != nil {
				now = fmt.Sprintf(", %d now", *l.Now)
			}
			fmt.Fprintf(c.out, "  %s: %d%s\n", l.What, l.Max, now)
		}
	}
	d := st.Dropped
	fmt.Fprintf(c.out, "Packets of new connections dropped: %d without a port block, %d of protocols without ports, %d over a host limit, %d over a VRF limit\n",
		d.NoBlock, d.Portless, d.HostLimit, d.VRFLimit)
	if st.EndpointIndependent {
		fmt.Fprintf(c.out, "Connections on a port that another inside port has mapped: %d\n", st.SharedMappings)
	}
	fmt.Fprintf(c.out, "Log: syslog %s, %d records, %d lost\n", onOff(st.Syslog), st.LogRecords, st.LogLost)
	for _, x := range st.Exports {
		fmt.Fprintf(c.out, "  %s to %s port %d%s: %d packets, %d records, %d not sent\n", x.Protocol, x.Destination, x.Port, natVRFText(x.VRF), x.Packets, x.Records, x.Errors)
		if x.Error != "" {
			fmt.Fprintf(c.out, "    last error: %s\n", x.Error)
		}
	}
	fmt.Fprintf(c.out, "Connections followed: %d (%d events, %d ends missed and found later)\n", st.Connections, st.Events, st.EventsLost)
	return nil
}

func (c *cliCtx) showCGNBlocks(q url.Values) error {
	var bs []CGNPortBlock
	if err := c.get(withQuery("/api/nat/port-blocks", q), &bs); err != nil {
		return err
	}
	if len(bs) == 0 {
		fmt.Fprintln(c.out, "No port blocks")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Inside local\tVRF\tInside global\tPorts\tPool\tConnections\tPorts used\tSince")
	for _, b := range bs {
		ports, conns, used, since := "any", strconv.Itoa(b.Connections), strconv.Itoa(b.PortsUsed), ""
		if b.First > 0 {
			ports = fmt.Sprintf("%d-%d", b.First, b.Last)
		} else {
			used = "-"
		}
		if b.Current && !b.Deterministic && b.First > 0 {
			ports += " *"
		}
		if b.Since != nil {
			since = b.Since.Local().Format("2006-01-02 15:04:05")
		}
		if b.Deterministic {
			conns, used, since = "-", "-", "always (deterministic)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", b.Inside, orStr(b.VRF, "-"), b.Global, ports, b.Pool, conns, used, since)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d blocks (* new connections use it)\n", len(bs))
	return nil
}

// ---------------------------------------------------------------- metrics

func (st *CGNStatus) metrics(p *promWriter) {
	pools := func(name, typ, help string, v func(x *CGNPoolStatus) float64) {
		for i := range st.Pools {
			p.m(name, typ, help, v(&st.Pools[i]), "pool", st.Pools[i].Name)
		}
	}
	pools("bgprouter_cgnat_subscribers", "gauge", "Subscribers with an outside address by pool", func(x *CGNPoolStatus) float64 { return float64(x.Subscribers) })
	pools("bgprouter_cgnat_port_blocks", "gauge", "Port blocks of the pool", func(x *CGNPoolStatus) float64 { return float64(x.Blocks) })
	pools("bgprouter_cgnat_port_blocks_used", "gauge", "Port blocks that subscribers have", func(x *CGNPoolStatus) float64 { return float64(x.BlocksUsed) })
	pools("bgprouter_cgnat_refused_total", "counter", "Requests of new subscribers with no address left", func(x *CGNPoolStatus) float64 { return float64(x.Refused) })
	pools("bgprouter_cgnat_exhausted_total", "counter", "Times a subscriber got no further port block", func(x *CGNPoolStatus) float64 { return float64(x.Quota + x.Exhausted) })
	p.m("bgprouter_cgnat_log_lost_total", "counter", "Log records dropped because the queue was full", float64(st.LogLost))
}
