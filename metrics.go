package main

// The Prometheus text exposition (docs/monitoring.md#metrics), served at /metrics
// on the web listener and at /api/metrics when "ip http metrics" is configured.
// It needs a web login like every other page (Prometheus: basic_auth), any
// privilege level may read it, and "ip http access-class" applies.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// promWriter writes metric families, each with its HELP and TYPE once.
type promWriter struct {
	b    strings.Builder
	seen map[string]bool
}

func promEsc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// m writes one sample; labels alternate name and value.
func (p *promWriter) m(name, typ, help string, v float64, labels ...string) {
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	if !p.seen[name] {
		p.seen[name] = true
		fmt.Fprintf(&p.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	p.b.WriteString(name)
	if len(labels) > 0 {
		p.b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				p.b.WriteByte(',')
			}
			fmt.Fprintf(&p.b, `%s="%s"`, labels[i], promEsc(labels[i+1]))
		}
		p.b.WriteByte('}')
	}
	p.b.WriteByte(' ')
	p.b.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
	p.b.WriteByte('\n')
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// metricsInput is everything the exposition reports; tests fill it by hand.
type metricsInput struct {
	Babel      map[string]*BabelStatus // by VRF
	Interfaces []mibIface
	CGN        *CGNStatus
	VPPPorts   map[string]bool
	BGP        map[string][]BGPNeighborStatus // by VRF ("default" for the global table)
	OSPF       []OSPFNeighborStatus
	OSPF6      []OSPF6NeighborStatus
	OSPF6v4    []OSPF6NeighborStatus // OSPFv3's IPv4 address family
	ISIS       []ISISAdjStatus
	Routes     map[string]map[string]int // VRF -> protocol -> selected routes
	CTCount    int
	CTMax      int
	DHCPLeases map[string]int // pool -> active leases
	Res        *SystemResources
	SNMP       *SNMPStatus
	Flow       *FlowStatus
	// AddressLists are the lists fetched from URLs
	AddressLists []AddressListStatus
	// NBAR is the traffic by application, as read in the last half minute
	NBAR []NBARInterface
	UTD  *UTDStatus // intrusion detection
	// DNSBlock are the DNS blocklists and filters, nil without the forwarder
	DNSBlock *DNSBlockStatus
	PTP      *PTPStatus // ptp_unit.go
	Uptime   time.Duration
}

func renderMetrics(in metricsInput) string {
	var p promWriter
	p.m("bgprouter_build_info", "gauge", "Version of the router", 1, "version", version)
	p.m("bgprouter_uptime_seconds", "gauge", "Seconds since the router started", in.Uptime.Seconds())
	for _, i := range in.Interfaces {
		l := []string{"interface", i.Name}
		dp := "kernel"
		if in.VPPPorts[i.Name] {
			dp = "vpp"
		}
		p.m("bgprouter_interface_info", "gauge", "Interface index, description and the dataplane its counters come from", 1,
			"interface", i.Name, "ifindex", strconv.Itoa(i.Index), "description", i.Alias, "dataplane", dp)
		p.m("bgprouter_interface_admin_up", "gauge", "1 if the interface is administratively up", b2f(i.Up), l...)
		p.m("bgprouter_interface_oper_up", "gauge", "1 if the interface is operationally up", b2f(snmpIfOper(i.ifaceView) == 1), l...)
		p.m("bgprouter_interface_mtu_bytes", "gauge", "Interface MTU", float64(i.MTU), l...)
		if i.Speed > 0 {
			p.m("bgprouter_interface_speed_bits_per_second", "gauge", "Link speed", float64(i.Speed)*1e6, l...)
		}
		for _, c := range []struct {
			name, help string
			v          uint64
		}{
			{"receive_bytes", "Bytes received", i.RxBytes}, {"receive_packets", "Packets received", i.RxPackets},
			{"receive_errors", "Receive errors", i.RxErrors}, {"receive_drops", "Received packets dropped", i.RxDropped},
			{"transmit_bytes", "Bytes sent", i.TxBytes}, {"transmit_packets", "Packets sent", i.TxPackets},
			{"transmit_errors", "Transmit errors", i.TxErrors}, {"transmit_drops", "Packets dropped on transmit", i.TxDropped},
		} {
			p.m("bgprouter_interface_"+c.name+"_total", "counter", c.help, float64(c.v), l...)
		}
	}
	vrfs := sortedKeys(in.BGP)
	for _, vrf := range vrfs {
		for _, n := range in.BGP[vrf] {
			l := []string{"vrf", vrf, "neighbor", n.Address, "remote_as", strconv.FormatUint(uint64(n.RemoteAS), 10)}
			p.m("bgprouter_bgp_neighbor_up", "gauge", "1 if the BGP session is established", b2f(bgpStateNum(n.State) == 6), l...)
			p.m("bgprouter_bgp_neighbor_state", "gauge", "BGP FSM state: 1 idle, 2 connect, 3 active, 4 opensent, 5 openconfirm, 6 established", float64(bgpStateNum(n.State)), l...)
			p.m("bgprouter_bgp_neighbor_messages_received_total", "counter", "BGP messages received", float64(n.MsgIn), l...)
			p.m("bgprouter_bgp_neighbor_messages_sent_total", "counter", "BGP messages sent", float64(n.MsgOut), l...)
			if s := n.Slow; s != nil { // bgp_slowpeer.go
				p.m("bgprouter_bgp_neighbor_slow", "gauge", "1 while the neighbor is a slow peer", b2f(s.Slow), l...)
				p.m("bgprouter_bgp_neighbor_queue_bytes", "gauge", "Bytes waiting to be sent to the neighbor", float64(s.Bytes), l...)
			}
			for _, fam := range sortedKeys(n.PfxRcvd) {
				p.m("bgprouter_bgp_neighbor_prefixes_received", "gauge", "Prefixes accepted from the neighbor", float64(n.PfxRcvd[fam]), append(l, "family", fam)...)
			}
			for _, fam := range sortedKeys(n.PfxSent) {
				p.m("bgprouter_bgp_neighbor_prefixes_sent", "gauge", "Prefixes advertised to the neighbor", float64(n.PfxSent[fam]), append(l, "family", fam)...)
			}
		}
	}
	ospf := func(ver string, n OSPFNeighborStatus, extra ...string) {
		l := append([]string{"version", ver, "neighbor", n.RouterID, "interface", n.Interface}, extra...)
		p.m("bgprouter_ospf_neighbor_full", "gauge", "1 if the OSPF adjacency is full", b2f(ospfStateNum(n.State) == 8), l...)
		p.m("bgprouter_ospf_neighbor_state", "gauge", "OSPF neighbor state: 1 down to 8 full", float64(ospfStateNum(n.State)), l...)
	}
	for _, n := range in.OSPF {
		ospf("2", n)
	}
	for _, n := range in.OSPF6 {
		ospf("3", n.OSPFNeighborStatus)
	}
	for _, n := range in.OSPF6v4 {
		ospf("3", n.OSPFNeighborStatus, "address_family", "ipv4")
	}
	for _, a := range in.ISIS {
		p.m("bgprouter_isis_adjacency_up", "gauge", "1 if the IS-IS adjacency is up", b2f(strings.EqualFold(a.State, "up")),
			"system", a.System, "interface", a.Interface, "level", a.Level)
	}
	for _, vrf := range sortedKeys(in.Babel) {
		p.babel(vrf, in.Babel[vrf]) // babel_status.go
	}
	for _, vrf := range sortedKeys(in.Routes) {
		for _, proto := range sortedKeys(in.Routes[vrf]) {
			p.m("bgprouter_rib_routes", "gauge", "Selected routes by VRF and protocol", float64(in.Routes[vrf][proto]), "vrf", vrf, "protocol", proto)
		}
	}
	if in.CTCount >= 0 {
		p.m("bgprouter_conntrack_entries", "gauge", "Connection tracking entries", float64(in.CTCount))
	}
	if in.CTMax > 0 {
		p.m("bgprouter_conntrack_max", "gauge", "Connection tracking table limit", float64(in.CTMax))
	}
	if in.CGN != nil { // carrier-grade NAT (cli_cgnat.go)
		in.CGN.metrics(&p)
	}
	if in.PTP != nil {
		in.PTP.metrics(&p)
	}
	for _, pool := range sortedKeys(in.DHCPLeases) {
		p.m("bgprouter_dhcp_leases", "gauge", "Active DHCPv4 leases by pool", float64(in.DHCPLeases[pool]), "pool", pool)
	}
	if r := in.Res; r != nil {
		for i, w := range []string{"1", "5", "15"} {
			p.m("bgprouter_load_average", "gauge", "System load average", r.Load[i], "minutes", w)
		}
		p.m("bgprouter_cpu_utilization_percent", "gauge", "CPU utilization over the last minute", r.CPU1m)
		p.m("bgprouter_memory_total_bytes", "gauge", "Memory", float64(r.Memory.Total))
		p.m("bgprouter_memory_available_bytes", "gauge", "Memory available", float64(r.Memory.Available))
		p.m("bgprouter_process_heap_bytes", "gauge", "Heap of the router process", float64(r.Memory.RouterHeap))
		p.m("bgprouter_goroutines", "gauge", "Goroutines of the router process", float64(r.Memory.Goroutines))
		p.m("bgprouter_system_uptime_seconds", "gauge", "Seconds since the system booted", r.Uptime)
		for _, f := range r.FileSystems {
			if f.Size > 0 {
				p.m("bgprouter_filesystem_size_bytes", "gauge", "File system size", float64(f.Size), "mount", f.Mount)
				p.m("bgprouter_filesystem_free_bytes", "gauge", "File system space available", float64(f.Free), "mount", f.Mount)
			}
		}
	}
	if s := in.SNMP; s != nil {
		c := s.Counters
		p.m("bgprouter_snmp_requests_total", "counter", "SNMP messages received", float64(c.InPkts))
		p.m("bgprouter_snmp_bad_community_total", "counter", "SNMP requests with an unknown community or from a refused address", float64(c.BadCommunityNames))
		p.m("bgprouter_snmp_usm_errors_total", "counter", "SNMPv3 requests refused by USM (unknown user, wrong digest, decryption)", float64(c.UnknownUsers+c.WrongDigests+c.DecryptionErrors))
		p.m("bgprouter_snmp_traps_sent_total", "counter", "Notifications sent", float64(c.OutTraps))
		p.m("bgprouter_snmp_trap_errors_total", "counter", "Notifications that could not be sent", float64(c.TrapErrors))
	}
	for _, l := range in.AddressLists {
		p.m("bgprouter_address_list_entries", "gauge", "Entries of the address list in use", float64(l.Entries), "list", l.Name)
		p.m("bgprouter_address_list_ranges", "gauge", "Ranges in use after merging and exclusions", float64(l.Ranges4), "list", l.Name, "family", "ipv4")
		p.m("bgprouter_address_list_ranges", "gauge", "Ranges in use after merging and exclusions", float64(l.Ranges6), "list", l.Name, "family", "ipv6")
		if at, err := time.Parse(time.RFC3339, l.LastOK); err == nil {
			p.m("bgprouter_address_list_last_success_timestamp_seconds", "gauge", "When the server last gave or confirmed the list", float64(at.Unix()), "list", l.Name)
		}
		p.m("bgprouter_address_list_failures_total", "counter", "Fetches that failed or were refused", float64(l.Failures), "list", l.Name)
	}
	if b := in.DNSBlock; b != nil {
		for _, l := range b.Lists {
			p.m("bgprouter_dns_blocklist_names", "gauge", "Names of the DNS blocklist in use", float64(l.Names), "list", l.Name)
			p.m("bgprouter_dns_blocklist_blocked_total", "counter", "Queries blocked because of the list", float64(l.Blocked), "list", l.Name)
			if at, err := time.Parse(time.RFC3339, l.LastOK); err == nil {
				p.m("bgprouter_dns_blocklist_last_success_timestamp_seconds", "gauge", "When the server last gave or confirmed the list", float64(at.Unix()), "list", l.Name)
			}
			p.m("bgprouter_dns_blocklist_failures_total", "counter", "Fetches that failed or were refused", float64(l.Failures), "list", l.Name)
		}
		for _, f := range b.Filters {
			p.m("bgprouter_dns_filter_queries_total", "counter", "Queries the DNS filter looked at", float64(f.Queries), "filter", f.Name)
			p.m("bgprouter_dns_filter_blocked_total", "counter", "Queries the DNS filter blocked", float64(f.Blocked), "filter", f.Name)
			paused := 0.0
			if f.PausedFor > 0 {
				paused = 1
			}
			p.m("bgprouter_dns_filter_paused", "gauge", "1 while the DNS filter is paused", paused, "filter", f.Name)
		}
	}
	if f := in.Flow; f != nil {
		p.m("bgprouter_flow_tracked_connections", "gauge", "Connections the flow exporter follows", float64(f.Tracked))
		p.m("bgprouter_flow_lost_events_total", "counter", "Connections that ended without an event (socket overflow)", float64(f.Lost))
		for _, x := range f.Exporters {
			p.m("bgprouter_flow_export_packets_total", "counter", "Export packets sent", float64(x.Packets), "exporter", x.Name)
			p.m("bgprouter_flow_export_records_total", "counter", "Flow records sent", float64(x.Records), "exporter", x.Name)
			p.m("bgprouter_flow_export_errors_total", "counter", "Export packets that could not be sent", float64(x.Errors), "exporter", x.Name)
		}
	}
	for _, i := range in.NBAR { // nbar_unit.go
		for _, a := range i.Applications {
			for _, d := range []struct {
				name           string
				packets, bytes uint64
			}{{"in", a.InPackets, a.InBytes}, {"out", a.OutPackets, a.OutBytes}} {
				l := []string{"interface", i.Interface, "application", a.Application, "direction", d.name}
				p.m("bgprouter_application_packets_total", "counter", "Forwarded packets by application", float64(d.packets), l...)
				p.m("bgprouter_application_bytes_total", "counter", "Forwarded bytes by application", float64(d.bytes), l...)
			}
		}
	}
	p.utd(in.UTD) // utd_unit.go
	return p.b.String()
}

// metricsInput gathers the state; the caller holds stateMu for reading.
func (r *Router) metricsInput() metricsInput {
	c := r.config()
	in := metricsInput{Interfaces: r.monInterfaces(c), VPPPorts: map[string]bool{}, BGP: map[string][]BGPNeighborStatus{},
		Routes: map[string]map[string]int{}, DHCPLeases: map[string]int{}, Uptime: time.Since(r.started)}
	if c.VPP != nil && r.vpp.Load() != nil {
		for _, p := range c.VPP.Ports {
			in.VPPPorts[p.Name] = true
		}
	}
	if r.bgp != nil {
		in.BGP["default"] = r.bgp.NeighborStatus()
	}
	ribRoutes := func(name string, m *MainRIB) {
		counts := map[string]int{}
		for _, rt := range m.Selected() {
			counts[rt.Proto]++
		}
		in.Routes[name] = counts
	}
	if r.mrib != nil {
		ribRoutes("default", r.mrib)
	}
	for _, v := range c.VRFs {
		if r.vrfs == nil {
			break
		}
		if x, err := r.vrfs.get(v.Name); err == nil {
			if x.bgp != nil {
				in.BGP[v.Name] = x.bgp.NeighborStatus()
			}
			if x.mrib != nil {
				ribRoutes(v.Name, x.mrib)
			}
		}
	}
	if r.ospf != nil {
		in.OSPF = r.ospf.Status().Neighbors
	}
	if r.ospf6 != nil {
		in.OSPF6 = r.ospf6.Status().Neighbors
	}
	if r.ospf6v4 != nil {
		in.OSPF6v4 = r.ospf6v4.Status().Neighbors
	}
	if r.isis != nil {
		in.ISIS = r.isis.Status().Adjacency
	}
	in.Babel = r.babelStatuses()
	in.CTCount, in.CTMax = conntrackLimits()
	if !cgn.idle() {
		st := cgn.status(nil)
		in.CGN = &st
	}
	if r.dhcp != nil {
		for _, l := range r.dhcp.Leases() {
			if l.State == "active" {
				in.DHCPLeases[l.Pool]++
			}
		}
	}
	if x := r.ptp.Load(); x != nil {
		s := x.status()
		in.PTP = &s
	}
	in.AddressLists = addressListStatus(c)
	in.NBAR = nbar.traffic()
	if c.UTD != nil {
		s := utdRT.status(c)
		in.UTD = &s
	}
	if d := r.dnsServer(); d != nil {
		b := blockStatus(c, d, 0)
		in.DNSBlock = &b
	}
	res := systemResources(0)
	in.Res = &res
	r.mon.mu.Lock()
	a, g := r.mon.snmp, r.mon.flow
	r.mon.mu.Unlock()
	if a != nil {
		s := a.status()
		in.SNMP = &s
	}
	if g != nil {
		s := g.status(time.Now(), 0)
		in.Flow = &s
	}
	return in
}

// handleMetrics serves the exposition when "ip http metrics" is configured.
func (r *Router) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	if r.config().Metrics == nil {
		http.Error(w, "metrics not enabled (ip http metrics)", http.StatusNotFound)
		return
	}
	r.stateMu.RLock()
	in := r.metricsInput()
	r.stateMu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(renderMetrics(in)))
}
