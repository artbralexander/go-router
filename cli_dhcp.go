package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ============================================================================
// DHCP show and clear commands and their API: leases, pools, conflicts,
// statistics, the relay agents, and the DHCPv6 server.
// ============================================================================

func (r *Router) dhcpRelayAgent() *dhcpRelay {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	return r.dhcpRelay
}

func (r *Router) dhcpAPI(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	r.dhcp6API(mux, js)   // clear ipv6 dhcp binding (dhcp6_static.go)
	r.dhcp6PDAPI(mux, js) // statistics, local pools (cli_dhcp6pd.go)
	server := func(w http.ResponseWriter) *DHCPServer {
		d := r.dhcpServer()
		if d == nil {
			http.Error(w, "dhcp not configured", 404)
		}
		return d
	}
	mux.HandleFunc("/api/dhcp/leases", func(w http.ResponseWriter, _ *http.Request) {
		if d := server(w); d != nil {
			js(w, d.Leases())
		}
	})
	mux.HandleFunc("/api/dhcp/pools", func(w http.ResponseWriter, _ *http.Request) {
		if d := server(w); d != nil {
			js(w, d.Pools())
		}
	})
	mux.HandleFunc("/api/dhcp/conflicts", func(w http.ResponseWriter, _ *http.Request) {
		if d := server(w); d != nil {
			js(w, d.Conflicts())
		}
	})
	mux.HandleFunc("/api/dhcp/stats", func(w http.ResponseWriter, req *http.Request) {
		d := server(w)
		if d == nil {
			return
		}
		if req.Method == http.MethodPost {
			d.count(func(s *DHCPStats) { *s = DHCPStats{Received: map[string]uint64{}, Sent: map[string]uint64{}} })
			js(w, "ok")
			return
		}
		js(w, d.Stats())
	})
	mux.HandleFunc("/api/dhcp/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", 400)
			return
		}
		d := server(w)
		if d == nil {
			return
		}
		q := req.URL.Query()
		addr := q.Get("address")
		if addr == "" {
			addr = "*"
		}
		n, err := d.Clear(addr, q.Get("pool"), q.Get("vrf"), q.Get("conflicts") != "")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js(w, map[string]int{"cleared": n})
	})
	mux.HandleFunc("/api/dhcp/relay", func(w http.ResponseWriter, _ *http.Request) {
		if rl := r.dhcpRelayAgent(); rl != nil {
			js(w, rl.Status())
			return
		}
		http.Error(w, "dhcp relay not configured", 404)
	})
}

// ---------------------------------------------------------------- CLI

// dhcpShowNode is "show ip dhcp ...".
func dhcpShowNode() *cliNode {
	return kw("dhcp", "DHCP server and relay information",
		kw("binding", "DHCP address bindings",
			param("A.B.C.D", "One binding").do(func(c *cliCtx, a []string) error { return c.showDHCP(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showDHCP("") }),
		kw("pool", "Pools and their utilisation",
			param("WORD", "Pool name").do(func(c *cliCtx, a []string) error { return c.showDHCPPools(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showDHCPPools("") }),
		kw("conflict", "Addresses clients found in use (DECLINE)").do(func(c *cliCtx, _ []string) error { return c.showDHCPConflicts() }),
		kw("server", "DHCP server",
			kw("statistics", "Message counters").do(func(c *cliCtx, _ []string) error { return c.showDHCPStats() })),
		kw("relay", "Relay agents (ip helper-address, ipv6 dhcp relay destination)").do(func(c *cliCtx, _ []string) error { return c.showDHCPRelay() }),
	)
}

// dhcpClearNode is "clear ip dhcp ...".
func dhcpClearNode() *cliNode {
	clear := func(pool string, conflicts bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"address": {a[len(a)-1]}}
			if pool != "" {
				q.Set("pool", a[0])
			}
			if conflicts {
				q.Set("conflicts", "1")
			}
			var res map[string]int
			if err := c.postJSON("/api/dhcp/clear?"+q.Encode(), "", &res); err != nil {
				return err
			}
			fmt.Fprintf(c.out, "%d cleared\n", res["cleared"])
			return nil
		}
	}
	target := func(pool string, conflicts bool) []*cliNode {
		return []*cliNode{
			kw("*", "All").do(clear(pool, conflicts)),
			param("A.B.C.D", "One address").do(clear(pool, conflicts)),
		}
	}
	return kw("dhcp", "DHCP server",
		kw("binding", "Remove leases (reserved clients keep their address)", target("", false)...),
		kw("conflict", "End the quarantine of declined addresses", target("", true)...),
		kw("pool", "One pool", param("WORD", "Pool name", kw("binding", "Remove leases", target("pool", false)...))),
		kw("server", "DHCP server", kw("statistics", "Reset the message counters").do(func(c *cliCtx, _ []string) error {
			return c.post("/api/dhcp/stats")
		})),
	)
}

func (c *cliCtx) showDHCP(addr string) error {
	var ls []DHCPLeaseStatus
	if err := c.get("/api/dhcp/leases", &ls); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "IP address\tClient-ID/Hardware address\tLease expiration\tType\tState\tPool\tHostname")
	for _, l := range ls {
		if addr != "" && l.IP != addr {
			continue
		}
		id := l.MAC
		if l.ClientID != "" {
			id = dottedHex(l.ClientID)
		}
		ip := l.IP
		if l.VRF != "" {
			ip += " (vrf " + l.VRF + ")"
		}
		pool := l.Pool
		if pool == "" {
			pool = l.Interface
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", ip, id, l.Expires, l.Type, l.State, pool, l.Hostname)
	}
	return w.Flush()
}

// dottedHex prints a client identifier as IOS does: 0100.5e00.0001.
func dottedHex(h string) string {
	var b strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(h[i:min(i+4, len(h))])
	}
	return b.String()
}

func (c *cliCtx) showDHCPPools(name string) error {
	var ps []DHCPPoolStatus
	if err := c.get("/api/dhcp/pools", &ps); err != nil {
		return err
	}
	for _, p := range ps {
		if name != "" && p.Name != name {
			continue
		}
		used := 0
		if p.Total > 0 {
			used = (p.Leased + p.Offered) * 100 / p.Total
		}
		fmt.Fprintf(c.out, "Pool %s :\n", p.Name)
		where := "relay agents only"
		if p.Interface != "" {
			where = "interface " + p.Interface
		} else if p.Server != "" {
			where = "interfaces in the network, and relay agents"
		}
		fmt.Fprintf(c.out, " Network                        : %s (%s)\n", p.Network, where)
		if p.VRF != "" {
			fmt.Fprintf(c.out, " VRF                            : %s\n", p.VRF)
		}
		fmt.Fprintf(c.out, " Utilization mark (high/low)    : %d%% in use\n", used)
		fmt.Fprintf(c.out, " Lease                          : %s\n", p.Lease)
		fmt.Fprintf(c.out, " Total addresses                : %d\n", p.Total)
		fmt.Fprintf(c.out, " Leased addresses               : %d\n", p.Leased)
		fmt.Fprintf(c.out, " Offered addresses              : %d\n", p.Offered)
		fmt.Fprintf(c.out, " Reserved (manual) bindings     : %d\n", p.Reserved)
		fmt.Fprintf(c.out, " Declined (conflict) addresses  : %d\n", p.Declined)
		fmt.Fprintf(c.out, " Excluded addresses             : %d\n", p.Excluded)
		if p.Exhausted {
			fmt.Fprintln(c.out, " % The pool is exhausted: new clients get no address")
		}
		w := c.tab()
		fmt.Fprintln(w, " Range\tLeased/Total")
		for _, r := range p.Ranges {
			fmt.Fprintf(w, " %s - %s\t%d / %d\n", r.Start, r.End, r.Leased, r.Total)
		}
		w.Flush()
	}
	return nil
}

func (c *cliCtx) showDHCPConflicts() error {
	var cs []DHCPConflict
	if err := c.get("/api/dhcp/conflicts", &cs); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "IP address\tDetection method\tReported by\tQuarantined until\tPool")
	for _, x := range cs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.IP, x.Method, x.Reporter, x.Until, x.Pool)
	}
	return w.Flush()
}

func (c *cliCtx) showDHCPStats() error {
	var s DHCPStats
	if err := c.get("/api/dhcp/stats", &s); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Message\tReceived\tSent")
	for _, t := range []uint8{dhcpDiscover, dhcpOffer, dhcpRequest, dhcpDecline, dhcpAck, dhcpNak, dhcpRelease, dhcpInform} {
		n := dhcpTypeNames[t]
		fmt.Fprintf(w, "%s\t%d\t%d\n", n, s.Received[n], s.Sent[n])
	}
	w.Flush()
	fmt.Fprintf(c.out, "Relayed requests: %d\nDropped: %d\nMalformed: %d\nPool exhausted: %d\n", s.Relayed, s.Dropped, s.Malformed, s.Exhausted)
	return nil
}

func (c *cliCtx) showDHCPRelay() error {
	var s RelayStatus
	if err := c.get("/api/dhcp/relay", &s); err != nil {
		return err
	}
	info := "off"
	if s.Information {
		info = "inserted, policy " + s.Policy
	}
	fmt.Fprintf(c.out, "Relay agent information option: %s\n", info)
	w := c.tab()
	fmt.Fprintln(w, "Interface\tFamily\tAddress\tVRF\tServers")
	for _, i := range s.Interfaces {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", i.Interface, i.Family, i.Address, i.VRF, strings.Join(i.Servers, ", "))
	}
	w.Flush()
	keys := make([]string, 0, len(s.Counters))
	for k := range s.Counters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(c.out, "%s: %d\n", k, s.Counters[k])
	}
	if len(s.PD) > 0 { // DHCP area: prefixes delegated through the DHCPv6 relay agent
		fmt.Fprintln(c.out, "Delegated prefixes routed by the relay agent:")
		return c.showDHCP6RelayPD()
	}
	return nil
}
