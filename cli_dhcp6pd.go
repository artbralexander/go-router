package main

import (
	"fmt"
	"net/http"
	"sort"
	"time"
)

// ============================================================================
// Show commands of DHCPv6 prefix delegation and its API:
//   show ipv6 dhcp binding         GET /api/dhcp6/leases
//   show ipv6 dhcp statistics      GET /api/dhcp6/statistics
//   show ipv6 dhcp relay binding   GET /api/dhcp/relay (its "pd" list)
//   show ipv6 local pool           GET /api/dhcp6/local-pools
// ============================================================================

func (r *Router) dhcp6Server() *dh6Server {
	r.svcMu.Lock()
	defer r.svcMu.Unlock()
	return r.dhcp6
}

func (r *Router) dhcp6PDAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/dhcp6/statistics", func(w http.ResponseWriter, _ *http.Request) {
		if d := r.dhcp6Server(); d != nil {
			js(w, d.statistics())
			return
		}
		js(w, map[string]uint64{})
	})
	mux.HandleFunc("/api/dhcp6/local-pools", func(w http.ResponseWriter, _ *http.Request) {
		if d := r.dhcp6Server(); d != nil {
			js(w, d.localPools())
			return
		}
		js(w, []LocalPoolStatus{})
	})
}

// dhcp6ShowNode is "show ipv6 dhcp ...".
func dhcp6ShowNode() *cliNode {
	return kw("dhcp", "DHCPv6 server and relay",
		kw("binding", "Address leases and delegated prefixes").do(func(c *cliCtx, _ []string) error { return c.showDHCP6() }),
		kw("statistics", "DHCPv6 server counters").do(func(c *cliCtx, _ []string) error { return c.showDHCP6Stats() }),
		kw("relay", "DHCPv6 relay agent",
			kw("binding", "Prefixes delegated through the relay agent").do(func(c *cliCtx, _ []string) error { return c.showDHCP6RelayPD() })))
}

// localPoolShowNode is "show ipv6 local pool".
func localPoolShowNode() *cliNode {
	return kw("local", "IPv6 local information",
		kw("pool", "IPv6 local prefix pools").do(func(c *cliCtx, _ []string) error { return c.showLocalPools() }))
}

func (c *cliCtx) showDHCP6() error {
	var rows []dh6Binding
	if err := c.get("/api/dhcp6/leases", &rows); err != nil {
		return err
	}
	var na, pd []dh6Binding
	for _, l := range rows {
		if l.Prefix.IsValid() {
			pd = append(pd, l)
		} else {
			na = append(na, l)
		}
	}
	w := c.tab()
	fmt.Fprintln(w, "IPv6 address\tDUID\tIAID\tState\tExpires\tInterface")
	for _, l := range na {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", l.Address, l.DUID, l.IAID, l.State, l.Expires.Format(time.RFC3339), l.Interface)
	}
	if err := w.Flush(); err != nil || len(pd) == 0 {
		return err
	}
	fmt.Fprintln(c.out, "\nDelegated prefixes:")
	w = c.tab()
	fmt.Fprintln(w, "Prefix\tDUID\tIAID\tState\tExpires\tPool\tVia\tInterface\tVRF")
	for _, l := range pd {
		via := "-"
		if l.Via.IsValid() {
			via = l.Via.String()
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", l.Prefix, l.DUID, l.IAID, l.State, l.Expires.Format(time.RFC3339),
			l.Pool, via, dashIfEmpty(l.Interface), dashIfEmpty(l.VRF))
	}
	return w.Flush()
}

func (c *cliCtx) showDHCP6Stats() error {
	var m map[string]uint64
	if err := c.get("/api/dhcp6/statistics", &m); err != nil {
		return err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w := c.tab()
	fmt.Fprintln(w, "Counter\tValue")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%d\n", k, m[k])
	}
	return w.Flush()
}

func (c *cliCtx) showDHCP6RelayPD() error {
	var s RelayStatus
	if err := c.get("/api/dhcp/relay", &s); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Prefix\tVia\tInterface\tVRF\tExpires")
	for _, b := range s.PD {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", b.Prefix, b.Via, b.Interface, dashIfEmpty(b.VRF), b.Expires.Format(time.RFC3339))
	}
	return w.Flush()
}

func (c *cliCtx) showLocalPools() error {
	var rows []LocalPoolStatus
	if err := c.get("/api/dhcp6/local-pools", &rows); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Pool\tPrefix\tAssigned\tFree\tIn use")
	for _, p := range rows {
		fmt.Fprintf(w, "%s\t%s\t/%d\t%d\t%d\n", p.Name, p.Prefix, p.Assigned, p.Free, p.InUse)
	}
	return w.Flush()
}
