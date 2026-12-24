package main

// The DNS forwarder's and the dynamic DNS client's units (units.go), and their
// HTTP endpoints (registered in main.go).

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
)

// dnsSpec is everything the forwarder's plan is built from. Any change is
// applied in place (updateDNS): listeners are rebound as needed, the cache kept.
func dnsSpec(c *Config) any {
	if c.DNS == nil {
		return nil
	}
	s := struct {
		D      *DNSConfig
		IfVRF  map[string]string
		Addrs  map[string][]string
		WAN    []string
		WANVRF string
		FW     any
		DHCP   []string
		Pools  []string
		Hosts  []string
	}{D: c.DNS, IfVRF: map[string]string{}, Addrs: map[string][]string{}}
	for _, ic := range c.Interfaces {
		s.IfVRF[ic.Name] = c.vrfOf(ic.Name)
		s.Addrs[ic.Name] = ic.Addresses
	}
	if c.WAN != nil {
		s.WAN = append(s.WAN, c.WAN.Interface)
		s.WANVRF = c.wanVRF()
	}
	for _, p := range c.PPPoE {
		s.WAN = append(s.WAN, p.Device)
	}
	if f := c.Firewall; f != nil {
		var p64 []NAT64Prefix
		if f.NAT64 != nil {
			p64 = f.NAT64.Prefixes
		}
		s.FW = []any{f.WAN, f.AccessLists, f.IPv6AccessLists, p64}
	}
	if p, err := compileDNS(c); err == nil {
		s.DHCP = p.defaultIfs
		s.Hosts = sortedKeys(p.listHosts)
		for _, a := range p.defaultAddrs {
			s.Pools = append(s.Pools, a.String())
		}
	}
	return s
}

// dnsVRFDeps names the VRF devices the forwarder binds sockets to: when one is
// created again, the listeners are bound again.
func dnsVRFDeps(c *Config) []string {
	if c == nil || c.DNS == nil {
		return nil
	}
	var out []string
	add := func(v string) {
		if v != "" && !slices.Contains(out, "vrf-device "+v) {
			out = append(out, "vrf-device "+v)
		}
	}
	for _, ic := range c.Interfaces {
		add(c.vrfOf(ic.Name))
	}
	for v := range c.DNS.VRFUpstreams {
		add(v)
	}
	for _, v := range c.DNS.Views {
		for _, f := range v.Forwarders {
			add(f.VRF)
		}
	}
	return out
}

func (r *Router) startDNS(c *Config) error {
	p, err := compileDNS(c)
	if err != nil {
		return err
	}
	d := newDNSServerPlan(p)
	d.leases = r.dnsLeases
	d.SetUpstreams(r.wanUpstreams()) // every WAN client's (ha.go)
	r.setService(func() { r.dns = d })
	r.onStop("dns", func() { r.setService(func() { r.dns = nil }) })
	r.launch("dns", "dns", d.Serve)
	fqdnRecheck() // DNS names in object groups wait for the forwarder (fw_fqdn.go)
	return nil
}

func (r *Router) updateDNS(_, c *Config) error {
	p, err := compileDNS(c)
	if err != nil {
		return err
	}
	if d := r.dnsServer(); d != nil {
		d.Reconfigure(p)
		fqdnRecheck()
	}
	return nil
}

// dnsLeases are the names of DHCP clients: DHCPv4 leases, and DHCPv6 bindings
// once the DHCPv6 server reports host names.
func (r *Router) dnsLeases() map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	if s := r.dhcpServer(); s != nil {
		for h, a := range s.Hosts() {
			out[h] = append(out[h], a)
		}
	}
	r.svcMu.Lock()
	d6 := r.dhcp6
	r.svcMu.Unlock()
	if h6, ok := any(d6).(interface {
		Hosts() map[string][]netip.Addr
	}); ok && d6 != nil {
		for h, as := range h6.Hosts() {
			out[h] = append(out[h], as...)
		}
	}
	return out
}

func ddnsSpec(c *Config) any {
	if c.DDNS == nil {
		return nil
	}
	return struct {
		D     *DDNSConfig
		IfVRF map[string]string
	}{c.DDNS, ddnsIfVRF(c)}
}

func (r *Router) startDDNS(c *Config) error {
	cl := newDDNSClient(c.DDNS, ddnsIfVRF(c))
	r.setService(func() { r.ddns = cl })
	r.onStop("ddns", func() { r.setService(func() { r.ddns = nil }) })
	r.launch("ddns", "ddns", cl.Run)
	return nil
}

func (r *Router) updateDDNS(_, c *Config) error {
	r.svcMu.Lock()
	cl := r.ddns
	r.svcMu.Unlock()
	if cl != nil {
		cl.Reconfigure(c.DDNS, ddnsIfVRF(c))
	}
	return nil
}

// ---------------------------------------------------------------- HTTP

func dnsJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// GET /api/dns/cache?name=N&limit=L
func (r *Router) handleDNSCache(w http.ResponseWriter, req *http.Request) {
	d := r.dnsServer()
	if d == nil {
		http.Error(w, "dns not configured", http.StatusNotFound)
		return
	}
	limit := 1000
	if l, err := strconv.Atoi(req.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	entries, total := d.CacheList(req.URL.Query().Get("name"), limit)
	if entries == nil {
		entries = []DNSCacheEntry{}
	}
	dnsJSON(w, map[string]any{"entries": entries, "total": total})
}

// POST /api/dns/cache/clear?name=N
func (r *Router) handleDNSCacheClear(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusBadRequest)
		return
	}
	d := r.dnsServer()
	if d == nil {
		http.Error(w, "dns not configured", http.StatusNotFound)
		return
	}
	name := req.URL.Query().Get("name")
	if name != "" {
		if _, err := nameWire(name); err != nil {
			http.Error(w, "bad name", http.StatusBadRequest)
			return
		}
	}
	dnsJSON(w, map[string]int{"cleared": d.CacheClear(name)})
}

// GET /api/dns/hosts
func (r *Router) handleDNSHosts(w http.ResponseWriter, _ *http.Request) {
	d := r.dnsServer()
	if d == nil {
		http.Error(w, "dns not configured", http.StatusNotFound)
		return
	}
	h := d.Hosts()
	if h == nil {
		h = []DNSHostEntry{}
	}
	dnsJSON(w, h)
}

// GET /api/ddns
func (r *Router) handleDDNS(w http.ResponseWriter, _ *http.Request) {
	r.svcMu.Lock()
	cl := r.ddns
	r.svcMu.Unlock()
	if cl == nil {
		http.Error(w, "dynamic DNS not configured", http.StatusNotFound)
		return
	}
	s := cl.Status()
	if s == nil {
		s = []DDNSStatus{}
	}
	dnsJSON(w, s)
}
