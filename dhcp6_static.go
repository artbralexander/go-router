package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
)

// ============================================================================
// DHCPv6 server additions: reservations by DUID ("address X:X::X client-id DUID" in
// an ipv6 dhcp pool) and clearing bindings ("clear ipv6 dhcp binding").
// ============================================================================

// DHCP6StaticConf reserves an address for a client DUID. In a delegated pool the
// address is a host ID (::50), placed in the LAN's current /64.
type DHCP6StaticConf struct {
	Address string `json:"address"`
	DUID    string `json:"duid"` // hex, as "show ipv6 dhcp binding" prints it
}

func (p *DHCP6IfaceConf) validateStatic() error {
	addrs, duids := map[netip.Addr]bool{}, map[string]bool{}
	for i := range p.Static {
		r := &p.Static[i]
		d, err := normClientID(r.DUID)
		if err != nil || len(d) < 4 || len(d) > 260 {
			return fmt.Errorf("reservation %s: DUID %q: expected 2 to 130 bytes in hex", r.Address, r.DUID)
		}
		r.DUID = d
		a := dh6Address(r.Address)
		if !a.IsValid() {
			return fmt.Errorf("reservation: bad address %q", r.Address)
		}
		if p.Delegated {
			if !netip.MustParsePrefix("::/64").Contains(a) || a.Compare(netip.IPv6Loopback()) <= 0 {
				return fmt.Errorf("reservation %s: a delegated pool takes host IDs above ::1", r.Address)
			}
		} else if s := dh6Address(p.RangeStart); s.IsValid() && !netip.PrefixFrom(s, 64).Masked().Contains(a) {
			return fmt.Errorf("reservation %s: not in the pool's /64", r.Address)
		}
		if addrs[a] || duids[d] {
			return fmt.Errorf("reservation %s: address or DUID reserved twice", r.Address)
		}
		addrs[a], duids[d] = true, true
	}
	return nil
}

// placed is a reservation's address now: as configured, or the host ID in the
// delegated /64 (none while the pool has no prefix).
func (p *dh6Pool) placed(s string) netip.Addr {
	a := dh6Address(s)
	if !p.cfg.Delegated {
		return a
	}
	if !p.start.IsValid() {
		return netip.Addr{}
	}
	b, h := p.start.As16(), a.As16()
	copy(b[8:], h[8:])
	return netip.AddrFrom16(b)
}

func (p *dh6Pool) reservedFor(duid string) netip.Addr {
	for _, r := range p.cfg.Static {
		if r.DUID == duid {
			return p.placed(r.Address)
		}
	}
	return netip.Addr{}
}

func (p *dh6Pool) reservedSet() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, r := range p.cfg.Static {
		if a := p.placed(r.Address); a.IsValid() {
			out[a] = true
		}
	}
	return out
}

func dhcp6StaticGrammar() *cliNode {
	return param("X:X::X", "Reserved address (a host ID such as ::50 in a delegated pool)",
		kw("client-id", "The client's DUID",
			param("WORD", "DUID in hex, e.g. 0003.0001.0211.2233.4455").set(func(b *iosB, t []string) error {
				d, err := normClientID(t[3])
				if err != nil {
					d = t[3] // validation reports it
				}
				p := b.dhcp6Pool()
				for i := range p.Static {
					if p.Static[i].Address == t[1] {
						p.Static[i].DUID = d
						return nil
					}
				}
				p.Static = append(p.Static, DHCP6StaticConf{Address: t[1], DUID: d})
				return nil
			}).many().key(2)))
}

// clear removes bindings: all, the one for an address, or a delegated prefix (whose
// route goes too). Reserved clients get their address or prefix again when they ask.
func (d *dh6Server) clear(addr string) (int, error) {
	var want netip.Addr
	var wantPfx netip.Prefix
	if addr != "" && addr != "*" {
		if p, err := netip.ParsePrefix(addr); err == nil {
			wantPfx = p.Masked()
		} else if a, err := netip.ParseAddr(addr); err == nil {
			want = a
		} else {
			return 0, fmt.Errorf("bad address or prefix %q", addr)
		}
	}
	all := !want.IsValid() && !wantPfx.IsValid()
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, p := range d.pools {
		for a := range p.leases {
			if all || a == want {
				delete(p.leases, a)
				n++
			}
		}
	}
	if d.pd != nil {
		for pfx := range d.pd.binds {
			if all || pfx == wantPfx {
				d.pd.remove(pfx, "pd-cleared")
				n++
			}
		}
		d.applyRoutes()
	}
	if n > 0 {
		d.save()
	}
	return n, nil
}

// dhcp6API is POST /api/dhcp6/clear?address=X|*.
func (r *Router) dhcp6API(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/dhcp6/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		r.svcMu.Lock()
		d := r.dhcp6
		r.svcMu.Unlock()
		if d == nil {
			http.Error(w, "dhcpv6 not configured", http.StatusNotFound)
			return
		}
		n, err := d.clear(req.URL.Query().Get("address"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, map[string]int{"cleared": n})
	})
}

func dhcp6ClearNode() *cliNode {
	clear := func(c *cliCtx, a []string) error {
		var res map[string]int
		if err := c.postJSON("/api/dhcp6/clear?"+url.Values{"address": {a[len(a)-1]}}.Encode(), "", &res); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "%d cleared\n", res["cleared"])
		return nil
	}
	return kw("dhcp", "DHCPv6 server",
		kw("binding", "Remove leases and delegated prefixes (reserved clients keep theirs)",
			kw("*", "All").do(clear),
			param("X:X::X", "One address").do(clear),
			param("X:X::X/M", "One delegated prefix (its route is removed)").do(clear)))
}
