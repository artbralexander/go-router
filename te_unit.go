package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Traffic engineering in the router: the unit, the RIB, and what else has to know of it.

// compileTE turns the configuration into the manager's; nil while it is off.
func compileTE(c *Config) *teConf {
	if !c.teOn() {
		return nil
	}
	t := c.TE
	out := &teConf{Router: c.routerID, RID: map[string]netip.Addr{}, Ifaces: t.Interfaces, Paths: map[string][]TEHop{}, Reopt: teDefaultReopt * time.Second,
		RSVP: rsvpConf{Refresh: time.Duration(cmp.Or(t.RefreshMS, 30000)) * time.Millisecond, Misses: cmp.Or(t.Misses, 4), Reduction: t.Reduction, Hello: t.Hello}}
	if t.Reopt != nil {
		out.Reopt = time.Duration(*t.Reopt) * time.Second
	}
	for _, p := range t.Paths {
		out.Paths[p.Name] = p.Hops
	}
	addr := func(name string) netip.Addr {
		for _, ic := range c.Interfaces {
			if ic.Name == name {
				if ic.Unnumbered != "" && len(ic.Addresses) == 0 {
					name = ic.Unnumbered
					break
				}
				return firstIPv4(ic)
			}
		}
		for _, ic := range c.Interfaces {
			if ic.Name == name {
				return firstIPv4(ic)
			}
		}
		return netip.Addr{}
	}
	for proto, x := range map[string]*TEIGPConfig{"ospf": c.teOSPF(), "isis": c.teISIS()} {
		if x.on() && x.RouterID != "" {
			if a := addr(x.RouterID); a.IsValid() {
				out.RID[proto] = a
			}
		}
	}
	for i := range c.Interfaces {
		ic := &c.Interfaces[i]
		if ic.GRE == nil || ic.GRE.Mode != modeMPLSTE {
			continue
		}
		x := teTunConf{Name: ic.Name, Problem: c.teTunnelProblem(ic)}
		n, _ := strconv.Atoi(strings.TrimLeft(ic.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"))
		x.ID = uint16(n)
		x.Tail, _ = netip.ParseAddr(ic.GRE.Destination)
		if ic.GRE.TE != nil {
			x.TETunnel = *ic.GRE.TE
		}
		if x.Problem == "" && (n < 0 || n > 65535 || slices.ContainsFunc(out.Tunnels, func(o teTunConf) bool { return o.ID == x.ID && o.Tail == x.Tail })) {
			x.Problem = "the number in the tunnel's name must be 0 to 65535 and its own: it is the tunnel ID"
		}
		out.Tunnels = append(out.Tunnels, x)
	}
	return out
}

// teWarnings are settings on a tunnel that never see a packet: the packets leave through
// the first link of the path, not through the tunnel's device.
func teWarnings(c *Config) (out []string) {
	for _, ic := range c.Interfaces {
		if ic.GRE == nil || ic.GRE.Mode != modeMPLSTE {
			continue
		}
		warn := func(what string) {
			out = append(out, fmt.Sprintf("interface %s: %s has no effect on a traffic engineering tunnel; configure it on the physical interfaces", ic.Name, what))
		}
		if f := c.Firewall; f != nil && slices.ContainsFunc(f.AccessGroups, func(g AccessGroup) bool { return g.Interface == ic.Name }) {
			warn("an access group")
		}
		if q := c.QoS; q != nil && slices.ContainsFunc(q.Interfaces, func(i QoSInterface) bool { return i.Name == ic.Name }) {
			warn("a service policy")
		}
		if ic.TCPAdjustMSS != 0 || ic.TCPAdjustMSS6 != 0 {
			warn("tcp adjust-mss")
		}
	}
	return out
}

// attachRIB joins the manager to the default table.
func (t *TE) attachRIB(m *MainRIB) {
	t.changed = m.TunnelsChanged
	m.SetTunnels(func() map[int]teForward { return *t.fwd.Load() })
}

// staticLink is kernelLink for the static route manager: a tunnel is up while its path is.
func (t *TE) staticLink(name string) (int, bool, string) {
	idx, up, master := kernelLink(name)
	if f, ok := (*t.fwd.Load())[idx]; ok && !f.up() {
		up = false
	}
	return idx, up, master
}

func (r *Router) teUnit() *unit {
	apply := func(c *Config) {
		for _, w := range teWarnings(c) {
			slog.Warn(w, "proto", "te")
		}
		r.te.noPush.Store(!r.mplsOn.Load())
		r.te.configure(time.Now(), compileTE(c))
	}
	return &unit{name: "mpls-traffic-eng", class: classUpdate, deps: []string{"mpls-kernel"},
		spec: func(c *Config) any {
			if t := compileTE(c); t != nil {
				return struct {
					*teConf
					Warn []string
				}{t, teWarnings(c)}
			}
			return nil
		},
		start: func(c *Config) error {
			apply(c)
			s := newRSVPSockets(r.te)
			r.te.setOutside(s.send, setTunnelCarrier)
			r.onStop("mpls-traffic-eng", func() {
				r.te.shut()
				r.te.setOutside(func(rsvpPacket) error { return nil }, func(map[string]bool) {})
				s.close()
			})
			if r.mplsOn.Load() {
				// traceroute shows this hop, unless LDP's or segment routing's responder does
				takes := func(n string) bool {
					c := r.config()
					return slices.Contains(c.teIfaces(), n) && !slices.Contains(r.sr.ifaces(), n) && (c.MPLS == nil || !slices.Contains(c.MPLS.Interfaces, n))
				}
				if stop, err := startTTLResponder(takes, c.routerID, r.labelInstalled, nil, &r.ttlReplies); err != nil {
					slog.Warn("no ICMP time exceeded for labelled packets: traceroute will not show this hop", "proto", "te", "err", err)
				} else {
					r.onStop("mpls-traffic-eng", stop)
				}
			}
			r.launch("mpls-traffic-eng", "traffic engineering", r.te.Run)
			r.launch("mpls-traffic-eng", "rsvp sockets", func(ctx context.Context) error { return s.run(ctx) })
			return nil
		},
		update: func(_, c *Config) error { apply(c); return nil }}
}

// setOutside sets what the unit gives the manager while it runs.
func (t *TE) setOutside(send func(rsvpPacket) error, devices func(map[string]bool)) {
	t.mu.Lock()
	t.send, t.devices = send, devices
	t.mu.Unlock()
}

// rsvpIfaces lists the interfaces that take RSVP messages, by name with their index.
func (t *TE) rsvpIfaces() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]int{}
	for n, i := range t.eng.ifs {
		if i.Index != 0 {
			out[n] = i.Index
		}
	}
	return out
}

// addMPLSStatus adds the labels of label switched paths to "show mpls".
func (t *TE) addMPLSStatus(st *MPLSStatus) {
	p := t.current()
	if p == nil {
		return
	}
	for n := range p.Links {
		i := slices.IndexFunc(st.Interfaces, func(x MPLSIfStatus) bool { return x.Name == n })
		if i < 0 {
			st.Interfaces = append(st.Interfaces, MPLSIfStatus{Name: n, Up: true})
			i = len(st.Interfaces) - 1
		}
		st.Interfaces[i].TE = true
	}
	slices.SortFunc(st.Interfaces, func(a, b MPLSIfStatus) int { return cmp.Compare(a.Name, b.Name) })
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.lfib {
		st.Forwarding = append(st.Forwarding, e)
	}
	slices.SortStableFunc(st.Forwarding, func(a, b lfibEntry) int { return cmp.Compare(a.Label, b.Label) })
}

// coppPeers are the RSVP neighbors for the control plane policer.
func (t *TE) coppPeers() (out []coppPeer) {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for a, n := range t.eng.nbrs {
		if !n.lost {
			out = append(out, coppPeer{addr: a, proto: rsvpProto})
		}
	}
	return out
}

func (r *Router) registerTEAPI(mux *apiMux) {
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/mpls/traffic-eng", func(w http.ResponseWriter, _ *http.Request) { reply(w, r.te.Status()) })
	mux.HandleFunc("/api/mpls/traffic-eng/topology", func(w http.ResponseWriter, _ *http.Request) { reply(w, r.te.Topology()) })
	mux.HandleFunc("/api/rsvp", func(w http.ResponseWriter, _ *http.Request) { reply(w, r.te.RSVPStatus()) })
	mux.HandleFunc("/api/mpls/traffic-eng/reoptimize", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		if err := r.te.Reoptimize(req.URL.Query().Get("tunnel")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		reply(w, map[string]bool{"ok": true})
	})
}
