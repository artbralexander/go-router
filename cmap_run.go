package main

// Crypto maps in the running router (docs/ipsec.md, "Crypto maps"): what the ipsec unit
// does for them beside the engine, their routes, and their state for the show commands.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// cmapRoutes keeps the routes of "reverse-route" in the RIB.
type cmapRoutes struct {
	mu   sync.Mutex
	have map[cmapRouteKey]Route
	ribs map[cmapRouteKey]*MainRIB
}

type cmapRouteKey struct {
	vrf    string
	prefix netip.Prefix
}

func (x *cmapRoutes) sync(want []cmapVia, rib func(vrf string) *MainRIB) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if rib == nil || len(want)+len(x.have) == 0 {
		return
	}
	next, ribs := map[cmapRouteKey]Route{}, map[cmapRouteKey]*MainRIB{}
	for _, w := range want {
		k := cmapRouteKey{w.VRF, w.Prefix}
		if _, dup := next[k]; dup {
			continue // the first entry of the map wins
		}
		if m := rib(w.VRF); m != nil {
			next[k], ribs[k] = Route{Prefix: w.Prefix, NextHop: w.Via, Proto: protoIKEv2, Distance: uint8(w.Route.Distance), Tag: w.Route.Tag}, m
		}
	}
	for k := range x.have {
		if ribs[k] != x.ribs[k] {
			x.ribs[k].Delete(protoIKEv2, k.prefix)
		}
	}
	for k, r := range next {
		if old, ok := x.have[k]; !ok || ribs[k] != x.ribs[k] || old.NextHop != r.NextHop || old.Distance != r.Distance || old.Tag != r.Tag {
			ribs[k].Set(&r)
		}
	}
	x.have, x.ribs = next, ribs
}

// staticMapGuards are guards for the routes of "reverse-route static", which are back as
// soon as the daemon is. The others depend on SAs, which end with it.
func (r *Router) staticMapGuards(c *Config) (out []ipsecGuard) {
	x := r.st.ipsec.Load()
	if x == nil {
		return nil
	}
	for _, v := range x.engine.MapRoutes() {
		if t := c.vrfTable(v.VRF); v.Route.Static && (t != 0 || v.VRF == "") {
			if v.VRF == "" {
				t = 254
			}
			out = append(out, ipsecGuard{Table: t, Prefix: v.Prefix})
		}
	}
	return out
}

// ownAddrs are the source addresses of all IPsec connections now.
func (e *ikeEngine) ownAddrs() (out []netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.conns {
		if c.local.IsValid() && !slices.Contains(out, c.local) {
			out = append(out, c.local)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// mapTick runs once a second.
func (x *ipsecRunner) mapTick() {
	x.routes.sync(x.engine.MapRoutes(), x.pools.rib)
	if x.shield != nil {
		x.shield().addresses(x.engine.ownAddrs())
	}
}

// dropMaps removes the policies for good: nothing puts them back afterwards.
func (e *ikeEngine) dropMaps() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.maps, e.mapped = nil, false
	return e.env.Kernel.SetCryptoMaps(nil)
}

// stopMaps comes after the engine has ended the SAs, which still changes the policies.
func (x *ipsecRunner) stopMaps() {
	x.routes.sync(nil, x.pools.rib)
	if ipsecKept.Load() == nil { // else the policies stay and drop what they protect
		if err := x.engine.dropMaps(); err != nil {
			slog.Warn("ipsec policies of the crypto maps not removed", "err", err)
		}
	}
}

// ---------------------------------------------------------------- state

type CryptoMapStatus struct {
	Name       string                 `json:"name"`
	IPv6       bool                   `json:"ipv6,omitempty"`
	Interfaces []string               `json:"interfaces,omitempty"` // none: the map does nothing
	VRF        string                 `json:"vrf,omitempty"`
	LocalIface string                 `json:"local_interface,omitempty"`
	Local      string                 `json:"local_address,omitempty"`
	Problem    string                 `json:"problem,omitempty"`
	Entries    []CryptoMapEntryStatus `json:"entries"`
}

type CryptoMapEntryStatus struct {
	Group       string                `json:"group,omitempty"` // of GETVPN: show crypto gkm has the rest
	Seq         int                   `json:"sequence"`
	DynamicMap  string                `json:"dynamic_map,omitempty"`
	DynamicSeq  int                   `json:"dynamic_sequence,omitempty"`
	Description string                `json:"description,omitempty"`
	Incomplete  string                `json:"incomplete,omitempty"`
	List        string                `json:"access_list,omitempty"`
	Lines       []string              `json:"access_list_entries,omitempty"`
	Peers       []string              `json:"peers,omitempty"`
	Current     string                `json:"current_peer,omitempty"`
	Profile     string                `json:"ikev2_profile,omitempty"`
	Transforms  []string              `json:"transform_sets,omitempty"`
	PFS         int                   `json:"pfs_group,omitempty"`
	Lifetime    int                   `json:"lifetime"`
	Kilobytes   int64                 `json:"lifetime_kilobytes,omitempty"`
	IdleTime    int                   `json:"idle_time,omitempty"`
	Reverse     string                `json:"reverse_route,omitempty"`
	Flows       []CryptoMapFlowStatus `json:"flows,omitempty"`
}

// CryptoMapFlowStatus is one pair of networks and its newest pair of ESP SAs.
type CryptoMapFlowStatus struct {
	Local   string `json:"local"`
	Remote  string `json:"remote"`
	Peer    string `json:"peer,omitempty"`
	PeerID  string `json:"peer_identity,omitempty"`
	State   string `json:"state"` // UP, NEGOTIATING, DOWN
	SAs     int    `json:"sas"`
	Packets [2]uint64
}

// flowStatus lists the flows of a map's entry.
func (m *cmapState) flowStatus(seq, dyn int) (out []CryptoMapFlowStatus) {
	now := m.e.env.Now()
	for _, f := range append(slices.Clone(m.flows), m.peers...) {
		x := f.conf()
		if x.Seq != seq || x.DynSeq != dyn {
			continue
		}
		s := CryptoMapFlowStatus{Local: f.box.side(true), Remote: f.box.side(false), State: "DOWN"}
		if f.owner != nil {
			s.Peer, s.PeerID = f.owner.conf.Remote.String(), f.owner.peer.String()
		} else if x.dynamic() {
			s.State = "LISTENING"
		} else if c := m.conn(f.entry); c != nil {
			s.Peer = c.conf.Remote.String()
		}
		if f.want.After(now) {
			s.State = "NEGOTIATING"
		}
		for _, ch := range m.e.flowChildren(f) {
			if ch.hasIn && !ch.closing {
				s.SAs++
				s.Packets[0] += ch.in.Packets
				s.Packets[1] += ch.out.Packets
				if ch.hasOut {
					s.State = "UP"
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// mapStatus joins the configured maps with what the engine knows.
func (x *ipsecRunner) mapStatus(c *Config) []CryptoMapStatus {
	out := []CryptoMapStatus{}
	if c.IPsec == nil {
		return out
	}
	var maps []*cmapState
	var problem string
	if x != nil {
		x.engine.mu.Lock()
		defer x.engine.mu.Unlock()
		maps, problem = x.engine.maps, x.engine.mapErr
	}
	for i := range c.IPsec.CryptoMaps {
		conf := &c.IPsec.CryptoMaps[i]
		var live []*cmapState
		for _, m := range maps {
			if m.conf.Map == conf.Name && m.conf.V6 == conf.IPv6 {
				live = append(live, m)
			}
		}
		if live == nil {
			out = append(out, cmapStatusOf(c, conf, nil))
		}
		for _, m := range live {
			s := cmapStatusOf(c, conf, m)
			s.Problem = problem
			out = append(out, s)
		}
	}
	return out
}

func cmapStatusOf(c *Config, conf *CryptoMap, m *cmapState) CryptoMapStatus {
	s := CryptoMapStatus{Name: conf.Name, IPv6: conf.IPv6, LocalIface: conf.LocalAddress}
	if m != nil {
		s.Interfaces, s.VRF, s.LocalIface = m.conf.Ifaces, m.conf.VRF, m.conf.Source
		for _, x := range m.e.conns {
			if x.cmap == m && x.local.IsValid() {
				s.Local = x.local.String()
			}
		}
	}
	entry := func(e CryptoMapEntry, seq int, dynMap string, dyn int) {
		x := CryptoMapEntryStatus{Seq: seq, DynamicMap: dynMap, DynamicSeq: dyn, Description: e.Description, List: e.List, Peers: e.Peers, Profile: e.IKEProfile,
			Transforms: c.IPsec.transformText(e.TransformSets), PFS: e.PFS, Lifetime: orInt(e.Lifetime, 3600), Kilobytes: e.Kilobytes, IdleTime: e.IdleTime, Reverse: e.ReverseRoute}
		x.Incomplete = e.incomplete(dyn != 0)
		x.Lines = cmapListLines(c, e.List, conf.IPv6)
		if m != nil {
			x.Flows = m.flowStatus(seq, dyn)
			for i, y := range m.conf.Entries {
				if o := m.conn(i); y.Seq == seq && y.DynSeq == dyn && dyn == 0 && o != nil {
					x.Current = o.conf.Remote.String()
				}
			}
		}
		s.Entries = append(s.Entries, x)
	}
	if m == nil && conf.gkm() {
		for _, b := range c.IPsec.MapBindings {
			if b.Map == conf.Name && b.IPv6 == conf.IPv6 {
				s.Interfaces = append(s.Interfaces, b.Interface)
			}
		}
	}
	for _, e := range conf.Entries {
		if e.GKM {
			s.Entries = append(s.Entries, CryptoMapEntryStatus{Seq: e.Seq, Description: e.Description, List: e.List, Group: orStr(e.Group, "none"), Lines: cmapListLines(c, e.List, false)})
			continue
		}
		if e.Dynamic == "" {
			entry(e, e.Seq, "", 0)
			continue
		}
		if d := c.IPsec.dynamicMap(e.Dynamic); d != nil {
			for _, de := range d.Entries {
				entry(de, e.Seq, e.Dynamic, de.Seq)
			}
		}
	}
	return s
}

func (c *IPsecConfig) transformText(names []string) []string {
	if len(names) == 0 {
		return []string{"default: { esp-gcm 256, esp-aes 256 esp-sha256-hmac }"}
	}
	var out []string
	for _, n := range names {
		if t, ok := ipsecFind(c.TransformSets, n, func(t TransformSet) string { return t.Name }); ok {
			out = append(out, n+": { "+t.words()+" }")
		}
	}
	return out
}

// words are the algorithms of a transform set as they are typed.
func (t TransformSet) words() string {
	i := strings.LastIndex(t.Encryption, "-")
	s := t.Encryption[:i] + " " + t.Encryption[i+1:]
	if t.Integrity != "" {
		s += " " + t.Integrity
	}
	return s
}

func cmapListLines(c *Config, name string, v6 bool) (out []string) {
	if c.Firewall == nil || name == "" {
		return nil
	}
	p, err := lookupACL(c.Firewall, name, v6)
	if err != nil || p == nil {
		return nil
	}
	for i := range p.Rules {
		if !p.Rules[i].Implicit {
			out = append(out, p.Rules[i].Text)
		}
	}
	return out
}

// ClearMap ends the SAs of a crypto map, or of the peers with an address.
func (e *ikeEngine) ClearMap(name string, peer netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for _, c := range e.conns {
		if name != "" && (c.cmap == nil || c.cmap.conf.Map != name) || peer.IsValid() && c.conf.Remote != peer {
			continue
		}
		found = true
		c.fails, c.next = 0, e.env.Now().Add(time.Second)
		for _, sa := range slices.Clone(c.sas) {
			if sa.state == saUp {
				for _, ch := range slices.Clone(sa.children) {
					sa.closeChild(ch, "cleared")
				}
			}
		}
	}
	return found
}

func (r *Router) registerCryptoMapAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/crypto/map", func(w http.ResponseWriter, _ *http.Request) {
		var x *ipsecRunner
		var problem string
		if r.st != nil {
			x = r.st.ipsec.Load()
			problem, _ = r.st.ipsecProblem.Load().(string)
		}
		list := x.mapStatus(r.config())
		if x == nil {
			for i := range list {
				list[i].Problem = problem
			}
		}
		_ = json.NewEncoder(w).Encode(list)
	})
}
