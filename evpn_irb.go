package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Routing in the VNIs of an EVPN instance: anycast gateways, the addresses of hosts
// (evpn_host.go) and what the dataplane needs for them. Everything runs under EVPN.mu.

// irbDataplane is what a VNI's bridge must do for it. A dataplane without it (VPP, tests)
// only bridges.
type irbDataplane interface {
	// Gateway installs the filter on the VNI's VXLAN device that keeps the anycast
	// gateway of each VTEP to itself (evpn_gw_bpf.go); without addresses it goes.
	Gateway(v *evpnVNI, mac net.HardwareAddr, addrs []netip.Addr) error
	// Suppress lets the bridge answer ARP and ND for remote hosts, instead of flooding
	// the question to the other VTEPs.
	Suppress(v *evpnVNI, on bool) error
	// Hosts is the neighbour table of the VNIs' bridges, by ifindex.
	Hosts() (map[int][]hostNeigh, error)
	// AddHost writes the entry of a host the control plane knows of; the kernel does
	// not touch it.
	AddHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error
	DelHost(v *evpnVNI, a netip.Addr) error
	// LearnHost writes an ordinary entry, as if the kernel had heard the host itself.
	LearnHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error
	// ProbeHost makes an ordinary entry that the kernel checks by asking the host.
	ProbeHost(v *evpnVNI, a netip.Addr, mac net.HardwareAddr, router bool) error
	// Listen reports the ARP and ND messages that arrive on the VNI's access ports until
	// stop.
	Listen(v *evpnVNI, heard func(arpHeard)) (stop func())
	SVIMAC(v *evpnVNI) (net.HardwareAddr, error)
}

// hostNeigh is an entry of the kernel's neighbour table.
type hostNeigh struct {
	IP     netip.Addr
	MAC    string
	Stale  bool
	Router bool
	Ext    bool // written by AddHost
	Probe  bool // the kernel is asking the host, no answer yet
}

const irbPollGap = 100 * time.Millisecond

type evpnIRB struct {
	e    *EVPN
	dp   irbDataplane
	plan irbPlan
	set  map[uint32]irbApplied
	svi  map[nlri]string // routes for the router's own addresses
	// local tells the VRFs which hosts are here: their own route for such a host, from
	// another VTEP of its segment or one it has just left, must not be used
	local *localHosts

	started bool
	sig     chan struct{}

	hmu    sync.Mutex
	heard  map[uint32]map[netip.Addr]arpHeard
	quiet  map[uint32]map[netip.Addr]string // hosts that are known: nothing new from them
	poking bool
	gap    time.Duration // between polls that a message asks for
}

// irbApplied is what the dataplane was told about a VNI.
type irbApplied struct {
	gateway  string
	suppress bool
	stop     func()
}

func newEVPNIRB(e *EVPN) *evpnIRB {
	i := &evpnIRB{e: e, set: map[uint32]irbApplied{}, svi: map[nlri]string{}, sig: make(chan struct{}, 1),
		heard: map[uint32]map[netip.Addr]arpHeard{}, quiet: map[uint32]map[netip.Addr]string{}, gap: irbPollGap, local: newLocalHosts()}
	i.dp, _ = e.dp.(irbDataplane)
	return i
}

// SetIRB gives a running instance the gateways of a changed configuration. The caller
// replays the received routes: some depend on it.
func (e *EVPN) SetIRB(p irbPlan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.sortedVNIs() {
		if was, now := e.irb.vni(v).VRF, p.VNIs[v.vni].VRF; was != now {
			for a := range v.hosts {
				e.irb.local.set(was, a, false)
				e.irb.local.set(now, a, true)
			}
		}
	}
	e.irb.plan = p
	if e.irb.started {
		e.irb.apply()
	}
	e.mh.poke() // the segments' routes carry the route targets of the VRFs
}

func (i *evpnIRB) vni(v *evpnVNI) irbVNI { return i.plan.VNIs[v.vni] }

// ownRoute reports whether a type 2 route of another VTEP is about the anycast gateway
// itself. It is on every VTEP, so such a route would lead the hosts away from their own.
func (i *evpnIRB) ownRoute(vni uint32, r *evpnRoute) bool {
	p := i.plan.VNIs[vni]
	return p.Gateway && (r.MAC.String() == i.plan.MAC || r.IP.IsValid() && p.own(r.IP))
}

func (i *evpnIRB) start() {
	i.started = true
	i.apply()
}

// apply makes the dataplane and the routes those of the plan.
func (i *evpnIRB) apply() {
	e := i.e
	for _, v := range e.sortedVNIs() {
		p, had := i.vni(v), i.set[v.vni]
		now := had
		if i.dp != nil {
			mac, _ := net.ParseMAC(i.plan.MAC)
			var addrs []netip.Addr
			if p.Gateway {
				for _, a := range p.Addrs {
					addrs = append(addrs, a.Addr())
				}
				if ll, ok := eui64LinkLocal(mac); ok {
					addrs = append(addrs, ll.Addr())
				}
			}
			if gw := fmt.Sprint(p.Gateway, i.plan.MAC, addrs); gw != had.gateway && (p.Gateway || had.gateway != "") {
				if err := i.dp.Gateway(v, mac, addrs); err != nil {
					e.log.Warn("anycast gateway filter", "vni", v.vni, "err", err)
				} else if now.gateway = gw; !p.Gateway {
					now.gateway = ""
				}
			}
			if p.Suppress != had.suppress {
				if err := i.dp.Suppress(v, p.Suppress); err != nil {
					e.log.Warn("arp suppression", "vni", v.vni, "err", err)
				} else {
					now.suppress = p.Suppress
				}
			}
			if p.Learn && had.stop == nil {
				vni := v.vni
				now.stop = i.dp.Listen(v, func(h arpHeard) { i.hear(vni, h) })
			} else if !p.Learn && had.stop != nil {
				had.stop()
				now.stop = nil
			}
			e.mh.setLearning(v)
		}
		i.set[v.vni] = now
		for a, h := range v.hosts {
			if !p.Learn || !p.takes(a) {
				e.dropHost(v, a, h)
			}
		}
		for _, a := range v.addresses() {
			e.selectHost(v, a)
		}
	}
	i.advertiseSVIs()
}

// forget undoes what the dataplane was told about a VNI.
func (i *evpnIRB) forget(v *evpnVNI) {
	had := i.set[v.vni]
	i.silence(v)
	if had.gateway != "" {
		i.e.warn("anycast gateway filter", i.dp.Gateway(v, nil, nil))
	}
	if had.suppress {
		i.e.warn("arp suppression", i.dp.Suppress(v, false))
	}
	delete(i.set, v.vni)
}

// silence stops listening on a VNI's ports; apply starts again.
func (i *evpnIRB) silence(v *evpnVNI) {
	if had := i.set[v.vni]; had.stop != nil {
		had.stop()
		had.stop = nil
		i.set[v.vni] = had
	}
}

// stop undoes everything; the received routes are gone by now.
func (i *evpnIRB) stop() {
	for _, v := range i.e.sortedVNIs() {
		i.forget(v)
	}
	for n := range i.svi {
		i.e.bgp.RemoveLocal(n)
		delete(i.svi, n)
	}
	i.started = false
}

// ---------------------------------------------------------------- the router's own address

// advertiseSVIs keeps the routes of "advertise-svi-ip" and "default-gateway advertise".
func (i *evpnIRB) advertiseSVIs() {
	e := i.e
	want := map[nlri]string{}
	for _, v := range e.sortedVNIs() {
		p := i.vni(v)
		if i.dp == nil || !p.SVI && !p.DefGW {
			continue
		}
		mac, err := i.dp.SVIMAC(v)
		if err != nil {
			continue // the next poll
		}
		for _, a := range p.Addrs {
			n, extra := (&evpnRoute{Type: evpnMACIP, RD: v.rd, MAC: mac, IP: a.Addr(), Labels: []uint32{v.labelField()}}).nlri()
			at := e.attrs(v, false)
			if p.DefGW {
				at.ExtCommunities = append(at.ExtCommunities, macMobilityEC(0, true), defaultGatewayEC)
			}
			if a.Addr().Is6() {
				at.ExtCommunities = append(at.ExtCommunities, ndFlagsEC(ndRouter))
			}
			s := fmt.Sprint(at.ExtCommunities)
			if want[n] = s; i.svi[n] != s {
				i.svi[n] = s
				e.bgp.SetLocal(n, at, extra)
			}
		}
	}
	for n := range i.svi {
		if _, ok := want[n]; !ok {
			e.bgp.RemoveLocal(n)
			delete(i.svi, n)
		}
	}
}

// ---------------------------------------------------------------- what is heard

// hear takes a message from the listener. It does not wait for EVPN.mu: the next poll
// looks at it, at once unless there was one just now.
func (i *evpnIRB) hear(vni uint32, h arpHeard) {
	i.hmu.Lock()
	defer i.hmu.Unlock()
	if h.IP.IsValid() && i.quiet[vni][h.IP] == h.MAC.String() {
		return
	}
	m := i.heard[vni]
	if m == nil {
		m = map[netip.Addr]arpHeard{}
		i.heard[vni] = m
	}
	if len(m) < 4096 { // the rest is heard again
		m[h.IP] = h // an invalid address: a RARP, only the MAC has news
	}
	if !i.poking {
		i.poking = true
		time.AfterFunc(i.gap, func() {
			select {
			case i.sig <- struct{}{}:
			default:
			}
		})
	}
}

// known says which MAC an address is heard from here ("": none), so that hear can leave
// out what is no news.
func (i *evpnIRB) known(vni uint32, a netip.Addr, mac string) {
	i.hmu.Lock()
	defer i.hmu.Unlock()
	if mac == "" {
		delete(i.quiet[vni], a)
		return
	}
	if i.quiet[vni] == nil {
		i.quiet[vni] = map[netip.Addr]string{}
	}
	i.quiet[vni][a] = mac
}

// polled keeps polls to a tenth of the time, however large the tables are.
func (i *evpnIRB) polled(took time.Duration) {
	i.hmu.Lock()
	i.gap = max(irbPollGap, 10*took)
	i.hmu.Unlock()
}

func (i *evpnIRB) takeHeard() map[uint32]map[netip.Addr]arpHeard {
	i.hmu.Lock()
	defer i.hmu.Unlock()
	h := i.heard
	i.heard, i.poking = map[uint32]map[netip.Addr]arpHeard{}, false
	return h
}

// ---------------------------------------------------------------- hosts that are here

type vrfHost struct {
	vrf string
	ip  netip.Addr
}

// localHosts is the set of hosts of this VTEP. The EVPN instance writes it and the VRFs
// read it; it has its own lock, taken last.
type localHosts struct {
	mu     sync.Mutex
	m      map[vrfHost]bool
	notify func(netip.Addr)
}

func newLocalHosts() *localHosts { return &localHosts{m: map[vrfHost]bool{}} }

func (l *localHosts) set(vrf string, a netip.Addr, on bool) {
	if l == nil || vrf == "" {
		return
	}
	k := vrfHost{vrf, a}
	l.mu.Lock()
	changed := l.m[k] != on
	if on {
		l.m[k] = true
	} else {
		delete(l.m, k)
	}
	f := l.notify
	l.mu.Unlock()
	if changed && f != nil {
		f(a)
	}
}

func (l *localHosts) has(vrf string, a netip.Addr) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[vrfHost{vrf, a}]
}

func (l *localHosts) onChange(f func(netip.Addr)) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.notify = f
	l.mu.Unlock()
}

// ---------------------------------------------------------------- status

type IRBHostStatus struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Local    bool   `json:"local"`
	Proxy    bool   `json:"proxy,omitempty"` // heard by another VTEP of its segment
	Port     string `json:"port,omitempty"`
	VTEP     string `json:"vtep,omitempty"`
	ESI      string `json:"esi,omitempty"`
	Seq      uint32 `json:"sequence"`
	Router   bool   `json:"router,omitempty"`
	Sticky   bool   `json:"sticky,omitempty"`
	Neighbor bool   `json:"neighbor"` // the kernel has an entry
}

type IRBDuplicate struct {
	Address string `json:"address"` // a MAC or IP address
	Moves   int    `json:"moves"`
	Frozen  int    `json:"frozen_seconds,omitempty"`
	Held    bool   `json:"until_cleared,omitempty"` // "freeze permanent"
	Limit   int    `json:"limit"`                   // more moves than this
	Window  int    `json:"window_seconds"`          // in this time make a duplicate
}

type IRBVNIStatus struct {
	VNI        uint32          `json:"vni"`
	Bridge     string          `json:"bridge"`
	VRF        string          `json:"vrf,omitempty"`
	L3VNI      uint32          `json:"l3vni,omitempty"`
	L3Label    uint32          `json:"l3_label,omitempty"` // over MPLS
	Addresses  []string        `json:"addresses,omitempty"`
	Gateway    bool            `json:"anycast_gateway"`
	Learn      bool            `json:"ip_local_learning"`
	Suppress   bool            `json:"suppress_arp"`
	Advertise  bool            `json:"advertise_svi_ip,omitempty"`
	DefGW      bool            `json:"default_gateway_advertise,omitempty"`
	Hosts      []IRBHostStatus `json:"hosts"`
	Duplicates []IRBDuplicate  `json:"duplicates,omitempty"`
}

type IRBStatus struct {
	GatewayMAC string         `json:"anycast_gateway_mac,omitempty"`
	VNIs       []IRBVNIStatus `json:"vnis"`
	Idle       []irbIdle      `json:"idle,omitempty"`
}

// IRBStatus is /api/evpn/irb.
func (e *EVPN) IRBStatus() IRBStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := IRBStatus{GatewayMAC: e.irb.plan.MAC, Idle: e.irb.plan.Idle, VNIs: []IRBVNIStatus{}}
	now := e.now()
	for _, v := range e.sortedVNIs() {
		p := e.irb.vni(v)
		s := IRBVNIStatus{VNI: v.vni, Bridge: v.bridge, VRF: p.VRF, L3VNI: p.L3VNI, L3Label: p.L3Label, Gateway: p.Gateway, Learn: p.Learn,
			Suppress: p.Suppress, Advertise: p.SVI, DefGW: p.DefGW, Hosts: []IRBHostStatus{}}
		for _, a := range p.Addrs {
			s.Addresses = append(s.Addresses, a.String())
		}
		for _, a := range v.addresses() {
			if h := v.hosts[a]; h != nil {
				hs := IRBHostStatus{IP: a.String(), MAC: h.mac, Local: true, Proxy: !h.active, Router: h.router, Neighbor: true}
				if l := v.local[h.mac]; l != nil {
					hs.Port, hs.Seq = l.port, l.seq
					if !l.esi.isZero() {
						hs.ESI = l.esi.String()
					}
				}
				s.Hosts = append(s.Hosts, hs)
			} else if r := e.bestHost(v, a); r != nil {
				hs := IRBHostStatus{IP: a.String(), MAC: r.mac, VTEP: r.vtep.String(), Seq: r.seq, Router: r.router, Sticky: r.sticky}
				if !r.esi.isZero() {
					hs.ESI = r.esi.String()
				}
				_, hs.Neighbor = v.neighs[a]
				s.Hosts = append(s.Hosts, hs)
			}
		}
		for k, m := range v.moves {
			lim := e.mobil.limitOf(k)
			d := IRBDuplicate{Address: k, Moves: len(m.at), Limit: lim.Limit, Window: int(lim.Window.Seconds())}
			if now.Before(m.frozen) {
				d.Moves = lim.Limit
				if d.Held = m.frozen.Sub(now) > evpnNeverThaws/2; !d.Held {
					d.Frozen = int(m.frozen.Sub(now).Seconds()) + 1
				}
			}
			s.Duplicates = append(s.Duplicates, d)
		}
		slices.SortFunc(s.Duplicates, func(a, b IRBDuplicate) int { return strings.Compare(a.Address, b.Address) })
		st.VNIs = append(st.VNIs, s)
	}
	return st
}

// ClearDuplicates lets frozen addresses move again: one address, or all of a VNI (0: of
// every VNI). It returns how many there were.
func (e *EVPN) ClearDuplicates(vni uint32, addr string) (n int) {
	e.mu.Lock()
	for _, v := range e.sortedVNIs() {
		if vni != 0 && v.vni != vni {
			continue
		}
		for k := range v.moves {
			if addr == "" || k == addr {
				delete(v.moves, k)
				n++
			}
		}
	}
	e.mu.Unlock()
	e.pollLocal()
	return n
}
