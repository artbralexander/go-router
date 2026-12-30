package main

// OSPFv2 point-to-multipoint and non-broadcast (NBMA) networks (RFC 2328).
//
//   ip ospf network point-to-multipoint                 no DR; hellos multicast; the router LSA
//                                                       carries a point-to-point link per full
//                                                       neighbour and a /32 stub for our address
//   ip ospf network point-to-multipoint non-broadcast   the same, but every packet is unicast to
//                                                       the neighbours under router ospf
//   ip ospf network non-broadcast                       DR election as on broadcast networks,
//                                                       every packet unicast (RFC 2328 9.5.1)
//
//   router ospf 1
//    neighbor 10.0.0.2 [priority N] [poll-interval S]
//
// Configured neighbours are polled (sent a hello every poll interval) while we have not heard
// from them; once heard they get hellos every hello interval. The neighbour priority is used,
// as on IOS, until the neighbour's own hello arrives: it decides whether we poll it at all.

import (
	"fmt"
	"net/netip"
	"time"
)

const (
	ospfNetP2MP   = "point-to-multipoint"
	ospfNetP2MPNB = "point-to-multipoint non-broadcast"
	ospfNetNBMA   = "non-broadcast"

	ospfDefaultPoll = 120 // seconds, IOS and FRR
)

// OSPFNeighborConf is a statically configured neighbour of a non-broadcast network.
type OSPFNeighborConf struct {
	Address      string `json:"address"`
	Priority     int    `json:"priority,omitempty"`      // 0-255; IOS default 0 (not eligible)
	PollInterval int    `json:"poll_interval,omitempty"` // seconds; 0 = 120
}

// setNetKind sets the network type flags of a new interface.
func (i *ospfIface) setNetKind() {
	switch i.cfg.Network {
	case ospfNetP2MP:
		i.p2mp = true
	case ospfNetP2MPNB:
		i.p2mp, i.nbma = true, true
	case ospfNetNBMA:
		i.nbma = true
	}
}

// noDR reports whether the network elects no designated router.
func (i *ospfIface) noDR() bool { return i.p2p || i.p2mp }

func (i *ospfIface) netTypeName() string {
	switch {
	case i.passive:
		return "passive"
	case i.sham != nil:
		return "sham-link"
	case i.parent != nil:
		return "multi-area"
	case i.p2p:
		return "point-to-point"
	case i.cfg.Network == ospfNetP2MP || i.cfg.Network == ospfNetP2MPNB || i.cfg.Network == ospfNetNBMA:
		return i.cfg.Network
	}
	return "broadcast"
}

// validOSPFNetwork is the set of network types OSPFv2 accepts.
func validOSPFNetwork(n string) bool {
	switch n {
	case "", "broadcast", "point-to-point", ospfNetP2MP, ospfNetP2MPNB, ospfNetNBMA:
		return true
	}
	return false
}

func (c *OSPFConfig) validateNeighbors() error {
	for _, ic := range c.Interfaces {
		if !validOSPFNetwork(ic.Network) {
			return fmt.Errorf("ospf interface %s: unknown network type %q", ic.Name, ic.Network)
		}
	}
	seen := map[netip.Addr]bool{}
	for _, n := range c.Neighbors {
		a, err := netip.ParseAddr(n.Address)
		if err != nil || !a.Is4() || a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("ospf neighbor %q: not a unicast IPv4 address", n.Address)
		}
		if seen[a] {
			return fmt.Errorf("ospf neighbor %s configured twice", a)
		}
		seen[a] = true
		if n.Priority < 0 || n.Priority > 255 {
			return fmt.Errorf("ospf neighbor %s: priority must be 0-255", a)
		}
		if n.PollInterval < 0 || n.PollInterval > 65535 {
			return fmt.Errorf("ospf neighbor %s: poll interval must be 1-65535 seconds", a)
		}
	}
	return nil
}

// configuredNbrs returns the configured neighbours on a non-broadcast interface's subnet.
func (o *OSPF) configuredNbrs(i *ospfIface) map[netip.Addr]OSPFNeighborConf {
	out := map[netip.Addr]OSPFNeighborConf{}
	if !i.nbma {
		return out
	}
	for _, n := range o.cfg.Neighbors {
		a, err := netip.ParseAddr(n.Address)
		if err == nil && i.ifc.Prefix.Contains(a) && a != i.ifc.Addr {
			out[a] = n
		}
	}
	return out
}

// helloTo reports whether, on an NBMA network, a heard neighbour gets our periodic hellos
// (RFC 2328 9.5.1): an ineligible router talks to the DR and BDR only, a DROther does not
// talk to ineligible neighbours. Point-to-multipoint talks to everyone.
func (i *ospfIface) helloTo(addr netip.Addr, prio uint8) bool {
	if i.p2mp {
		return true
	}
	if i.prio == 0 {
		return addr == i.dr || addr == i.bdr
	}
	return prio > 0 || i.state == "DR" || i.state == "Backup"
}

// sendHelloUnicast sends one hello to each neighbour a non-broadcast interface talks to:
// heard ones every hello interval, configured but silent ones every poll interval.
func (o *OSPF) sendHelloUnicast(i *ospfIface, body []byte) {
	now := time.Now()
	if i.polls == nil {
		i.polls = map[netip.Addr]time.Time{}
	}
	sent := map[netip.Addr]bool{}
	for a, n := range i.nbrs {
		if n.state > nbrDown && i.helloTo(a, n.prio) {
			o.send(i, a, ospfHello, body)
			sent[a] = true
		}
	}
	for a, c := range o.configuredNbrs(i) {
		if sent[a] || i.nbrs[a] != nil && i.nbrs[a].state > nbrDown {
			continue
		}
		if !i.p2mp && !i.helloTo(a, uint8(c.Priority)) {
			continue
		}
		if now.Before(i.polls[a]) {
			continue
		}
		poll := c.PollInterval
		if poll == 0 {
			poll = ospfDefaultPoll
		}
		i.polls[a] = now.Add(time.Duration(poll) * time.Second)
		o.send(i, a, ospfHello, body)
	}
	for a := range i.polls { // forget neighbours no longer configured
		if _, ok := o.configuredNbrs(i)[a]; !ok {
			delete(i.polls, a)
		}
	}
}

// nbmaHelloIn answers a hello from an eligible neighbour that our periodic hellos skip
// (RFC 2328 9.5.1: an ineligible router replies to hellos from eligible routers).
func (o *OSPF) nbmaHelloIn(i *ospfIface, src netip.Addr) {
	n := i.nbrs[src]
	if !i.nbma || i.p2mp || n == nil || i.helloTo(src, n.prio) || n.prio == 0 {
		return
	}
	if t := i.replied[src]; time.Since(t) < o.helloFor(i)/2 {
		return
	}
	if i.replied == nil {
		i.replied = map[netip.Addr]time.Time{}
	}
	i.replied[src] = time.Now()
	o.sendHelloTo(i, src)
}

// sendHelloTo sends one hello to dst only.
func (o *OSPF) sendHelloTo(i *ospfIface, dst netip.Addr) {
	o.send(i, dst, ospfHello, encodeHello(o.helloPkt(i)))
}

// floodUnicast sends l to each adjacent neighbour of a non-broadcast interface that still
// owes us an acknowledgement for it (RFC 2328 13.3 step 5 on NBMA networks).
func (o *OSPF) floodUnicast(i *ospfIface, l *ospfLSA) {
	for a, n := range i.nbrs {
		if n.state >= nbrExchange && n.rxmt[l.lsaKey] == l {
			o.sendLSU(i, a, []*ospfLSA{l})
		}
	}
}

// p2mpLinks are the router LSA links of a point-to-multipoint interface (RFC 2328 12.4.1.4):
// a point-to-point link per full neighbour and a stub for our own address.
func (o *OSPF) p2mpLinks(i *ospfIface) []routerLink {
	var links []routerLink
	for _, n := range i.nbrs {
		if n.full() {
			links = append(links, routerLink{ID: n.rid, Data: addrToU32(i.ifc.Addr), Type: linkP2P, Metric: i.cost})
		}
	}
	return append(links, routerLink{ID: addrToU32(i.ifc.Addr), Data: 0xffffffff, Type: linkStub, Metric: 0})
}

// nbmaDownStatus lists the configured neighbours of i that we have not heard from.
func (o *OSPF) nbmaDownStatus(i *ospfIface) []OSPFNeighborStatus {
	var out []OSPFNeighborStatus
	for a, c := range o.configuredNbrs(i) {
		if i.nbrs[a] != nil {
			continue
		}
		out = append(out, OSPFNeighborStatus{RouterID: "0.0.0.0", Address: a.String(), Interface: i.ifc.Name,
			Priority: uint8(c.Priority), State: "Down", Role: "-", DeadIn: "-"})
	}
	return out
}

// ---- grammar

// addOSPFP2MPGrammar adds the network types and "neighbor" to the interface and OSPF modes.
func addOSPFP2MPGrammar(g map[string]*cliNode) {
	if ip := childNamed(g[modeIf], "ip"); ip != nil {
		if net := childNamed(childNamed(ip, "ospf"), "network"); net != nil {
			setNet := func(v string) func(b *iosB, _ []string) error {
				return func(b *iosB, _ []string) error { b.ospfIf(b.iface).Network = v; return nil }
			}
			net.children = append(net.children,
				kw("point-to-multipoint", "Specify OSPF point-to-multipoint network",
					kw("non-broadcast", "Specify non-broadcast point-to-multipoint network").set(setNet(ospfNetP2MPNB))).set(setNet(ospfNetP2MP)),
				kw("non-broadcast", "Specify OSPF NBMA network").set(setNet(ospfNetNBMA)))
		}
	}
	f := func(b *iosB, t []string) error {
		n := OSPFNeighborConf{Address: t[1]}
		for k := 2; k+1 < len(t); k += 2 {
			switch t[k] {
			case "priority":
				n.Priority = atoi(t[k+1])
			case "poll-interval":
				n.PollInterval = atoi(t[k+1])
			}
		}
		o := b.ospf()
		for k := range o.Neighbors {
			if o.Neighbors[k].Address == n.Address {
				o.Neighbors[k] = n
				return nil
			}
		}
		o.Neighbors = append(o.Neighbors, n)
		return nil
	}
	prioVal := param("<0-255>", "Priority").set(f).key(2)
	pollVal := param("<0-65535>", "Seconds").set(f).key(2)
	prio := kw("priority", "OSPF priority of non-broadcast neighbor", prioVal)
	poll := kw("poll-interval", "OSPF dead-router polling interval", pollVal)
	prioVal.children = append(prioVal.children, poll)
	pollVal.children = append(pollVal.children, prio)
	g[modeOSPF].children = append(g[modeOSPF].children,
		kw("neighbor", "Specify a neighbor router",
			param("A.B.C.D", "Neighbor address", prio, poll).set(f).key(2)))
}

func renderOSPFNeighbors(w func(depth int, f string, a ...any), o *OSPFConfig) {
	for _, n := range o.Neighbors {
		l := "neighbor " + n.Address
		if n.Priority > 0 {
			l += fmt.Sprintf(" priority %d", n.Priority)
		}
		if n.PollInterval > 0 {
			l += fmt.Sprintf(" poll-interval %d", n.PollInterval)
		}
		w(1, "%s", l)
	}
}
