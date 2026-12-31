package main

// OSPFv3 interface settings beyond cost, priority and hellos, for "ipv6 ospf ..." and
// "ospfv3 [N [ipv4|ipv6]] ...":
//
//	retransmit-interval S          (default 5)
//	transmit-delay S               (default 1)
//	database-filter all out        send no LSAs to the neighbors on this interface
//	prefix-suppression [disable]
//	network point-to-multipoint [non-broadcast] | non-broadcast
//	neighbor FE80::X [priority N] [poll-interval S] [cost N]
//
// The network types work as in OSPFv2 (ospf_p2mp.go); here is what OSPFv3 does
// differently. Neighbors are configured on the interface, by link-local address. A
// point-to-multipoint interface announces its own addresses as host prefixes with metric
// 0 instead of the link's prefix (RFC 5340 4.4.3.9), because the routers on it do not all
// hear each other. The timers are the ones of the other network types (hello 10, dead 40).

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// OSPF6NbrConf is a configured neighbor of an interface.
type OSPF6NbrConf struct {
	Address      string `json:"address"` // link-local
	Priority     int    `json:"priority,omitempty"`
	PollInterval int    `json:"poll_interval,omitempty"` // seconds; 0: 120
	Cost         int    `json:"cost,omitempty"`          // of the link to it, point-to-multipoint only; 0: the interface's
}

// OSPF6IfaceOpts are the settings of this file, shared by both ways to configure OSPFv3.
type OSPF6IfaceOpts struct {
	RetransmitInterval int            `json:"retransmit_interval,omitempty"`
	TransmitDelay      int            `json:"transmit_delay,omitempty"`
	DatabaseFilter     bool           `json:"database_filter_all_out,omitempty"`
	PrefixSuppression  *bool          `json:"prefix_suppression,omitempty"` // nil: as the instance says
	Neighbors          []OSPF6NbrConf `json:"neighbors,omitempty"`
	NoNodeSID          bool           `json:"n_flag_clear,omitempty"` // sr_ospf6.go
	FRRIface                          // igp_frr.go
	FlexAlgoIface                     // flexalgo_config.go
}

// override applies the settings of a narrower scope.
func (o *OSPF6IfaceOpts) override(s OSPF6IfaceOpts) {
	if s.RetransmitInterval > 0 {
		o.RetransmitInterval = s.RetransmitInterval
	}
	if s.TransmitDelay > 0 {
		o.TransmitDelay = s.TransmitDelay
	}
	o.DatabaseFilter = o.DatabaseFilter || s.DatabaseFilter
	o.NoNodeSID = o.NoNodeSID || s.NoNodeSID
	o.NoCandidate, o.NoProtection = o.NoCandidate || s.NoCandidate, o.NoProtection || s.NoProtection
	if len(s.Affinity) > 0 {
		o.Affinity = s.Affinity
	}
	if s.TEMetric != 0 {
		o.TEMetric = s.TEMetric
	}
	if s.PrefixSuppression != nil {
		o.PrefixSuppression = s.PrefixSuppression
	}
	for _, n := range s.Neighbors {
		o.setNeighbor(n)
	}
}

func (o *OSPF6IfaceOpts) setNeighbor(n OSPF6NbrConf) {
	if a, err := netip.ParseAddr(n.Address); err == nil {
		n.Address = a.String()
	}
	i := slices.IndexFunc(o.Neighbors, func(x OSPF6NbrConf) bool { return x.Address == n.Address })
	if i < 0 {
		o.Neighbors = append(slices.Clip(o.Neighbors), n)
		return
	}
	o.Neighbors = slices.Clone(o.Neighbors)
	o.Neighbors[i] = n
}

func (o *OSPF6IfaceOpts) check() error {
	for _, v := range []int{o.RetransmitInterval, o.TransmitDelay} {
		if v < 0 || v > 65535 {
			return fmt.Errorf("retransmit-interval and transmit-delay are 1-65535 seconds")
		}
	}
	seen := map[netip.Addr]bool{}
	for _, n := range o.Neighbors {
		a, err := netip.ParseAddr(n.Address)
		switch {
		case err != nil || !a.IsLinkLocalUnicast() || !a.Is6() || a.Zone() != "":
			return fmt.Errorf("neighbor %q: not a link-local IPv6 address", n.Address)
		case seen[a]:
			return fmt.Errorf("neighbor %s configured twice", a)
		case n.Priority < 0 || n.Priority > 255:
			return fmt.Errorf("neighbor %s: priority must be 0-255", a)
		case n.PollInterval < 0 || n.PollInterval > 65535:
			return fmt.Errorf("neighbor %s: poll-interval must be 0-65535 seconds", a)
		case n.Cost < 0 || n.Cost > 65535:
			return fmt.Errorf("neighbor %s: cost must be 1-65535", a)
		}
		seen[a] = true
	}
	return nil
}

func (ic *OSPF6IfaceConf) validateOpts() error {
	if err := ic.OSPF6IfaceOpts.check(); err != nil {
		return fmt.Errorf("ospf6 interface %s: %w", ic.Name, err)
	}
	return nil
}

func (i *ospf6Iface) setNetKind() {
	i.p2p = i.cfg.Network == "point-to-point"
	i.p2mp = i.cfg.Network == ospfNetP2MP || i.cfg.Network == ospfNetP2MPNB
	i.nbma = i.cfg.Network == ospfNetNBMA || i.cfg.Network == ospfNetP2MPNB
}

// noDR reports whether the network elects no designated router.
func (i *ospf6Iface) noDR() bool { return i.p2p || i.p2mp }

func (i *ospf6Iface) netTypeName() string {
	switch {
	case i.passive:
		return "passive"
	case i.p2p || i.p2mp || i.nbma:
		return i.cfg.Network
	}
	return "broadcast"
}

func (i *ospf6Iface) rxmt() time.Duration {
	if s := i.cfg.RetransmitInterval; s > 0 {
		return time.Duration(s) * time.Second
	}
	return rxmtInterval
}

func (i *ospf6Iface) txDelay() int { return max(i.cfg.TransmitDelay, 1) }

// linkCost is the metric of the link to neighbor n.
func (i *ospf6Iface) linkCost(n *ospf6Nbr) uint16 {
	if i.p2mp {
		for _, c := range i.cfg.Neighbors {
			if a, err := netip.ParseAddr(c.Address); err == nil && a == n.addr && c.Cost > 0 {
				return uint16(c.Cost)
			}
		}
	}
	return i.cost
}

// hostPrefixes are the prefixes a point-to-multipoint interface announces.
func (o *OSPF6) hostPrefixes(i *ospf6Iface) (out []pfx6) {
	for _, a := range i.ifc.Addr6 {
		if !a.Addr().IsLinkLocalUnicast() {
			out = append(out, pfx6{Prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen()), Opts: ospf6PfxLA})
		}
	}
	return out
}

// helloTo: as ospfIface.helloTo, with router IDs.
func (i *ospf6Iface) helloTo(rid uint32, prio uint8) bool {
	if i.p2mp {
		return true
	}
	if i.prio == 0 {
		return rid != 0 && (rid == i.dr || rid == i.bdr)
	}
	return prio > 0 || i.state == "DR" || i.state == "Backup"
}

// sendHelloUnicast sends one hello to each neighbor of a non-broadcast interface: heard
// ones every hello interval, configured but silent ones every poll interval.
func (o *OSPF6) sendHelloUnicast(i *ospf6Iface, body []byte) {
	now := time.Now()
	heard := map[netip.Addr]bool{}
	for _, n := range i.nbrs {
		if n.state <= nbrDown {
			continue
		}
		heard[n.addr] = true
		if i.helloTo(n.rid, n.prio) {
			o.send(i, n.addr, ospfHello, body)
		}
	}
	polls := map[netip.Addr]time.Time{}
	for _, c := range i.cfg.Neighbors {
		a, err := netip.ParseAddr(c.Address)
		if err != nil || a == i.ifc.LL {
			continue
		}
		polls[a] = i.polls[a]
		// a router that is not eligible itself still has to find the designated router
		if heard[a] || !i.p2mp && i.prio > 0 && !i.helloTo(0, uint8(c.Priority)) || now.Before(polls[a]) {
			continue
		}
		poll := c.PollInterval
		if poll == 0 {
			poll = ospfDefaultPoll
		}
		polls[a] = now.Add(time.Duration(poll) * time.Second)
		o.send(i, a, ospfHello, body)
	}
	i.polls = polls
}

// nbmaHelloIn answers a hello of an eligible neighbor that our periodic hellos skip
// (RFC 2328 9.5.1).
func (o *OSPF6) nbmaHelloIn(i *ospf6Iface, n *ospf6Nbr) {
	if !i.nbma || i.p2mp || n.prio == 0 || i.helloTo(n.rid, n.prio) || time.Since(n.replied) < o.helloFor(i)/2 {
		return
	}
	n.replied = time.Now()
	o.send(i, n.addr, ospfHello, encodeHello6(o.helloPkt(i)))
}

// floodUnicast sends l to each neighbor of a non-broadcast interface that has to
// acknowledge it.
func (o *OSPF6) floodUnicast(i *ospf6Iface, l *lsa6) {
	for _, n := range i.nbrs {
		if n.state >= nbrExchange && n.rxmt[l.lsa6Key] == l {
			o.sendLSU(i, n.addr, []*lsa6{l})
		}
	}
}

// nbmaDown lists the configured neighbors of i that have not been heard from.
func (o *OSPF6) nbmaDown(i *ospf6Iface) (out []OSPF6NeighborStatus) {
	if !i.nbma {
		return nil
	}
	for _, c := range i.cfg.Neighbors {
		a, _ := netip.ParseAddr(c.Address)
		found := false
		for _, n := range i.nbrs {
			found = found || n.addr == a
		}
		if !found {
			out = append(out, OSPF6NeighborStatus{OSPFNeighborStatus: OSPFNeighborStatus{RouterID: "0.0.0.0", Address: c.Address,
				Interface: i.ifc.Name, Priority: uint8(c.Priority), State: "Down", Role: "-", DeadIn: "-"}})
		}
	}
	return out
}

// ---- grammar and rendering

// lines renders the settings, without "ipv6 ospf" or the "ospfv3" scope in front.
func (o *OSPF6IfaceOpts) lines() (out []string) {
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if o.RetransmitInterval > 0 {
		add("retransmit-interval %d", o.RetransmitInterval)
	}
	if o.TransmitDelay > 0 {
		add("transmit-delay %d", o.TransmitDelay)
	}
	if o.DatabaseFilter {
		add("database-filter all out")
	}
	if o.NoNodeSID {
		add("prefix-attributes n-flag-clear") // sr_ospf6.go
	}
	if v := o.PrefixSuppression; v != nil && *v {
		add("prefix-suppression")
	} else if v != nil {
		add("prefix-suppression disable")
	}
	out = append(out, o.FRRIface.lines()...)
	for _, n := range o.Neighbors {
		l := "neighbor " + n.Address
		if n.Priority > 0 {
			l += fmt.Sprintf(" priority %d", n.Priority)
		}
		if n.PollInterval > 0 {
			l += fmt.Sprintf(" poll-interval %d", n.PollInterval)
		}
		if n.Cost > 0 {
			l += fmt.Sprintf(" cost %d", n.Cost)
		}
		add("%s", l)
	}
	return out
}

// ospf6IfOptNodes is the grammar of the settings; at is the position of the first word of
// a setting in the line, and of finds what the line configures.
func ospf6IfOptNodes(at int, of func(b *iosB, t []string) *OSPF6IfaceOpts) []*cliNode {
	set := func(f func(o *OSPF6IfaceOpts, v []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(of(b, t), t[at+1:]); return nil }
	}
	yes, no := true, false
	nbr := func(b *iosB, t []string) error {
		n := OSPF6NbrConf{Address: strings.ToLower(t[at+1])}
		if a, err := netip.ParseAddr(n.Address); err != nil || !a.IsLinkLocalUnicast() || !a.Is6() {
			return fmt.Errorf("neighbor %s: give the link-local IPv6 address of the neighbor", t[at+1])
		}
		for k := at + 2; k+1 < len(t); k += 2 {
			switch t[k] {
			case "priority":
				n.Priority = atoi(t[k+1])
			case "poll-interval":
				n.PollInterval = atoi(t[k+1])
			case "cost":
				n.Cost = atoi(t[k+1])
			}
		}
		of(b, t).setNeighbor(n)
		return nil
	}
	var opts []*cliNode
	var vals []*cliNode
	for _, o := range []struct{ word, help, rng, what string }{
		{"priority", "OSPFv3 priority of the non-broadcast neighbor", "<0-255>", "Priority"},
		{"poll-interval", "How often a silent neighbor is sent a hello", "<0-65535>", "Seconds (default 120)"},
		{"cost", "Cost of the link to this point-to-multipoint neighbor", "<1-65535>", "Cost"},
	} {
		v := param(o.rng, o.what).set(nbr).many().key(at + 2)
		vals = append(vals, v)
		opts = append(opts, kw(o.word, o.help, v))
	}
	for i, v := range vals {
		for k, o := range opts {
			if k != i {
				v.children = append(v.children, o)
			}
		}
	}
	return append(flexIf6Nodes(of), // flexalgo_config.go
		frrIfNode(func(b *iosB, t []string) *FRRIface { return &of(b, t).FRRIface }), // igp_frr.go
		kw("retransmit-interval", "Time between retransmitting lost link state advertisements",
			param("<1-65535>", "Seconds (default 5)").set(set(func(o *OSPF6IfaceOpts, v []string) { o.RetransmitInterval = atoi(v[0]) }))),
		kw("transmit-delay", "Link state transmit delay",
			param("<1-65535>", "Seconds (default 1)").set(set(func(o *OSPF6IfaceOpts, v []string) { o.TransmitDelay = atoi(v[0]) }))),
		kw("database-filter", "Filter OSPFv3 LSAs during synchronization and flooding",
			kw("all", "Filter all LSAs", kw("out", "Outgoing LSAs").set(set(func(o *OSPF6IfaceOpts, _ []string) { o.DatabaseFilter = true })))),
		kw("prefix-suppression", "Leave the prefixes of this interface out of the LSAs",
			kw("disable", "Announce them, whatever the router configuration says").set(set(func(o *OSPF6IfaceOpts, _ []string) { o.PrefixSuppression = &no })).key(at+1)).
			set(set(func(o *OSPF6IfaceOpts, _ []string) { o.PrefixSuppression = &yes })).key(at+1),
		kw("prefix-attributes", "Attributes of the interface's prefixes",
			kw("n-flag-clear", "The address does not name this router: an anycast address").set(set(func(o *OSPF6IfaceOpts, _ []string) { o.NoNodeSID = true }))),
		kw("neighbor", "OSPFv3 neighbor of a non-broadcast network",
			param("X:X::X", "Link-local address of the neighbor", opts...).set(nbr).many().key(at+2)),
	)
}
