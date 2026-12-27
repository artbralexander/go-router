package main

// Control plane policing: a QoS policy for the packets addressed to the router itself.
//
//	control-plane
//	 service-policy input COPP
//
// The policy runs in the input hook of table inet bgprouter_qos at the mangle
// priority, so before the firewall's input chain, and once per packet for every
// VRF: the kernel delivers a VRF's local packets through the same hook. Forwarded
// packets never pass there. Under "dataplane vpp" VPP hands the packets for the
// router to the ports' Linux mirrors (linux-cp), so they take the same path.
//
// The guard. A policy whose classes are in an unlucky order, or whose class-default
// drops, must not cut the routing sessions that are up. So the chain first accepts,
// whatever the policy says:
//
//   - segments of established BGP, LDP and MSDP connections, matched by the whole
//     connection (both addresses and both ports);
//   - packets of known neighbors of the protocols without connections (OSPF, OSPFv3,
//     PIM, VRRP, BFD, Babel, LDP hellos), matched by protocol or port and source address, at
//     most coppPeerRate per second and source;
//   - IPv6 neighbor solicitations and advertisements from the link (hop limit 255),
//     without which IPv6 sessions lose their next hop, at most coppNDRate per second.
//
// What is above these rates, and everything else (connection attempts, hellos of new
// neighbors, all other traffic), takes the policy. The sets are read from the
// running protocols and the kernel's sockets every second; ARP, IS-IS, LLDP and
// spanning tree are not IP and do not pass here.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	modeCP = "config-cp"
	// coppIface stands for the interface in the policy's counters
	coppIface    = "control-plane"
	coppPeerRate = 2000
	coppNDRate   = 1000
)

func init() { modePrompt[modeCP] = "config-cp" }

var coppEvery = time.Second

const coppSets = `  set cp_tcp4 { type ipv4_addr . inet_service . ipv4_addr . inet_service; }
  set cp_tcp6 { type ipv6_addr . inet_service . ipv6_addr . inet_service; }
  set cp_udp4 { type ipv4_addr . inet_service; }
  set cp_udp6 { type ipv6_addr . inet_service; }
  set cp_ip4 { type ipv4_addr . inet_proto; }
  set cp_ip6 { type ipv6_addr . inet_proto; }
  set cp_rate4 { type ipv4_addr; size 65535; flags dynamic; timeout 1m; }
  set cp_rate6 { type ipv6_addr; size 65535; flags dynamic; timeout 1m; }
`

// coppGuards are the guard's counters, in the order "show" lists them.
var coppGuards = []struct{ key, text string }{
	{"sessions", "established BGP, LDP and MSDP sessions"},
	{"neighbors", "routing protocol and BFD neighbors"},
	{"nd", "IPv6 neighbor discovery"},
}

// controlPlane writes the control plane's policy and returns the rules of its base
// chain, none without a policy.
func (w *qosNftWriter) controlPlane() []string {
	q := w.c.QoS
	pm := q.policyMap(q.ControlPlane)
	if pm == nil {
		return nil
	}
	accept := func(what string) string {
		return "counter accept comment " + nftQuote(qosKey(qosDirCP, coppIface, what, "classified"))
	}
	rate := func(fam, saddr string) string {
		return fmt.Sprintf("update @cp_rate%s { %s limit rate %d/second burst %d packets } ", fam, saddr, coppPeerRate, coppPeerRate) + accept("neighbors")
	}
	ch := w.policyChain("c", &qosWhere{c: w.c, dir: qosDirCP, iface: coppIface}, qosTree(q, pm), false)
	return []string{
		`iifname "lo" accept`,
		"ip saddr . tcp sport . ip daddr . tcp dport @cp_tcp4 " + accept("sessions"),
		"ip6 saddr . tcp sport . ip6 daddr . tcp dport @cp_tcp6 " + accept("sessions"),
		"ip saddr . udp dport @cp_udp4 " + rate("4", "ip saddr"),
		"ip6 saddr . udp dport @cp_udp6 " + rate("6", "ip6 saddr"),
		"ip saddr . meta l4proto @cp_ip4 " + rate("4", "ip saddr"),
		"ip6 saddr . meta l4proto @cp_ip6 " + rate("6", "ip6 saddr"),
		fmt.Sprintf("ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } limit rate %d/second burst %d packets ", coppNDRate, coppNDRate) + accept("nd"),
		"jump " + ch,
	}
}

func (q *QoSConfig) validateControlPlane() error {
	if q.ControlPlane == "" {
		return nil
	}
	pm := q.policyMap(q.ControlPlane)
	fail := func(why string) error {
		return fmt.Errorf("control-plane: service-policy input %s: %s", q.ControlPlane, why)
	}
	switch {
	case pm == nil:
		return fail("policy-map is not configured")
	case q.uses(pm, qosAnyQueue):
		return fail("only police, set and child policies work here (no queuing)")
	case q.uses(pm, qosHasVLAN) || q.uses(pm, qosHasCoS) || q.uses(pm, qosSetsCoS):
		return fail("match vlan, match cos and set cos do not apply to the control plane (match input-interface does)")
	}
	return nil
}

// addControlPlaneGrammar is "control-plane" and its mode.
func addControlPlaneGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("control-plane", "Policy for traffic to the router itself").enter(modeCP).set(func(*iosB, []string) error { return nil }))
	g[modeCP] = kw("", "",
		kw("service-policy", "Attach a QoS policy-map",
			kw("input", "Police and mark packets addressed to the router",
				param("WORD", "Policy-map name").set(func(b *iosB, t []string) error {
					if err := validObjName(t[2]); err != nil {
						return err
					}
					b.qos().ControlPlane = t[2]
					return nil
				}))).key(2))
}

// ---------------------------------------------------------------- the guard's sets

// coppPeer is a routing neighbor of a protocol without connections: its address and
// the IP protocol, or the UDP port it sends to.
type coppPeer struct {
	addr  netip.Addr
	proto int
	port  uint16
}

// coppPeerSources lists the neighbors of each protocol. A new protocol over IP or UDP
// adds itself here. They run with the router's state locked for reading.
var coppPeerSources = []func(r *Router) []coppPeer{
	vpcCoPP, // mlag_run.go
	func(r *Router) []coppPeer { return r.ptp.Load().coppPeers() }, // ptp_unit.go
	func(r *Router) (out []coppPeer) {
		add := func(o *OSPF) {
			if o == nil {
				return
			}
			o.mu.Lock()
			defer o.mu.Unlock()
			for _, i := range o.ifaces {
				for _, n := range i.nbrs {
					if n.state >= nbrTwoWay {
						out = append(out, coppPeer{addr: n.addr, proto: 89})
					}
				}
			}
		}
		add(r.ospf)
		for _, h := range r.vrfIGPs {
			add(h.ospf)
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		add := func(o *OSPF6) {
			if o == nil {
				return
			}
			o.mu.Lock()
			defer o.mu.Unlock()
			for _, i := range o.ifaces {
				for _, n := range i.nbrs {
					if n.state >= nbrTwoWay {
						out = append(out, coppPeer{addr: n.addr, proto: 89})
					}
				}
			}
		}
		add(r.ospf6)
		add(r.ospf6v4)
		for _, h := range r.vrfIGPs {
			add(h.ospf6)
			add(h.ospf6v4)
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		add := func(p *PIM) {
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, i := range p.ifaces {
				for a := range i.nbrs {
					out = append(out, coppPeer{addr: a, proto: 103})
				}
			}
		}
		for _, p := range r.pims {
			add(p)
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		if r.bfd == nil {
			return nil
		}
		r.bfd.mu.Lock()
		defer r.bfd.mu.Unlock()
		for _, s := range r.bfd.sessions {
			if s.state != bfdUp {
				continue
			}
			if s.key.multi {
				out = append(out, coppPeer{addr: s.key.peer, port: bfdPortMulti})
				continue
			}
			out = append(out, coppPeer{addr: s.key.peer, port: bfdPortSingle}, coppPeer{addr: s.key.peer, port: bfdPortEcho})
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		if r.ldp == nil {
			return nil
		}
		r.ldp.mu.Lock()
		defer r.ldp.mu.Unlock()
		for _, a := range r.ldp.adjs {
			out = append(out, coppPeer{addr: a.source, port: 646})
		}
		return out
	},
	func(r *Router) []coppPeer { return r.te.coppPeers() }, // RSVP (te_unit.go)
	func(r *Router) (out []coppPeer) { // the control messages of L2TP share the port with the users' packets
		if x := r.st.vpdn.Load(); x != nil {
			tunnels, _ := x.engine.Status()
			for _, t := range tunnels {
				if ap, err := netip.ParseAddrPort(t.Remote); err == nil && t.State == l2tp2Up.String() {
					out = append(out, coppPeer{addr: ap.Addr(), port: l2tpPort})
				}
			}
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		h := r.haState()
		h.mu.Lock()
		m := h.vrrp
		h.mu.Unlock()
		for _, s := range m.status("") {
			if a, err := netip.ParseAddr(s.MasterAddr); err == nil && s.State == "Backup" {
				out = append(out, coppPeer{addr: a, proto: 112})
			}
		}
		return out
	},
	func(r *Router) (out []coppPeer) {
		h := r.haState()
		h.mu.Lock()
		m := h.hsrp
		h.mu.Unlock()
		for _, s := range m.status("") {
			for _, p := range []*HSRPPeerStatus{s.Active, s.Standby} {
				if p == nil || p.Local {
					continue
				}
				if a, err := netip.ParseAddr(p.Address); err == nil {
					out = append(out, coppPeer{addr: a, port: map[bool]uint16{true: hsrpPort6, false: hsrpPort}[a.Is6()]})
				}
			}
		}
		return out
	},
	func(r *Router) (out []coppPeer) { return r.eachDV(dvIGP.coppPeers) },
	babelCoPPPeers, // babel_status.go
}

// coppTCPPorts are the ports of the routing protocols that run over TCP.
var coppTCPPorts = []uint16{179, 646, 639}

// coppTCPSessions lists the kernel's established TCP connections; tests replace it.
var coppTCPSessions = establishedTCP

// coppElements are the guard's sets: "SET ELEMENT" for each member. Without peers the
// router's state is not read (the caller could not get at it) and ok is false.
func (r *Router) coppElements(locked bool) (map[string]bool, bool) {
	out := map[string]bool{}
	for _, s := range coppTCPSessions() {
		if !slices.Contains(coppTCPPorts, s.local.Port()) && !slices.Contains(coppTCPPorts, s.remote.Port()) {
			continue
		}
		remote, local := s.remote.Addr().Unmap().WithZone(""), s.local.Addr().Unmap().WithZone("")
		out[fmt.Sprintf("cp_tcp%s %s . %d . %s . %d", famDigit(remote), remote, s.remote.Port(), local, s.local.Port())] = true
	}
	if !locked {
		if !r.stateMu.TryRLock() {
			return out, false
		}
		defer r.stateMu.RUnlock()
	}
	for _, src := range coppPeerSources {
		for _, p := range src(r) {
			if !p.addr.IsValid() || p.addr.IsUnspecified() {
				continue
			}
			a := p.addr.Unmap().WithZone("")
			if p.port != 0 {
				out[fmt.Sprintf("cp_udp%s %s . %d", famDigit(a), a, p.port)] = true
			} else {
				out[fmt.Sprintf("cp_ip%s %s . %d", famDigit(a), a, p.proto)] = true
			}
		}
	}
	return out, true
}

type coppTCP struct{ local, remote netip.AddrPort }

func famDigit(a netip.Addr) string {
	if a.Is4() {
		return "4"
	}
	return "6"
}

// coppDiff is the nftables script from one state of the sets to another. When the
// neighbors could not be read, those in the sets stay.
func coppDiff(have, want map[string]bool, whole bool) string {
	var b strings.Builder
	for _, e := range sortedKeys(want) {
		if !have[e] {
			set, el, _ := strings.Cut(e, " ")
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", qosTable, set, el)
		}
	}
	for _, e := range sortedKeys(have) {
		if want[e] || !whole && !strings.HasPrefix(e, "cp_tcp") {
			continue
		}
		set, el, _ := strings.Cut(e, " ")
		fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", qosTable, set, el)
	}
	return b.String()
}

// followSessions keeps the guard's sets in step with the sessions.
func (rt *qosRuntime) followSessions(ctx context.Context, r *Router) {
	t := time.NewTicker(coppEvery)
	defer t.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		want, whole := r.coppElements(false)
		rt.mu.Lock()
		if ctx.Err() == nil {
			err := rt.setGuard(want, whole)
			if err != nil && !failed {
				slog.Warn("control plane policing: the guard for routing sessions was not updated", "err", err)
			}
			failed = err != nil
		}
		rt.mu.Unlock()
	}
}

// setGuard writes the difference. rt.mu is held.
func (rt *qosRuntime) setGuard(want map[string]bool, whole bool) error {
	s := coppDiff(rt.guard, want, whole)
	if s == "" {
		return nil
	}
	if err := qosNftLoad(s); err != nil {
		return err
	}
	if !whole {
		for e := range rt.guard {
			if !strings.HasPrefix(e, "cp_tcp") {
				want[e] = true
			}
		}
	}
	rt.guard = want
	return nil
}

// ---------------------------------------------------------------- show

// coppView is "show policy-map control-plane".
type coppView struct {
	Policy  string         `json:"policy"`
	Guard   []coppGuard    `json:"guard"`
	Classes []qosClassView `json:"classes"`
	Note    string         `json:"note,omitempty"`
}

type coppGuard struct {
	What    string `json:"what"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// coppVPPNote is why the kernel does the work under "dataplane vpp".
const coppVPPNote = "policed by the kernel: VPP hands the packets for the router to Linux, and its punt policer has one rate for all of them"

func coppReport(c *Config, counters map[string]qosCounter) *coppView {
	q := c.QoS
	pm := q.policyMap(q.ControlPlane)
	if pm == nil {
		return nil
	}
	v := &coppView{Policy: pm.Name}
	if c.VPP != nil {
		v.Note = coppVPPNote
	}
	for _, g := range coppGuards {
		n := counters[qosDirCP+"|"+coppIface+"|"+g.key+"|classified"]
		v.Guard = append(v.Guard, coppGuard{g.text, n.pkts, n.bytes})
	}
	var walk func(nodes []*qosNode, depth int)
	walk = func(nodes []*qosNode, depth int) {
		for _, nd := range nodes {
			v.Classes = append(v.Classes, qosClassViewOf(nd, depth, qosDirCP, coppIface, counters))
			walk(nd.Children, depth+1)
		}
	}
	walk(qosTree(q, pm), 0)
	return v
}

func (c *cliCtx) showPolicyMapCP() error {
	var rep qosReport
	if err := c.get("/api/qos", &rep); err != nil {
		return err
	}
	v := rep.ControlPlane
	if v == nil {
		return fmt.Errorf("no service-policy on the control plane")
	}
	if rep.Problem != "" {
		fmt.Fprintf(c.out, "%% counters unavailable: %s\n", rep.Problem)
	}
	fmt.Fprintf(c.out, " Control Plane\n\n")
	if v.Note != "" {
		fmt.Fprintf(c.out, "  (%s)\n\n", v.Note)
	}
	fmt.Fprintf(c.out, "  Always accepted, before the policy:\n")
	for _, g := range v.Guard {
		fmt.Fprintf(c.out, "    %s: %d packets, %d bytes\n", g.What, g.Packets, g.Bytes)
	}
	fmt.Fprintf(c.out, "\n  Service-policy input: %s\n", v.Policy)
	for _, cl := range v.Classes {
		c.showQoSClass(cl)
	}
	fmt.Fprintln(c.out)
	return nil
}
