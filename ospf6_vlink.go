package main

// OSPFv3 virtual links (RFC 5340 sections 4.4.3.2, 4.4.3.9 and 4.7), the counterpart of
// ospf_vlink.go:
//
//	area A virtual-link ROUTER-ID [hello-interval N] [dead-interval N] [retransmit-interval N]
//	       [transmit-delay N] [authentication key-id N hash-algo ALG key KEY | authentication key-chain NAME]
//
// What differs from OSPFv2: the packets go between global addresses, because link-local
// ones do not cross the routers of the transit area. Each end announces one of its global
// addresses there as a /128 with the LA-bit, whatever prefix suppression says, and takes
// the other end's from such a prefix. The socket is the one of a sham link, bound to our
// address. The IPv4 address family has no virtual links (RFC 5838 section 2.8): its
// prefixes say nothing of IPv6 addresses.

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const vlink6IndexBase = 1 << 29 // interface IDs of virtual links: no kernel interface has them

// OSPF6VLinkConf is one "area A virtual-link" of OSPFv3.
type OSPF6VLinkConf struct {
	Peer               string     `json:"router_id"`
	HelloInterval      int        `json:"hello_interval,omitempty"`
	DeadInterval       int        `json:"dead_interval,omitempty"`
	RetransmitInterval int        `json:"retransmit_interval,omitempty"`
	TransmitDelay      int        `json:"transmit_delay,omitempty"`
	Auth               *OSPF6Auth `json:"auth,omitempty"`
}

func (v OSPF6VLinkConf) secretID() string { return v.Peer }

func (v OSPF6VLinkConf) iface() OSPF6IfaceConf {
	return OSPF6IfaceConf{Name: "VL-" + v.Peer, Network: "point-to-point", MTUIgnore: true, HelloInterval: v.HelloInterval, DeadInterval: v.DeadInterval, Auth: v.Auth,
		OSPF6IfaceOpts: OSPF6IfaceOpts{RetransmitInterval: v.RetransmitInterval, TransmitDelay: v.TransmitDelay}}
}

// ospf6VLink is a virtual link that is up.
type ospf6VLink struct {
	vlKey
	src, dst netip.Addr
	out      string    // the interface its packets leave through, for show
	nhs      []ospf6NH // next hops toward the far end: routes over the link use them
}

// vlinks6 are the virtual links of an instance, guarded by its lock.
type vlinks6 struct {
	conf map[vlKey]OSPF6VLinkConf
	up   map[vlKey]*ospf6Iface
	why  map[vlKey]string // of those that are not
	id   uint32
}

func (a *OSPF6AreaConf) validateVLinks(o *OSPF6Config) error {
	if len(a.VirtualLinks) == 0 {
		return nil
	}
	if o.v4 {
		return fmt.Errorf("ospf6 area %s: virtual links exist in the ipv6 address family only", a.ID)
	}
	if a.Type != "" || a.ID == "0.0.0.0" {
		return fmt.Errorf("ospf6 area %s: a virtual link needs a normal transit area other than the backbone", a.ID)
	}
	seen := map[string]bool{}
	for _, v := range a.VirtualLinks {
		where := fmt.Sprintf("ospf6 area %s virtual-link %s", a.ID, v.Peer)
		if p, err := netip.ParseAddr(v.Peer); err != nil || !p.Is4() {
			return fmt.Errorf("%s: bad router ID", where)
		}
		if seen[v.Peer] {
			return fmt.Errorf("%s: listed twice", where)
		}
		seen[v.Peer] = true
		for _, n := range []int{v.HelloInterval, v.DeadInterval, v.RetransmitInterval, v.TransmitDelay} {
			if n < 0 || n > 65535 {
				return fmt.Errorf("%s: timers must be 1-65535", where)
			}
		}
		if err := v.Auth.validate(where); err != nil {
			return err
		}
	}
	return nil
}

// applyVLinks takes over the configured links. Caller holds o.mu.
func (o *OSPF6) applyVLinks(cfg *OSPF6Config) {
	v := &o.vl
	v.conf = map[vlKey]OSPF6VLinkConf{}
	for _, a := range cfg.Areas {
		for _, l := range a.VirtualLinks {
			id, err1 := netip.ParseAddr(a.ID)
			p, err2 := netip.ParseAddr(l.Peer)
			if err1 == nil && err2 == nil {
				v.conf[vlKey{addrToU32(id), addrToU32(p)}] = l
			}
		}
	}
	for k, i := range v.up {
		c, ok := v.conf[k]
		if !ok || (c.Auth == nil) != (i.cfg.Auth == nil) { // the socket's checksum depends on it
			o.vlinkDown(k, "")
			continue
		}
		i.cfg = c.iface()
	}
	o.spfDirty = true
}

func (o *OSPF6) vlinkDown(k vlKey, why string) {
	i := o.vl.up[k]
	if i == nil {
		return
	}
	o.log.Info("virtual link down", "peer", u32ToAddr(k.peer), "transit", u32ToAddr(k.transit), "reason", orStr(why, "configuration"))
	delete(o.vl.up, k)
	o.detach(i)
}

// vlinkAddr is the address this router offers virtual links through area a: one that is
// in the area, a loopback's first. A point-to-multipoint interface announces its addresses
// in the same form, and the other end takes the lowest (vlinkPeerAddr).
func (o *OSPF6) vlinkAddr(a *ospf6Area) (addr netip.Addr) {
	for k := range o.vl.conf {
		if k.transit == a.id {
			addr = a.fwd6() // the same choice as for a type 7 LSA (ospf6_interop.go)
			for _, i := range a.ifaces {
				if !i.p2mp {
					continue
				}
				for _, p := range o.hostPrefixes(i) {
					if p.Prefix.Addr().Less(addr) {
						addr = p.Prefix.Addr()
					}
				}
			}
			return addr
		}
	}
	return addr
}

// vlinkPeerAddr finds the far end's address in the prefixes it announces: a host with the
// LA-bit (RFC 5340 4.4.3.9). The lowest one, so that the choice does not move.
func (o *OSPF6) vlinkPeerAddr(k vlKey) (best netip.Addr) {
	for _, l := range o.view() {
		if l.Type != lsa6IntraPfx || l.Scope != k.transit || l.Adv != k.peer || l.Age() == ospf6MaxLSAAge {
			continue
		}
		if rt, _, _, ps := decodeIntraPfx6LSA(l.body()); rt == lsa6Router {
			for _, p := range ps {
				if a := p.Prefix.Addr(); p.Opts&ospf6PfxLA != 0 && p.Prefix.Bits() == 128 && !a.IsLinkLocalUnicast() && (!best.IsValid() || a.Less(best)) {
					best = a
				}
			}
		}
	}
	return best
}

// refreshVLinks brings the links in line with the trees of the transit areas. Caller holds
// o.mu and has just run the SPF.
func (o *OSPF6) refreshVLinks() {
	v := &o.vl
	if len(v.conf) == 0 {
		return
	}
	if v.up == nil {
		v.up = map[vlKey]*ospf6Iface{}
	}
	v.why = map[vlKey]string{}
	for k, c := range v.conf {
		down := func(why string) {
			v.why[k] = why
			o.vlinkDown(k, why)
		}
		a := o.areas[k.transit]
		var to *v6
		if a != nil && a.tree != nil && len(a.ifaces) > 0 {
			to = a.tree.v[vkey6{rid: k.peer}]
		}
		if to == nil || !to.done || len(to.nhs) == 0 || to.dist >= 0xffff {
			down("not reachable through the transit area")
			continue
		}
		src, dst := o.vlinkAddr(a), o.vlinkPeerAddr(k)
		switch {
		case !src.IsValid():
			down("this router has no global address in the transit area")
			continue
		case !dst.IsValid():
			down("the other end announces no address for it: is the link configured there?")
			continue
		}
		cost := uint16(max(to.dist, 1))
		i := v.up[k]
		if i != nil && (i.virt.src != src || i.virt.dst != dst) {
			o.vlinkDown(k, "an address changed")
			i = nil
		}
		if i == nil {
			if o.ctx == nil {
				continue
			}
			conn, err := o.sham.open(o.vrf, shamKey{src: src, dst: dst}, func() int { return 0 }, func(int) bool { return false })
			if err == nil && c.Auth != nil {
				if cs, ok := conn.(interface{ DisableChecksum() error }); ok {
					if err = cs.DisableChecksum(); err != nil {
						conn.Close()
					}
				}
			}
			if err != nil {
				v.why[k] = err.Error()
				continue
			}
			v.id++
			id := vlink6IndexBase + int(v.id)
			i = &ospf6Iface{cfg: c.iface(), conn: conn, id: uint32(id), inst: uint8(o.instance()), p2p: true, cost: cost, prio: 1, state: "Point-To-Point",
				nbrs: map[uint32]*ospf6Nbr{}, authSeq: map[uint32]uint64{}, virt: &ospf6VLink{vlKey: k, src: src, dst: dst},
				ifc: &ifaceInfo{Name: "VL-" + c.Peer, Index: id, MTU: 1280, LL: src}} // no path MTU smaller than that
			v.up[k] = i
			o.attach(i, 0)
			o.log.Info("virtual link up", "peer", c.Peer, "transit", u32ToAddr(k.transit), "addr", dst, "cost", cost)
			o.dirty, o.spfDirty = true, true
			go o.recvLoop(o.ctx, i)
		}
		if i.cost != cost {
			i.cost, o.dirty = cost, true
		}
		if !slices.Equal(i.virt.nhs, to.nhs) {
			i.virt.nhs, o.spfDirty = slices.Clone(to.nhs), true
		}
		i.virt.out = to.nhs[0].ifc.ifc.Name
	}
}

// endOfVLink reports a full virtual link through area a (the V-bit of its router LSA).
func (o *OSPF6) endOfVLink(a *ospf6Area) bool {
	for k, i := range o.vl.up {
		if k.transit == a.id && len(i.fullNbrs()) > 0 {
			return true
		}
	}
	return false
}

// remote is the one address the packets of a sham or virtual link go to, invalid on real
// interfaces.
func (i *ospf6Iface) remote() (src, dst netip.Addr) {
	switch {
	case i.sham != nil:
		return i.sham.src, i.sham.dst
	case i.virt != nil:
		return i.virt.src, i.virt.dst
	}
	return
}

func (i *ospf6Iface) virtual() bool { return i.sham != nil || i.virt != nil }

// leadsInto reports whether a route's next hops are in area a: it is not advertised there
// (RFC 2328 12.4.3), which matters for backbone routes over a virtual link.
func (r *route6) leadsInto(a uint32) bool {
	return slices.ContainsFunc(r.nhs, func(n ospf6NH) bool { return n.ifc != nil && n.ifc.area == a })
}

// ---- status

func (o *OSPF6) vlinkStatus(st *OSPF6Status) {
	for k, c := range o.vl.conf {
		i := o.vl.up[k]
		s := OSPFVLinkStatus{Peer: c.Peer, Transit: u32ToAddr(k.transit).String(), Up: i != nil, Why: o.vl.why[k]}
		if i == nil {
			i = &ospf6Iface{cfg: c.iface()}
		} else {
			s.PeerAddr, s.Cost, s.Interface, s.Neighbor = i.virt.dst.String(), i.cost, i.virt.out, "Down"
			for _, n := range i.nbrs {
				s.Neighbor = nbrStateNames[n.state]
			}
		}
		s.Hello, s.Dead, s.Rxmt, s.Delay = o.helloFor(i).String(), o.deadFor(i).String(), i.rxmt().Round(time.Millisecond).String(), i.txDelay()
		if a := c.Auth; a != nil {
			s.Auth = "Authentication trailer with " + orStr(a.Algorithm, "key chain "+a.KeyChain)
		}
		st.VirtualLinks = append(st.VirtualLinks, s)
	}
	slices.SortFunc(st.VirtualLinks, func(a, b OSPFVLinkStatus) int { return addrTextCmp(a.Peer, b.Peer) })
}

// ---- grammar

func vlink6Line(b *iosB, t []string) error {
	if b.v3.cur != nil && b.v3.cur.fam == "ipv4" {
		return fmt.Errorf("virtual-link: the ipv4 address family has no virtual links")
	}
	a := ospf6AreaOf(b, t[1])
	i := slices.IndexFunc(a.VirtualLinks, func(v OSPF6VLinkConf) bool { return v.Peer == t[3] })
	if i < 0 {
		a.VirtualLinks = append(a.VirtualLinks, OSPF6VLinkConf{Peer: t[3]})
		i = len(a.VirtualLinks) - 1
	}
	v := &a.VirtualLinks[i]
	for t = t[4:]; len(t) > 1; {
		n := 2
		switch t[0] {
		case "hello-interval":
			v.HelloInterval = atoi(t[1])
		case "dead-interval":
			v.DeadInterval = atoi(t[1])
		case "retransmit-interval":
			v.RetransmitInterval = atoi(t[1])
		case "transmit-delay":
			v.TransmitDelay = atoi(t[1])
		case "authentication":
			if t[1] == "key-chain" {
				v.Auth, n = &OSPF6Auth{KeyChain: t[2]}, 3
			} else {
				v.Auth, n = &OSPF6Auth{KeyID: atoi(t[2]), Algorithm: t[4], Key: t[6]}, 7
			}
		}
		t = t[n:]
	}
	return nil
}

func vlink6Grammar() *cliNode {
	var opts, ends []*cliNode
	end := func(n *cliNode) *cliNode {
		n.set(vlink6Line).many().key(5)
		ends = append(ends, n)
		return n
	}
	for _, o := range []struct{ word, help string }{
		{"hello-interval", "Time between HELLO packets"}, {"dead-interval", "Interval after which a neighbor is declared dead"},
		{"retransmit-interval", "Time between retransmitting lost link state advertisements"}, {"transmit-delay", "Link state transmit delay"},
	} {
		opts = append(opts, kw(o.word, o.help, end(param("<1-65535>", "Seconds"))))
	}
	opts = append(opts, kw("authentication", "Authentication trailer (RFC 7166)",
		kw("key-chain", "Use a key-chain for cryptographic authentication keys", end(param("WORD", "Name of key-chain"))),
		kw("key-id", "Security association id", param("<1-65535>", "Key id", kw("hash-algo", "Cryptographic algorithm",
			param("hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512", "Algorithm", kw("key", "Authentication key", end(param("WORD", "Key string")))))))))
	for _, e := range ends {
		e.children = append(e.children, opts...)
	}
	return kw("virtual-link", "Define a virtual link through this transit area",
		param("A.B.C.D", "Router ID of the virtual link neighbor", opts...).set(vlink6Line).many().key(0))
}

func vlink6Texts(a OSPF6AreaConf) (out []string) {
	for _, v := range a.VirtualLinks {
		add := func(f string, x ...any) {
			out = append(out, fmt.Sprintf("area %s virtual-link %s", a.ID, v.Peer)+fmt.Sprintf(f, x...))
		}
		add("")
		for _, l := range (OSPFVLinkConf{HelloInterval: v.HelloInterval, DeadInterval: v.DeadInterval, RetransmitInterval: v.RetransmitInterval, TransmitDelay: v.TransmitDelay}).lines() {
			add(" %s", l)
		}
		switch k := v.Auth; {
		case k == nil:
		case k.KeyChain != "":
			add(" authentication key-chain %s", k.KeyChain)
		default:
			add(" authentication key-id %d hash-algo %s key %s", k.KeyID, k.Algorithm, k.Key)
		}
	}
	return out
}
