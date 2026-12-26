package main

import (
	"cmp"
	"fmt"
	"slices"
)

// Traffic engineering in OSPFv2 (RFC 3630): the opaque LSAs of type 1 this router
// originates, and the view of each area for the TE manager (te.go). Segment routing's
// opaque LSAs are others (sr_ospf.go); neither touches the other's.

// ospfTE is the traffic engineering state of an OSPF instance; its lock is OSPF.mu.
type ospfTE struct {
	dirty bool              // our LSAs or the view may have to change
	ids   map[string]uint32 // instance numbers of our link LSAs
}

func (o *OSPF) teOn() *teParams {
	if !o.cfg.TE.on() {
		return nil
	}
	return o.te.current()
}

func isTEOpaque(k lsaKey) bool { return k.Type == lsaOpaqueArea && k.ID>>24 == ospfOpaqueTE }

// ownOpaque reports whether an opaque LSA of ours is looked after by srOriginate or
// teOriginate; originateAll flushes the others.
func (o *OSPF) ownOpaque(k lsaKey) bool {
	return isSROpaque(k) && o.srOn() != nil || isTEOpaque(k) && o.teOn() != nil
}

func (o *OSPF) teArea(id uint32) bool {
	return slices.Contains(o.cfg.TE.Areas, u32ToAddr(id).String())
}

// teOriginate brings our TE LSAs up to date.
func (o *OSPF) teOriginate(ps *teParams) {
	want := map[lsaKey][]byte{}
	type item struct {
		name string
		area uint32
		body []byte
	}
	var items []item
	rid := ps.router("ospf", u32ToAddr(o.rid))
	for id, a := range o.areas {
		if len(a.ifaces) > 0 && o.teArea(id) {
			want[lsaKey{lsaOpaqueArea, ospfOpaqueID(ospfOpaqueTE, 0), o.rid, id}] = encodeOSPFTE(ospfTELSA{Router: rid})
		}
	}
	link := func(i *ospfIface, name string, l ospfTELSA) {
		l.IsLink, l.Local = true, i.ifc.Addr
		if !l.HasMetric {
			l.Metric = uint32(i.cost)
		}
		items = append(items, item{fmt.Sprint(i.ifc.Name, i.ifc.Addr, name, i.area), i.area, encodeOSPFTE(l)})
	}
	done := map[*ospfIface]bool{}
	o.srNbrs(func(i *ospfIface, n *ospfNbr) {
		at, ok := ps.Links[i.ifc.Name]
		if !ok || i.unnum || !o.teArea(i.area) {
			return // an unnumbered link cannot be named in an explicit route here
		}
		if i.p2p || i.p2mp {
			at.Remote = n.addr
			link(i, u32ToAddr(n.rid).String(), ospfTELSA{Type: ospfTEP2P, ID: n.rid, teAttrs: at})
			return
		}
		if !done[i] && i.dr.IsValid() && i.state != "Waiting" {
			done[i] = true
			link(i, "", ospfTELSA{Type: ospfTEMulti, ID: addrToU32(i.dr), teAttrs: at})
		}
	})
	slices.SortFunc(items, func(a, b item) int { return cmp.Compare(a.name, b.name) })
	ids, used := map[string]uint32{}, map[uint32]bool{}
	for _, it := range items { // a link keeps its instance number
		if id, ok := o.tes.ids[it.name]; ok {
			ids[it.name], used[id] = id, true
		}
	}
	next := uint32(1)
	for _, it := range items {
		id, ok := ids[it.name]
		if !ok {
			for used[next] {
				next++
			}
			id = next
			ids[it.name], used[id] = id, true
		}
		want[lsaKey{lsaOpaqueArea, ospfOpaqueID(ospfOpaqueTE, id), o.rid, it.area}] = it.body
	}
	o.tes.ids = ids
	for k, body := range want {
		if !o.originateOpts(k, o.areas[k.Area].options(), body) {
			o.tes.dirty = true // rate limited, again at the next tick
		}
	}
	o.flushStale(want, isTEOpaque)
}

// tePending runs after origination and SPF.
func (o *OSPF) tePending() {
	if !o.tes.dirty || o.te == nil {
		return
	}
	o.tes.dirty = false
	ps := o.teOn()
	if ps == nil {
		o.te.publish("ospf", nil)
		return
	}
	o.teOriginate(ps)
	o.te.publish("ospf", o.teViews())
}

func (o *OSPF) teViews() []*teView {
	var out []*teView
	for id, a := range o.areas {
		if len(a.ifaces) == 0 || !o.teArea(id) {
			continue
		}
		out = append(out, o.teView(id))
	}
	slices.SortFunc(out, func(a, b *teView) int { return cmp.Compare(a.Area, b.Area) })
	return out
}

func (o *OSPF) teView(area uint32) *teView {
	v := &teView{Proto: "ospf", Area: u32ToAddr(area).String(), Self: u32ToAddr(o.rid).String(), Nodes: map[string]*teNode{}}
	var keys []lsaKey
	for k, l := range o.lsdb {
		if k.Area == area && isTEOpaque(k) && l.Age() < maxAge {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b lsaKey) int { return cmp.Or(cmp.Compare(a.Adv, b.Adv), cmp.Compare(a.ID, b.ID)) })
	type lk struct {
		typ      uint8
		id, data uint32
	}
	costs := map[uint32]map[lk]uint32{} // from the router LSAs
	for _, k := range keys {
		x, err := decodeOSPFTE(o.lsdb[k].body())
		if err != nil {
			continue
		}
		id := u32ToAddr(k.Adv).String()
		n := v.Nodes[id]
		if n == nil {
			n = &teNode{ID: id, Addr: u32ToAddr(k.Adv)}
			v.Nodes[id] = n
			m := map[lk]uint32{}
			if r := o.lsdb[lsaKey{lsaRouter, k.Adv, k.Adv, area}]; r != nil && r.Age() < maxAge {
				_, links := decodeRouterLSA(r.body())
				for _, l := range links {
					m[lk{l.Type, l.ID, l.Data}] = uint32(l.Metric)
				}
			}
			costs[k.Adv] = m
		}
		if x.Router.IsValid() {
			n.Addr = x.Router
		}
		if !x.IsLink {
			continue
		}
		l := teLink{To: u32ToAddr(x.ID).String(), LAN: x.Type == ospfTEMulti, teAttrs: x.teAttrs}
		typ := uint8(linkP2P)
		if l.LAN {
			typ = linkTransit
		}
		c, ok := uint32(0), false
		if x.Local.IsValid() {
			c, ok = costs[k.Adv][lk{typ, x.ID, addrToU32(x.Local)}]
		}
		if !ok {
			continue // the router LSA does not have the link (any more)
		}
		l.IGP = c
		n.Links = append(n.Links, l)
	}
	for _, n := range v.Nodes { // max-metric router-lsa: a stub router (RFC 6987)
		n.NoTransit = len(n.Links) > 0 && !slices.ContainsFunc(n.Links, func(l teLink) bool { return l.IGP < ospfMaxLinkMetric })
	}
	return v
}

// teAttach follows the configuration of the instance. Caller holds o.mu.
func (o *OSPF) teAttach() {
	o.tes.dirty = true
	if o.cfg.TE.on() {
		o.te.attach("ospf", o.teChanged)
	} else {
		o.te.detach("ospf")
	}
}

// teChanged is called by the TE manager when a link's attributes or a tunnel for
// autoroute changed.
func (o *OSPF) teChanged(spf bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.tes.dirty = true
	if o.teOn() == nil {
		o.dirty = true // originateAll flushes what is left
	}
	o.spfDirty = o.spfDirty || spf
	o.throttleKick()
}

// teRelevant reports whether a new LSA changes the view.
func teRelevant(k lsaKey) bool { return k.Type == lsaRouter || isTEOpaque(k) }
