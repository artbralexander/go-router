package main

// BGP link state for people: the text of an NLRI, in the notation IOS XR and IOS XE use,
// and the meaning of the TLVs. Everything here takes routes other routers wrote, so odd
// lengths are shown in hex instead of trusted, and names lose their control characters.

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LSNodeStatus is a node descriptor.
type LSNodeStatus struct {
	AS       uint32 `json:"as,omitempty"`
	BGPLSID  string `json:"bgp_ls_id,omitempty"`
	Area     string `json:"area,omitempty"`
	RouterID string `json:"router_id"`
	// Interface tells pseudonodes apart in OSPF: the designated router's address, or its
	// interface ID in OSPFv3. An IS-IS pseudonode has a non-zero last octet in RouterID.
	Interface string    `json:"interface,omitempty"`
	Unknown   []LSField `json:"unknown,omitempty"`
	isis      bool
}

// LSField is one TLV with its meaning.
type LSField struct {
	Type  uint16 `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// LSRoute is one path of the link-state table.
type LSRoute struct {
	BGPRouteStatus
	NLRIType    string        `json:"nlri_type"` // node, link, ipv4-prefix, ipv6-prefix, srv6-sid or a number
	Protocol    string        `json:"protocol,omitempty"`
	InstanceID  uint64        `json:"instance_id,string"`
	Local       *LSNodeStatus `json:"local,omitempty"`
	Remote      *LSNodeStatus `json:"remote,omitempty"`
	Descriptors []LSField     `json:"descriptors,omitempty"` // of the link, the prefix or the SID
	Attributes  []LSField     `json:"attributes,omitempty"`  // the BGP-LS attribute
}

// LSStatus answers GET /api/bgp/link-state.
type LSStatus struct {
	Sources []LSSource `json:"sources"` // what "distribute link-state" turns into routes
	Routes  []LSRoute  `json:"routes"`
}

var lsTypeNames = map[uint16]string{lsNode: "node", lsLink: "link", lsPrefix4: "ipv4-prefix", lsPrefix6: "ipv6-prefix", lsSID: "srv6-sid"}

var lsProtos = map[uint8]struct{ name, short string }{
	lsProtoISIS1: {"isis-level-1", "L1"}, lsProtoISIS2: {"isis-level-2", "L2"}, lsProtoOSPF: {"ospf", "O"},
	lsProtoDirect: {"direct", "D"}, lsProtoStatic: {"static", "S"}, lsProtoOSPF6: {"ospfv3", "O3"}, 7: {"bgp", "B"},
}

func lsProtoName(p uint8) string {
	if x, ok := lsProtos[p]; ok {
		return x.name
	}
	return strconv.Itoa(int(p))
}

// lsParsed is an NLRI taken apart.
type lsParsed struct {
	typ           uint16
	proto         uint8
	instance      uint64
	local, remote *LSNodeStatus
	desc          []lsTLV
	raw           []byte
	ok            bool // of a known type
}

func parseLSKey(n nlri) lsParsed {
	typ, v := lsKeyParts(n)
	p := lsParsed{typ: typ, raw: v}
	if lsTypeNames[typ] == "" || len(v) < 9 {
		return p
	}
	ts, err := parseLSTLVs(v[9:])
	if err != nil {
		return p
	}
	p.proto, p.instance, p.ok = v[0], binary.BigEndian.Uint64(v[1:]), true
	for _, t := range ts {
		switch {
		case t.T == lsTLVLocalNode && p.local == nil:
			p.local = lsNodeStatus(t.V)
		case t.T == lsTLVRemoteNode && p.remote == nil:
			p.remote = lsNodeStatus(t.V)
		default:
			p.desc = append(p.desc, t)
		}
	}
	return p
}

func lsNodeStatus(b []byte) *LSNodeStatus {
	n := &LSNodeStatus{}
	subs, _ := parseLSTLVs(b)
	for _, t := range subs {
		v := t.V
		switch {
		case t.T == lsTLVAS && len(v) == 4:
			n.AS = binary.BigEndian.Uint32(v)
		case t.T == lsTLVBGPLSID && len(v) == 4:
			n.BGPLSID = addr4(v).String()
		case t.T == lsTLVArea && len(v) == 4:
			n.Area = addr4(v).String()
		case t.T == lsTLVRouterID && len(v) == 4:
			n.RouterID = addr4(v).String()
		case t.T == lsTLVRouterID && len(v) == 8:
			n.RouterID, n.Interface = addr4(v).String(), addr4(v[4:]).String()
		case t.T == lsTLVRouterID && (len(v) == 6 || len(v) == 7):
			n.isis = true
			n.RouterID = fmt.Sprintf("%x.%x.%x.%02x", v[:2], v[2:4], v[4:6], append(v[:6:6], append(v[6:], 0)...)[6])
		default:
			n.Unknown = append(n.Unknown, LSField{t.T, "unknown", hex.EncodeToString(v)})
		}
	}
	return n
}

func (n *LSNodeStatus) key(letter string) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("[" + letter)
	if n.AS != 0 {
		fmt.Fprintf(&b, "[c%d]", n.AS)
	}
	if n.BGPLSID != "" {
		b.WriteString("[b" + n.BGPLSID + "]")
	}
	if n.Area != "" {
		b.WriteString("[a" + n.Area + "]")
	}
	if n.isis {
		b.WriteString("[s" + n.RouterID + "]")
	} else if n.RouterID != "" {
		b.WriteString("[r" + n.RouterID + "]")
	}
	if n.Interface != "" {
		b.WriteString("[d" + n.Interface + "]")
	}
	for _, u := range n.Unknown {
		fmt.Fprintf(&b, "[u%d:%s]", u.Type, u.Value)
	}
	b.WriteString("]")
	return b.String()
}

// lsKeyString is the NLRI as text: [V] node, [E] link, [T] prefix, [S] SRv6 SID; [u] what
// this router does not know. It is unique, so that it can stand for the route.
func lsKeyString(n nlri) string {
	p := parseLSKey(n)
	bits := len(n.EVPN) * 8
	if !p.ok {
		return fmt.Sprintf("[u%d][0x%x]/%d", p.typ, p.raw, bits)
	}
	var b strings.Builder
	b.WriteString("[" + map[uint16]string{lsNode: "V", lsLink: "E", lsPrefix4: "T", lsPrefix6: "T", lsSID: "S"}[p.typ] + "]")
	if x, ok := lsProtos[p.proto]; ok {
		b.WriteString("[" + x.short + "]")
	} else {
		fmt.Fprintf(&b, "[u%d]", p.proto)
	}
	fmt.Fprintf(&b, "[I0x%x]", p.instance)
	b.WriteString(p.local.key("N"))
	b.WriteString(p.remote.key("R"))
	if p.typ != lsNode {
		b.WriteString("[" + map[uint16]string{lsLink: "L", lsPrefix4: "P", lsPrefix6: "P", lsSID: "S"}[p.typ])
	}
	for _, t := range p.desc {
		letter := map[uint16]string{lsTLVLinkIDs: "l", lsTLVIf4: "i", lsTLVIf6: "i", lsTLVNbr4: "n", lsTLVNbr6: "n", lsTLVMTID: "t", lsTLVRouteType: "o", lsTLVReach: "p", lsTLVSID: "s"}[t.T]
		v, ok := lsValue(t.T, t.V, p.typ == lsPrefix6)
		switch {
		case letter == "" || !ok:
			fmt.Fprintf(&b, "[u%d:%x]", t.T, t.V)
		case t.T == lsTLVMTID:
			fmt.Fprintf(&b, "[t0x%04x]", binary.BigEndian.Uint16(t.V)&0x0fff)
		case t.T == lsTLVRouteType:
			fmt.Fprintf(&b, "[o0x%02x]", t.V[0])
		default:
			b.WriteString("[" + letter + v + "]")
		}
	}
	if p.typ != lsNode {
		b.WriteString("]")
	}
	fmt.Fprintf(&b, "/%d", bits)
	return b.String()
}

var lsFieldNames = map[uint16]string{
	lsTLVLinkIDs: "link_ids", lsTLVIf4: "interface_address", lsTLVNbr4: "neighbor_address", lsTLVIf6: "interface_address",
	lsTLVNbr6: "neighbor_address", lsTLVMTID: "topologies", lsTLVRouteType: "route_type", lsTLVReach: "prefix",
	lsTLVNodeFlags: "node_flags", lsTLVOpaqueNode: "opaque", lsTLVNodeName: "name", lsTLVISISArea: "isis_area",
	lsTLVLocalID4: "local_router_id", lsTLVLocalID6: "local_router_id", lsTLVRemoteID4: "remote_router_id", lsTLVRemoteID6: "remote_router_id",
	lsTLVAdminGroup: "admin_group", lsTLVMaxBW: "max_bandwidth", lsTLVMaxResvBW: "max_reservable_bandwidth", lsTLVUnresvBW: "unreserved_bandwidth",
	lsTLVTEMetric: "te_metric", lsTLVProtection: "protection", lsTLVMPLSMask: "mpls_protocols", lsTLVIGPMetric: "igp_metric", lsTLVSRLG: "srlg",
	lsTLVOpaqueLink: "opaque", lsTLVLinkName: "name",
	lsTLVPrefixFlags: "prefix_flags", lsTLVRouteTag: "route_tag", lsTLVExtTag: "extended_route_tag", lsTLVPrefixMetric: "metric",
	lsTLVForwardAddr: "forwarding_address", lsTLVOpaquePrefix: "opaque",
}

func lsFlagText(v byte, names ...string) string {
	var out []string
	for i, n := range names {
		if v&(0x80>>i) != 0 {
			if n == "" {
				n = fmt.Sprintf("0x%02x", 0x80>>i)
			}
			out = append(out, n)
		}
	}
	return cmp.Or(strings.Join(out, ", "), "none")
}

// lsValue explains the value of a TLV; false: it is unknown or not of its form. v6 is the
// address family of a prefix.
func lsValue(t uint16, v []byte, v6 bool) (string, bool) {
	list := func(size int, f func([]byte) string) (string, bool) {
		if len(v) == 0 || len(v)%size != 0 {
			return "", false
		}
		var out []string
		for x := range slices.Chunk(v, size) {
			out = append(out, f(x))
		}
		return strings.Join(out, " "), true
	}
	u32 := func(b []byte) string { return strconv.FormatUint(uint64(binary.BigEndian.Uint32(b)), 10) }
	addr := func(b []byte) string { a, _ := netip.AddrFromSlice(b); return a.String() }
	bw := func(b []byte) string { // bytes per second, IEEE floating point
		return fmt.Sprintf("%.0f", float64(math.Float32frombits(binary.BigEndian.Uint32(b)))*8/1000)
	}
	size := func(n int, f func([]byte) string) (string, bool) {
		if len(v) != n {
			return "", false
		}
		return f(v), true
	}
	switch t {
	case lsTLVLinkIDs:
		return size(8, func(b []byte) string { return u32(b[:4]) + "." + u32(b[4:]) })
	case lsTLVIf4, lsTLVNbr4, lsTLVLocalID4, lsTLVRemoteID4:
		return size(4, addr)
	case lsTLVIf6, lsTLVNbr6, lsTLVLocalID6, lsTLVRemoteID6, lsTLVSID:
		return size(16, addr)
	case lsTLVMTID:
		return list(2, func(b []byte) string { return strconv.Itoa(int(binary.BigEndian.Uint16(b) & 0x0fff)) })
	case lsTLVRouteType:
		return size(1, func(b []byte) string {
			if n := map[byte]string{lsRouteIntra: "intra-area", lsRouteInter: "inter-area", lsRouteExt1: "external-1", lsRouteExt2: "external-2", lsRouteNSSA1: "nssa-1", lsRouteNSSA2: "nssa-2"}[b[0]]; n != "" {
				return n
			}
			return strconv.Itoa(int(b[0]))
		})
	case lsTLVReach:
		full := 4
		if v6 {
			full = 16
		}
		if len(v) == 0 || int(v[0]) > full*8 || len(v) != 1+(int(v[0])+7)/8 {
			return "", false
		}
		b := make([]byte, full)
		copy(b, v[1:])
		a, _ := netip.AddrFromSlice(b)
		// bits beyond the length are shown, not hidden: they make it another NLRI
		return netip.PrefixFrom(a, int(v[0])).String(), true
	case lsTLVNodeFlags:
		return size(1, func(b []byte) string {
			return lsFlagText(b[0], "overload", "attached", "external", "abr", "router", "v6", "", "")
		})
	case lsTLVPrefixFlags:
		return size(1, func(b []byte) string {
			return lsFlagText(b[0], "down", "no-unicast", "local-address", "propagate", "", "", "", "")
		})
	case lsTLVNodeName, lsTLVLinkName:
		return printable(string(v)), len(v) > 0
	case lsTLVISISArea:
		if len(v) == 0 {
			return "", false
		}
		s := hex.EncodeToString(v[:1])
		for x := range slices.Chunk(v[1:], 2) {
			s += "." + hex.EncodeToString(x)
		}
		return s, true
	case lsTLVAdminGroup:
		return size(4, func(b []byte) string { return "0x" + hex.EncodeToString(b) })
	case lsTLVMaxBW, lsTLVMaxResvBW:
		return size(4, func(b []byte) string { return bw(b) + " kbit/s" })
	case lsTLVUnresvBW:
		if len(v) != 32 {
			return "", false
		}
		s, ok := list(4, bw)
		return s + " kbit/s", ok
	case lsTLVTEMetric, lsTLVPrefixMetric:
		return size(4, u32)
	case lsTLVIGPMetric:
		if len(v) < 1 || len(v) > 3 {
			return "", false
		}
		m := 0
		for _, x := range v {
			m = m<<8 | int(x)
		}
		return strconv.Itoa(m), true
	case lsTLVMPLSMask:
		return size(1, func(b []byte) string { return lsFlagText(b[0], "ldp", "rsvp-te", "", "", "", "", "", "") })
	case lsTLVProtection:
		return size(2, func(b []byte) string { return "0x" + hex.EncodeToString(b[:1]) })
	case lsTLVSRLG, lsTLVRouteTag:
		return list(4, u32)
	case lsTLVExtTag:
		return list(8, func(b []byte) string { return strconv.FormatUint(binary.BigEndian.Uint64(b), 10) })
	case lsTLVForwardAddr:
		if len(v) != 4 && len(v) != 16 {
			return "", false
		}
		return addr(v), true
	}
	return "", false
}

func lsField(t lsTLV, v6 bool) LSField {
	if s, ok := lsValue(t.T, t.V, v6); ok {
		return LSField{t.T, lsFieldNames[t.T], s}
	}
	return LSField{t.T, cmp.Or(lsFieldNames[t.T], "unknown"), "0x" + hex.EncodeToString(t.V)}
}

func lsRoute(n nlri, st BGPRouteStatus, attr []byte) LSRoute {
	p := parseLSKey(n)
	r := LSRoute{BGPRouteStatus: st, NLRIType: cmp.Or(lsTypeNames[p.typ], strconv.Itoa(int(p.typ))), InstanceID: p.instance, Local: p.local, Remote: p.remote}
	if p.ok {
		r.Protocol = lsProtoName(p.proto)
	}
	for _, t := range p.desc {
		r.Descriptors = append(r.Descriptors, lsField(t, p.typ == lsPrefix6))
	}
	ts, _ := parseLSTLVs(attr) // checked when it was received
	for _, t := range ts {
		if s, ok := lsSRValue(p.proto, t.T, t.V); ok {
			r.Attributes = append(r.Attributes, LSField{t.T, lsFieldNames[t.T], s})
			continue
		}
		r.Attributes = append(r.Attributes, lsField(t, false))
	}
	return r
}

// LinkState lists the link-state table. typ, proto and neighbor narrow it down when they
// are not empty.
func (b *BGP) LinkState(q url.Values) ([]LSRoute, error) {
	typ, proto := q.Get("type"), q.Get("protocol")
	types := map[string][]uint16{"": nil, "node": {lsNode}, "link": {lsLink}, "prefix": {lsPrefix4, lsPrefix6}, "ipv4-prefix": {lsPrefix4}, "ipv6-prefix": {lsPrefix6}, "srv6-sid": {lsSID}}
	want, ok := types[typ]
	if !ok {
		return nil, fmt.Errorf("type must be node, link, prefix, ipv4-prefix, ipv6-prefix or srv6-sid")
	}
	type path struct {
		n    nlri
		x    *bgpPath
		best bool
		why  string
	}
	var ps []path
	b.mu.Lock()
	for n, d := range b.dests {
		if n.Fam != famLS {
			continue
		}
		if t, _ := lsKeyParts(n); want != nil && !slices.Contains(want, t) {
			continue
		}
		for _, x := range d.paths {
			why := ""
			if x == d.best {
				why = b.bestReason(d)
			}
			ps = append(ps, path{n, x, x == d.best, why})
		}
	}
	slices.SortStableFunc(ps, func(x, y path) int {
		switch {
		case nlriLess(x.n, y.n):
			return -1
		case nlriLess(y.n, x.n):
			return 1
		case x.best != y.best && x.best:
			return -1
		case x.best != y.best:
			return 1
		}
		return 0
	})
	out := make([]LSRoute, 0, len(ps))
	for _, p := range ps {
		if proto != "" {
			if _, v := lsKeyParts(p.n); len(v) == 0 || lsProtoName(v[0]) != proto {
				continue
			}
		}
		st := routeStatus(p.n, p.x, p.best)
		st.BestReason = p.why
		if from := q.Get("neighbor"); from != "" && !sameNeighbor(st.From, from) {
			continue
		}
		out = append(out, lsRoute(p.n, st, p.x.Attrs.LinkState))
	}
	b.mu.Unlock()
	return out, nil
}

func registerLinkStateAPI(mux *apiMux, r *Router, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/bgp/link-state", func(w http.ResponseWriter, req *http.Request) {
		b := r.bgp
		if b == nil {
			http.Error(w, "bgp not configured", http.StatusNotFound)
			return
		}
		if v := req.URL.Query().Get("vrf"); v != "" && v != "default" {
			http.Error(w, "link state is exchanged in the default instance only", http.StatusNotFound)
			return
		}
		routes, err := b.LinkState(req.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, LSStatus{Sources: r.lsProd.status(time.Now()), Routes: routes})
	})
}
