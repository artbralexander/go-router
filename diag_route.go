package main

// "show ip cef A.B.C.D": the forwarding decision the kernel makes for a destination
// (RTM_GETROUTE, what "ip route get" asks), in a VRF, optionally as if the packet had
// arrived on an interface from a source, next to the RIB's longest match. The request
// encoder and the reply parser are portable; the query is in diag_linux.go.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
)

const (
	rtaSrcAttr     = 2
	rtaIIFAttr     = 3
	rtaOIFAttr     = 4
	rtaPrioAttr    = 6
	rtaPrefSrcAttr = 7
	rtmFFibMatch   = 0x2000
	rtmFLookupTbl  = 0x1000
)

// routeGetReq is one lookup.
type routeGetReq struct {
	Dst      netip.Addr
	Src      netip.Addr
	IIF, OIF int  // input interface; output: the VRF device for a lookup in a VRF
	FibMatch bool // return the matching route rather than the resolved result
}

// routeGetMsg encodes the rtmsg and attributes of an RTM_GETROUTE request.
func routeGetMsg(r routeGetReq) []byte {
	fam := byte(syscall_AF_INET)
	bits := byte(32)
	if r.Dst.Is6() {
		fam, bits = syscall_AF_INET6, 128
	}
	b := make([]byte, 12)
	b[0], b[1] = fam, bits
	var flags uint32
	if r.FibMatch {
		flags |= rtmFFibMatch
	}
	binary.NativeEndian.PutUint32(b[8:], flags)
	b = rtattr(b, rtaDst, r.Dst.AsSlice())
	if r.Src.IsValid() {
		b[2] = bits
		b = rtattr(b, rtaSrcAttr, r.Src.AsSlice())
	}
	if r.IIF > 0 {
		b = rtattr(b, rtaIIFAttr, nlU32(uint32(r.IIF)))
	}
	if r.OIF > 0 {
		b = rtattr(b, rtaOIFAttr, nlU32(uint32(r.OIF)))
	}
	return b
}

const (
	syscall_AF_INET  = 2
	syscall_AF_INET6 = 10
)

// FwdLookup is the answer of /api/diag/route.
type FwdLookup struct {
	Dest     string `json:"dest"`
	VRF      string `json:"vrf,omitempty"`
	Prefix   string `json:"prefix,omitempty"` // the kernel route that matched
	Type     string `json:"type"`             // unicast, local, broadcast, unreachable, blackhole, prohibit, ...
	Table    uint32 `json:"table"`
	Proto    string `json:"protocol,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
	Iface    string `json:"interface,omitempty"`
	PrefSrc  string `json:"source,omitempty"`
	Metric   uint32 `json:"metric,omitempty"`
	Error    string `json:"error,omitempty"` // what the kernel said, for a lookup that fails
	InIface  string `json:"input_interface,omitempty"`
	FromAddr string `json:"from,omitempty"`
}

var rtnTypes = map[byte]string{1: "unicast", 2: "local", 3: "broadcast", 4: "anycast", 5: "multicast", 6: "blackhole", 7: "unreachable", 8: "prohibit", 9: "throw", 10: "nat", 11: "xresolve"}

var rtProtos = map[byte]string{1: "redirect", 2: "kernel", 3: "boot", 4: "static", 42: "babel", 186: "bgp", 187: "isis", 188: "ospf", 189: "rip", 190: "ripng", 192: "eigrp", 193: "ldp"}

// parseRouteGet fills l from an RTM_NEWROUTE reply.
func parseRouteGet(b []byte, l *FwdLookup, ifName func(int) string) error {
	if len(b) < 12 {
		return errors.New("short route message")
	}
	dstLen, proto, typ := b[1], b[5], b[7]
	l.Table = uint32(b[4])
	l.Type = rtnTypes[typ]
	if l.Type == "" {
		l.Type = fmt.Sprintf("type %d", typ)
	}
	if p := rtProtos[proto]; p != "" {
		l.Proto = p
	} else if proto != 0 {
		l.Proto = fmt.Sprintf("proto %d", proto)
	}
	at := parseAttrs(b[12:])
	if v, ok := at[rtaTable]; ok && len(v) == 4 {
		l.Table = binary.NativeEndian.Uint32(v)
	}
	if v, ok := at[rtaDst]; ok {
		if a, ok := netip.AddrFromSlice(v); ok {
			l.Prefix = netip.PrefixFrom(a.Unmap(), int(dstLen)).Masked().String()
		}
	} else if b[0] == syscall_AF_INET {
		l.Prefix = "0.0.0.0/0"
	} else {
		l.Prefix = "::/0"
	}
	if v, ok := at[rtaGateway]; ok {
		if a, ok := netip.AddrFromSlice(v); ok {
			l.Gateway = a.Unmap().String()
		}
	}
	if v, ok := at[rtaVia]; ok && len(v) > 2 {
		if a, ok := netip.AddrFromSlice(v[2:]); ok {
			l.Gateway = a.Unmap().String()
		}
	}
	if v, ok := at[rtaOIFAttr]; ok && len(v) == 4 {
		l.Iface = ifName(int(binary.NativeEndian.Uint32(v)))
	}
	if v, ok := at[rtaPrefSrcAttr]; ok {
		if a, ok := netip.AddrFromSlice(v); ok {
			l.PrefSrc = a.Unmap().String()
		}
	}
	if v, ok := at[rtaPrioAttr]; ok && len(v) == 4 {
		l.Metric = binary.NativeEndian.Uint32(v)
	}
	return nil
}

// routeGetFn asks the kernel; tests replace it. It returns the resolved route and
// the matching route (fib-match).
var routeGetFn = kernelRouteGet

func ifNameOf(i int) string {
	if ifc, err := net.InterfaceByIndex(i); err == nil {
		return ifc.Name
	}
	return fmt.Sprintf("if%d", i)
}

// fwdLookup checks the query and asks the kernel.
func fwdLookup(vrfs []string, q map[string]string) (FwdLookup, error) {
	l := FwdLookup{Dest: q["dest"], VRF: q["vrf"], InIface: q["iif"], FromAddr: q["src"]}
	dst, err := netip.ParseAddr(q["dest"])
	if err != nil || dst.Zone() != "" {
		return l, fmt.Errorf("bad address %q", q["dest"])
	}
	r := routeGetReq{Dst: dst.Unmap()}
	if q["src"] != "" {
		if r.Src, err = netip.ParseAddr(q["src"]); err != nil || r.Src.Unmap().Is4() != r.Dst.Is4() {
			return l, fmt.Errorf("bad source %q", q["src"])
		}
		r.Src = r.Src.Unmap()
	}
	if l.VRF != "" {
		if !slices.Contains(vrfs, l.VRF) {
			return l, fmt.Errorf("VRF %s does not exist", l.VRF)
		}
		ifc, err := net.InterfaceByName(l.VRF)
		if err != nil {
			return l, fmt.Errorf("VRF %s has no device in the kernel", l.VRF)
		}
		r.OIF = ifc.Index
	}
	if q["iif"] != "" {
		ifc, err := net.InterfaceByName(q["iif"])
		if err != nil {
			return l, fmt.Errorf("no interface %s", q["iif"])
		}
		if !r.Src.IsValid() {
			return l, errors.New("a lookup from an input interface needs a source address")
		}
		r.IIF, r.OIF = ifc.Index, 0 // the interface's VRF decides the table
	}
	if err := routeGetFn(r, &l); err != nil {
		l.Error = err.Error()
	}
	return l, nil
}

func fwdLookupAPI(mux *apiMux, vrfs func() []string, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/diag/route", func(w http.ResponseWriter, req *http.Request) {
		q := map[string]string{}
		for _, k := range []string{"dest", "vrf", "src", "iif"} {
			q[k] = req.URL.Query().Get(k)
		}
		l, err := fwdLookup(vrfs(), q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, l)
	})
}

// ---------------------------------------------------------------- CLI

func (c *cliCtx) showCEF(fam string, w []string) error {
	// w: [exact-route SRC] DST [input-interface IF] [detail]
	q := map[string]string{}
	detail := false
	if len(w) > 1 && w[0] == "vrf" { // c.vrf is set: the request carries it
		w = w[2:]
	}
	if len(w) > 0 && w[0] == "exact-route" {
		q["src"], w = w[1], w[2:]
	}
	q["dest"], w = w[0], w[1:]
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case "detail":
			detail = true
		case "input-interface":
			q["iif"] = w[i+1]
			i++
		}
	}
	path := "/api/diag/route?dest=" + q["dest"]
	if q["src"] != "" {
		path += "&src=" + q["src"]
	}
	if q["iif"] != "" {
		path += "&iif=" + q["iif"]
	}
	var l FwdLookup
	if err := c.get(path, &l); err != nil {
		return err
	}
	if l.Error != "" {
		fmt.Fprintf(c.out, "%s: no forwarding entry (%s)\n", l.Dest, l.Error)
	} else {
		fmt.Fprintf(c.out, "%s, table %s\n", l.Prefix, tableName(l.Table, l.VRF))
		switch l.Type {
		case "unicast":
			nh := "attached"
			if l.Gateway != "" {
				nh = "nexthop " + l.Gateway
			}
			fmt.Fprintf(c.out, "  %s %s", nh, l.Iface)
			if l.PrefSrc != "" {
				fmt.Fprintf(c.out, ", source %s", l.PrefSrc)
			}
			fmt.Fprintln(c.out)
		case "local":
			fmt.Fprintf(c.out, "  receive (an address of this router) %s\n", l.Iface)
		default:
			fmt.Fprintf(c.out, "  %s: the packet is dropped\n", l.Type)
		}
	}
	if !detail {
		return nil
	}
	if l.Proto != "" {
		fmt.Fprintf(c.out, "  kernel route protocol %s, metric %d\n", l.Proto, l.Metric)
	}
	es, err := c.rib(fam)
	if err != nil {
		return err
	}
	dst, _ := netip.ParseAddr(l.Dest)
	var best *RIBEntry
	for i, e := range es {
		if e.Selected && e.Prefix.Contains(dst) && (best == nil || e.Prefix.Bits() > best.Prefix.Bits()) {
			best = &es[i]
		}
	}
	if best == nil {
		fmt.Fprintln(c.out, "  RIB: no route")
	} else {
		via := "directly connected"
		if best.NextHop.IsValid() {
			via = "via " + best.NextHop.String()
		}
		fmt.Fprintf(c.out, "  RIB: %s, %s, distance %d, metric %d, %s", best.Prefix, best.Proto, best.Distance, best.Metric, via)
		if best.Iface != "" {
			fmt.Fprintf(c.out, ", %s", best.Iface)
		}
		if !best.FIB {
			fmt.Fprint(c.out, " (not installed in the kernel)")
		}
		fmt.Fprintln(c.out)
		if l.Prefix != "" && l.Prefix != best.Prefix.String() && l.Error == "" {
			fmt.Fprintf(c.out, "  note: the kernel matched %s, the RIB %s\n", l.Prefix, best.Prefix)
		}
	}
	fmt.Fprintln(c.out, "  Policy routing (ip policy route-map) can override this for forwarded packets: show ip policy")
	return nil
}

func tableName(t uint32, vrf string) string {
	switch {
	case vrf != "":
		return fmt.Sprintf("%d (vrf %s)", t, vrf)
	case t == 254:
		return "main"
	case t == 255:
		return "local"
	}
	return fmt.Sprint(t)
}

// cefNodes builds "show ip cef ..." (fam ipv4) or "show ipv6 cef ...".
func cefNodes(fam string) *cliNode {
	addr := "A.B.C.D"
	if fam == "ipv6" {
		addr = "X:X::X"
	}
	run := func(c *cliCtx, _ []string) error {
		_, canon, _, err := parseCanon(cliTree(), c.line, false)
		if err != nil {
			return err
		}
		i := slices.Index(canon, "cef")
		return c.showCEF(fam, canon[i+1:])
	}
	tail := func() *cliNode {
		d := param(addr, "Destination address").do(run)
		det := kw("detail", "Explain the decision: kernel route, RIB route, policy routing").do(run)
		iif := kw("input-interface", "Look up as if the packet arrived on an interface",
			interfaceParam("Input interface", kw("detail", "Explain the decision").do(run)).do(run))
		d.children = []*cliNode{det, iif}
		return d
	}
	exact := kw("exact-route", "Look up the route of one packet: source and destination",
		param(addr, "Source address", tail()))
	body := []*cliNode{tail(), exact}
	vrf := kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name", tail(), kw("exact-route", exact.help, param(addr, "Source address", tail()))))...)
	return kw("cef", "Forwarding decision of the kernel for a destination", append(body, vrf)...)
}
