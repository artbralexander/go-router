package main

import (
	"cmp"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The published models the router serves (docs/restconf.md): ietf-interfaces, ietf-ip,
// ietf-routing with its IPv4 and IPv6 modules, and ietf-system. The table below has every
// node of them; "!" marks what the router does not support. Those marks are the only
// source of the deviation module that clients are given (yang_lib.go), so a node that is
// not supported cannot be forgotten there, and one that is marked is refused in edits.
// The labs validate answers with the published modules and an independent parser.
//
// The configuration has one master, the router's own model. An edit of a published model
// becomes the configuration lines an operator would type (yIETFLines), so that it obeys the
// same rules, and nothing else in the configuration can change meaning.

const yIfTypes = "iana-if-type:softwareLoopback|iana-if-type:ethernetCsmacd|iana-if-type:l2vlan|iana-if-type:ieee8023adLag|" +
	"iana-if-type:tunnel|iana-if-type:ppp|iana-if-type:bridge|iana-if-type:l3ipvlan|iana-if-type:other"

// yRoutingIDs are the identities of routing protocols that ietf-routing does not define;
// bgprouter-state does.
var yRoutingIDs = []string{"babel", "bgp", "eigrp", "eigrp6", "rip", "ripng", "ospf", "ospfv3", "isis", "leak", "lisp", "local", "nhrp", "pppoe", "dhcp", "other"}

// yIETFSchema: one node a line, children indented. "ro" is state, "!" not supported; a list
// has its keys after the name, a leaf its type and what else is true of it.
var yIETFSchema = `
ietf-interfaces
 container interfaces
  list interface name
   leaf name string
   leaf description string
   leaf type identityref=` + yIfTypes + ` mandatory
   leaf enabled boolean
   ! leaf link-up-down-trap-enable string
   ro leaf admin-status enumeration=up|down|testing
   ro leaf oper-status enumeration=up|down|testing|unknown|dormant|not-present|lower-layer-down
   ro leaf last-change date-and-time
   ro leaf if-index int32=1..2147483647
   ro leaf phys-address string
   ! ro leaf-list higher-layer-if string
   ! ro leaf-list lower-layer-if string
   ro leaf speed uint64
   ro container statistics
    ro leaf discontinuity-time date-and-time
    ro leaf in-octets uint64
    ! ro leaf in-unicast-pkts uint64
    ! ro leaf in-broadcast-pkts uint64
    ro leaf in-multicast-pkts uint64
    ro leaf in-discards uint32
    ro leaf in-errors uint32
    ! ro leaf in-unknown-protos uint32
    ro leaf out-octets uint64
    ! ro leaf out-unicast-pkts uint64
    ! ro leaf out-broadcast-pkts uint64
    ! ro leaf out-multicast-pkts uint64
    ro leaf out-discards uint32
    ro leaf out-errors uint32
   ietf-ip:container ipv4 presence
    ! leaf enabled boolean
    ! leaf forwarding boolean
    ! leaf mtu uint16
    list address ip
     leaf ip ipv4-address
     leaf prefix-length uint8=0..32 mandatory
     ro leaf origin enumeration=other|static|dhcp|link-layer|random
    ! list neighbor ip
   ietf-ip:container ipv6 presence
    ! leaf enabled boolean
    ! leaf forwarding boolean
    ! leaf mtu uint32
    list address ip
     leaf ip ipv6-address
     leaf prefix-length uint8=0..128 mandatory
     ro leaf origin enumeration=other|static|dhcp|link-layer|random
     ! ro leaf status string
    ! list neighbor ip
    ! leaf dup-addr-detect-transmits uint32
    ! container autoconf
    ! ietf-ipv6-unicast-routing:container ipv6-router-advertisements
 ! ro container interfaces-state
ietf-routing
 container routing
  leaf router-id ipv4-address
  ro container interfaces
   ro leaf-list interface string
  container control-plane-protocols
   list control-plane-protocol type,name
    leaf type identityref=ietf-routing:static
    leaf name string
    ! leaf description string
    container static-routes
     ietf-ipv4-unicast-routing:container ipv4
      list route destination-prefix
       leaf destination-prefix ipv4-prefix
       ! leaf description string
       container next-hop
        leaf outgoing-interface string
        leaf next-hop-address ipv4-address
        leaf special-next-hop enumeration=blackhole|unreachable|prohibit
        container next-hop-list
         list next-hop index
          leaf index string
          leaf outgoing-interface string
          leaf next-hop-address ipv4-address
     ietf-ipv6-unicast-routing:container ipv6
      list route destination-prefix
       leaf destination-prefix ipv6-prefix
       ! leaf description string
       container next-hop
        leaf outgoing-interface string
        leaf next-hop-address ipv6-address
        leaf special-next-hop enumeration=blackhole|unreachable|prohibit
        container next-hop-list
         list next-hop index
          leaf index string
          leaf outgoing-interface string
          leaf next-hop-address ipv6-address
  ro container ribs
   ro list rib name
    ro leaf name string
    ro leaf address-family identityref=ietf-ipv4-unicast-routing:ipv4-unicast|ietf-ipv6-unicast-routing:ipv6-unicast
    ro container routes
     ro list route
      ro leaf route-preference uint32
      ro container next-hop
       ro leaf outgoing-interface string
       ro ietf-ipv4-unicast-routing:leaf next-hop-address ipv4-address
       ro ietf-ipv6-unicast-routing:leaf next-hop-address ipv6-address
       ro leaf special-next-hop enumeration=blackhole|unreachable|prohibit|receive
       ro container next-hop-list
        ro list next-hop
         ro leaf outgoing-interface string
         ro ietf-ipv4-unicast-routing:leaf address ipv4-address
         ro ietf-ipv6-unicast-routing:leaf address ipv6-address
      ro leaf source-protocol identityref=ietf-routing:direct|ietf-routing:static|` + "bgprouter-state:" + strings.Join(yRoutingIDs, "|bgprouter-state:") + `
      ro leaf active empty
      ro leaf last-updated date-and-time
      ro ietf-ipv4-unicast-routing:leaf destination-prefix ipv4-prefix
      ro ietf-ipv6-unicast-routing:leaf destination-prefix ipv6-prefix
    ! ro leaf description string
    ! container active-route
 ! ro container routing-state
ietf-system
 container system
  ! leaf contact string
  leaf hostname domain-name
  ! leaf location string
  container clock
   leaf timezone-name string
   ! leaf timezone-utc-offset int16
  container ntp presence
   ! leaf enabled boolean
   list server name
    leaf name string
    container udp
     leaf address host mandatory
    ! leaf association-type string
    leaf iburst boolean
    leaf prefer boolean
  ! container dns-resolver
 ro container system-state
  ro container platform
   ro leaf os-name string
   ro leaf os-release string
   ro leaf os-version string
   ro leaf machine string
  ro container clock
   ro leaf current-datetime date-and-time
   ro leaf boot-datetime date-and-time
 ! container set-current-datetime
 ! container system-restart
 ! container system-shutdown
ietf-restconf-monitoring
 ro container restconf-state
  ro container capabilities
   ro leaf-list capability string
  ro container streams
   ro list stream name
    ro leaf name string
    ro leaf description string
    ro leaf replay-support boolean
    ! ro leaf replay-log-creation-time date-and-time
    ro list access encoding
     ro leaf encoding string
     ro leaf location string
ietf-netconf-monitoring
 ro container netconf-state
  ro container capabilities
   ro leaf-list capability string
  ro container datastores
   ro list datastore name
    ro leaf name enumeration=running|candidate|startup
    ro container locks presence
     ro container global-lock
      ro leaf locked-by-session uint32
      ro leaf locked-time date-and-time
  ro container schemas
   ro list schema identifier,version,format
    ro leaf identifier string
    ro leaf version string
    ro leaf format identityref=ietf-netconf-monitoring:yang
    ro leaf namespace string
    ro leaf-list location string
  ro container sessions
   ro list session session-id
    ro leaf session-id uint32
    ro leaf transport identityref=ietf-netconf-monitoring:netconf-ssh
    ro leaf username string
    ro leaf source-host host
    ro leaf login-time date-and-time
    ro leaf in-rpcs uint32
    ro leaf in-bad-rpcs uint32
    ro leaf out-rpc-errors uint32
    ro leaf out-notifications uint32
  ro container statistics
   ro leaf netconf-start-time date-and-time
   ro leaf in-bad-hellos uint32
   ro leaf in-sessions uint32
   ro leaf dropped-sessions uint32
   ro leaf in-rpcs uint32
   ro leaf in-bad-rpcs uint32
   ro leaf out-rpc-errors uint32
   ro leaf out-notifications uint32
ietf-yang-library
 ro container yang-library
  ro list module-set name
   ro leaf name string
   ro list module name
    ro leaf name string
    ro leaf revision string
    ro leaf namespace string
    ro leaf-list location string
    ro list submodule name
     ro leaf name string
     ro leaf revision string
     ! ro leaf-list location string
    ro leaf-list feature string
    ro leaf-list deviation string
   ro list import-only-module name,revision
    ro leaf name string
    ro leaf revision string
    ro leaf namespace string
    ! ro leaf-list location string
    ! ro list submodule name
  ro list schema name
   ro leaf name string
   ro leaf-list module-set string
  ro list datastore name
   ro leaf name identityref=ietf-datastores:running|ietf-datastores:operational
   ro leaf schema string
  ro leaf content-id string
 ro container modules-state
  ro leaf module-set-id string
  ro list module name,revision
   ro leaf name string
   ro leaf revision string
   ro leaf schema string
   ro leaf namespace string
   ro leaf-list feature string
   ro list deviation name,revision
    ro leaf name string
    ro leaf revision string
   ro leaf conformance-type enumeration=implement|import
   ro list submodule name,revision
    ro leaf name string
    ro leaf revision string
    ! ro leaf schema string
 ! container yang-library-change
 ! container yang-library-update
`

// yParseSchema reads the table into root.
func yParseSchema(root *yNode, text string) {
	stack := []*yNode{root}
	mod := ""
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		depth := len(l) - len(strings.TrimLeft(l, " "))
		f := strings.Fields(l)
		if depth == 0 {
			mod = f[0]
			continue
		}
		n := &yNode{}
		if f[0] == "!" {
			n.Off, f = true, f[1:]
		}
		if f[0] == "ro" {
			n.State, f = true, f[1:]
		}
		kind := f[0]
		if m, k, ok := strings.Cut(kind, ":"); ok {
			n.Mod, kind = m, k
		} else if depth == 1 {
			n.Mod = mod
		}
		n.Name, n.Kind, f = f[1], map[string]yKind{"container": yContainer, "list": yList, "leaf": yLeaf, "leaf-list": yLeafList}[kind], f[2:]
		if n.Kind == yList && len(f) > 0 {
			n.Keys, f = strings.Split(f[0], ","), f[1:]
		} else if (n.Kind == yLeaf || n.Kind == yLeafList) && len(f) > 0 {
			base, arg, _ := strings.Cut(f[0], "=")
			n.Type.Base, f = base, f[1:]
			if lo, hi, ok := strings.Cut(arg, ".."); ok {
				n.Type.Min, n.Type.Max = atoi64(lo), atoi64(hi)
			} else if arg != "" {
				n.Type.Enum = strings.Split(arg, "|")
			}
		}
		n.Mandatory, n.Presence = slices.Contains(f, "mandatory"), slices.Contains(f, "presence")
		stack = append(stack[:depth], stack[depth-1].add(n))
	}
}

// ---------------------------------------------------------------- the data

// yView is what the providers build a tree from.
type yView struct {
	r     *Router
	cfg   *Config
	state bool     // with state data
	want  []string // names of the path asked for: what is beside it may be left out
}

// wants reports whether the node at this path is asked for.
func (v *yView) wants(path ...string) bool {
	for i, p := range path {
		if i < len(v.want) && v.want[i] != p {
			return false
		}
	}
	return true
}

// yStable keeps a time that is computed from "seconds ago" from moving by a second between
// two answers, which would look like a change.
type yStableTimes struct {
	mu sync.Mutex
	m  map[string]time.Time
}

var yTimes = yStableTimes{m: map[string]time.Time{}}

func (s *yStableTimes) at(key string, t time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.m[key]; ok && t.Sub(o).Abs() < 3*time.Second {
		return o
	}
	if len(s.m) > 10000 {
		clear(s.m)
	}
	s.m[key] = t
	return t
}

func yBootTime() time.Time {
	if f := strings.Fields(readTrim(filepath.Join(procRoot, "uptime"))); len(f) > 0 {
		if s, err := strconv.ParseFloat(f[0], 64); err == nil {
			return yTimes.at("boot", time.Now().Add(-time.Duration(s*float64(time.Second))))
		}
	}
	return histStart
}

// yIfType is the interface type as iana-if-type has it.
// the devices the kernel's tunnel modules create by themselves
var yKernelTunnel = map[string]bool{"tunl0": true, "gre0": true, "gretap0": true, "erspan0": true, "sit0": true,
	"ip6tnl0": true, "ip6gre0": true, "ip_vti0": true, "ip6_vti0": true}

func yIfType(name string) string {
	t := "ethernetCsmacd"
	_, _, sub := subInterface(name)
	switch {
	case name == "lo" || loopbackRE.MatchString(name):
		t = "softwareLoopback"
	case sub:
		t = "l2vlan"
	case yKernelTunnel[name] || tunnelNameRE.MatchString(name) || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "vxlan") || strings.HasPrefix(name, "geneve"):
		t = "tunnel"
	case pppNameRE.MatchString(name):
		t = "ppp"
	case strings.HasPrefix(name, "po"):
		t = "ieee8023adLag"
	case strings.HasPrefix(name, "vlan"):
		t = "l3ipvlan"
	case strings.HasPrefix(name, "br") || strings.HasPrefix(name, "bg"):
		t = "bridge"
	case strings.HasPrefix(name, "vtemplate") || strings.HasPrefix(name, "pw-ether"):
		t = "other"
	}
	return "iana-if-type:" + t
}

var yOper = map[string]string{"up": "up", "down": "down", "testing": "testing", "dormant": "dormant", "notpresent": "not-present", "lowerlayerdown": "lower-layer-down"}

func (v *yView) interfaces(root *yData) error {
	top := root.new("interfaces")
	var views []ifaceView
	if v.state {
		var err error
		if views, err = v.r.lockedViews(); err != nil {
			return err
		}
	}
	entry := func(name, desc string, enabled bool, view *ifaceView, addrs []string) {
		d := top.new("interface").set("name", name).set("description", desc).set("type", yIfType(name)).set("enabled", enabled)
		if view != nil {
			admin, oper := "down", yOper[view.Oper]
			if view.Up {
				admin = "up"
			}
			if oper == "" {
				oper = "unknown"
				if view.Oper == "" {
					oper = admin
				}
			}
			d.set("admin-status", admin).set("oper-status", oper)
			if view.LinkChanged {
				d.set("last-change", yTimes.at("link "+name, time.Now().Add(-time.Duration(view.LastChangeSecs)*time.Second)))
			}
			if view.Index > 0 {
				d.set("if-index", view.Index)
			}
			d.set("phys-address", view.MAC)
			if view.Speed > 0 {
				d.set("speed", uint64(view.Speed)*1_000_000)
			}
			since := yBootTime()
			if view.Cleared {
				since = yTimes.at("clear "+name, time.Now().Add(-time.Duration(view.ClearedSecs)*time.Second))
			}
			// the 32-bit counters of the model wrap
			d.new("statistics").set("discontinuity-time", since).set("in-octets", view.RxBytes).set("in-multicast-pkts", view.RxMulticast).
				set("in-discards", uint32(view.RxDropped)).set("in-errors", uint32(view.RxErrors)).
				set("out-octets", view.TxBytes).set("out-discards", uint32(view.TxDropped)).set("out-errors", uint32(view.TxErrors))
		} else if v.state { // configured, but the device is not there
			d.set("admin-status", map[bool]string{true: "up", false: "down"}[enabled]).set("oper-status", "not-present")
			d.new("statistics").set("discontinuity-time", yBootTime())
		}
		for _, v6 := range []bool{false, true} {
			var ip *yData
			seen := map[netip.Addr]bool{}
			add := func(list []string, static bool) {
				for _, s := range list {
					p, err := netip.ParsePrefix(s)
					if err != nil || p.Addr().Is4() == v6 || seen[p.Addr()] {
						continue
					}
					seen[p.Addr()] = true
					if ip == nil {
						ip = d.new(map[bool]string{false: "ipv4", true: "ipv6"}[v6])
					}
					a := ip.new("address").set("ip", p.Addr().WithZone("").String()).set("prefix-length", p.Bits())
					if view != nil {
						origin := "other"
						if static {
							origin = "static"
						} else if p.Addr().IsLinkLocalUnicast() && v6 {
							origin = "link-layer"
						}
						a.set("origin", origin)
					}
				}
			}
			add(addrs, true)
			if view != nil {
				add(view.Addrs, false)
			}
		}
	}
	done := map[string]bool{}
	for _, ic := range v.cfg.Interfaces {
		done[ic.Name] = true
		var view *ifaceView
		if i := slices.IndexFunc(views, func(w ifaceView) bool { return linuxName(w.Name) == ic.Name }); i >= 0 {
			view = &views[i]
		}
		entry(ic.Name, ic.Description, !ic.Shutdown, view, ic.Addresses)
	}
	// a static route may name an interface that has no lines of its own; the model wants one
	for _, rt := range yStaticRoutes(v.cfg) {
		for _, sr := range rt.lines {
			if n := sr.Interface; n != "" && !done[n] && !slices.ContainsFunc(views, func(w ifaceView) bool { return linuxName(w.Name) == n }) {
				done[n] = true
				entry(n, "", true, nil, nil)
			}
		}
	}
	for i := range views {
		if n := linuxName(views[i].Name); !done[n] {
			entry(n, "", views[i].Up, &views[i], nil)
		}
	}
	return nil
}

// yRoute is what the static route model shows of one or more lines for a prefix.
type yRoute struct {
	prefix netip.Prefix
	lines  []StaticRoute // of the lowest distance; the backups are only in the native model
}

func yStaticRoutes(c *Config) []yRoute {
	var out []yRoute
	at := map[netip.Prefix]int{}
	for _, sr := range c.StaticRoutes {
		p, err := netip.ParsePrefix(sr.Prefix)
		if err != nil {
			continue
		}
		p = p.Masked()
		i, ok := at[p]
		if !ok {
			at[p] = len(out)
			out = append(out, yRoute{p, []StaticRoute{sr}})
			continue
		}
		dist := func(d int) int { return cmp.Or(d, 1) }
		switch a, b := dist(sr.Distance), dist(out[i].lines[0].Distance); {
		case a < b:
			out[i].lines = []StaticRoute{sr}
		case a == b:
			out[i].lines = append(out[i].lines, sr)
		}
	}
	return out
}

func (v *yView) routing(root *yData) error {
	top := root.new("routing").set("router-id", v.cfg.RouterID)
	if v.state && v.wants("routing", "interfaces") {
		ifs := top.new("interfaces")
		views, err := v.r.lockedViews()
		if err != nil {
			return err
		}
		for _, w := range views {
			ifs.set("interface", linuxName(w.Name))
		}
	}
	st := top.new("control-plane-protocols").new("control-plane-protocol").set("type", "ietf-routing:static").set("name", "default").new("static-routes")
	v4, v6 := st.new("ipv4"), st.new("ipv6")
	for _, rt := range yStaticRoutes(v.cfg) {
		fam := v6
		if rt.prefix.Addr().Is4() {
			fam = v4
		}
		nh := fam.new("route").set("destination-prefix", rt.prefix.String()).new("next-hop")
		if len(rt.lines) == 1 {
			nh.set("special-next-hop", rt.lines[0].Type).set("outgoing-interface", rt.lines[0].Interface).set("next-hop-address", rt.lines[0].NextHop)
			continue
		}
		l := nh.new("next-hop-list")
		for i, sr := range rt.lines {
			l.new("next-hop").set("index", strconv.Itoa(i+1)).set("outgoing-interface", sr.Interface).set("next-hop-address", sr.NextHop)
		}
	}
	if !v.state || !v.wants("routing", "ribs") {
		return nil
	}
	ribs := top.new("ribs")
	names := []string{""}
	for _, vrf := range v.cfg.VRFs {
		names = append(names, vrf.Name)
	}
	total := 0
	for _, vrf := range names {
		m := v.r.ribOf(vrf)
		if m == nil {
			continue
		}
		namer := ifaceNamer(m)
		suffix := ""
		if vrf != "" {
			suffix = "-" + vrf
		}
		var fam [2]*yData
		for i, f := range []string{"ipv4", "ipv6"} {
			fam[i] = ribs.new("rib").set("name", f+suffix).set("address-family", "ietf-"+f+"-unicast-routing:"+f+"-unicast").new("routes")
		}
		for _, e := range m.All() {
			if !e.Selected {
				continue
			}
			if total++; total > yMaxRoutes {
				return yErr(413, "too-big", "/ietf-routing:routing/ribs", "more than %d routes: read GET /api/routes instead", yMaxRoutes)
			}
			yRIBRoute(fam[yFam(e.Prefix.Addr())], e, namer)
		}
	}
	return nil
}

const yMaxRoutes = 50_000 // in one answer: the tree is built in memory

func yFam(a netip.Addr) int {
	if !a.Is4() {
		return 1
	}
	return 0
}

func yRIBRoute(fam *yData, e RIBEntry, namer func(Route) string) {
	mod := "ietf-ipv4-unicast-routing:"
	if !e.Prefix.Addr().Is4() {
		mod = "ietf-ipv6-unicast-routing:"
	}
	d := fam.new("route").set("route-preference", e.Distance)
	nh := d.new("next-hop")
	hop := func(to *yData, leaf string, a netip.Addr, dev string) {
		to.set("outgoing-interface", dev)
		if a.IsValid() && !a.IsUnspecified() && a.Is4() == e.Prefix.Addr().Is4() { // an IPv4 route by way of an IPv6 next hop has no place in the model
			to.set(mod+leaf, a.WithZone("").String())
		}
	}
	switch {
	case e.Type != "":
		nh.set("special-next-hop", e.Type)
	case len(e.Alt) == 0:
		hop(nh, "next-hop-address", e.NextHop, namer(e.Route))
	default:
		l := nh.new("next-hop-list")
		hop(l.new("next-hop"), "address", e.NextHop, namer(e.Route))
		for _, a := range e.Alt {
			hop(l.new("next-hop"), "address", a.Addr, namer(Route{NextHop: a.Addr, Ifindex: a.Ifindex}))
		}
	}
	proto := "bgprouter-state:other"
	switch {
	case e.Proto == "connected":
		proto = "ietf-routing:direct"
	case e.Proto == "static":
		proto = "ietf-routing:static"
	case e.Proto == "ospf6":
		proto = "bgprouter-state:ospfv3"
	case slices.Contains(yRoutingIDs, e.Proto):
		proto = "bgprouter-state:" + e.Proto
	}
	d.set("source-protocol", proto)
	d.Kids = append(d.Kids, &yData{N: d.N.named("active")})
	d.set("last-updated", e.Since).set(mod+"destination-prefix", e.Prefix.String())
}

func (v *yView) system(root *yData) error {
	c := v.cfg
	s := root.new("system").set("hostname", c.Hostname)
	if sc := c.System; sc != nil {
		if tz := sc.Timezone; tz != nil && !tz.Fixed {
			s.new("clock").set("timezone-name", tz.Name)
		}
		if sc.NTP != nil && len(sc.NTP.Servers) > 0 {
			n, seen := s.new("ntp"), map[string]bool{}
			for _, sv := range sc.NTP.Servers {
				if !seen[sv.Host] { // one host in two VRFs is only in the native model
					seen[sv.Host] = true
					d := n.new("server").set("name", sv.Host)
					d.new("udp").set("address", sv.Host)
					d.set("iburst", sv.IBurst).set("prefer", sv.Prefer)
				}
			}
		}
	}
	return nil
}

func (v *yView) systemState(root *yData) error {
	st := root.new("system-state")
	st.new("platform").set("os-name", "bgprouter").set("os-release", version).
		set("os-version", readTrim(filepath.Join(procRoot, "sys/kernel/osrelease"))).set("machine", runtime.GOARCH)
	st.new("clock").set("current-datetime", time.Now()).set("boot-datetime", yBootTime())
	return nil
}

// ---------------------------------------------------------------- edits

// yWord refuses a value that would not stay one word of a configuration line. Values go
// into lines that are entered at privilege level 15: a line break in one would be another
// command.
func yWord(d *yData) error {
	if d.V == "" || strings.ContainsFunc(d.V, func(r rune) bool {
		return r <= ' ' || r == 0x7f || r == 0x85 || r == 0xa0 || r == 0x2028 || r == 0x2029
	}) || strings.HasSuffix(d.V, "?") {
		return yErr(400, "invalid-value", d.N.path(), "%s: %.80q cannot be a word of the configuration", d.N.Name, d.V)
	}
	return nil
}

func yText(d *yData) error {
	if strings.ContainsFunc(d.V, func(r rune) bool { return r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 }) || strings.TrimSpace(d.V) != d.V || d.V == "" || len(d.V) > 240 || strings.HasSuffix(d.V, "?") {
		return yErr(400, "invalid-value", d.N.path(), "%s: must be one line of up to 240 characters, without spaces around it or a question mark at its end", d.N.Name)
	}
	return nil
}

// yIETFLines are the configuration lines that turn the published models' data old into new.
// Both trees hold configuration only.
func yIETFLines(c *Config, old, new *yData) ([]string, error) {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if err := yInterfaceLines(old.kid("interfaces"), new.kid("interfaces"), add); err != nil {
		return nil, err
	}
	if err := yRoutingLines(c, old.kid("routing"), new.kid("routing"), add); err != nil {
		return nil, err
	}
	if err := ySystemLines(c, old.kid("system"), new.kid("system"), add); err != nil {
		return nil, err
	}
	return out, nil
}

// yPairs calls f for every entry of a list that is in either tree, nil where it is missing.
func yPairs(old, new *yData, list string, f func(old, new *yData) error) error {
	olds, news := old.all(list), new.all(list)
	byKey := func(ds []*yData) map[string]*yData {
		m := map[string]*yData{}
		for _, d := range ds {
			m[strings.Join(d.key(), "\x00")] = d
		}
		return m
	}
	om, nm := byKey(olds), byKey(news)
	for _, o := range olds {
		if n := nm[strings.Join(o.key(), "\x00")]; !o.equal(n) {
			if err := f(o, n); err != nil {
				return err
			}
		}
	}
	for _, n := range news {
		if om[strings.Join(n.key(), "\x00")] == nil {
			if err := f(nil, n); err != nil {
				return err
			}
		}
	}
	return nil
}

func yInterfaceLines(old, new *yData, add func(string, ...any)) error {
	return yPairs(old, new, "interface", func(o, n *yData) error {
		e := n
		if n == nil {
			e = o
		}
		name := e.leaf("name")
		if err := yWord(e.kid("name")); err != nil {
			return err
		}
		if linuxName(name) != name {
			return yErr(400, "invalid-value", e.N.path(), "interface %s: use the name %s", name, linuxName(name))
		}
		if n == nil && yRemovable(name) {
			add("no interface %s", name)
			return nil
		}
		if n != nil {
			if typ := n.leaf("type"); typ == "" {
				return yErr(400, "missing-element", e.N.path(), "interface %s: type is mandatory", name)
			} else if typ != yIfType(name) {
				return yErr(400, "invalid-value", e.N.path()+"/type", "interface %s has the type %s", name, yIfType(name))
			}
		}
		add("interface %s", name)
		if d := n.leaf("description"); d != o.leaf("description") {
			if d == "" {
				add(" no description")
			} else if err := yText(n.kid("description")); err != nil {
				return err
			} else {
				add(" description %s", d)
			}
		}
		down := func(d *yData) bool { return d.leaf("enabled") == "false" }
		if down(n) != down(o) {
			add(" %sshutdown", map[bool]string{false: "no ", true: ""}[down(n)])
		}
		addrs := func(d *yData, fam string) ([]string, error) {
			var out []string
			for _, a := range d.at(fam).all("address") {
				if a.kid("prefix-length") == nil {
					return nil, yErr(400, "missing-element", a.N.path(), "address %s: prefix-length is mandatory", a.leaf("ip"))
				}
				out = append(out, a.leaf("ip")+"/"+a.leaf("prefix-length"))
			}
			return out, nil
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			was, err := addrs(o, fam)
			if err != nil {
				return err
			}
			now, err := addrs(n, fam)
			if err != nil {
				return err
			}
			if slices.Equal(was, now) {
				continue
			}
			if fam == "ipv6" {
				for _, a := range was {
					if !slices.Contains(now, a) {
						add(" no ipv6 address %s", a)
					}
				}
				for _, a := range now {
					if !slices.Contains(was, a) {
						add(" ipv6 address %s", a)
					}
				}
				continue
			}
			// the first is the primary address, the others are secondary
			for i := len(was) - 1; i >= 0; i-- {
				add(" no ip address %s%s", yMasked(was[i]), map[bool]string{true: " secondary"}[i > 0])
			}
			for i, a := range now {
				add(" ip address %s%s", yMasked(a), map[bool]string{true: " secondary"}[i > 0])
			}
		}
		return nil
	})
}

// yRemovable: "no interface" takes the interface away. A port stays; its settings go.
func yRemovable(name string) bool {
	switch yIfType(name) {
	case "iana-if-type:ethernetCsmacd":
		return false
	case "iana-if-type:softwareLoopback":
		return name != "lo"
	}
	return true
}

func yMasked(cidr string) string {
	p := netip.MustParsePrefix(cidr)
	return p.Addr().String() + " " + maskString(p.Bits())
}

func yRoutingLines(c *Config, old, new *yData, add func(string, ...any)) error {
	if a, b := old.leaf("router-id"), new.leaf("router-id"); a != b {
		if b == "" {
			return yErr(400, "operation-not-supported", old.N.path()+"/router-id", "the router ID cannot be removed, only changed")
		}
		add("router-id %s", b)
	}
	cpp := func(d *yData) *yData { return d.at("control-plane-protocols") }
	for _, p := range cpp(new).all("control-plane-protocol") {
		if p.leaf("name") != "default" {
			return yErr(400, "invalid-value", p.N.path(), "the static routes of the default table are the only instance: type static, name default")
		}
	}
	shown := map[netip.Prefix][]StaticRoute{}
	for _, rt := range yStaticRoutes(c) {
		shown[rt.prefix] = rt.lines
	}
	for _, fam := range []string{"ipv4", "ipv6"} {
		routes := func(d *yData) *yData { return cpp(d).at("control-plane-protocol", "static-routes", fam) }
		if err := yPairs(routes(old), routes(new), "route", func(o, n *yData) error {
			e := n
			if n == nil {
				e = o
			}
			p := netip.MustParsePrefix(e.leaf("destination-prefix"))
			was := shown[p]
			var now []StaticRoute
			if n != nil {
				var err error
				if now, err = yNextHops(n, was); err != nil {
					return err
				}
			}
			for _, sr := range was {
				if !slices.Contains(now, sr) {
					add("no %s", staticRouteLine(sr, ""))
				}
			}
			for _, sr := range now {
				if !slices.Contains(was, sr) {
					add("%s", staticRouteLine(sr, ""))
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// yNextHops are the lines of an edited route. A next hop that was there keeps its other
// options (distance, track, BFD), which the model does not have.
func yNextHops(d *yData, was []StaticRoute) ([]StaticRoute, error) {
	nh := d.kid("next-hop")
	one := func(h *yData) (StaticRoute, error) {
		sr := StaticRoute{Prefix: d.leaf("destination-prefix"), Interface: h.leaf("outgoing-interface"), NextHop: h.leaf("next-hop-address"), Type: h.leaf("special-next-hop")}
		if sr.Interface != "" {
			if err := yWord(h.kid("outgoing-interface")); err != nil {
				return sr, err
			}
		}
		if (sr.Type != "") == (sr.Interface != "" || sr.NextHop != "") {
			return sr, yErr(400, "invalid-value", nh.N.path(), "%s: give next-hop-address, outgoing-interface or both, or only special-next-hop", sr.Prefix)
		}
		for _, w := range was {
			if w.Interface == sr.Interface && w.NextHop == sr.NextHop && w.Type == sr.Type {
				return w, nil
			}
		}
		if len(was) > 0 {
			sr.Distance = was[0].Distance
		}
		return sr, nil
	}
	if nh == nil {
		return nil, yErr(400, "missing-element", d.N.path(), "%s: a route needs a next-hop", d.leaf("destination-prefix"))
	}
	hops := nh.at("next-hop-list").all("next-hop")
	if len(hops) == 0 {
		sr, err := one(nh)
		return []StaticRoute{sr}, err
	}
	if len(hops) == 1 || len(nh.Kids) > 1 {
		return nil, yErr(400, "invalid-value", nh.N.path(), "%s: next-hop-list is for two or more next hops, and for nothing beside it", d.leaf("destination-prefix"))
	}
	var out []StaticRoute
	for i, h := range hops {
		if h.leaf("index") != strconv.Itoa(i+1) {
			return nil, yErr(400, "invalid-value", h.N.path(), "%s: the next hops are numbered 1, 2, ... in their order", d.leaf("destination-prefix"))
		}
		sr, err := one(h)
		if err != nil {
			return nil, err
		}
		out = append(out, sr)
	}
	return out, nil
}

func ySystemLines(c *Config, old, new *yData, add func(string, ...any)) error {
	if a, b := old.leaf("hostname"), new.leaf("hostname"); a != b {
		if b == "" {
			add("no hostname")
		} else {
			add("hostname %s", b)
		}
	}
	if a, b := old.at("clock").leaf("timezone-name"), new.at("clock").leaf("timezone-name"); a != b {
		if b == "" {
			add("no clock timezone")
		} else if err := yWord(new.at("clock", "timezone-name")); err != nil {
			return err
		} else {
			add("clock timezone %s", b)
		}
	}
	return yPairs(old.kid("ntp"), new.kid("ntp"), "server", func(o, n *yData) error {
		e := n
		if n == nil {
			e = o
		}
		host := e.leaf("name")
		sv := NTPServer{Host: host}
		if c.System != nil && c.System.NTP != nil {
			for _, s := range c.System.NTP.Servers {
				if s.Host == host {
					sv = s
					break
				}
			}
		}
		if o != nil {
			add("no %s", ntpServerLine(sv))
		}
		if n == nil {
			return nil
		}
		if err := yWord(e.kid("name")); err != nil {
			return err
		}
		if n.at("udp").leaf("address") != host {
			return yErr(400, "invalid-value", n.N.path(), "ntp server %s: name and udp/address must be the same", host)
		}
		sv.IBurst, sv.Prefer = n.leaf("iburst") == "true", n.leaf("prefer") == "true"
		add("%s", ntpServerLine(sv))
		return nil
	})
}
