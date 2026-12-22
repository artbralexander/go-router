package main

// HTTP API of the firewall's show and clear commands (cli_fw.go formats them).

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ObjectGroupView is one object group as "show object-group" prints it.
type ObjectGroupView struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Entries     []string `json:"entries"`
	Members     int      `json:"members"` // after nested groups are expanded
}

// objectGroupViews lists the configuration's groups.
func objectGroupViews(c *Config) []ObjectGroupView {
	out := []ObjectGroupView{}
	ogs, err := c.objGroups()
	if err != nil {
		return out
	}
	for _, g := range c.ObjectGroups {
		v := ObjectGroupView{Name: g.Name, Type: g.Type, Description: g.Description, Entries: []string{}}
		for _, e := range g.Entries {
			v.Entries = append(v.Entries, e.text()+fqdnShowSuffix(e)+addrListShowSuffix(e))
		}
		switch g.Type {
		case "network":
			n, _ := ogs.Network(g.Name)
			v.Members = len(n.Prefixes4) + len(n.Prefixes6) + len(n.Ranges4) + len(n.Ranges6) + len(n.fqdnAddrs(false)) + len(n.fqdnAddrs(true)) + n.listRanges()
		case "service":
			s, _ := ogs.Service(g.Name)
			v.Members = len(s.Members)
		case "mac":
			m, _ := ogs.MACs(g.Name)
			v.Members = len(m)
		case "interface":
			i, _ := ogs.Interfaces(g.Name)
			v.Members = len(i)
		}
		out = append(out, v)
	}
	return out
}

// fwAPI registers the firewall's endpoints.
func (r *Router) fwAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/object-groups", func(w http.ResponseWriter, _ *http.Request) {
		js(w, objectGroupViews(r.config()))
	})
	mux.HandleFunc("/api/firewall/access-lists", func(w http.ResponseWriter, _ *http.Request) {
		js(w, aclViews(r.config(), fwCounters.read()))
	})
	mux.HandleFunc("/api/conntrack/helpers", func(w http.ResponseWriter, _ *http.Request) {
		js(w, ctHelpersView(r.config(), fwCounters.read()))
	})
	r.ctExcludeAPI(mux, js)
	r.dynGroupAPI(mux, js)
	r.addrListAPI(mux, js) // address lists (addrlist.go)
	mux.HandleFunc("/api/object-groups/fqdn", func(w http.ResponseWriter, _ *http.Request) {
		js(w, fqdnStatus(r.config()))
	})
	mux.HandleFunc("/api/firewall/shadowed", func(w http.ResponseWriter, _ *http.Request) {
		js(w, fwShadowsOrEmpty(r.config()))
	})
	mux.HandleFunc("/api/firewall/zones", func(w http.ResponseWriter, _ *http.Request) {
		js(w, zoneStatus(r.config(), fwCounters.read()))
	})
	// POST: clear counters; what=access-list|ipv6-access-list|zone-pair, name optional
	mux.HandleFunc("/api/firewall/counters/clear", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		what, name := req.URL.Query().Get("what"), req.URL.Query().Get("name")
		var prefixes []string
		switch what {
		case "access-list":
			prefixes = []string{"ip ", "ipv6 "}
		case "ipv6-access-list":
			prefixes = []string{"ipv6 "}
		case "zone-pair":
			prefixes = []string{"zone-pair "}
		default:
			http.Error(w, "what: access-list, ipv6-access-list or zone-pair", 400)
			return
		}
		n := fwCounters.clear(func(k string) bool {
			for _, p := range prefixes {
				if rest, ok := strings.CutPrefix(k, p); ok && (name == "" || strings.HasPrefix(rest, name+" ")) {
					return true
				}
			}
			return false
		})
		js(w, map[string]int{"cleared": n})
	})
	mux.HandleFunc("/api/firewall/explain", func(w http.ResponseWriter, req *http.Request) {
		k, vrf, err := explainRequest(req.URL.Query())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		c := r.config()
		m := r.mrib
		if vrf == "" && k.In != "" {
			vrf = c.vrfOf(k.In) // the input interface's VRF routes the packet
		}
		if vrf != "" && vrf != "default" {
			v, err := r.vrfs.get(vrf)
			if err != nil {
				http.Error(w, err.Error(), 404)
				return
			}
			m = v.mrib
		}
		var note string
		if k.Out == "" && q(req, "out") == "" && m != nil {
			// no output interface given: the route to the destination says, unless it is the router
			if rt, ok := m.Lookup(k.Dst); ok && !isLocalAddr(c, k.Dst) {
				k.Out = ifaceNamer()(rt)
				note = fmt.Sprintf("output interface %s from the route to %s (%s)", k.Out, k.Dst, rt.Prefix)
			}
		}
		x, err := explainFirewall(c, k)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if note != "" {
			x.Notes = append([]string{note}, x.Notes...)
		}
		js(w, x)
	})
	rpfRoute = func(vrf string, a netip.Addr) (string, bool, bool) {
		m := r.mrib
		if vrf != "" {
			v, err := r.vrfs.get(vrf)
			if err != nil {
				return "", false, false
			}
			m = v.mrib
		}
		if m == nil {
			return "", false, false
		}
		rt, ok := m.Lookup(a)
		if !ok {
			return "", false, false
		}
		return ifaceNamer()(rt), rt.Prefix.Bits() == 0, true
	}
}

func q(req *http.Request, k string) string { return req.URL.Query().Get(k) }

// isLocalAddr tells whether an address is one of the router's interface addresses.
func isLocalAddr(c *Config, a netip.Addr) bool {
	for _, ic := range c.Interfaces {
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == a.Unmap() {
				return true
			}
		}
	}
	return false
}

// ACLView is one access list as "show access-lists" prints it.
type ACLView struct {
	Name     string         `json:"name"`
	Type     string         `json:"type"` // standard | extended | ipv6
	Bindings []string       `json:"bindings,omitempty"`
	Entries  []ACLEntryView `json:"entries"`
}

// ACLEntryView is one entry with its counters. Counters exist only for lists bound
// to an interface (or used by a zone-pair class, which counts per class).
type ACLEntryView struct {
	Seq      int    `json:"sequence"`
	Text     string `json:"text"`
	Remark   bool   `json:"remark,omitempty"`
	Inactive bool   `json:"inactive,omitempty"`
	TimeOff  bool   `json:"time_inactive,omitempty"` // its time range is not active now
	Note     string `json:"note,omitempty"`          // e.g. the SYN proxy is not active (fw_synproxy.go)
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

// aclViews lists the access lists with their counters.
func aclViews(c *Config, cnt map[string]fwCount) []ACLView {
	out := []ACLView{}
	f := c.Firewall
	if f == nil {
		return out
	}
	binds := func(name string, v6 bool) []string {
		var b []string
		for _, g := range f.AccessGroups {
			if g.List == name && g.IPv6 == v6 {
				b = append(b, g.Interface+" "+g.Direction)
			}
		}
		return b
	}
	entries := func(fam, name string, es []ACE, v6 bool) []ACLEntryView {
		var out []ACLEntryView
		for _, e := range es {
			v := ACLEntryView{Seq: e.Sequence, Text: aceText(e, v6), Remark: e.Action == "remark", Inactive: e.Inactive}
			if e.TimeRange != "" {
				if tr := f.timeRange(e.TimeRange); tr != nil && !tr.active(fwNow()) {
					v.TimeOff = true
				}
			}
			if e.SynProxy != nil {
				v.Note = synproxyNote()
			}
			n := sumKey(cnt, fmt.Sprintf("%s %s seq %d", fam, name, e.Sequence))
			nb := sumKey(cnt, fmt.Sprintf("bridge %s %s seq %d", fam, name, e.Sequence)) // port access lists (fw_bridge.go)
			v.Packets, v.Bytes = n.Packets+nb.Packets, n.Bytes+nb.Bytes
			out = append(out, v)
		}
		return out
	}
	for _, l := range f.AccessLists {
		v := ACLView{Name: l.Name, Type: "standard", Bindings: binds(l.Name, false)}
		for i, e := range l.Entries {
			n := sumKey(cnt, fmt.Sprintf("ip %s seq %d", l.Name, (i+1)*10))
			v.Entries = append(v.Entries, ACLEntryView{Seq: (i + 1) * 10, Text: e.Action + " " + aclSourceText(e.Source), Packets: n.Packets, Bytes: n.Bytes})
		}
		out = append(out, v)
	}
	for _, l := range f.ExtAccessLists {
		out = append(out, ACLView{Name: l.Name, Type: "extended", Bindings: binds(l.Name, false), Entries: entries("ip", l.Name, l.Entries, false)})
	}
	for _, l := range f.IPv6AccessLists {
		out = append(out, ACLView{Name: l.Name, Type: "ipv6", Bindings: binds(l.Name, true), Entries: entries("ipv6", l.Name, l.Entries, true)})
	}
	out = append(out, macACLViews(f, cnt)...) // bridge firewall (fw_bridge.go)
	return out
}

// ZoneView is "show zone security".
type ZoneView struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"`
}

// ZonePairView is "show zone-pair security" and "show policy-map type inspect zone-pair".
type ZonePairView struct {
	Name        string          `json:"name"`
	Source      string          `json:"source"`
	Destination string          `json:"destination"`
	Policy      string          `json:"policy,omitempty"`
	Classes     []ZoneClassView `json:"classes"`
}

// ZoneClassView is one class of a zone-pair's policy with its counters.
type ZoneClassView struct {
	Class   string  `json:"class"`
	Match   string  `json:"match,omitempty"`
	Action  string  `json:"action"`
	Packets uint64  `json:"packets"`
	Bytes   uint64  `json:"bytes"`
	Policed fwCount `json:"policed"`         // dropped by police
	Limited fwCount `json:"session_limited"` // new connections dropped by sessions maximum
	Limit   int     `json:"sessions_maximum,omitempty"`
}

type zoneViews struct {
	Zones []ZoneView     `json:"zones"`
	Pairs []ZonePairView `json:"zone_pairs"`
}

func zoneStatus(c *Config, cnt map[string]fwCount) zoneViews {
	out := zoneViews{Zones: []ZoneView{}, Pairs: []ZonePairView{}}
	f := c.Firewall
	if f == nil || f.Zones == nil {
		return out
	}
	for _, z := range f.Zones.Zones {
		out.Zones = append(out.Zones, ZoneView{Name: z.Name, Description: z.Description, Members: append([]string{}, z.Members...)})
	}
	for _, zp := range f.Zones.ZonePairs {
		v := ZonePairView{Name: zp.Name, Source: zp.Source, Destination: zp.Destination, Policy: zp.Policy, Classes: []ZoneClassView{}}
		var classes []PolicyClass
		if pm := f.Zones.policyMap(zp.Policy); pm != nil {
			classes = append(classes, pm.Classes...)
			d := pm.Default
			d.Class = "class-default"
			classes = append(classes, d)
		} else {
			classes = []PolicyClass{{Class: "class-default", Action: "drop"}}
		}
		for _, pc := range classes {
			key := zbfKey(zp.Name, pc.Class)
			a := pc.Action
			if a == "" {
				a = "drop"
			}
			if pc.Log {
				a += " log"
			}
			cv := ZoneClassView{Class: pc.Class, Action: a}
			if cm := f.Zones.classMap(pc.Class); cm != nil {
				cv.Match = "match-all"
				if cm.MatchAny {
					cv.Match = "match-any"
				}
			}
			if pm := f.Zones.paramMap(pc.ParamMap); pm != nil {
				cv.Limit = pm.SessionsMax
			}
			n := sumKey(cnt, key)
			cv.Packets, cv.Bytes = n.Packets, n.Bytes
			cv.Policed = cnt[key+" police"]
			cv.Limited = cnt[key+" sessions"]
			v.Classes = append(v.Classes, cv)
		}
		out.Pairs = append(out.Pairs, v)
	}
	return out
}

// explainRequest parses "show firewall explain"'s query.
func explainRequest(q url.Values) (FWPacket, string, error) {
	k := FWPacket{In: q.Get("in"), Out: q.Get("out"), State: q.Get("state"), ICMPType: -1, ICMPCode: -1}
	if k.In == "self" {
		k.In = ""
	}
	if k.Out == "self" {
		k.Out = ""
	}
	var err error
	if k.Src, err = netip.ParseAddr(q.Get("src")); err != nil {
		return k, "", fmt.Errorf("bad source address %q", q.Get("src"))
	}
	if k.Dst, err = netip.ParseAddr(q.Get("dst")); err != nil {
		return k, "", fmt.Errorf("bad destination address %q", q.Get("dst"))
	}
	switch p := q.Get("proto"); p {
	case "tcp":
		k.Proto = 6
	case "udp":
		k.Proto = 17
	case "icmp":
		k.Proto = 1
		if k.Src.Is6() && !k.Src.Is4In6() {
			k.Proto = 58
		}
	default:
		n, e := strconv.Atoi(p)
		if e != nil || n < 0 || n > 255 {
			return k, "", fmt.Errorf("bad protocol %q", p)
		}
		k.Proto = n
	}
	num := func(name string, max int, dst *int) error {
		if s := q.Get(name); s != "" {
			n, e := strconv.Atoi(s)
			if e != nil || n < 0 || n > max {
				return fmt.Errorf("bad %s %q", name, s)
			}
			*dst = n
		}
		return nil
	}
	k.SPort, k.DPort = 0, 0
	for _, x := range []struct {
		n   string
		max int
		d   *int
	}{{"sport", 65535, &k.SPort}, {"dport", 65535, &k.DPort}, {"icmp-type", 255, &k.ICMPType}, {"icmp-code", 255, &k.ICMPCode}} {
		if err := num(x.n, x.max, x.d); err != nil {
			return k, "", err
		}
	}
	if (k.Proto == 6 || k.Proto == 17) && q.Get("sport") == "" {
		k.SPort = 49152
	}
	if s := q.Get("flags"); s != "" {
		for _, f := range strings.Split(s, ",") {
			b, ok := tcpFlagBits[f]
			if !ok {
				return k, "", fmt.Errorf("bad TCP flag %q", f)
			}
			k.TCPFlags |= b
		}
	} else if k.Proto == 6 {
		k.TCPFlags = 0x02 // a new connection's SYN
		if k.State != "" && k.State != "new" {
			k.TCPFlags = 0x10
		}
	}
	if err := explainExtRequest(q, &k); err != nil {
		return k, "", err
	}
	return k, q.Get("vrf"), nil
}

// fwNow is the clock time ranges are judged by (a variable for tests).
var fwNow = time.Now
