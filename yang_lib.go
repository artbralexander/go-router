package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// What the router says about its YANG models: the list of modules (RFC 8525 and its
// predecessor RFC 7895, which most clients read), the text of its own modules and the
// deviations from the published ones. All of it is made from the schema tree.

const (
	yNativeMod = "bgprouter-native"
	yStateMod  = "bgprouter-state"
	yOpsMod    = "bgprouter-operations"
	yDevMod    = "bgprouter-deviations"
)

// yModules are the modules of the library. The published ones are not copied into the
// router: clients have them, or fetch them from the IETF's and IANA's repositories.
func yModuleTable() map[string]*yModule {
	ietf := func(name, rev, ns, prefix string, features ...string) *yModule {
		return &yModule{Name: name, Rev: rev, NS: "urn:ietf:params:xml:ns:yang:" + ns, Prefix: prefix, Features: features}
	}
	own := func(name, prefix string) *yModule {
		return &yModule{Name: name, Rev: yRevision(), NS: "urn:bgprouter:yang:" + strings.TrimPrefix(name, "bgprouter-"), Prefix: prefix, Own: true}
	}
	only := func(m *yModule) *yModule { m.ImportOnly = true; return m }
	ncOnly := func(m *yModule) *yModule { m.Netconf = true; return m }
	v6 := ietf("ietf-ipv6-unicast-routing", "2018-03-13", "ietf-ipv6-unicast-routing", "v6ur")
	v6.Submodules = [][2]string{{"ietf-ipv6-router-advertisements", "2018-03-13"}}
	out := map[string]*yModule{}
	for _, m := range []*yModule{
		ietf("ietf-interfaces", "2018-02-20", "ietf-interfaces", "if", "if-mib"),
		ietf("ietf-ip", "2018-02-22", "ietf-ip", "ip"),
		ietf("iana-if-type", "2014-05-08", "iana-if-type", "ianaift"),
		ietf("ietf-routing", "2018-03-13", "ietf-routing", "rt", "router-id"),
		ietf("ietf-ipv4-unicast-routing", "2018-03-13", "ietf-ipv4-unicast-routing", "v4ur"),
		v6,
		ietf("ietf-system", "2014-08-06", "ietf-system", "sys", "ntp", "timezone-name"),
		ietf("ietf-restconf", "2017-01-26", "ietf-restconf", "rc"),
		ietf("ietf-restconf-monitoring", "2017-01-26", "ietf-restconf-monitoring", "rcmon"),
		ietf("ietf-yang-library", "2019-01-04", "ietf-yang-library", "yanglib"),
		ietf("ietf-datastores", "2018-02-14", "ietf-datastores", "ds"),
		ncOnly(ietf("ietf-netconf-monitoring", "2010-10-04", "ietf-netconf-monitoring", "ncm")),
		ncOnly(&yModule{Name: "ietf-netconf", Rev: "2011-06-01", NS: ncBase, Prefix: "nc", Features: []string{"rollback-on-error", "validate", "startup"}}),
		ncOnly(ietf("ietf-netconf-notifications", "2012-02-06", "ietf-netconf-notifications", "ncn")),
		ncOnly(&yModule{Name: "notifications", Rev: "2008-07-14", NS: ncNotifNS, Prefix: "ncEvent"}),
		only(ietf("ietf-yang-types", "2013-07-15", "ietf-yang-types", "yang")),
		only(ietf("ietf-inet-types", "2013-07-15", "ietf-inet-types", "inet")),
		only(ietf("ietf-netconf-acm", "2018-02-14", "ietf-netconf-acm", "nacm")),
		only(ietf("iana-crypt-hash", "2014-08-06", "iana-crypt-hash", "ianach")),
		own(yNativeMod, "native"), own(yStateMod, "state"), own(yOpsMod, "ops"), own(yDevMod, "dev"),
	} {
		out[m.Name] = m
	}
	return out
}

// yRevision is the revision of the router's own modules. They follow the Go types, which
// any build can change, so a release has the date it was built on.
func yRevision() string {
	if m := regexp.MustCompile(`-(20\d\d)([01]\d)([0-3]\d)\d{4}$`).FindStringSubmatch(version); m != nil {
		return m[1] + "-" + m[2] + "-" + m[3]
	}
	return "2026-12-23"
}

// yStateEndpoints are the endpoints whose answers bgprouter-state has: the node's name is
// the path, with "-" for "/". Those with a VRF parameter are below the list "vrf" too.
// The routing table is left out (ietf-routing has it), as is everything that is the
// configuration again, asks for parameters, or can be as large as a full BGP table.
var yStateEndpoints = []string{
	"system", "processes", "system/resources", "system/clock", "ntp", "ptp", "logging", "aaa/sessions", "keychains", "crypto/ipsec",
	"interfaces", "neighbors", "l2", "lldp", "cdp", "udld", "cfm", "link-oam", "ethernet-ring", "port-security", "storm-control", "vpc", "errdisable", "monitor",
	"tunnels", "nhrp", "wireguard", "static", "pbr", "track", "ip-sla", "ip-sla/twamp", "vrfs", "bgp/neighbors", "bgp/rpki", "ospf", "ospf6", "isis", "babel", "rip", "ripng", "eigrp", "eigrp6",
	"bfd", "pim", "evpn/es", "l2vpn", "mpls", "mpls/traffic-eng", "rsvp", "segment-routing", "segment-routing/policies", "srv6", "dhcp/leases", "dhcp/pools", "dhcp/stats", "dhcp6/leases", "wan", "wan/uplinks", "multi-wan",
	"ra", "pppoe", "pppoe/sessions", "ppp/sessions", "subscribers", "dns", "ddns", "dns/blocklists", "hsrp", "vrrp", "redundancy", "firewall/zones", "nat/statistics",
	"conntrack/statistics", "conntrack/sync", "address-lists", "lan-guard", "call-home", "qos", "nbar", "utd", "sflow", "flow", "snmp", "telemetry", "pki/trustpoints",
	"spanning-tree", "private-vlan", "evpn", "evpn/irb", "evpn/multicast", "nat/cgn", "dhcp6/local-pools", "vrf-leak",
}

type yStateSource struct {
	path string
	vrf  bool
}

type yangSchema struct {
	root   *yNode
	mods   map[string]*yModule
	states map[*yNode]yStateSource
	ops    *yNode // a container per operation
	text   map[string]string
	id     string // changes with any module
}

// yangSchemaOf is built on first use: no router without RESTCONF or telemetry pays for it.
var yangSchemaOf = sync.OnceValue(func() *yangSchema {
	s := &yangSchema{root: &yNode{Name: "data", Mod: "ietf-restconf"}, mods: yModuleTable(), states: map[*yNode]yStateSource{}, text: map[string]string{}}
	yParseSchema(s.root, yIETFSchema)
	native := s.root.add(&yNode{Name: "native", Mod: yNativeMod})
	yNative(native, reflect.TypeFor[Config](), false)

	state := s.root.add(&yNode{Name: "state", Mod: yStateMod, State: true})
	vrf := &yNode{Name: "vrf", Mod: yStateMod, Kind: yList, Keys: []string{"name"}, State: true, Parent: state}
	vrf.add(&yNode{Name: "name", Kind: yLeaf, Type: yType{Base: "string"}})
	for _, ep := range yStateEndpoints {
		doc, ok := apiDocs["GET /api/"+ep]
		if !ok {
			continue // a test fails for it
		}
		hasVRF := slices.Contains(strings.Fields(doc.Query), "vrf")
		for _, at := range []*yNode{state, vrf} {
			if at == vrf && !hasVRF {
				continue
			}
			if n := yField(at, strings.ReplaceAll(ep, "/", "-"), yDeref(doc.Out), true); n != nil {
				n.Desc = doc.Sum
				s.states[n] = yStateSource{"/api/" + ep, hasVRF}
			}
		}
	}
	state.add(vrf)

	s.ops = &yNode{Name: "operations", Mod: "ietf-restconf"}
	s.ops.add(&yNode{Name: "save-config", Mod: yOpsMod, Desc: "Save the running configuration as the startup configuration (write memory)."})

	var all strings.Builder
	for _, name := range []string{yNativeMod, yStateMod, yOpsMod, yDevMod} {
		s.text[name] = s.moduleText(name)
		all.WriteString(s.text[name])
	}
	s.id = configHash(all.String() + yIETFSchema)
	return s
})

func yDeref(v any) reflect.Type {
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

// ---------------------------------------------------------------- module text

func (s *yangSchema) moduleText(name string) string {
	m := s.mods[name]
	var b strings.Builder
	w := func(depth int, f string, a ...any) {
		b.WriteString(strings.Repeat("  ", depth))
		fmt.Fprintf(&b, f, a...)
		b.WriteByte('\n')
	}
	about := map[string]string{
		yNativeMod: "The whole configuration of the router, in the structure of its JSON form. Secrets are shown as asterisks; sent back like that they stay as they are.",
		yStateMod:  "State of the router: what GET /api/... of its HTTP API answers, node by node.",
		yOpsMod:    "Operations of the router.",
		yDevMod:    "What the router does not support of the published modules it implements.",
	}[name]
	w(0, "module %s {", name)
	w(1, "yang-version 1.1;")
	w(1, "namespace %q;", m.NS)
	w(1, "prefix %s;", m.Prefix)
	imp := func(name string) { w(1, "import %s { prefix %s; }", name, s.mods[name].Prefix) }
	switch name {
	case yStateMod:
		imp("ietf-yang-types")
		imp("ietf-routing")
	case yDevMod:
		for _, dep := range s.deviated() {
			imp(dep)
		}
	}
	w(1, "organization \"bgprouter\";")
	w(1, "description")
	w(2, "%q;", about)
	w(1, "revision %s {", m.Rev)
	w(2, "description \"Made from the running version, %s.\";", version)
	w(1, "}")
	if name == yNativeMod || name == yStateMod {
		w(1, "typedef integer {")
		w(2, "type union { type int32; type uint32; }")
		w(1, "}")
	}
	switch name {
	case yNativeMod, yStateMod:
		if name == yStateMod {
			for _, id := range yRoutingIDs {
				w(1, "identity %s { base rt:routing-protocol; }", id)
			}
		}
		for _, n := range s.root.Kids {
			if n.Mod == name {
				yNodeText(w, n, 1)
			}
		}
	case yOpsMod:
		for _, n := range s.ops.Kids {
			w(1, "rpc %s { description %q; }", n.Name, n.Desc)
		}
	case yDevMod:
		for _, n := range s.root.Kids {
			s.deviations(w, n)
		}
	}
	w(0, "}")
	return b.String()
}

func yNodeText(w func(int, string, ...any), n *yNode, depth int) {
	w(depth, "%s %s {", map[yKind]string{yContainer: "container", yList: "list", yLeaf: "leaf", yLeafList: "leaf-list"}[n.Kind], n.Name)
	if len(n.Keys) > 0 {
		w(depth+1, "key %q;", strings.Join(n.Keys, " "))
	}
	if n.Presence {
		w(depth+1, "presence %q;", "The feature is configured.")
	}
	if n.Kind == yLeaf || n.Kind == yLeafList {
		t := n.Type.Base + ";"
		switch n.Type.Base {
		case "int":
			t = "integer;"
		case "date-and-time":
			t = "yang:date-and-time;"
		case "decimal64":
			t = "decimal64 { fraction-digits 6; }"
		}
		if n.Type.Max != 0 {
			t = fmt.Sprintf("%s { range \"%d..%d\"; }", n.Type.Base, n.Type.Min, n.Type.Max)
		}
		w(depth+1, "type %s", t)
	}
	if n.Mandatory {
		w(depth+1, "mandatory true;")
	}
	if n.State && (n.Parent == nil || !n.Parent.State) {
		w(depth+1, "config false;")
	}
	if n.ByUser && !n.State {
		w(depth+1, "ordered-by user;")
	}
	switch {
	case n.shape.index:
		w(depth+1, "description \"The index is the position, from 1: removing an entry moves the ones after it.\";")
	case n.Desc != "" && !strings.HasPrefix(n.Desc, "go:"):
		w(depth+1, "description %q;", n.Desc)
	}
	for _, k := range n.Kids {
		yNodeText(w, k, depth+1)
	}
	w(depth, "}")
}

// deviated are the modules with something that is not supported or read only.
func (s *yangSchema) deviated() []string {
	mods := map[string]bool{}
	s.deviations(func(_ int, f string, a ...any) {
		for _, m := range regexp.MustCompile(`/([\w-]+):`).FindAllStringSubmatch(fmt.Sprintf(f, a...), -1) {
			for _, k := range s.mods {
				if k.Prefix == m[1] {
					mods[k.Name] = true
				}
			}
		}
	}, s.root.Kids...)
	var out []string
	for m := range mods {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

func (s *yangSchema) deviations(w func(int, string, ...any), nodes ...*yNode) {
	for _, n := range nodes {
		p := ""
		for x := n; x.Parent != nil; x = x.Parent {
			p = "/" + s.mods[x.Mod].Prefix + ":" + x.Name + p
		}
		if n.Name == "timezone-utc-offset" { // the only one inside a choice, whose names count here
			p = strings.TrimSuffix(p, n.Name) + "timezone/sys:" + n.Name + "/sys:" + n.Name
		}
		switch {
		case n.Off:
			w(1, "deviation %q { deviate not-supported; }", p)
			continue
		case p == "/rt:routing/rt:ribs": // published as configuration; the router makes its own
			w(1, "deviation %q { deviate replace { config false; } }", p)
		case p == "/if:interfaces/if:interface/if:if-index": // configured, but there is no such device
			w(1, "deviation %q { deviate replace { mandatory false; } }", p)
		}
		s.deviations(w, n.Kids...)
	}
}

// ---------------------------------------------------------------- library and capabilities

var yCapabilities = []string{
	"urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=report-all",
	"urn:ietf:params:restconf:capability:depth:1.0",
	"urn:ietf:params:restconf:capability:fields:1.0",
}

func (s *yangSchema) schemaPath(m *yModule) string {
	return "/restconf/yang/" + m.Name + "@" + m.Rev + ".yang"
}

// modules are those that are implemented, by name: some only with NETCONF.
func (s *yangSchema) modules(nc *NetconfConfig) []*yModule {
	var out []*yModule
	for _, m := range s.mods {
		if m.Netconf && !nc.on() {
			continue
		}
		if m.Name == "ietf-netconf" {
			c := *m
			if nc.Candidate {
				c.Features = append([]string{"candidate", "confirmed-commit"}, c.Features...)
			} else {
				c.Features = append([]string{"writable-running"}, c.Features...)
			}
			m = &c
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b *yModule) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (s *yangSchema) libraryID(nc *NetconfConfig) string {
	switch {
	case !nc.on():
		return s.id
	case nc.Candidate:
		return s.id + "-ncc"
	}
	return s.id + "-nc"
}

// library fills in ietf-yang-library. base is the URL the client uses, "" for telemetry.
func (s *yangSchema) library(root *yData, base string, nc *NetconfConfig) {
	dev := s.deviated()
	lib := root.new("yang-library")
	set := lib.new("module-set").set("name", "all")
	old := root.new("modules-state").set("module-set-id", s.libraryID(nc))
	for _, imp := range []bool{false, true} { // the schema has "module" before "import-only-module"
		for _, m := range s.modules(nc) {
			name := m.Name
			if m.ImportOnly != imp {
				continue
			}
			if imp {
				set.new("import-only-module").set("name", name).set("revision", m.Rev).set("namespace", m.NS)
				old.new("module").set("name", name).set("revision", m.Rev).set("namespace", m.NS).set("conformance-type", "import")
				continue
			}
			d := set.new("module").set("name", name).set("revision", m.Rev).set("namespace", m.NS)
			o := old.new("module").set("name", name).set("revision", m.Rev)
			if m.Own {
				d.set("location", base+s.schemaPath(m))
				o.set("schema", base+s.schemaPath(m))
			}
			o.set("namespace", m.NS)
			for _, sub := range m.Submodules {
				d.new("submodule").set("name", sub[0]).set("revision", sub[1])
			}
			for _, f := range m.Features {
				d.set("feature", f)
				o.set("feature", f)
			}
			if slices.Contains(dev, name) {
				d.set("deviation", yDevMod)
				o.new("deviation").set("name", yDevMod).set("revision", s.mods[yDevMod].Rev)
			}
			o.set("conformance-type", "implement")
			for _, sub := range m.Submodules {
				o.new("submodule").set("name", sub[0]).set("revision", sub[1])
			}
		}
	}
	lib.new("schema").set("name", "all").set("module-set", "all")
	for _, ds := range []string{"running", "operational"} {
		lib.new("datastore").set("name", "ietf-datastores:"+ds).set("schema", "all")
	}
	lib.set("content-id", s.libraryID(nc))
}

// ---------------------------------------------------------------- the whole tree

// yangData builds trees for one Router. api answers GET requests for the state endpoints.
type yangData struct {
	r   *Router
	api http.Handler
}

// ySecrets says how much of the secrets a tree shows.
type ySecrets int

const (
	yMasked15 ySecrets = iota // also hide what only privilege 15 may read (api_lowpriv.go)
	yRedacted                 // what every read of the configuration hides
	yPlain                    // for edits, inside the router: never sent to anybody
)

// build makes the data tree. want is the path asked for: other parts may be missing.
func (y *yangData) build(cfg *Config, state bool, secrets ySecrets, want []string, base string) (*yData, error) {
	s := yangSchemaOf()
	root := &yData{N: s.root}
	v := &yView{r: y.r, cfg: cfg, state: state, want: want}
	for _, p := range []struct {
		name  string
		state bool
		f     func(*yData) error
	}{
		{"interfaces", false, v.interfaces}, {"routing", false, v.routing}, {"system", false, v.system}, {"system-state", true, v.systemState},
		{"restconf-state", true, func(root *yData) error { y.monitoring(root, base); return nil }},
		{"yang-library", true, func(root *yData) error { s.library(root, base, cfg.Netconf); return nil }},
		{"netconf-state", true, func(root *yData) error { netconfRT.monitoring(y.r, root); return nil }},
		{"native", false, func(root *yData) error {
			show := cfg
			if secrets != yPlain {
				show = redactedConfig(cfg)
			}
			b := configJSON(show)
			if secrets == yMasked15 {
				b = maskLowPrivJSON(b)
			}
			j, err := decodeJSONAny(b)
			if m, ok := j.(map[string]any); ok && err == nil {
				n := root.N.named("native")
				root.Kids = append(root.Kids, &yData{N: n, Kids: n.fromJSON(m)})
			}
			return err
		}},
		{"state", true, func(root *yData) error { y.state(root, v); return nil }},
	} {
		if p.state && !state || !v.wants(p.name) && !(p.name == "yang-library" && v.wants("modules-state")) {
			continue
		}
		if err := p.f(root); err != nil {
			return nil, err
		}
	}
	return root, nil
}

// monitoring fills in ietf-restconf-monitoring.
func (y *yangData) monitoring(root *yData, base string) {
	st := root.new("restconf-state")
	c := st.new("capabilities")
	for _, s := range yCapabilities {
		c.set("capability", s)
	}
	streams := st.new("streams")
	for _, sub := range y.r.config().Telemetry {
		n := streams.new("stream").set("name", sub.streamName()).set("description", "telemetry ietf subscription "+fmt.Sprint(sub.ID)).set("replay-support", false)
		n.new("access").set("encoding", "json").set("location", base+"/restconf/streams/"+sub.streamName())
	}
}

// state asks the endpoints. One that is not configured (404) or fails is left out.
func (y *yangData) state(root *yData, v *yView) {
	st := root.new("state")
	ask := func(at *yData, vrf string) {
		for _, n := range at.N.Kids {
			src, ok := yangSchemaOf().states[n]
			depth := []string{"state"}
			if vrf != "" {
				depth = append(depth, "vrf")
			}
			if !ok || !v.wants(append(depth, n.Name)...) {
				continue
			}
			at.Kids = append(at.Kids, y.endpoint(n, src, vrf)...)
		}
	}
	ask(st, "")
	if v.wants("state", "vrf") {
		for _, vrf := range v.cfg.VRFs {
			ask(st.new("vrf").set("name", vrf.Name), vrf.Name)
		}
	}
}

func (y *yangData) endpoint(n *yNode, src yStateSource, vrf string) (out []*yData) {
	defer func() { // a part that is being taken down must not take the request with it
		if p := recover(); p != nil {
			slog.Error("yang: state endpoint failed", "path", src.path, "panic", p)
			out = nil
		}
	}()
	path := src.path
	if vrf != "" {
		path += "?vrf=" + vrf
	}
	req, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		return nil
	}
	// state never needs what only privilege 15 may see
	req = req.WithContext(withPrivilege(req.Context(), 1, ""))
	w := heldResponse{head: http.Header{}, code: http.StatusOK}
	y.api.ServeHTTP(&w, req) // takes the state lock itself: nobody above may hold it
	if w.code != http.StatusOK {
		return nil
	}
	j, err := decodeJSONAny(w.body.Bytes())
	if err != nil {
		return nil
	}
	return n.value(j)
}
