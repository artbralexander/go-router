package main

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The router's own YANG models, made from the Go types that are encoded as JSON:
// bgprouter-native is the whole configuration, bgprouter-state what the state endpoints of
// the HTTP API answer. A new setting or status field is therefore in the model without
// anything written here.
//
// How JSON becomes YANG:
//   - an object is a container; one that a pointer holds is a presence container, because
//     "dhcp": {} and no "dhcp" can mean different things;
//   - an array of objects is a list. Its key is the field that names an entry (yKeys), or
//     "index", its position from 1, where no field does;
//   - an object used as a map is a list with the key "name", and the value's fields, or
//     "value" for a simple value, or "entry" for an array of objects;
//   - empty strings and null are left out.

// yShape says how a node is in JSON.
type yShape struct {
	index  bool   // list: the key "index" is the position
	mapKey string // list: a JSON object, this leaf is the member's name
	single string // the member's or entry's value is this child, not an object of them all
}

// yKeys are the keys of the lists of the native model by Go type: fields that are always
// there and different in every entry. A type that is not here gets "index" (or "name",
// when it has a string field of that name and nothing says otherwise in yIndexed).
var yKeys = map[string][]string{
	"NBARInterface": {"interface"}, "NBARCount": {"application"},
	"RPKIServer": {"address", "port"}, "SRMap": {"prefix"}, "SRTESegment": {"index"}, "SRTEPath": {"preference"}, "SRTEListRef": {"segment_list"}, "SRFlexMap": {"algorithm"}, "FlexAlgoConfig": {"algorithm"}, "AffinityBit": {"name"}, "PerfMeasureIface": {"interface"}, "LinkSRLG": {"interface"}, "AAAGroup": {"type", "name"}, "AggregateConfig": {"prefix"}, "ListenRange": {"prefix"},
	"NeighborConfig": {"address"}, "CHMailServer": {"address"}, "DDNSInterface": {"interface"}, "DHCPOptionConf": {"code"},
	"DHCPArchBoot": {"arch"}, "DHCPRouteConf": {"prefix"}, "DNSNameList": {"number"}, "EEMAction": {"label"},
	"EVPNSegment": {"id"}, "EVPNVNIConf": {"vni"}, "MACAccessGroup": {"interface"}, "NATSourceRule": {"rule"},
	"HSRPTrack": {"track"}, "VRRPTrack": {"track"}, "HSRPInterface": {"interface"}, "IPSLAConfig": {"id"}, "GKMSA": {"sequence"}, "KeyChainKey": {"id"},
	"BridgeConf": {"id"}, "ChannelConf": {"id"}, "STPPortTree": {"id"}, "MSTInstance": {"id"}, "STPVLANConf": {"id"}, "VLANConf": {"id"},
	"BridgeDomainConfig": {"id"}, "GuardPolicy": {"kind", "name"}, "GuardPort": {"interface"}, "MonitorSession": {"id"},
	"LDPNeighbor": {"address"}, "OSPFAreaConf": {"id"}, "OSPF6AreaConf": {"id"}, "OSPFRange": {"prefix"}, "OSPFMD5Key": {"key_id"},
	"OSPFNeighborConf": {"address"}, "OSPFNetwork": {"prefix"}, "OSPFSummaryAddr": {"prefix"}, "OSPFv3Process": {"process"},
	"ASPathEntry": {"seq"}, "CommListEntry": {"seq"}, "PrefixListEntry": {"seq"}, "RouteMapEntry": {"seq"}, "PBRVerifyHop": {"seq"},
	"PortSecurityConf": {"interface"}, "RAPrefixConf": {"prefix"}, "RARouteConf": {"prefix"}, "VRRPDelay": {"interface"},
	"StormControlConf": {"interface"}, "NTPKey": {"id"}, "TrackConfig": {"id"}, "PDLANConf": {"interface"}, "SNMPCommunity": {"community"},
	"TelemetrySub": {"id"}, "MACsecKey": {"ckn"}, "MACsecPort": {"interface"}, "SupplicantPort": {"interface"},
	"OSPFShamConf": {"source", "destination"}, "TEHop": {"index"}, "TEPathOption": {"preference"}, "PVLANSVI": {"interface"},
	"SubscriberIface": {"interface"}, "ControlClass": {"match", "event"}, "ControlAction": {"seq"},
	"PTPPort": {"name"}, "PTPSource": {"address"},
}

// yIndexed have a field "name" that does not tell the entries apart.
var yIndexed = map[string]bool{
	"AAAList": true, "BGPPolicyRef": true, "DNSRecord": true, "DNSView": true, "DNSFilterView": true, "OSPFv3Iface": true,
	"OSPFIfaceConf": true, "OSPF6IfaceConf": true, "ISISIfaceConf": true, "PIMIfaceConf": true, "OSPFv3IfaceConf": true, // may be named by a subnet
	"EIGRPProcess": true, // an AS may run for IPv4 and for IPv6
	"SNMPGroup":    true, "SNMPUser": true, "SNMPViewRule": true, "WANConfig": true,
}

// yRepeats are arrays of simple values in which the same value twice means something. A
// leaf-list cannot hold that: they are lists of "index" and "value".
var yRepeats = map[string]bool{"as_path_prepend": true, "commands": true}

const yIndexKey = "index"

// yNative builds the schema below n from a struct type. state is for status types: their
// lists have no keys, and what has no fixed form is left out.
func yNative(n *yNode, t reflect.Type, state bool) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	var later []reflect.Type
	have := func(name string) bool {
		for _, k := range n.Kids {
			if k.Name == name {
				return true
			}
		}
		return false
	}
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Tag.Get("json") == "-" {
			continue
		}
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct { // encoding/json lifts its fields
				later = append(later, ft)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if !have(name) {
			k := yField(n, name, f.Type, state)
			if k != nil && k.Kind == yLeaf && slices.Contains(strings.Split(opts, ","), "string") {
				k.Type.Quoted = true
			}
		}
	}
	for _, lt := range later {
		sub := &yNode{Mod: n.Mod, State: n.State, Kind: yContainer}
		yNative(sub, lt, state)
		for _, k := range sub.Kids {
			if !have(k.Name) {
				n.add(k)
			}
		}
	}
}

// yField adds the node of one field; it returns nil for a type that YANG cannot say.
func yField(n *yNode, name string, t reflect.Type, state bool) *yNode {
	presence := false
	if t.Kind() == reflect.Pointer {
		t, presence = t.Elem(), true
	}
	if typ, ok := yScalarType(t); ok {
		return n.add(&yNode{Name: name, Kind: yLeaf, Type: typ})
	}
	if yOpaque(t) || yInside(n, t) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		c := &yNode{Name: name, Mod: n.Mod, Kind: yContainer, Presence: presence, State: n.State, Parent: n, Desc: "go:" + t.Name()}
		yNative(c, t, state)
		return n.add(c)
	case reflect.Slice, reflect.Array:
		et := t.Elem()
		if et.Kind() == reflect.Pointer {
			et = et.Elem()
		}
		if typ, ok := yScalarType(et); ok {
			if !state && yRepeats[name] {
				l := &yNode{Name: name, Mod: n.Mod, Kind: yList, Keys: []string{yIndexKey}, State: n.State, shape: yShape{index: true, single: "value"}}
				l.add(&yNode{Name: yIndexKey, Kind: yLeaf, Type: yType{Base: "uint32", Min: 1, Max: math.MaxUint32}})
				l.add(&yNode{Name: "value", Kind: yLeaf, Type: typ, Mandatory: true})
				return n.add(l)
			}
			return n.add(&yNode{Name: name, Kind: yLeafList, Type: typ, ByUser: true})
		}
		if et.Kind() != reflect.Struct || yOpaque(et) || yInside(n, et) {
			return nil
		}
		l := &yNode{Name: name, Mod: n.Mod, Kind: yList, ByUser: true, State: n.State, Parent: n, Desc: "go:" + et.Name()}
		switch {
		case state:
		case yKeys[et.Name()] != nil:
			l.Keys = yKeys[et.Name()]
		case !yIndexed[et.Name()] && yNameField(et):
			l.Keys = []string{"name"}
		default:
			l.Keys, l.ByUser, l.shape.index = []string{yIndexKey}, false, true
			l.add(&yNode{Name: yIndexKey, Kind: yLeaf, Type: yType{Base: "uint32", Min: 1, Max: math.MaxUint32}})
		}
		yNative(l, et, state)
		return n.add(l)
	case reflect.Map:
		et := t.Elem()
		if et.Kind() == reflect.Pointer {
			et = et.Elem()
		}
		l := &yNode{Name: name, Mod: n.Mod, Kind: yList, State: n.State, Parent: n, Keys: []string{"name"}, shape: yShape{mapKey: "name"}}
		l.add(&yNode{Name: "name", Kind: yLeaf, Type: yType{Base: "string"}})
		if typ, ok := yScalarType(et); ok {
			l.add(&yNode{Name: "value", Kind: yLeaf, Type: typ, Mandatory: true})
			l.shape.single = "value"
			return n.add(l)
		}
		if et.Kind() == reflect.Slice {
			single := "value"
			if _, ok := yScalarType(et.Elem()); !ok {
				single = "entry"
			}
			if yField(l, single, et, state) == nil {
				return nil
			}
			l.shape.single = single
			return n.add(l)
		}
		if et.Kind() != reflect.Struct || yOpaque(et) {
			return nil
		}
		if yNameField(et) { // the member's name needs another word
			l.Kids[0].Name, l.Keys, l.shape.mapKey = "id", []string{"id"}, "id"
		}
		yNative(l, et, state)
		return n.add(l)
	}
	return nil
}

func yNameField(t reflect.Type) bool {
	for i := range t.NumField() {
		// "omitempty": an entry can do without a name
		if t.Field(i).Tag.Get("json") == "name" && t.Field(i).Type.Kind() == reflect.String {
			return true
		}
	}
	return false
}

// yInside: a type inside itself, such as a route with its backup route, ends there.
func yInside(n *yNode, t reflect.Type) bool {
	for ; n != nil; n = n.Parent {
		if n.Desc == "go:"+t.Name() {
			return true
		}
	}
	return false
}

func yOpaque(t reflect.Type) bool {
	return t.Kind() == reflect.Interface || t.Implements(typeMarshaler) || reflect.PointerTo(t).Implements(typeMarshaler)
}

// yScalarType is the YANG type of a Go type that JSON writes as one value.
func yScalarType(t reflect.Type) (yType, bool) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == typeTime:
		return yType{Base: "date-and-time"}, true
	case yOpaque(t):
		return yType{}, false
	case t.Implements(typeText):
		return yType{Base: "string"}, true
	}
	switch t.Kind() {
	case reflect.Bool:
		return yType{Base: "boolean"}, true
	case reflect.String:
		return yType{Base: "string"}, true
	case reflect.Int:
		return yType{Base: "int"}, true
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return yType{Base: t.Kind().String()}, true
	case reflect.Uint:
		return yType{Base: "uint64"}, true
	case reflect.Float32, reflect.Float64:
		return yType{Base: "decimal64"}, true
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 { // base64 text
			return yType{Base: "string"}, true
		}
	}
	return yType{}, false
}

// ---------------------------------------------------------------- JSON values and back

// yLexical is the text of a JSON scalar; false when there is nothing to show.
func (t yType) lexical(v any) (string, bool) {
	switch v := v.(type) {
	case nil:
		return "", false
	case string:
		if t.Base == "date-and-time" {
			if at, err := time.Parse(time.RFC3339Nano, v); err != nil || at.IsZero() || at.Year() < 1900 {
				return "", false
			}
		}
		return v, v != ""
	case bool:
		return strconv.FormatBool(v), true
	case json.Number:
		if t.Base == "decimal64" {
			f, err := v.Float64()
			if err != nil {
				return "", false
			}
			return strconv.FormatFloat(f, 'f', 6, 64), true
		}
		return v.String(), true
	}
	return "", false
}

// fromJSON makes the children of n from the members of a JSON object, in the schema's order.
func (n *yNode) fromJSON(m map[string]any) []*yData {
	var out []*yData
	for _, k := range n.Kids {
		if v, ok := m[k.Name]; ok {
			out = append(out, k.value(v)...)
		}
	}
	return out
}

func (n *yNode) value(v any) []*yData {
	switch n.Kind {
	case yLeaf:
		if s, ok := n.Type.lexical(v); ok {
			return []*yData{{N: n, V: s}}
		}
	case yContainer:
		if m, ok := v.(map[string]any); ok {
			return []*yData{{N: n, Kids: n.fromJSON(m)}}
		}
	case yLeafList:
		var out []*yData
		a, _ := v.([]any)
		seen := map[string]bool{}
		for _, e := range a {
			if s, ok := n.Type.lexical(e); ok && (n.State || !seen[s]) {
				seen[s] = true
				out = append(out, &yData{N: n, V: s})
			}
		}
		return out
	case yList:
		if n.shape.mapKey != "" {
			return n.fromMap(v)
		}
		var out []*yData
		a, _ := v.([]any)
		for i, e := range a {
			if s := n.shape.single; s != "" {
				if v := n.named(s).value(e); v != nil {
					out = append(out, &yData{N: n, Kids: append([]*yData{{N: n.Kids[0], V: strconv.Itoa(i + 1)}}, v...)})
				}
				continue
			}
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			d := &yData{N: n}
			if n.shape.index {
				d.Kids = append(d.Kids, &yData{N: n.Kids[0], V: strconv.Itoa(i + 1)})
			}
			d.Kids = append(d.Kids, n.fromJSON(m)...)
			if !n.shape.index {
				d.fillKeys()
			}
			out = append(out, d)
		}
		return out
	}
	return nil
}

// fillKeys adds a key whose value the JSON leaves out because it is empty.
func (d *yData) fillKeys() {
	for _, k := range d.N.Keys {
		if d.kid(k) == nil {
			zero := ""
			if d.N.named(k).Type.bare() {
				zero = "0"
			}
			d.Kids = append([]*yData{{N: d.N.named(k), V: zero}}, d.Kids...)
		}
	}
}

func (n *yNode) fromMap(v any) []*yData {
	m, _ := v.(map[string]any)
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []*yData
	for _, name := range names {
		d := &yData{N: n, Kids: []*yData{{N: n.Kids[0], V: name}}}
		if s := n.shape.single; s != "" {
			d.Kids = append(d.Kids, n.named(s).value(m[name])...)
		} else if e, ok := m[name].(map[string]any); ok {
			d.Kids = append(d.Kids, n.fromJSON(e)...)
		}
		out = append(out, d)
	}
	return out
}

// toJSON is the JSON object of a container's or a list entry's children.
func toYNativeJSON(kids []*yData, skip string) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kids); {
		n, j := kids[i].N, i+1
		for (n.Kind == yList || n.Kind == yLeafList) && j < len(kids) && kids[j].N == n {
			j++
		}
		if n.Name != skip {
			m[n.Name] = yNativeValue(kids[i:j])
		}
		i = j
	}
	return m
}

func yNativeValue(ds []*yData) any {
	n := ds[0].N
	scalar := func(d *yData) any {
		if n.Type.Quoted {
			return d.V
		}
		switch n.Type.Base {
		case "boolean":
			return d.V == "true"
		case "string", "date-and-time":
			return d.V
		}
		return json.Number(d.V)
	}
	switch n.Kind {
	case yLeaf:
		return scalar(ds[0])
	case yContainer:
		return toYNativeJSON(ds[0].Kids, "")
	case yLeafList:
		a := make([]any, len(ds))
		for i, d := range ds {
			a[i] = scalar(d)
		}
		return a
	}
	if key := n.shape.mapKey; key != "" {
		m := map[string]any{}
		for _, d := range ds {
			if s := n.shape.single; s == "" {
				m[d.leaf(key)] = toYNativeJSON(d.Kids, key)
			} else if vals := d.all(s); len(vals) > 0 {
				m[d.leaf(key)] = yNativeValue(vals)
			}
		}
		return m
	}
	a, skip := make([]any, len(ds)), ""
	if n.shape.index {
		skip = yIndexKey
		ds = append([]*yData(nil), ds...)
		sort.SliceStable(ds, func(i, j int) bool { return atoi(ds[i].leaf(yIndexKey)) < atoi(ds[j].leaf(yIndexKey)) })
	}
	for i, d := range ds {
		if v := d.all(n.shape.single); n.shape.single != "" && len(v) > 0 {
			a[i] = yNativeValue(v)
		} else {
			a[i] = toYNativeJSON(d.Kids, skip)
		}
	}
	return a
}

// decodeJSONAny reads JSON for fromJSON, numbers as written.
func decodeJSONAny(b []byte) (any, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}
