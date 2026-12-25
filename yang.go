package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// YANG for the management protocols (RESTCONF in restconf.go, telemetry in
// telemetry.go), see docs/restconf.md: the schema tree, the data tree and paths.
//
// The schema comes from three places: a compact table of the published modules, with
// the nodes that are not supported marked as such (yang_ietf.go), the Go types of the
// JSON configuration and of the state endpoints (yang_native.go), and nothing else: there
// is no YANG compiler here. The text of the router's own modules, the deviations and the
// YANG library are made from the same tree (yang_lib.go), so that what is advertised is
// what is served.
//
// Everything a client sends is checked against the schema while it is read, with limits on
// size and depth.
// ============================================================================

type yKind uint8

const (
	yContainer yKind = iota
	yList
	yLeaf
	yLeafList
)

const (
	yMaxDepth = 48      // elements inside each other, in a body or a path
	yMaxNodes = 200_000 // in one body
)

// yModule is a YANG module.
type yModule struct {
	Name, Rev, NS, Prefix string
	Features              []string
	Submodules            [][2]string // name, revision
	ImportOnly            bool
	Netconf               bool // implemented only while NETCONF is on
	Own                   bool // the router's own: its text is served
}

// yType is the type of a leaf. Values are kept in their canonical text form.
type yType struct {
	Base string   // YANG built-in type, or one of the derived types yCheck knows
	Enum []string // enumeration, or the identities ("module:name") of an identityref
	Min  int64    // with Max: the range of an integer type
	Max  int64
	// Quoted: bgprouter's own JSON holds the number as a string (the json tag's ",string")
	Quoted bool
}

// yNode is a schema node.
type yNode struct {
	Name, Mod string
	Kind      yKind
	Type      yType
	Keys      []string
	State     bool   // config false
	Presence  bool   // a container whose existence means something
	ByUser    bool   // a list or leaf-list in the client's order
	Mandatory bool   //
	Off       bool   // part of a published module that the router does not have
	Desc      string //
	Parent    *yNode
	Kids      []*yNode
	shape     yShape // how it is in the JSON model (yang_native.go)
}

// add puts a child into the tree.
func (n *yNode) add(k *yNode) *yNode {
	k.Parent = n
	if k.Mod == "" {
		k.Mod = n.Mod
	}
	k.State = k.State || n.State
	k.Off = k.Off || n.Off
	n.Kids = append(n.Kids, k)
	return k
}

// kid finds a child by name; mod "" stands for the parent's module.
func (n *yNode) kid(mod, name string) *yNode {
	if mod == "" {
		mod = n.Mod
	}
	for _, k := range n.Kids {
		if k.Name == name && k.Mod == mod {
			return k
		}
	}
	return nil
}

func (n *yNode) isKey(k *yNode) bool { return n.Kind == yList && slices.Contains(n.Keys, k.Name) }

// path is the schema path, with a module name where it changes.
func (n *yNode) path() string {
	if n.Parent == nil {
		return ""
	}
	return n.Parent.path() + "/" + n.qname()
}

func (n *yNode) qname() string {
	if n.Parent == nil || n.Parent.Mod != n.Mod {
		return n.Mod + ":" + n.Name
	}
	return n.Name
}

// yData is an element of a data tree. A list has one yData per entry, a leaf-list one per
// value, next to each other in Kids.
type yData struct {
	N    *yNode
	V    string // of a leaf or a leaf-list
	Kids []*yData
}

func (d *yData) kid(name string) *yData {
	if d != nil {
		for _, k := range d.Kids {
			if k.N.Name == name {
				return k
			}
		}
	}
	return nil
}

// all are the entries of a list or the values of a leaf-list.
func (d *yData) all(name string) []*yData {
	var out []*yData
	if d != nil {
		for _, k := range d.Kids {
			if k.N.Name == name {
				out = append(out, k)
			}
		}
	}
	return out
}

func (d *yData) leaf(name string) string {
	if k := d.kid(name); k != nil {
		return k.V
	}
	return ""
}

// at walks down containers.
func (d *yData) at(names ...string) *yData {
	for _, n := range names {
		d = d.kid(n)
	}
	return d
}

// new adds a container or a list entry; set a leaf (none for ""). Both are for the
// providers, whose names are right: a wrong one panics in the first test.
func (d *yData) new(name string) *yData {
	k := &yData{N: d.N.named(name)}
	d.Kids = append(d.Kids, k)
	return k
}

func (d *yData) set(name string, v any) *yData {
	s := ""
	switch v := v.(type) {
	case string:
		s = v
	case bool:
		s = strconv.FormatBool(v)
	case time.Time:
		if !v.IsZero() {
			s = v.UTC().Format(time.RFC3339)
		}
	default:
		s = fmt.Sprint(v)
	}
	if s != "" {
		d.Kids = append(d.Kids, &yData{N: d.N.named(name), V: s})
	}
	return d
}

func (n *yNode) named(name string) *yNode {
	mod, local, ok := strings.Cut(name, ":") // the module, where two have a child of that name
	if !ok {
		mod, local = "", name
	}
	for _, k := range n.Kids {
		if k.Name == local && !k.Off && (mod == "" || k.Mod == mod) {
			return k
		}
	}
	panic("yang: " + n.path() + " has no " + name)
}

// key is a list entry's key values.
func (d *yData) key() []string {
	out := make([]string, len(d.N.Keys))
	for i, k := range d.N.Keys {
		out[i] = d.leaf(k)
	}
	return out
}

func (d *yData) clone() *yData {
	c := &yData{N: d.N, V: d.V, Kids: make([]*yData, len(d.Kids))}
	for i, k := range d.Kids {
		c.Kids[i] = k.clone()
	}
	return c
}

// yID names an instance among its siblings.
type yID struct {
	n   *yNode
	key string
}

func (d *yData) id() yID {
	switch d.N.Kind {
	case yLeafList:
		return yID{d.N, d.V}
	case yList:
		return yID{d.N, strings.Join(d.key(), "\x00")}
	}
	return yID{d.N, ""}
}

// byID are the children by what names them. Entries of a list without keys have no name.
func (d *yData) byID() map[yID]*yData {
	if d == nil {
		return nil
	}
	m := make(map[yID]*yData, len(d.Kids))
	for _, k := range d.Kids {
		if k.N.Kind != yList || len(k.N.Keys) > 0 {
			m[k.id()] = k
		}
	}
	return m
}

// order sorts children as the schema has them, entries of a list as they are.
func (d *yData) order() {
	if len(d.Kids) > 1 {
		pos := make(map[*yNode]int, len(d.N.Kids))
		for i, k := range d.N.Kids {
			pos[k] = i
		}
		slices.SortStableFunc(d.Kids, func(a, b *yData) int { return pos[a.N] - pos[b.N] })
	}
	for _, k := range d.Kids {
		k.order()
	}
}

// equal compares two trees; the order counts only where the user decides it.
func (d *yData) equal(o *yData) bool {
	if d == nil || o == nil {
		return d == o
	}
	if d.N != o.N || d.V != o.V || len(d.Kids) != len(o.Kids) {
		return false
	}
	for i, k := range d.Kids {
		if !k.equal(o.Kids[i]) {
			return false
		}
	}
	return true
}

// configOnly drops state data; stateOnly keeps state with the keys and containers above it.
func (d *yData) configOnly() *yData {
	c := &yData{N: d.N, V: d.V}
	for _, k := range d.Kids {
		if !k.N.State {
			c.Kids = append(c.Kids, k.configOnly())
		}
	}
	return c
}

func (d *yData) stateOnly() *yData {
	if d.N.State {
		return d
	}
	c, found := &yData{N: d.N, V: d.V}, false
	for _, k := range d.Kids {
		if d.N.isKey(k.N) {
			c.Kids = append(c.Kids, k)
		} else if s := k.stateOnly(); s != nil {
			c.Kids, found = append(c.Kids, s), true
		}
	}
	if !found {
		return nil
	}
	return c
}

func (d *yData) count() int {
	n := 1
	for _, k := range d.Kids {
		n += k.count()
	}
	return n
}

// yError is a refusal with the tags of RFC 8040 section 7.
type yError struct {
	Code int // HTTP status
	Tag  string
	Path string
	Msg  string
	App  bool // the application refused it, not the protocol
	// what NETCONF says about it besides (netconf_msg.go)
	Type, Elem, Attr, BadNS, Session string
}

func (e *yError) Error() string { return e.Msg }

func yErr(code int, tag, path, f string, a ...any) *yError {
	return &yError{Code: code, Tag: tag, Path: path, Msg: fmt.Sprintf(f, a...)}
}

// ---------------------------------------------------------------- types

var (
	yDateRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
	yDomainRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)
	yIntSize  = map[string]int{"int8": 8, "int16": 16, "int32": 32, "int64": 64, "uint8": 8, "uint16": 16, "uint32": 32, "uint64": 64}
)

// bare reports whether JSON writes the type without quotes (RFC 7951 section 6).
func (t yType) bare() bool {
	switch t.Base {
	case "boolean", "int", "int8", "int16", "int32", "uint8", "uint16", "uint32":
		return true
	}
	return false
}

// parse checks a value and returns its canonical form.
func (t yType) parse(s string) (string, error) {
	bad := func(what string) (string, error) { return "", fmt.Errorf("%.80q is not %s", s, what) }
	if bits := yIntSize[t.Base]; bits > 0 {
		if strings.HasPrefix(t.Base, "u") {
			v, err := strconv.ParseUint(strings.TrimPrefix(s, "+"), 10, bits)
			if err != nil || t.Max != 0 && (v > uint64(t.Max) || v < uint64(t.Min)) {
				return bad("a " + t.Base + t.rng())
			}
			return strconv.FormatUint(v, 10), nil
		}
		v, err := strconv.ParseInt(s, 10, bits)
		if err != nil || (t.Max != 0 || t.Min != 0) && (v > t.Max || v < t.Min) {
			return bad("an " + t.Base + t.rng())
		}
		return strconv.FormatInt(v, 10), nil
	}
	switch t.Base {
	case "int": // a Go int: union of int32 and uint32
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < math.MinInt32 || v > math.MaxUint32 {
			return bad("an integer")
		}
		return strconv.FormatInt(v, 10), nil
	case "decimal64":
		if v, err := strconv.ParseFloat(s, 64); err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return bad("a number")
		}
		return s, nil
	case "boolean":
		if s != "true" && s != "false" {
			return bad("true or false")
		}
	case "empty":
		if s != "" {
			return bad("empty")
		}
	case "enumeration":
		if !slices.Contains(t.Enum, s) {
			return bad("one of " + strings.Join(t.Enum, ", "))
		}
	case "identityref":
		for _, id := range t.Enum {
			if _, name, _ := strings.Cut(id, ":"); s == id || s == name {
				return id, nil
			}
		}
		return bad("one of the identities " + strings.Join(t.Enum, ", "))
	case "date-and-time":
		if !yDateRE.MatchString(s) {
			return bad("a date and time")
		}
	case "domain-name":
		if len(s) > 253 || !yDomainRE.MatchString(s) {
			return bad("a domain name")
		}
	case "host":
		if _, err := netip.ParseAddr(s); err != nil && (len(s) > 253 || !yDomainRE.MatchString(s)) {
			return bad("an address or a host name")
		}
	case "ipv4-address", "ipv6-address":
		a, err := netip.ParseAddr(s)
		if err != nil || a.Is4() != (t.Base == "ipv4-address") || a.Zone() != "" {
			return bad("an " + strings.Replace(t.Base, "ipv", "IPv", 1))
		}
		return a.String(), nil
	case "ipv4-prefix", "ipv6-prefix":
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4() != (t.Base == "ipv4-prefix") {
			return bad("an " + strings.Replace(t.Base, "ipv", "IPv", 1))
		}
		return p.Masked().String(), nil
	default: // string
		for _, r := range s {
			if r < ' ' && r != '\t' && r != '\n' && r != '\r' || r == 0xfffe || r == 0xffff {
				return bad("text: it has a control character")
			}
		}
	}
	return s, nil
}

func (t yType) rng() string {
	if t.Max == 0 && t.Min == 0 {
		return ""
	}
	return fmt.Sprintf(" of %d to %d", t.Min, t.Max)
}

// ---------------------------------------------------------------- JSON (RFC 7951)

type yJSONReader struct {
	dec *json.Decoder
	n   int
	// loose takes numbers of 64 bits and decimals without quotes too, for clients that know
	// plain JSON only (json_val of gNMI)
	loose bool
}

func ySyntax(err error) *yError {
	return yErr(400, "malformed-message", "", "not well-formed: %v", err)
}

// parseYJSON reads a body: an object with members that are children of parent.
func parseYJSON(body string, parent *yNode) ([]*yData, error) {
	r := &yJSONReader{dec: json.NewDecoder(strings.NewReader(body))}
	r.dec.UseNumber()
	t, err := r.dec.Token()
	if err != nil {
		return nil, ySyntax(err)
	}
	if t != json.Delim('{') {
		return nil, yErr(400, "malformed-message", "", "the body must be a JSON object")
	}
	out, err := r.object(parent, true, 0)
	if err != nil {
		return nil, err
	}
	if r.dec.More() {
		return nil, yErr(400, "malformed-message", "", "there is something after the JSON object")
	}
	return out, nil
}

// object reads members up to the closing brace. top: every name must carry its module.
func (r *yJSONReader) object(parent *yNode, top bool, depth int) ([]*yData, error) {
	if depth > yMaxDepth {
		return nil, yErr(400, "too-big", "", "the body is nested more than %d levels", yMaxDepth)
	}
	var out []*yData
	seen := map[*yNode]bool{}
	for r.dec.More() {
		t, err := r.dec.Token()
		if err != nil {
			return nil, ySyntax(err)
		}
		name, _ := t.(string)
		if strings.HasPrefix(name, "@") { // metadata annotations (RFC 7952)
			return nil, yErr(400, "unknown-attribute", parent.path(), "metadata (%.60s) is not supported", name)
		}
		n, err := yChild(parent, name, top)
		if err != nil {
			return nil, err
		}
		if seen[n] {
			return nil, yErr(400, "bad-element", n.path(), "%s is there twice", name)
		}
		seen[n] = true
		vals, err := r.value(n, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, vals...)
	}
	if _, err := r.dec.Token(); err != nil {
		return nil, ySyntax(err)
	}
	return out, nil
}

// yChild finds the node a qualified or plain name means.
func yChild(parent *yNode, name string, qualified bool) (*yNode, error) {
	mod, local, ok := strings.Cut(name, ":")
	if !ok {
		mod, local = "", name
		if qualified {
			return nil, yErr(400, "unknown-namespace", parent.path(), "%.80q: give the module, as in %s", name, exampleName(parent, name))
		}
	}
	n := parent.kid(mod, local)
	if n == nil || n.Off {
		what := "there is no"
		if n != nil {
			what = "this router does not support"
		}
		e := yErr(400, "unknown-element", parent.path(), "%s %.80q in %s", what, name, orStr(parent.path(), "the datastore"))
		e.Elem = local
		return nil, e
	}
	return n, nil
}

func exampleName(parent *yNode, name string) string {
	for _, k := range parent.Kids {
		if k.Name == name {
			return k.Mod + ":" + name
		}
	}
	return "module:name"
}

func (r *yJSONReader) node(n *yNode) (*yData, error) {
	if r.n++; r.n > yMaxNodes {
		return nil, yErr(413, "too-big", "", "the body has more than %d elements", yMaxNodes)
	}
	return &yData{N: n}, nil
}

func (r *yJSONReader) value(n *yNode, depth int) ([]*yData, error) {
	t, err := r.dec.Token()
	if err != nil {
		return nil, ySyntax(err)
	}
	wrong := func(want string) error { return yErr(400, "invalid-value", n.path(), "%s: must be %s", n.Name, want) }
	entry := func(t json.Token) (*yData, error) {
		d, err := r.node(n)
		if err != nil {
			return nil, err
		}
		if n.Kind == yLeaf || n.Kind == yLeafList {
			if v, ok := t.(json.Number); ok && r.loose && (n.Type.Base == "int64" || n.Type.Base == "uint64" || n.Type.Base == "decimal64") {
				t = v.String()
			}
			if d.V, err = yScalar(n, t); err != nil {
				return nil, err
			}
			return d, nil
		}
		if t != json.Delim('{') {
			return nil, wrong("an object")
		}
		if d.Kids, err = r.object(n, false, depth+1); err != nil {
			return nil, err
		}
		return d, d.checkKeys()
	}
	switch n.Kind {
	case yContainer:
		d, err := entry(t)
		return []*yData{d}, err
	case yLeaf:
		if n.Type.Base == "empty" { // [null]
			a, err1 := r.dec.Token()
			b, err2 := r.dec.Token()
			if t != json.Delim('[') || err1 != nil || err2 != nil || a != nil || b != json.Delim(']') {
				return nil, wrong("[null]")
			}
			d, err := r.node(n)
			return []*yData{d}, err
		}
		d, err := entry(t)
		return []*yData{d}, err
	}
	if t != json.Delim('[') {
		return nil, wrong("an array")
	}
	var out []*yData
	for r.dec.More() {
		if t, err = r.dec.Token(); err != nil {
			return nil, ySyntax(err)
		}
		d, err := entry(t)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if _, err := r.dec.Token(); err != nil {
		return nil, ySyntax(err)
	}
	return out, yUnique(out)
}

// yUnique refuses two entries with one key.
func yUnique(ds []*yData) error {
	seen := map[string]bool{}
	for _, d := range ds {
		k := d.V
		if d.N.Kind == yList {
			k = strings.Join(d.key(), "\x00")
		}
		if seen[k] && !d.N.State {
			return yErr(400, "bad-element", d.N.path(), "%s: %q is there twice", d.N.path(), strings.ReplaceAll(k, "\x00", ","))
		}
		seen[k] = true
	}
	return nil
}

func (d *yData) checkKeys() error {
	if d.N.Kind != yList {
		return nil
	}
	for _, k := range d.N.Keys {
		if d.kid(k) == nil {
			e := yErr(400, "missing-element", d.N.path(), "%s: an entry needs its key %s", d.N.Name, k)
			e.Elem = k
			return e
		}
	}
	return nil
}

// yScalar checks a JSON scalar against a leaf's type.
func yScalar(n *yNode, t json.Token) (string, error) {
	s, bare := "", true
	switch v := t.(type) {
	case string:
		s, bare = v, false
	case json.Number:
		s = v.String()
	case bool:
		s = strconv.FormatBool(v)
	default:
		return "", yErr(400, "invalid-value", n.path(), "%s: must be a single value", n.Name)
	}
	if bare != n.Type.bare() {
		how := "a JSON string"
		if n.Type.bare() {
			how = "a JSON number or boolean, without quotes"
		}
		return "", yErr(400, "invalid-value", n.path(), "%s: the type %s is written as %s (RFC 7951)", n.Name, n.Type.Base, how)
	}
	v, err := n.Type.parse(s)
	if err != nil {
		return "", yErr(400, "invalid-value", n.path(), "%s: %v", n.Name, err)
	}
	return v, nil
}

func yJSONString(b *strings.Builder, s string) {
	q, _ := json.Marshal(s)
	b.Write(q)
}

// writeYJSON writes elements as the members of an object. mod is the module of the parent
// ("" writes every name with its module).
func writeYJSON(b *strings.Builder, ds []*yData, mod string, indent string) {
	b.WriteByte('{')
	in := indent + "  "
	leaf := func(d *yData) {
		switch {
		case d.N.Type.Base == "empty":
			b.WriteString("[null]")
		case d.N.Type.bare():
			b.WriteString(d.V)
		default:
			yJSONString(b, d.V)
		}
	}
	for i := 0; i < len(ds); {
		n := ds[i].N
		j := i + 1
		for (n.Kind == yList || n.Kind == yLeafList) && j < len(ds) && ds[j].N == n {
			j++
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("\n" + in)
		if n.Mod != mod {
			yJSONString(b, n.Mod+":"+n.Name)
		} else {
			yJSONString(b, n.Name)
		}
		b.WriteString(": ")
		switch n.Kind {
		case yContainer:
			writeYJSON(b, ds[i].Kids, n.Mod, in)
		case yLeaf:
			leaf(ds[i])
		default:
			b.WriteByte('[')
			for k := i; k < j; k++ {
				if k > i {
					b.WriteByte(',')
				}
				if n.Kind == yLeafList {
					leaf(ds[k])
					continue
				}
				b.WriteString("\n" + in + "  ")
				writeYJSON(b, ds[k].Kids, n.Mod, in+"  ")
			}
			if n.Kind == yList {
				b.WriteString("\n" + in)
			}
			b.WriteByte(']')
		}
		i = j
	}
	if len(ds) > 0 {
		b.WriteString("\n" + indent)
	}
	b.WriteByte('}')
}

func yJSON(ds []*yData) string {
	var b strings.Builder
	writeYJSON(&b, ds, "", "")
	return b.String()
}
