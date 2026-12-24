package main

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The NETCONF wire format (RFC 6241, 6242), without session state: framing, the messages a
// client sends, subtree filters, errors. Everything here reads outside data: sizes, depth
// and numbers of elements are limited, and nothing is kept before it is checked.

const (
	ncBase     = "urn:ietf:params:xml:ns:netconf:base:1.0"
	ncBase10   = "urn:ietf:params:netconf:base:1.0"
	ncBase11   = "urn:ietf:params:netconf:base:1.1"
	ncNotifNS  = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	ncMonNS    = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
	ncYangNS   = "urn:ietf:params:xml:ns:yang:1" // attributes insert, key, value (RFC 7950)
	ncEOM      = "]]>]]>"
	ncMaxHello = 64 << 10
	ncMaxElems = 2000 // in a filter or the parameters of an operation
)

var ncMaxMessage = 8 << 20

// ---------------------------------------------------------------- framing (RFC 6242)

// ncFrames reads and writes messages: with the end-of-message marker, or in chunks after
// both sides said base:1.1.
type ncFrames struct {
	r       *bufio.Reader
	w       io.Writer
	chunked bool
	began   func() // the first byte of a message is here
}

var errNCFraming = errors.New("netconf: bad framing")

func (f *ncFrames) read(limit int) (string, error) {
	if f.chunked {
		return f.readChunks(limit)
	}
	var b []byte
	for {
		c, err := f.r.ReadByte()
		if err != nil {
			return "", err
		}
		if len(b) == 0 && f.began != nil {
			f.began()
		}
		b = append(b, c)
		if c == '>' && len(b) >= len(ncEOM) && string(b[len(b)-len(ncEOM):]) == ncEOM {
			return string(b[:len(b)-len(ncEOM)]), nil
		}
		if len(b) > limit {
			return "", errNCTooBig
		}
	}
}

var errNCTooBig = errors.New("netconf: the message is too large")

func (f *ncFrames) readChunks(limit int) (string, error) {
	var b strings.Builder
	for first := true; ; first = false {
		var c [2]byte
		if _, err := io.ReadFull(f.r, c[:1]); err != nil {
			return "", err
		}
		if first && f.began != nil {
			f.began()
		}
		if _, err := io.ReadFull(f.r, c[1:]); err != nil {
			return "", err
		}
		if c != [2]byte{'\n', '#'} {
			return "", errNCFraming
		}
		size, digits := 0, 0
		for {
			d, err := f.r.ReadByte()
			if err != nil {
				return "", err
			}
			if d == '#' && digits == 0 && !first {
				if d, err = f.r.ReadByte(); err != nil {
					return "", err
				}
				if d != '\n' {
					return "", errNCFraming
				}
				return b.String(), nil
			}
			if d == '\n' && digits > 0 {
				break
			}
			if d < '0' || d > '9' || digits == 0 && d == '0' || digits == 10 {
				return "", errNCFraming
			}
			size, digits = size*10+int(d-'0'), digits+1
		}
		if size > limit-b.Len() {
			return "", errNCTooBig
		}
		if _, err := io.CopyN(&b, f.r, int64(size)); err != nil {
			return "", err
		}
	}
}

func (f *ncFrames) write(msg string) error {
	if f.chunked {
		msg = "\n#" + strconv.Itoa(len(msg)) + "\n" + msg + "\n##\n"
	} else {
		msg += ncEOM
	}
	_, err := io.WriteString(f.w, msg)
	return err
}

// ---------------------------------------------------------------- messages

// ncElem is an element of a filter or a parameter.
type ncElem struct {
	NS, Name string
	Text     string
	Attrs    []xml.Attr // without namespace declarations
	Kids     []*ncElem
	pfx      map[string]string
}

func (e *ncElem) kid(name string) *ncElem {
	if e != nil {
		for _, k := range e.Kids {
			if k.Name == name {
				return k
			}
		}
	}
	return nil
}

func (e *ncElem) text(name string) string {
	if k := e.kid(name); k != nil {
		return strings.TrimSpace(k.Text)
	}
	return ""
}

func (e *ncElem) attr(name string) string {
	for _, a := range e.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// ncOp is what the attributes of an element in an edit say.
type ncOp struct {
	op                 string // merge, replace, create, delete, remove; "" inherits
	insert, key, value string
	pfx                map[string]string
}

// ncRPC is a request.
type ncRPC struct {
	attrs  string // to be repeated in the reply
	id     bool   // there was a message-id
	NS, Op string
	params *ncElem           // the operation with everything but <config>
	config []*yData          // what <config> holds
	where  string            // the parameter <config> was in: "" (edit-config), "source"
	ops    map[*yData]ncOp   //
	bad    error             // what is wrong with the operation; the rest is still known
	has    map[string]string // attributes by name (tests)
}

type ncReader struct {
	dec  *xml.Decoder
	mods map[string]*yModule
	n    int
	rpc  *ncRPC
}

// parseNCHello returns the client's capabilities.
func parseNCHello(msg string) ([]string, error) {
	r := &ncReader{dec: xml.NewDecoder(strings.NewReader(msg))}
	t, pfx, err := r.root()
	if err != nil {
		return nil, err
	}
	if t.Name.Space != ncBase || t.Name.Local != "hello" {
		return nil, errors.New("the first message must be <hello>")
	}
	e, err := r.elem(t, pfx, 0)
	if err != nil {
		return nil, err
	}
	if e.kid("session-id") != nil {
		return nil, errors.New("a client's <hello> must not have a session-id")
	}
	var caps []string
	if c := e.kid("capabilities"); c != nil {
		for _, k := range c.Kids {
			if k.Name == "capability" {
				caps = append(caps, strings.TrimSpace(k.Text))
			}
		}
	}
	return caps, nil
}

// root skips to the first element.
func (r *ncReader) root() (xml.StartElement, map[string]string, error) {
	for {
		t, err := r.dec.Token()
		if err != nil {
			return xml.StartElement{}, nil, ySyntax(err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return xml.StartElement{}, nil, yErr(400, "malformed-message", "", "document type declarations are not accepted")
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return xml.StartElement{}, nil, yErr(400, "malformed-message", "", "text outside of an element")
			}
		case xml.StartElement:
			t = t.Copy()
			return t, yPrefixes(nil, t), nil
		}
	}
}

// parseNCRPC reads a request. The error is for a message that is no <rpc> at all; what is
// wrong inside is in bad.
func parseNCRPC(msg string, sch *yangSchema) (*ncRPC, error) {
	r := &ncReader{dec: xml.NewDecoder(strings.NewReader(msg)), mods: sch.mods, rpc: &ncRPC{ops: map[*yData]ncOp{}}}
	t, pfx, err := r.root()
	if err != nil {
		return nil, err
	}
	if t.Name.Space != ncBase || t.Name.Local != "rpc" {
		return nil, yErr(400, "unknown-element", "", "the message must be <rpc xmlns=%q>, not <%.60s>", ncBase, t.Name.Local)
	}
	rpc := r.rpc
	rpc.attributes(t, pfx)
	for {
		t, err := r.dec.Token()
		if err != nil {
			return nil, ySyntax(err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, yErr(400, "malformed-message", "", "document type declarations are not accepted")
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, yErr(400, "malformed-message", "", "text in <rpc>")
			}
		case xml.StartElement:
			t = t.Copy()
			if rpc.Op != "" {
				return nil, yErr(400, "malformed-message", "", "more than one operation in <rpc>")
			}
			rpc.NS, rpc.Op = t.Name.Space, t.Name.Local
			rpc.params, err = r.params(t, yPrefixes(pfx, t), sch, 0)
			var ye *yError
			if errors.As(err, &ye) && ye.Tag != "malformed-message" {
				rpc.bad = err // the message may go on; it is not needed
				return rpc, nil
			}
			if err != nil {
				return nil, err
			}
		case xml.EndElement:
			if rpc.Op == "" {
				rpc.bad = yErr(400, "missing-element", "", "<rpc> has no operation")
			}
			for { // nothing may follow
				t, err := r.dec.Token()
				if errors.Is(err, io.EOF) {
					return rpc, nil
				}
				if err != nil {
					return nil, ySyntax(err)
				}
				if c, ok := t.(xml.CharData); !ok || strings.TrimSpace(string(c)) != "" {
					return nil, yErr(400, "malformed-message", "", "something follows </rpc>")
				}
			}
		}
	}
}

// attributes keeps those of <rpc>: the reply has them all (RFC 6241 section 4.1).
func (rpc *ncRPC) attributes(t xml.StartElement, pfx map[string]string) {
	byNS := map[string]string{}
	for p, ns := range pfx {
		if p != "" && (byNS[ns] == "" || p < byNS[ns]) {
			byNS[ns] = p
		}
	}
	rpc.has = map[string]string{}
	var b strings.Builder
	for _, a := range t.Attr {
		name := a.Name.Local
		switch {
		case a.Name.Space == "" && name == "xmlns":
			continue // the reply has its own
		case a.Name.Space == "xmlns":
			name = "xmlns:" + name
		case a.Name.Space != "":
			p := byNS[a.Name.Space]
			if p == "" {
				continue // an undeclared prefix
			}
			name = p + ":" + name
		}
		if _, twice := rpc.has[name]; twice || b.Len() > 8192 {
			continue
		}
		rpc.has[name] = a.Value
		rpc.id = rpc.id || name == "message-id"
		b.WriteString(" " + name + `="`)
		yXMLText(&b, a.Value)
		b.WriteByte('"')
	}
	rpc.attrs = b.String()
}

func (r *ncReader) elem(t xml.StartElement, pfx map[string]string, depth int) (*ncElem, error) {
	return r.params(t, pfx, nil, depth)
}

// params reads an element with everything in it; with a schema, <config> becomes data.
func (r *ncReader) params(t xml.StartElement, pfx map[string]string, sch *yangSchema, depth int) (*ncElem, error) {
	if r.n++; r.n > ncMaxElems || depth > yMaxDepth {
		return nil, yErr(413, "too-big", "", "too many elements, or too deep inside each other")
	}
	e := &ncElem{NS: t.Name.Space, Name: t.Name.Local, pfx: pfx}
	for _, a := range t.Attr {
		if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
			e.Attrs = append(e.Attrs, a)
		}
	}
	var text strings.Builder
	for {
		t, err := r.dec.Token()
		if err != nil {
			return nil, ySyntax(err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, yErr(400, "malformed-message", "", "document type declarations are not accepted")
		case xml.CharData:
			text.Write(t)
		case xml.StartElement:
			t = t.Copy()
			in := yPrefixes(pfx, t)
			if sch != nil && t.Name.Local == "config" && t.Name.Space == ncBase {
				if r.rpc.config != nil {
					return nil, yErr(400, "bad-element", "", "<config> is there twice")
				}
				if depth > 0 {
					r.rpc.where = e.Name
				}
				if err := r.config(sch, t, in); err != nil {
					return nil, err
				}
				e.Kids = append(e.Kids, &ncElem{NS: ncBase, Name: "config"})
				continue
			}
			k, err := r.params(t, in, sch, depth+1)
			if err != nil {
				return nil, err
			}
			e.Kids = append(e.Kids, k)
		case xml.EndElement:
			if e.Text = text.String(); len(e.Kids) > 0 {
				if strings.TrimSpace(e.Text) != "" {
					return nil, yErr(400, "bad-element", "", "<%.60s> has text next to elements", e.Name)
				}
				e.Text = ""
			}
			return e, nil
		}
	}
}

// config reads <config>: elements of the models with the attributes of an edit.
func (r *ncReader) config(sch *yangSchema, t xml.StartElement, pfx map[string]string) error {
	x := &yXMLReader{dec: r.dec, ns: map[string]string{}, ops: r.rpc.ops}
	for _, m := range sch.mods {
		x.ns[m.NS] = m.Name
	}
	for _, a := range t.Attr {
		if a.Name.Space == ncBase && a.Name.Local == "operation" {
			return yErr(400, "bad-attribute", "", "<config> itself takes no operation: use default-operation")
		}
	}
	ds, _, err := x.content(sch.root, pfx, 1)
	if err != nil {
		return err
	}
	r.rpc.config = ds
	if ds == nil {
		r.rpc.config = []*yData{}
	}
	return nil
}

// ncAttributes reads the attributes of an element in an edit (called by yXMLReader).
func ncAttributes(n *yNode, t xml.StartElement, pfx map[string]string) (ncOp, error) {
	op := ncOp{pfx: pfx}
	bad := func(a xml.Attr) error {
		return &yError{Code: 400, Tag: "bad-attribute", Path: n.path(), Elem: n.Name, Attr: a.Name.Local, Msg: fmt.Sprintf("%s: %.40s=%.80q is not possible", n.Name, a.Name.Local, a.Value)}
	}
	for _, a := range t.Attr {
		switch {
		case a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns":
		case a.Name.Space == ncBase && a.Name.Local == "operation":
			if !slices.Contains([]string{"merge", "replace", "create", "delete", "remove"}, a.Value) {
				return op, bad(a)
			}
			op.op = a.Value
		case a.Name.Space == ncYangNS && a.Name.Local == "insert":
			if !slices.Contains([]string{"first", "last", "before", "after"}, a.Value) || !n.ByUser {
				return op, bad(a)
			}
			op.insert = a.Value
		case a.Name.Space == ncYangNS && a.Name.Local == "key" && n.Kind == yList:
			op.key = a.Value
		case a.Name.Space == ncYangNS && a.Name.Local == "value" && n.Kind == yLeafList:
			op.value = a.Value
		default:
			return op, &yError{Code: 400, Tag: "unknown-attribute", Path: n.path(), Elem: n.Name, Attr: a.Name.Local, Msg: fmt.Sprintf("%s: the attribute %.60s is not supported here", n.Name, a.Name.Local)}
		}
	}
	if (op.insert == "before" || op.insert == "after") != (op.key != "" || op.value != "") {
		return op, &yError{Code: 400, Tag: "missing-attribute", Path: n.path(), Elem: n.Name, Attr: "key", Msg: n.Name + ": insert=before and insert=after go with the attribute key (or value, for a leaf-list), others do not"}
	}
	return op, nil
}

// ---------------------------------------------------------------- subtree filters (RFC 6241 section 6)

type ncMark map[*yData]bool // true: with everything below it

// ncFilter returns what a filter selects of a tree.
func ncFilter(filter []*ncElem, root *yData, mods map[string]*yModule) *yData {
	m := ncMark{}
	m.mark(filter, root, mods)
	return m.pick(root)
}

// is reports whether a filter element names a node. One without a namespace, or in that of
// NETCONF itself, which it inherits when the client forgot it, stands for any.
func (e *ncElem) is(n *yNode, mods map[string]*yModule) bool {
	return e.Name == n.Name && len(e.Attrs) == 0 && (e.NS == "" || e.NS == ncBase || mods[n.Mod] != nil && mods[n.Mod].NS == e.NS)
}

func (e *ncElem) selects() bool { return len(e.Kids) == 0 && strings.TrimSpace(e.Text) == "" }
func (e *ncElem) matches() bool { return len(e.Kids) == 0 && strings.TrimSpace(e.Text) != "" }

// value is the text of a match in the canonical form of a leaf.
func (e *ncElem) value(n *yNode, mods map[string]*yModule) string {
	v := strings.TrimSpace(e.Text)
	if n.Type.Base == "identityref" {
		if p, name, ok := strings.Cut(v, ":"); ok {
			for _, m := range mods {
				if m.NS == e.pfx[p] {
					v = m.Name + ":" + name
				}
			}
		}
	}
	if c, err := n.Type.parse(v); err == nil {
		return c
	}
	return v
}

// mark notes what siblings of a filter select below d, and reports whether it is anything.
func (m ncMark) mark(fs []*ncElem, d *yData, mods map[string]*yModule) bool {
	only := true // content matches alone select the whole element
	for _, f := range fs {
		if !f.matches() {
			only = false
			continue
		}
		if !slices.ContainsFunc(d.Kids, func(k *yData) bool {
			return (k.N.Kind == yLeaf || k.N.Kind == yLeafList) && f.is(k.N, mods) && k.V == f.value(k.N, mods)
		}) {
			return false
		}
	}
	if only {
		if len(fs) > 0 && d.N.Parent != nil {
			m[d] = true
		}
		return len(fs) > 0
	}
	found := false
	for _, k := range d.Kids {
		for _, f := range fs {
			if !f.is(k.N, mods) {
				continue
			}
			switch {
			case f.selects() || f.matches() && k.V == f.value(k.N, mods):
				m[k] = true
				found = true
			case len(f.Kids) > 0 && len(k.Kids) > 0 && m.mark(f.Kids, k, mods):
				m[k] = m[k] // at least in part
				found = true
			}
		}
	}
	return found
}

// pick copies what is marked, with the keys of the entries it is in.
func (m ncMark) pick(d *yData) *yData {
	out := &yData{N: d.N, V: d.V}
	for _, k := range d.Kids {
		whole, some := m[k]
		switch {
		case whole:
			out.Kids = append(out.Kids, k)
		case some:
			out.Kids = append(out.Kids, m.pick(k))
		case d.N.isKey(k.N) && d.N.Parent != nil:
			out.Kids = append(out.Kids, k)
		}
	}
	return out
}

// ---------------------------------------------------------------- errors

// ncErrorXML is an <rpc-error>.
func ncErrorXML(b *strings.Builder, err error) {
	var e *yError
	if !errors.As(err, &e) {
		e = yErr(500, "operation-failed", "", "%v", err)
		e.App = true
	}
	typ := orStr(e.Type, map[bool]string{false: "protocol", true: "application"}[e.App])
	b.WriteString("<rpc-error>\n<error-type>" + typ + "</error-type>\n<error-tag>" + e.Tag + "</error-tag>\n<error-severity>error</error-severity>\n")
	if e.Path != "" {
		if p, ns := ncErrorPath(e.Path); p != "" {
			b.WriteString("<error-path" + ns + ">")
			yXMLText(b, p)
			b.WriteString("</error-path>\n")
		}
	}
	msg := strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, e.Msg), "?")
	b.WriteString(`<error-message xml:lang="en">`)
	yXMLText(b, msg)
	b.WriteString("</error-message>\n")
	info := func(name, v string) {
		if v != "" {
			b.WriteString("<" + name + ">")
			yXMLText(b, v)
			b.WriteString("</" + name + ">\n")
		}
	}
	if e.Elem != "" || e.Attr != "" || e.Session != "" || e.BadNS != "" {
		b.WriteString("<error-info>\n")
		info("bad-attribute", e.Attr)
		info("bad-element", e.Elem)
		info("bad-namespace", e.BadNS)
		info("session-id", e.Session)
		b.WriteString("</error-info>\n")
	}
	b.WriteString("</rpc-error>\n")
}

// ncErrorPath turns a schema path with module names into one with prefixes.
func ncErrorPath(path string) (p, ns string) {
	mods := yangSchemaOf().mods
	seen := map[string]bool{}
	pre := ""
	for _, s := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if mod, name, ok := strings.Cut(s, ":"); ok {
			m := mods[mod]
			if m == nil {
				return "", ""
			}
			pre, s = m.Prefix, name
			if !seen[pre] {
				seen[pre] = true
				ns += " xmlns:" + pre + `="` + m.NS + `"`
			}
		}
		p += "/" + pre + ":" + s
	}
	return p, ns
}
