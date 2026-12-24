package main

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// The XML encoding of YANG data (RFC 7950). encoding/xml resolves no external entities;
// document type declarations are refused all the same.

type yXMLReader struct {
	dec *xml.Decoder
	ns  map[string]string // namespace -> module
	n   int
	ops map[*yData]ncOp // NETCONF: what the attributes of the elements say (netconf_msg.go)
}

// parseYXML reads a body of one element that is a child of parent.
func parseYXML(body string, parent *yNode, mods map[string]*yModule) ([]*yData, error) {
	r := &yXMLReader{dec: xml.NewDecoder(strings.NewReader(body)), ns: map[string]string{}}
	for _, m := range mods {
		r.ns[m.NS] = m.Name
	}
	var out []*yData
	found := false
	for {
		t, err := r.dec.Token()
		if errors.Is(err, io.EOF) && found {
			return out, nil
		}
		if err != nil {
			return nil, ySyntax(err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, yErr(400, "malformed-message", "", "document type declarations are not accepted")
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return nil, yErr(400, "malformed-message", "", "text outside of an element")
			}
		case xml.StartElement:
			if found {
				return nil, yErr(400, "malformed-message", "", "the body must be one element")
			}
			found = true
			d, err := r.element(parent, t, yPrefixes(nil, t), 0)
			if err != nil {
				return nil, err
			}
			out = []*yData{d}
		}
	}
}

// yPrefixes are the namespace prefixes in scope inside an element: identity values use them.
func yPrefixes(outer map[string]string, t xml.StartElement) map[string]string {
	pfx := outer
	for _, a := range t.Attr {
		if a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns" {
			next := map[string]string{}
			for k, v := range pfx {
				next[k] = v
			}
			name := a.Name.Local
			if a.Name.Space == "" {
				name = ""
			}
			next[name] = a.Value
			pfx = next
		}
	}
	return pfx
}

func (r *yXMLReader) element(parent *yNode, t xml.StartElement, pfx map[string]string, depth int) (*yData, error) {
	if depth > yMaxDepth {
		return nil, yErr(400, "too-big", "", "the body is nested more than %d levels", yMaxDepth)
	}
	if r.n++; r.n > yMaxNodes {
		return nil, yErr(413, "too-big", "", "the body has more than %d elements", yMaxNodes)
	}
	mod := r.ns[t.Name.Space]
	if mod == "" {
		e := yErr(400, "unknown-namespace", parent.path(), "%.60s: unknown namespace %.120q", t.Name.Local, t.Name.Space)
		e.Elem, e.BadNS = t.Name.Local, t.Name.Space
		return nil, e
	}
	for _, a := range t.Attr {
		if r.ops == nil && a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
			return nil, yErr(400, "unknown-attribute", parent.path(), "%.60s: the attribute %.60s is not supported", t.Name.Local, a.Name.Local)
		}
	}
	n, err := yChild(parent, mod+":"+t.Name.Local, true)
	if err != nil {
		return nil, err
	}
	d := &yData{N: n}
	var op ncOp
	if r.ops != nil {
		if op, err = ncAttributes(n, t, pfx); err != nil {
			return nil, err
		}
		if op.op != "" || op.insert != "" {
			r.ops[d] = op
		}
	}
	kids, text, err := r.content(n, pfx, depth+1)
	if err != nil {
		return nil, err
	}
	if n.Kind == yLeaf && (op.op == "delete" || op.op == "remove") && strings.TrimSpace(text) == "" {
		return d, nil // which value it has does not matter
	}
	if n.Kind == yContainer || n.Kind == yList {
		d.Kids = kids
		return d, d.checkKeys()
	}
	if n.Type.Base != "string" {
		text = strings.TrimSpace(text)
	}
	if n.Type.Base == "identityref" {
		if p, name, ok := strings.Cut(text, ":"); ok {
			text = r.ns[pfx[p]] + ":" + name
		}
	}
	if d.V, err = n.Type.parse(text); err != nil {
		return nil, yErr(400, "invalid-value", n.path(), "%s: %v", n.Name, err)
	}
	return d, nil
}

// content reads up to the end of the current element.
func (r *yXMLReader) content(n *yNode, pfx map[string]string, depth int) ([]*yData, string, error) {
	var out []*yData
	var text strings.Builder
	inner := n.Kind == yContainer || n.Kind == yList
	for {
		t, err := r.dec.Token()
		if err != nil {
			return nil, "", ySyntax(err)
		}
		switch t := t.(type) {
		case xml.Directive:
			return nil, "", yErr(400, "malformed-message", "", "document type declarations are not accepted")
		case xml.CharData:
			if inner && strings.TrimSpace(string(t)) != "" {
				return nil, "", yErr(400, "bad-element", n.path(), "%s: text where elements belong", n.Name)
			}
			text.Write(t)
		case xml.StartElement:
			if !inner {
				return nil, "", yErr(400, "bad-element", n.path(), "%s: an element inside a value", n.Name)
			}
			d, err := r.element(n, t, yPrefixes(pfx, t), depth)
			if err != nil {
				return nil, "", err
			}
			if d.N.Kind == yContainer || d.N.Kind == yLeaf {
				for _, o := range out {
					if o.N == d.N {
						return nil, "", yErr(400, "bad-element", d.N.path(), "%s is there twice", d.N.Name)
					}
				}
			}
			out = append(out, d)
		case xml.EndElement:
			return yGroup(out), text.String(), yUniqueAll(out)
		}
	}
}

// yGroup puts the entries of each list next to each other: XML allows them mixed.
func yGroup(ds []*yData) []*yData {
	var out []*yData
	done := map[*yNode]bool{}
	for i, d := range ds {
		if done[d.N] {
			continue
		}
		done[d.N] = true
		for _, e := range ds[i:] {
			if e.N == d.N {
				out = append(out, e)
			}
		}
	}
	return out
}

func yUniqueAll(ds []*yData) error {
	groups := map[*yNode][]*yData{}
	for _, d := range ds {
		if d.N.Kind == yList || d.N.Kind == yLeafList {
			groups[d.N] = append(groups[d.N], d)
		}
	}
	for _, g := range groups {
		if err := yUnique(g); err != nil {
			return err
		}
	}
	return nil
}

func yXMLText(b *strings.Builder, s string) { _ = xml.EscapeText(b, []byte(s)) }

// writeYXML writes elements; mod is the module whose namespace is the default one here.
func writeYXML(b *strings.Builder, ds []*yData, mod string, mods map[string]*yModule, indent string) {
	for _, d := range ds {
		b.WriteString(indent + "<" + d.N.Name)
		if d.N.Mod != mod {
			b.WriteString(` xmlns="`)
			yXMLText(b, mods[d.N.Mod].NS)
			b.WriteByte('"')
		}
		if d.N.Kind == yLeaf || d.N.Kind == yLeafList {
			v := d.V
			if id, name, ok := strings.Cut(v, ":"); ok && d.N.Type.Base == "identityref" && mods[id] != nil {
				b.WriteString(` xmlns:id="`)
				yXMLText(b, mods[id].NS)
				b.WriteByte('"')
				v = "id:" + name
			}
			if v == "" {
				b.WriteString("/>\n")
				continue
			}
			b.WriteByte('>')
			yXMLText(b, v)
			b.WriteString("</" + d.N.Name + ">\n")
			continue
		}
		if len(d.Kids) == 0 {
			b.WriteString("/>\n")
			continue
		}
		b.WriteString(">\n")
		writeYXML(b, d.Kids, d.N.Mod, mods, indent+"  ")
		b.WriteString(indent + "</" + d.N.Name + ">\n")
	}
}
