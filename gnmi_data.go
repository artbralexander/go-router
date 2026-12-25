package main

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// gNMI's view of the YANG data (yang_*.go): paths with wildcards, what they select, the
// difference between two selections, values in JSON and as scalars, and the edit that a
// Set makes. No I/O and no router here.

// ---------------------------------------------------------------- paths

// gnmiStep is one element of a path. at holds the schema nodes it can mean, each with the
// values its keys must have; a key that the path leaves out, or gives as "*", is open.
type gnmiStep struct {
	deep bool // "...": any number of levels
	at   map[*yNode][]telPred
}

func (st gnmiStep) match(d *yData) bool {
	preds, ok := st.at[d.N]
	if !ok {
		return false
	}
	for _, p := range preds {
		if k := d.kid(p.n.Name); k == nil || k.V != p.val {
			return false
		}
	}
	return true
}

// gnmiJoin puts a prefix in front of a path.
func gnmiJoin(prefix, p gnmiPath) (gnmiPath, error) {
	out := gnmiPath{Origin: p.Origin, Target: prefix.Target, Elem: append(slices.Clone(prefix.Elem), p.Elem...)}
	switch {
	case p.Target != "":
		return out, grpcErr(grpcInvalid, "\"target\" belongs in the prefix only")
	case prefix.Origin != "" && p.Origin != "":
		return out, grpcErr(grpcInvalid, "\"origin\" is in the prefix and in the path: give it once")
	case prefix.Origin != "":
		out.Origin = prefix.Origin
	}
	if len(out.Elem) > gnmiMaxElems {
		return out, grpcErr(grpcInvalid, "a path has at most %d elements", gnmiMaxElems)
	}
	return out, nil
}

// gnmiKids are the children that a name means: with a module, of the parent's module, or
// of whichever single module has it.
func gnmiKids(n *yNode, name string) ([]*yNode, error) {
	mod, local, ok := strings.Cut(name, ":")
	if !ok {
		mod, local = "", name
	}
	var out []*yNode
	for _, k := range n.Kids {
		switch {
		case k.Off:
		case name == "*", k.Name == local && k.Mod == mod:
			out = append(out, k)
		case k.Name == local && mod == "":
			if k.Mod == n.Mod {
				return []*yNode{k}, nil
			}
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, grpcErr(grpcInvalid, "there is no %.80q in %s", name, orStr(n.path(), "the data"))
	}
	if len(out) > 1 && name != "*" {
		return nil, grpcErr(grpcInvalid, "%.80q in %s is in several modules: write %s", name, orStr(n.path(), "the data"), out[0].Mod+":"+out[0].Name)
	}
	return out, nil
}

// gnmiResolve checks a path against the schema. wild permits wildcards.
func gnmiResolve(p gnmiPath, wild bool) ([]gnmiStep, error) {
	sch := yangSchemaOf()
	first := ""
	switch {
	case p.Origin == "", p.Origin == "rfc7951":
	case p.Origin == "cli":
		return nil, grpcErr(grpcUnimpl, "origin \"cli\" is not supported")
	case sch.mods[p.Origin] != nil:
		first = p.Origin + ":"
	default:
		return nil, grpcErr(grpcInvalid, "unknown origin %.80q: leave it out, or give rfc7951 or the module of the first element", p.Origin)
	}
	at := []*yNode{sch.root}
	var out []gnmiStep
	deep := false
	for i, e := range p.Elem {
		if (e.Name == "*" || e.Name == "...") && !wild {
			return nil, grpcErr(grpcInvalid, "a wildcard cannot say what to change")
		}
		if e.Name == "..." {
			if deep || len(e.Keys) > 0 {
				return nil, grpcErr(grpcInvalid, "\"...\" can be in a path once, and has no keys")
			}
			deep = true
			var all []*yNode
			var walk func(n *yNode)
			walk = func(n *yNode) {
				all = append(all, n)
				if n.Kind == yList && len(n.Keys) == 0 {
					return
				}
				for _, k := range n.Kids {
					if !k.Off {
						walk(k)
					}
				}
			}
			for _, n := range at {
				walk(n)
			}
			at, out = all, append(out, gnmiStep{deep: true})
			continue
		}
		name := e.Name
		if i == 0 && first != "" && name != "*" && !strings.Contains(name, ":") {
			name = first + name
		}
		st := gnmiStep{at: map[*yNode][]telPred{}}
		var next []*yNode
		var why error
		for _, n := range at {
			if n.Kind == yList && len(n.Keys) == 0 { // several entries would have one path
				why = grpcErr(grpcInvalid, "the entries of %s have no keys: ask for the whole list", n.path())
				continue
			}
			kids, err := gnmiKids(n, name)
			if err != nil {
				why = err
				continue
			}
			for _, k := range kids {
				preds, err := gnmiKeys(k, e.Keys, wild)
				if err != nil {
					why = err
					continue
				}
				if _, there := st.at[k]; !there {
					next = append(next, k)
				}
				st.at[k] = preds
			}
		}
		if len(next) == 0 {
			if why == nil {
				why = grpcErr(grpcInvalid, "there is nothing below %s", at[0].path())
			}
			return nil, why
		}
		at, out = next, append(out, st)
	}
	return out, nil
}

func gnmiKeys(n *yNode, keys map[string]string, wild bool) ([]telPred, error) {
	var out []telPred
	for name, v := range keys {
		local := name
		if m, l, ok := strings.Cut(name, ":"); ok && m == n.Mod {
			local = l
		}
		if n.Kind != yList || !slices.Contains(n.Keys, local) {
			return nil, grpcErr(grpcInvalid, "%s has no key %.80q", n.path(), name)
		}
		if v == "*" {
			if !wild {
				return nil, grpcErr(grpcInvalid, "a wildcard cannot say what to change")
			}
			continue
		}
		k := n.named(local)
		v, err := k.Type.parse(v)
		if err != nil {
			return nil, grpcErr(grpcInvalid, "%s: key %s: %v", n.path(), local, err)
		}
		out = append(out, telPred{k, v})
	}
	return out, nil
}

// gnmiWant are the names a path begins with, for yangData.build.
func gnmiWant(steps []gnmiStep) []string {
	var out []string
	for _, st := range steps {
		if st.deep || len(st.at) != 1 {
			break
		}
		for n := range st.at {
			out = append(out, n.Name)
		}
	}
	return out
}

// ---------------------------------------------------------------- selections

// gnmiSel is the part of a data tree that a path selects: d as a whole, or what kids say.
type gnmiSel struct {
	d    *yData
	full bool
	kids []*gnmiSel
}

// gnmiSelect walks the tree once. hit is called with the path of each match, the root
// left out.
func gnmiSelect(root *yData, steps []gnmiStep, hit func(path []*yData)) *gnmiSel {
	var walk func(d *yData, states [][]gnmiStep, path []*yData) *gnmiSel
	walk = func(d *yData, states [][]gnmiStep, path []*yData) *gnmiSel {
		for i := 0; i < len(states); i++ { // "..." may also stand for nothing
			if s := states[i]; len(s) > 0 && s[0].deep {
				states = append(states, s[1:])
			}
		}
		for _, s := range states {
			if len(s) == 0 {
				if hit != nil {
					hit(slices.Clone(path))
				}
				return &gnmiSel{d: d, full: true}
			}
		}
		out := &gnmiSel{d: d}
		for _, k := range d.Kids {
			var next [][]gnmiStep
			for _, s := range states {
				if s[0].deep {
					next = append(next, s)
				} else if s[0].match(k) {
					next = append(next, s[1:])
				}
			}
			if len(next) > 0 {
				if s := walk(k, next, append(path, k)); s != nil {
					out.kids = append(out.kids, s)
				}
			}
		}
		if len(out.kids) == 0 && len(path) > 0 {
			return nil
		}
		return out
	}
	return walk(root, [][]gnmiStep{steps}, nil)
}

// gnmiUnit is what an update of gNMI can hold: a leaf, or all the entries of a leaf-list or
// of a list without keys, whose entries no path can name.
type gnmiUnit struct {
	path []*yData // the last one stands for all of ds
	ds   []*yData
}

func gnmiGrouped(n *yNode) bool { return n.Kind == yLeafList || n.Kind == yList && len(n.Keys) == 0 }

func gnmiInner(n *yNode) bool { return n.Kind == yContainer || n.Kind == yList && len(n.Keys) > 0 }

// gnmiGroups gives the children that are units, in order.
func gnmiGroups(kids []*yData) (order []*yNode, of map[*yNode][]*yData) {
	of = map[*yNode][]*yData{}
	for _, k := range kids {
		if gnmiInner(k.N) {
			continue
		}
		if of[k.N] == nil {
			order = append(order, k.N)
		}
		of[k.N] = append(of[k.N], k)
	}
	return order, of
}

// leaves calls f for every unit of a selection.
func (s *gnmiSel) leaves(path []*yData, f func(gnmiUnit)) {
	if s.full {
		if len(path) > 0 && !gnmiInner(s.d.N) {
			f(gnmiUnit{slices.Clone(path), []*yData{s.d}})
			return
		}
		gnmiLeaves(s.d, path, f)
		return
	}
	var kids []*yData
	for _, k := range s.kids {
		if k.full {
			kids = append(kids, k.d)
		}
	}
	order, of := gnmiGroups(kids) // selected values of one leaf-list belong together
	for _, n := range order {
		f(gnmiUnit{append(slices.Clone(path), of[n][0]), of[n]})
	}
	for _, k := range s.kids {
		if gnmiInner(k.d.N) || !k.full {
			k.leaves(append(path, k.d), f)
		}
	}
}

func gnmiLeaves(d *yData, path []*yData, f func(gnmiUnit)) {
	order, of := gnmiGroups(d.Kids)
	for _, n := range order {
		f(gnmiUnit{append(slices.Clone(path), of[n][0]), of[n]})
	}
	for _, k := range d.Kids {
		if gnmiInner(k.N) {
			gnmiLeaves(k, append(path, k), f)
		}
	}
}

// parts makes the children of a selected element selections too, so that one walk compares
// both kinds.
func (s *gnmiSel) parts() []*gnmiSel {
	if !s.full {
		return s.kids
	}
	out := make([]*gnmiSel, len(s.d.Kids))
	for i, k := range s.d.Kids {
		out[i] = &gnmiSel{d: k, full: true}
	}
	return out
}

// gnmiDiff calls gone for each element that is not there any more, and f for each unit
// that is new or has another value.
func gnmiDiff(old, now *gnmiSel, path []*yData, gone func(path []*yData), f func(gnmiUnit)) {
	split := func(s *gnmiSel) (units []*yData, inner map[yID]*gnmiSel, order []*gnmiSel) {
		inner = map[yID]*gnmiSel{}
		for _, k := range s.parts() {
			if gnmiInner(k.d.N) {
				inner[k.d.id()] = k
				order = append(order, k)
			} else {
				units = append(units, k.d)
			}
		}
		return units, inner, order
	}
	ou, oi, oo := split(old)
	nu, ni, no := split(now)
	oldOrder, was := gnmiGroups(ou)
	order, is := gnmiGroups(nu)
	at := func(d *yData) []*yData { return append(slices.Clone(path), d) }
	for _, n := range oldOrder {
		if is[n] == nil {
			gone(at(was[n][0]))
		}
	}
	for _, k := range oo {
		if ni[k.d.id()] == nil {
			gone(at(k.d))
		}
	}
	for _, n := range order {
		if !slices.EqualFunc(was[n], is[n], (*yData).equal) {
			f(gnmiUnit{at(is[n][0]), is[n]})
		}
	}
	for _, k := range no {
		if o := oi[k.d.id()]; o == nil {
			k.leaves(at(k.d), f)
		} else {
			gnmiDiff(o, k, at(k.d), gone, f)
		}
	}
}

// ---------------------------------------------------------------- encoding

// encodeGNMIData writes the path of an element. all: the last one is a list or leaf-list as
// a whole.
func encodeGNMIData(path []*yData, all bool) []byte {
	var w pbWriter
	for i, d := range path {
		var keys []string
		if d.N.Kind == yList && !(all && i == len(path)-1) {
			keys = d.N.Keys
		}
		w.bytes(3, encodeGNMIElem(d.N.qname(), keys, d.leaf))
	}
	return w.b
}

// gnmiJSONText is the value of an element, or of all entries of a list, as RFC 7951 has it.
func gnmiJSONText(n *yNode, ds []*yData) string {
	var b strings.Builder
	leaf := func(d *yData) {
		switch {
		case n.Type.Base == "empty":
			b.WriteString("[null]")
		case n.Type.bare():
			b.WriteString(d.V)
		default:
			yJSONString(&b, d.V)
		}
	}
	switch {
	case n.Kind == yLeaf:
		leaf(ds[0])
	case gnmiGrouped(n):
		b.WriteByte('[')
		for i, d := range ds {
			if i > 0 {
				b.WriteByte(',')
			}
			if n.Kind == yLeafList {
				leaf(d)
			} else {
				writeYJSON(&b, d.Kids, "", "")
			}
		}
		b.WriteByte(']')
	default:
		writeYJSON(&b, ds[0].Kids, "", "") // each top-level member with its module
	}
	return b.String()
}

// gnmiTyped is a TypedValue. What is not made of simple values is JSON in any encoding.
func gnmiTyped(n *yNode, ds []*yData, enc int) []byte {
	var w pbWriter
	switch {
	case enc == gnmiProto && n.Kind == yLeaf:
		return gnmiScalar(n.Type, ds[0].V)
	case enc == gnmiProto && n.Kind == yLeafList:
		var a pbWriter
		for _, d := range ds {
			a.bytes(1, gnmiScalar(n.Type, d.V))
		}
		w.bytes(8, a.b)
	case enc == gnmiJSON:
		w.string(10, gnmiJSONText(n, ds))
	default:
		w.string(11, gnmiJSONText(n, ds))
	}
	return w.b
}

func encodeGNMIUpdate(path []*yData, ds []*yData, enc int) []byte {
	n := yangSchemaOf().root
	if len(path) > 0 {
		n = path[len(path)-1].N
	}
	var w pbWriter
	w.bytes(1, encodeGNMIData(path, gnmiGrouped(n)))
	w.bytes(3, gnmiTyped(n, ds, enc))
	return w.b
}

// ---------------------------------------------------------------- Set

// gnmiReadJSON reads the value for a node: what stands behind its name in RFC 7951. One
// entry of a list is an object; a list as a whole is an array.
func gnmiReadJSON(n *yNode, body []byte, entry, loose bool) ([]*yData, error) {
	r := &yJSONReader{dec: json.NewDecoder(strings.NewReader(string(body))), loose: loose}
	r.dec.UseNumber()
	var out []*yData
	var err error
	if entry || n.Kind == yContainer {
		t, terr := r.dec.Token()
		if terr != nil {
			return nil, ySyntax(terr)
		}
		if t != json.Delim('{') {
			return nil, yErr(400, "invalid-value", n.path(), "%s: must be an object", n.Name)
		}
		d := &yData{N: n}
		d.Kids, err = r.object(n, n.Parent == nil, 0)
		out = []*yData{d}
	} else {
		out, err = r.value(n, 0)
	}
	if err != nil {
		return nil, err
	}
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, yErr(400, "malformed-message", "", "there is something after the JSON value")
	}
	return out, nil
}

func gnmiValues(n *yNode, v gnmiValue, entry bool) ([]*yData, error) {
	if v.Kind == "json" || v.Kind == "ietf" {
		return gnmiReadJSON(n, v.JSON, entry, v.Kind == "json")
	}
	if n.Kind != yLeafList && (n.Kind != yLeaf || v.Kind == "list") {
		return nil, grpcErr(grpcInvalid, "%s: a scalar cannot be its value: send json_ietf_val", orStr(n.path(), "/"))
	}
	var out []*yData
	for _, s := range v.Scalar {
		if n.Type.Base == "empty" && s == "true" {
			s = ""
		}
		s, err := n.Type.parse(s)
		if err != nil {
			return nil, yErr(400, "invalid-value", n.path(), "%s: %v", n.Name, err)
		}
		out = append(out, &yData{N: n, V: s})
	}
	return out, yUnique(out)
}

// gnmiChange carries out one operation on a configuration tree. Elements above the target
// that do not exist are created, as the specification wants.
func gnmiChange(root *yData, o gnmiOp) error {
	steps, err := gnmiResolve(o.Path, o.Op == gnmiDelete)
	if err != nil {
		return err
	}
	if o.Op == gnmiDelete {
		return gnmiRemove(root, steps)
	}
	src := &yData{N: root.N}
	above, at := (*yData)(nil), src
	entry, preds := false, []telPred(nil)
	for i, st := range steps {
		var n *yNode
		for n, preds = range st.at {
		}
		if n.State {
			return yStateErr(n)
		}
		entry = n.Kind == yList && len(preds) == len(n.Keys)
		if n.Kind == yList && !entry && (len(preds) > 0 || i < len(steps)-1) {
			return grpcErr(grpcInvalid, "%s: say which entry: give the keys %s", n.path(), strings.Join(n.Keys, ", "))
		}
		d := &yData{N: n}
		for _, k := range n.Keys { // all or none, in the schema's order
			for _, p := range preds {
				if p.n.Name == k {
					d.Kids = append(d.Kids, &yData{N: p.n, V: p.val})
				}
			}
		}
		at.Kids = append(at.Kids, d)
		above, at = at, d
	}
	vals, err := gnmiValues(at.N, o.Val, entry)
	if err != nil {
		return err
	}
	if above != nil && above.N.isKey(at.N) {
		if len(vals) != 1 || above.leaf(at.N.Name) != vals[0].V {
			return grpcErr(grpcInvalid, "%s is the key of its entry and cannot change", at.N.path())
		}
		above.Kids = slices.DeleteFunc(above.Kids, func(k *yData) bool { return k == at })
		return (&ncEditor{}).apply(root, src.Kids, "merge")
	}
	ed := &ncEditor{ops: map[*yData]ncOp{}}
	replace := func(d *yData) {
		if o.Op == gnmiReplace {
			ed.ops[d] = ncOp{op: "replace"}
		}
	}
	switch {
	case above == nil: // the root: each model that the value has
		src.Kids = vals[0].Kids
		for _, k := range src.Kids {
			replace(k)
		}
	case gnmiInner(at.N) && (entry || at.N.Kind == yContainer):
		for _, k := range vals[0].Kids {
			if !at.N.isKey(k.N) {
				at.Kids = append(at.Kids, k)
			} else if at.leaf(k.N.Name) != k.V {
				return grpcErr(grpcInvalid, "%s: the value has another %s than the path", at.N.path(), k.N.Name)
			}
		}
		replace(at)
	case at.N.Kind == yLeaf:
		at.V = vals[0].V
	default: // a list or leaf-list as a whole
		above.Kids = append(slices.DeleteFunc(above.Kids, func(k *yData) bool { return k == at }), vals...)
		if o.Op == gnmiReplace {
			if err := gnmiRemove(root, steps); err != nil {
				return err
			}
		}
	}
	src.order()
	return ed.apply(root, src.Kids, "merge")
}

// gnmiRemove deletes what a path selects. What is not there needs no deleting.
func gnmiRemove(root *yData, steps []gnmiStep) error {
	if len(steps) == 0 || len(steps) == 1 && steps[0].deep {
		return grpcErr(grpcInvalid, "the whole configuration cannot be deleted: replace /bgprouter-native:native instead")
	}
	if last := steps[len(steps)-1]; !last.deep {
		state := (*yNode)(nil)
		for n := range last.at {
			if !n.State {
				state = nil
				break
			}
			state = n
		}
		if state != nil {
			return yStateErr(state)
		}
	}
	var err error
	gone := map[*yData]bool{}
	var parents []*yData
	gnmiSelect(root, steps, func(path []*yData) {
		d, parent := path[len(path)-1], root
		if len(path) > 1 {
			parent = path[len(path)-2]
		}
		if parent.N.isKey(d.N) {
			err = grpcErr(grpcInvalid, "%s is the key of its entry: delete the entry", d.N.path())
		}
		gone[d] = true
		if len(parents) == 0 || parents[len(parents)-1] != parent {
			parents = append(parents, parent)
		}
	})
	if err != nil {
		return err
	}
	for _, p := range parents {
		p.Kids = slices.DeleteFunc(p.Kids, func(k *yData) bool { return gone[k] })
	}
	return nil
}

// edit is the configuration tree that a Set leaves, in the order the specification gives:
// deletes, replaces, updates. An error may quote the value: it is for the client only and must
// not be logged.
func (s *gnmiSet) edit(old *yData) (*yData, error) {
	next := old.clone()
	for _, ops := range [][]gnmiOp{s.Delete, s.Replace, s.Update} {
		for i, o := range ops {
			var err error
			if o.Path, err = gnmiJoin(s.Prefix, o.Path); err == nil {
				err = gnmiChange(next, o)
			}
			if err != nil {
				g := grpcStatus(err)
				return nil, grpcErr(g.Code, "%s %d: %s", map[int]string{gnmiDelete: "delete", gnmiReplace: "replace", gnmiUpdate: "update"}[o.Op], i+1, g.Msg)
			}
		}
	}
	next.order() // entries of a list must stand together to become one array
	return next, nil
}
