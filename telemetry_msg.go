package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What telemetry (telemetry.go) sends: the filter, the difference of two trees, YANG push
// notifications in JSON (RFC 8641) and the protocol buffers that Cisco's collectors read
// (telemetry.proto in its key-value form, and mdt_dialout.proto around it), written by hand.

// ---------------------------------------------------------------- filter

// telFilter is "filter xpath": an absolute location path, with predicates that compare a
// child with a literal. It is the part of XPath that subscriptions use.
type telFilter struct {
	steps []telStep
}

type telStep struct {
	n     *yNode
	preds []telPred
}

type telPred struct {
	n   *yNode
	val string
}

// parseTelFilter reads the filter. Prefixes are module names or the modules' own prefixes.
func parseTelFilter(s string) (*telFilter, error) {
	sch := yangSchemaOf()
	if len(s) > 1024 || !strings.HasPrefix(s, "/") {
		return nil, errors.New("give an absolute path, such as /ietf-interfaces:interfaces/interface")
	}
	name := func(parent *yNode, w string) (*yNode, error) {
		if p, local, ok := strings.Cut(w, ":"); ok {
			for _, m := range sch.mods {
				if m.Prefix == p {
					w = m.Name + ":" + local
				}
			}
		}
		return yChild(parent, w, parent == sch.root)
	}
	f, at, rest := &telFilter{}, sch.root, s
	for rest != "" {
		if rest[0] != '/' || len(f.steps) >= yMaxDepth {
			return nil, fmt.Errorf("cannot read %.60q", rest)
		}
		rest = rest[1:]
		end := strings.IndexAny(rest, "/[")
		if end < 0 {
			end = len(rest)
		}
		n, err := name(at, rest[:end])
		if err != nil {
			return nil, err
		}
		st := telStep{n: n}
		for rest = rest[end:]; strings.HasPrefix(rest, "["); {
			w, tail, ok := strings.Cut(rest[1:], "=")
			w, tail = strings.TrimSpace(w), strings.TrimLeft(tail, " ")
			if !ok || tail == "" || tail[0] != '\'' && tail[0] != '"' {
				return nil, fmt.Errorf("a condition is [NAME='VALUE'], not %.60q", rest)
			}
			val, after, ok := strings.Cut(tail[1:], tail[:1])
			after = strings.TrimLeft(after, " ")
			if !ok || !strings.HasPrefix(after, "]") {
				return nil, fmt.Errorf("a condition is [NAME='VALUE'], not %.60q", rest)
			}
			k, err := name(n, w)
			if err != nil {
				return nil, err
			}
			if k.Kind != yLeaf {
				return nil, fmt.Errorf("%s has no single value to compare", k.Name)
			}
			if val, err = k.Type.parse(val); err != nil {
				return nil, fmt.Errorf("%s: %w", k.Name, err)
			}
			st.preds, rest = append(st.preds, telPred{k, val}), after[1:]
		}
		f.steps = append(f.steps, st)
		at = n
	}
	if len(f.steps) == 0 {
		return nil, errors.New("the filter is empty")
	}
	return f, nil
}

// want are the names of the path, for yangData.build.
func (f *telFilter) want() []string {
	var out []string
	for _, st := range f.steps {
		out = append(out, st.n.Name)
	}
	return out
}

// pick keeps what the filter selects, inside its ancestors with their keys; nil for nothing.
func (f *telFilter) pick(root *yData) *yData { return telPick(root, f.steps) }

func telPick(d *yData, steps []telStep) *yData {
	if len(steps) == 0 {
		return d
	}
	out, found := &yData{N: d.N, V: d.V}, false
next:
	for _, k := range d.Kids {
		if k.N != steps[0].n {
			if d.N.isKey(k.N) {
				out.Kids = append(out.Kids, k)
			}
			continue
		}
		for _, p := range steps[0].preds {
			if v := k.kid(p.n.Name); v == nil || v.V != p.val {
				continue next
			}
		}
		if s := telPick(k, steps[1:]); s != nil {
			out.Kids, found = append(out.Kids, s), true
		}
	}
	if !found {
		return nil
	}
	return out
}

// ---------------------------------------------------------------- differences

// telEdit is one change between two trees: an element that is new, gone, or has other
// values of its own.
type telEdit struct {
	op   string // create, delete or replace
	path []*yData
}

// telDiff compares two trees of the same root. An element is reported as a whole when one
// of its own values changed; when only something in a container or a keyed entry below it
// did, that is.
func telDiff(old, now *yData) []telEdit {
	var out []telEdit
	var walk func(o, n *yData, path []*yData)
	walk = func(o, n *yData, path []*yData) {
		inner := func(d *yData) bool { return d.N.Kind == yContainer || d.N.Kind == yList && len(d.N.Keys) > 0 }
		own := func(d *yData) []*yData {
			return slices.DeleteFunc(slices.Clone(d.Kids), inner)
		}
		if !slices.EqualFunc(own(o), own(n), (*yData).equal) && len(path) > 1 {
			out = append(out, telEdit{"replace", slices.Clone(path)})
			return
		}
		was, is := o.byID(), n.byID()
		for _, k := range n.Kids {
			if !inner(k) {
				continue
			}
			if w := was[k.id()]; w == nil {
				out = append(out, telEdit{"create", append(slices.Clone(path), k)})
			} else if !w.equal(k) {
				walk(w, k, append(path, k))
			}
		}
		for _, k := range o.Kids {
			if inner(k) && is[k.id()] == nil {
				out = append(out, telEdit{"delete", append(slices.Clone(path), k)})
			}
		}
	}
	walk(old, now, []*yData{now})
	return out
}

func telSteps(path []*yData) []yStep {
	var out []yStep
	for _, d := range path[1:] {
		st := yStep{N: d.N}
		if d.N.Kind == yList {
			st.Keys = d.key()
		}
		out = append(out, st)
	}
	return out
}

// ---------------------------------------------------------------- YANG push in JSON

// telPush is a push-update with the whole of what the filter selects. d nil: nothing.
func telPush(id int, at time.Time, d *yData) []byte {
	var b strings.Builder
	telEnvelope(&b, at, "push-update", id)
	b.WriteString(`, "datastore-contents": `)
	if d == nil {
		b.WriteString("{}")
	} else {
		writeYJSON(&b, d.Kids, "", "  ")
	}
	b.WriteString("}}}")
	return []byte(b.String())
}

func telEnvelope(b *strings.Builder, at time.Time, kind string, id int) {
	fmt.Fprintf(b, `{"ietf-restconf:notification": {"eventTime": "%s", "ietf-yang-push:%s": {"id": %d`, at.UTC().Format("2006-01-02T15:04:05.000Z"), kind, id)
}

// telChange is a push-change-update: the changes as a YANG patch (RFC 8072).
func telChange(id int, seq uint64, at time.Time, edits []telEdit) []byte {
	var b strings.Builder
	telEnvelope(&b, at, "push-change-update", id)
	fmt.Fprintf(&b, `, "datastore-changes": {"yang-patch": {"patch-id": "%d", "edit": [`, seq)
	for i, e := range edits {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, `{"edit-id": "%d", "operation": "%s", "target": `, i+1, e.op)
		yJSONString(&b, yURL(telSteps(e.path)))
		if e.op != "delete" {
			b.WriteString(`, "value": `)
			writeYJSON(&b, e.path[len(e.path)-1:], "", "  ")
		}
		b.WriteByte('}')
	}
	b.WriteString("]}}}}}")
	return []byte(b.String())
}

// ---------------------------------------------------------------- protocol buffers

type pbWriter struct{ b []byte }

func (p *pbWriter) tag(field, wire int) { p.b = binary.AppendUvarint(p.b, uint64(field<<3|wire)) }
func (p *pbWriter) uint(field int, v uint64) {
	p.tag(field, 0)
	p.b = binary.AppendUvarint(p.b, v)
}
func (p *pbWriter) sint(field int, v int64) { p.uint(field, uint64(v<<1)^uint64(v>>63)) }
func (p *pbWriter) bytes(field int, v []byte) {
	p.tag(field, 2)
	p.b = append(binary.AppendUvarint(p.b, uint64(len(v))), v...)
}
func (p *pbWriter) string(field int, v string) { p.bytes(field, []byte(v)) }
func (p *pbWriter) double(field int, v float64) {
	p.tag(field, 1)
	p.b = binary.LittleEndian.AppendUint64(p.b, math.Float64bits(v))
}

// Fields of telemetry.proto (package telemetry).
const (
	pbNodeID, pbSubscription, pbPath                     = 1, 3, 6
	pbCollection, pbCollStart, pbTime, pbRow, pbCollEnd  = 8, 9, 10, 11, 13
	pbFieldTime, pbFieldName, pbFieldString, pbFieldBool = 1, 2, 5, 6
	pbFieldU32, pbFieldU64, pbFieldS32, pbFieldS64       = 7, 8, 9, 10
	pbFieldDouble, pbFieldFields                         = 11, 15
)

// telField writes an element as a TelemetryField.
func telField(d *yData) []byte {
	var p pbWriter
	p.string(pbFieldName, d.N.Name)
	if d.N.Kind == yContainer || d.N.Kind == yList {
		for _, k := range d.Kids {
			p.bytes(pbFieldFields, telField(k))
		}
		return p.b
	}
	u, _ := strconv.ParseUint(d.V, 10, 64)
	s, _ := strconv.ParseInt(d.V, 10, 64)
	switch d.N.Type.Base {
	case "boolean":
		p.uint(pbFieldBool, uint64(yBit(d.V == "true")))
	case "empty":
		p.uint(pbFieldBool, 1)
	case "uint8", "uint16", "uint32":
		p.uint(pbFieldU32, u)
	case "uint64":
		p.uint(pbFieldU64, u)
	case "int8", "int16", "int32":
		p.sint(pbFieldS32, s)
	case "int", "int64":
		p.sint(pbFieldS64, s)
	case "decimal64":
		f, _ := strconv.ParseFloat(d.V, 64)
		p.double(pbFieldDouble, f)
	default:
		p.string(pbFieldString, d.V)
	}
	return p.b
}

func yBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// telRow is one entry of the key-value form: the keys of the lists it is in, and its values.
type telRow struct {
	path string // encoding path: module:top/node/node
	keys []*yData
	d    *yData
}

// telRows cuts a tree into rows. An element that only holds others is not a row: they are.
func telRows(d *yData, path string, keys []*yData) []telRow {
	if d.N.Parent != nil {
		if path == "" {
			path = d.N.Mod + ":" + d.N.Name
		} else {
			path += "/" + d.N.Name
		}
	}
	values := false
	for _, k := range d.Kids {
		if d.N.isKey(k.N) {
			keys = append(slices.Clone(keys), k)
		} else if k.N.Kind != yContainer && k.N.Kind != yList {
			values = true
		}
	}
	if values || d.N.Kind == yList {
		return []telRow{{path, keys, d}}
	}
	var out []telRow
	for _, k := range d.Kids {
		out = append(out, telRows(k, path, keys)...)
	}
	return out
}

func (r telRow) encode(ms uint64) []byte {
	group := func(name string, ds []*yData, skipKeys bool) []byte {
		var p pbWriter
		p.string(pbFieldName, name)
		for _, k := range ds {
			if !skipKeys || !r.d.N.isKey(k.N) {
				p.bytes(pbFieldFields, telField(k))
			}
		}
		return p.b
	}
	var p pbWriter
	p.uint(pbFieldTime, ms)
	p.bytes(pbFieldFields, group("keys", r.keys, false))
	p.bytes(pbFieldFields, group("content", r.d.Kids, true))
	return p.b
}

// telMaxGPB bounds one message: collectors refuse gRPC messages above 4 MB.
const telMaxGPB = 1 << 20

// telGPB writes rows as Telemetry messages, one or more for each path.
func telGPB(node string, id int, coll uint64, start, at time.Time, rows []telRow) [][]byte {
	ms := func(t time.Time) uint64 { return uint64(max(t.UnixMilli(), 0)) }
	var out [][]byte
	for i := 0; i < len(rows); {
		var p pbWriter
		p.string(pbNodeID, node)
		p.string(pbSubscription, strconv.Itoa(id))
		p.string(pbPath, rows[i].path)
		p.uint(pbCollection, coll)
		p.uint(pbCollStart, ms(start))
		p.uint(pbTime, ms(at))
		for path := rows[i].path; i < len(rows) && rows[i].path == path && len(p.b) < telMaxGPB; i++ {
			p.bytes(pbRow, rows[i].encode(ms(at)))
		}
		p.uint(pbCollEnd, ms(at))
		out = append(out, p.b)
	}
	return out
}

// telDialout wraps a message in MdtDialoutArgs and the length prefix of gRPC.
func telDialout(req uint64, data []byte) []byte {
	var p pbWriter
	p.uint(1, req)
	p.bytes(2, data)
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(p.b))), p.b...)
}

// telDialoutError reads the field "errors" of a collector's MdtDialoutArgs.
func telDialoutError(b []byte) (string, error) {
	bad := errors.New("malformed answer")
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return "", bad
		}
		b = b[n:]
		switch tag & 7 {
		case 0:
			if _, n = binary.Uvarint(b); n <= 0 {
				return "", bad
			}
			b = b[n:]
		case 1, 5:
			size := map[uint64]int{1: 8, 5: 4}[tag&7]
			if len(b) < size {
				return "", bad
			}
			b = b[size:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return "", bad
			}
			if tag>>3 == 3 && l > 0 {
				return string(b[n : n+int(l)]), nil
			}
			b = b[n+int(l):]
		default:
			return "", bad
		}
	}
	return "", nil
}
