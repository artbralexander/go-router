package main

import (
	"errors"
	"slices"
	"strings"
)

// Edits of NETCONF (RFC 6241 section 7.2): the operations on a configuration tree, and
// the configuration that a changed tree stands for. RESTCONF's single edit is in
// restconf.go; both end in the same models.

// ncEditor applies <config> to a tree.
type ncEditor struct {
	ops map[*yData]ncOp
}

func ncDataErr(tag string, n *yNode, what string) error {
	e := yErr(409, tag, n.path(), "%s %s", n.Name, what)
	e.Type, e.Elem = "application", n.Name
	return e
}

// apply edits dst, whose children the elements src are. op is what they inherit.
func (e *ncEditor) apply(dst *yData, src []*yData, op string) error {
	for _, s := range src {
		if s.N.State {
			return yStateErr(s.N)
		}
		o, cur := e.ops[s], op
		if o.op != "" {
			cur = o.op
		}
		at := slices.IndexFunc(dst.Kids, func(k *yData) bool { return k.id() == s.id() })
		if dst.N.isKey(s.N) && dst.N.Parent != nil {
			if o.op == "delete" || o.op == "remove" {
				return yErr(400, "invalid-value", s.N.path(), "%s is the key of its entry: delete the entry", s.N.Name)
			}
			if at < 0 {
				dst.Kids = append(dst.Kids, &yData{N: s.N, V: s.V})
			}
			continue
		}
		there := at >= 0
		if there && s.N.Kind == yContainer && !s.N.Presence && len(dst.Kids[at].Kids) == 0 {
			there = false // a container that only groups: whether it exists makes no difference
		}
		switch cur {
		case "delete", "remove":
			if s.N.Kind == yLeaf && there && s.V != "" && dst.Kids[at].V != s.V && s.V != redacted && cur == "delete" && e.ops[s].op == "delete" {
				return ncDataErr("data-missing", s.N, "has another value")
			}
			if !there && cur == "delete" {
				return ncDataErr("data-missing", s.N, "does not exist")
			}
			if at >= 0 {
				dst.Kids = slices.Delete(dst.Kids, at, at+1)
			}
			continue
		case "create":
			if there {
				return ncDataErr("data-exists", s.N, "exists already")
			}
		case "none":
			if !there && (s.N.Kind != yContainer || s.N.Presence) {
				return ncDataErr("data-missing", s.N, "does not exist")
			}
		}
		if s.N.Kind == yLeaf || s.N.Kind == yLeafList {
			switch {
			case at < 0:
				dst.Kids = append(dst.Kids, &yData{N: s.N, V: s.V})
			case cur != "none":
				dst.Kids[at].V = s.V
			}
		} else {
			if at < 0 {
				dst.Kids = append(dst.Kids, &yData{N: s.N})
				at = len(dst.Kids) - 1
			} else if cur == "replace" {
				dst.Kids[at] = &yData{N: s.N}
			}
			if err := e.apply(dst.Kids[at], s.Kids, cur); err != nil {
				return err
			}
		}
		if o.insert != "" {
			if err := e.place(dst, s, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// place moves the entry that s names to where its attributes say.
func (e *ncEditor) place(dst, s *yData, o ncOp) error {
	from := slices.IndexFunc(dst.Kids, func(k *yData) bool { return k.id() == s.id() })
	d := dst.Kids[from]
	dst.Kids = slices.Delete(dst.Kids, from, from+1)
	first, end := -1, len(dst.Kids)
	for i, k := range dst.Kids {
		if k.N == d.N {
			if first < 0 {
				first = i
			}
			end = i + 1
		}
	}
	pos := end
	switch o.insert {
	case "first":
		pos = max(first, 0)
		if first < 0 {
			pos = end
		}
	case "before", "after":
		want := []string{o.value}
		if d.N.Kind == yList {
			var err error
			if want, err = ncKeyAttr(d.N, o); err != nil {
				return err
			}
		}
		pos = slices.IndexFunc(dst.Kids, yStep{N: d.N, Keys: want}.match)
		if pos < 0 {
			er := yErr(400, "bad-attribute", d.N.path(), "%s: insert: there is no such entry", d.N.Name)
			er.Type, er.Elem, er.Attr, er.App = "application", d.N.Name, "key", true
			return er
		}
		if o.insert == "after" {
			pos++
		}
	}
	dst.Kids = slices.Insert(dst.Kids, pos, d)
	return nil
}

// ncKeyAttr reads the attribute key: [name='value'] for each key, with or without prefixes.
func ncKeyAttr(n *yNode, o ncOp) ([]string, error) {
	bad := func() ([]string, error) {
		e := yErr(400, "bad-attribute", n.path(), "%s: key=%.120q: write [%s='VALUE'] for each key", n.Name, o.key, strings.Join(n.Keys, "='VALUE']["))
		e.Elem, e.Attr = n.Name, "key"
		return nil, e
	}
	got := map[string]string{}
	s := strings.TrimSpace(o.key)
	for s != "" {
		if s[0] != '[' {
			return bad()
		}
		name, rest, ok := strings.Cut(s[1:], "=")
		rest = strings.TrimSpace(rest)
		if !ok || rest == "" || rest[0] != '\'' && rest[0] != '"' {
			return bad()
		}
		i := strings.IndexByte(rest[1:], rest[0])
		if i < 0 {
			return bad()
		}
		name = strings.TrimSpace(name)
		if _, local, ok := strings.Cut(name, ":"); ok {
			name = local
		}
		if _, twice := got[name]; twice {
			return bad()
		}
		got[name] = rest[1 : 1+i]
		if s, ok = strings.CutPrefix(strings.TrimSpace(rest[i+2:]), "]"); !ok {
			return bad()
		}
		s = strings.TrimSpace(s)
	}
	out := make([]string, len(n.Keys))
	for i, k := range n.Keys {
		v, ok := got[k]
		if !ok {
			return bad()
		}
		v, err := n.named(k).Type.parse(v)
		if err != nil {
			return bad()
		}
		out[i] = v
	}
	if len(got) != len(out) {
		return bad()
	}
	return out, nil
}

// yConfigOf is the configuration that a tree stands for which was old, the one of cfg,
// before somebody edited it. Nothing is applied. deleting: entries were removed, so the
// positions of lists without a natural key need not be complete.
func yConfigOf(r *Router, cfg *Config, old, next *yData, deleting bool) (*Config, error) {
	next.order() // entries of a list must stand together to become one array, or the last ones win
	if err := yFillSecrets(old, next); err != nil {
		return nil, err
	}
	oldNative, native := old.kid("native"), next.kid("native")
	lines, err := yIETFLines(cfg, old, next)
	if err != nil {
		return nil, err
	}
	c := cfg
	if !oldNative.equal(native) {
		if err := yIndexesInOrder(native, deleting); err != nil {
			return nil, err
		}
		if native == nil {
			native = &yData{N: yangSchemaOf().root.named("native")}
		}
		// what the model could not hold would be lost: say so rather than drop it
		if same, err := yNativeConfig(oldNative); err != nil || runningText(same) != runningText(cfg) {
			return nil, yErr(500, "operation-failed", "", "the configuration has something that the native model cannot hold: change it with the CLI")
		}
		if c, err = yNativeConfig(native); err == nil {
			err = checkWireGuardKeys(c, keyStoreFor(r.cfgPath))
		}
		if err != nil {
			return nil, &yError{Code: 400, Tag: "invalid-value", Msg: err.Error(), App: true}
		}
		if len(lines) == 0 {
			return c, nil
		}
		// Both views were changed, as by a client that sends back a whole configuration it
		// has edited: fine when they say the same.
		y := &yangData{r: r}
		now, err := y.build(c, false, yPlain, nil, "")
		if err != nil {
			return nil, err
		}
		if lines, err = yIETFLines(c, now, next); err != nil {
			return nil, err
		}
		if len(lines) > 0 {
			return nil, yErr(400, "operation-not-supported", "", "the native and the published models describe the same configuration, and this edit makes them differ: change one of them (after the native part %q would still be missing)", lines[0])
		}
		return c, nil
	}
	if len(lines) == 0 {
		return cfg, nil
	}
	before := renderIOS(cfg)
	text, _, bad := mergeCandidate(runningText(cfg), strings.Join(lines, "\n")+"\n", cfg.InterfaceNaming == namingCisco, r.lockedViews)
	if len(bad) > 0 {
		return nil, &yError{Code: 400, Tag: "invalid-value", Msg: strings.TrimSpace(bad[0].Line) + ": " + strings.TrimPrefix(bad[0].Error, "% "), App: true}
	}
	if text, err = restoreIOSSecrets(text, before); err == nil {
		text = stableSecrets(text, before)
		if left := redactedLines(text); len(left) > 0 {
			err = errors.New(left[0] + ": the secret is hidden; give the secret")
		}
	}
	if err == nil {
		c, err = parseIOS(text)
	}
	if err == nil {
		err = checkWireGuardKeys(c, keyStoreFor(r.cfgPath))
	}
	if err != nil {
		return nil, &yError{Code: 400, Tag: "invalid-value", Msg: err.Error(), App: true}
	}
	return c, nil
}

// ncDeletes reports whether an edit removes or replaces anything.
func (rpc *ncRPC) deletes(def string) bool {
	if def == "replace" {
		return true
	}
	for _, o := range rpc.ops {
		if o.op == "delete" || o.op == "remove" || o.op == "replace" {
			return true
		}
	}
	return false
}
