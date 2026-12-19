package main

import "strings"

// contextualDiff lists what turns configuration a into b, as IOS prints "show archive
// config differences": a block present in both is shown once with its changed lines
// under it; lines only in a carry "- ", lines only in b "+ " (indented under their block), and a whole block that is
// added or removed carries the sign on every line. Secrets are hidden unless asked for;
// a changed secret still shows as a removed and an added line.
func contextualDiff(a, b string, secrets bool) []string {
	var out []string
	diffTrees(parseCfgTree(a), parseCfgTree(b), 0, secrets, &out)
	return out
}

func diffTrees(from, to []*cfgLine, depth int, secrets bool, out *[]string) {
	diffTreesIn(from, to, depth, secrets, out, "")
}

// diffTreesIn is diffTrees under the top-level line top (redactLineIn).
func diffTreesIn(from, to []*cfgLine, depth int, secrets bool, out *[]string, top string) {
	ind := strings.Repeat(" ", depth)
	show := func(text, top string) string {
		if !secrets {
			text, _ = redactLineIn(text, top)
		}
		return text
	}
	var emit func(l *cfgLine, sign string, depth int, top string)
	emit = func(l *cfgLine, sign string, depth int, top string) {
		if depth == 0 {
			top = l.text
		}
		*out = append(*out, strings.Repeat(" ", depth)+sign+" "+show(l.text, top))
		for _, c := range l.children {
			emit(c, sign, depth+1, top)
		}
	}
	index := func(ls []*cfgLine) map[string]*cfgLine {
		m := map[string]*cfgLine{}
		for _, l := range ls {
			if m[l.text] == nil {
				m[l.text] = l
			}
		}
		return m
	}
	fromIdx, toIdx := index(from), index(to)
	for _, l := range from {
		if toIdx[l.text] == nil {
			emit(l, "-", depth, top)
		}
	}
	for _, l := range to {
		f := fromIdx[l.text]
		if f == nil {
			emit(l, "+", depth, top)
			continue
		}
		t := top
		if depth == 0 {
			t = l.text
		}
		var sub []string
		diffTreesIn(f.children, l.children, depth+1, secrets, &sub, t)
		if len(sub) > 0 {
			*out = append(*out, ind+show(l.text, t))
			*out = append(*out, sub...)
		}
	}
}
