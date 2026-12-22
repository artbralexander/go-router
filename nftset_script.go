package main

// nft reads the elements of every interval set in the kernel, of all tables, before it
// carries out "add element" or "delete element", or writes a set with auto-merge. With a
// list of 300000 ranges that takes ten seconds and more per set, and the time grows with
// the square of the size. So while sets with address lists exist (nftset.go), scripts are
// rewritten before nft sees them:
//
//   - in a ruleset, elements added to a set that the same script declares move into the
//     declaration, and the elements of a set with auto-merge are merged here;
//   - a script of nothing but element commands (DNS names, one-to-one NAT pools, learned
//     addresses that are cleared) is sent as netlink messages, in one transaction.

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// nftElemCmd is one "add element", "delete element" or "flush set" line.
type nftElemCmd struct {
	op         string // add, delete, flush
	set        string // "family table name"
	elems      []string
	hasContent bool
}

func parseElemCmd(line string) (c nftElemCmd, ok bool) {
	f := strings.Fields(line)
	if len(f) == 5 && f[0] == "flush" && f[1] == "set" {
		return nftElemCmd{op: "flush", set: strings.Join(f[2:5], " ")}, true
	}
	if len(f) < 8 || f[0] != "add" && f[0] != "delete" || f[1] != "element" || f[5] != "{" || f[len(f)-1] != "}" {
		return c, false
	}
	c = nftElemCmd{op: f[0], set: strings.Join(f[2:5], " "), hasContent: true}
	for _, e := range strings.Split(strings.Join(f[6:len(f)-1], " "), ",") {
		if e = strings.TrimSpace(e); e != "" {
			c.elems = append(c.elems, e)
		}
	}
	return c, len(c.elems) > 0
}

// inlineElements moves the elements that a ruleset adds with commands into the
// declarations of their sets, and merges what nft would merge. Commands for sets that the
// script does not declare stay.
func inlineElements(script string) string {
	if !strings.Contains(script, "add element ") && !strings.Contains(script, "auto-merge;") {
		return script
	}
	adds := map[string][]string{}
	for line := range strings.Lines(script) {
		if c, ok := parseElemCmd(line); ok && c.op == "add" {
			adds[c.set] = append(adds[c.set], c.elems...)
		}
	}
	var out, block strings.Builder
	table, set := "", ""
	var elems []string
	merge, v6 := false, false
	declared := map[string]bool{}
	for line := range strings.Lines(script) {
		t := strings.TrimSpace(line)
		f := strings.Fields(t)
		if set == "" {
			switch {
			case len(f) == 4 && f[0] == "table" && f[3] == "{":
				table = f[1] + " " + f[2]
			case len(f) == 3 && (f[0] == "set" || f[0] == "map") && f[2] == "{" && table != "":
				set, merge, v6 = table+" "+f[1], false, false
				elems = nil
				block.Reset()
			case strings.HasPrefix(t, "add element "):
				if c, ok := parseElemCmd(line); ok && declared[c.set] {
					continue
				}
			}
			out.WriteString(line)
			continue
		}
		switch {
		case t == "}":
			declared[set] = true
			elems = append(elems, adds[set]...)
			if merge {
				if m, ok := mergeElements(elems, v6); ok {
					elems = m
				} else {
					out.WriteString("    auto-merge;\n")
				}
			}
			out.WriteString(block.String())
			if len(elems) > 0 {
				out.WriteString("    elements = { " + strings.Join(elems, ", ") + " }\n")
			}
			out.WriteString(line)
			set = ""
		case t == "auto-merge;":
			merge = true
		case strings.HasPrefix(t, "elements = { ") && strings.HasSuffix(t, " }"):
			elems = append(elems, strings.Split(t[len("elements = { "):len(t)-2], ", ")...)
		default:
			if t == "type ipv6_addr;" {
				v6 = true
			}
			block.WriteString(line)
		}
	}
	return out.String()
}

// mergeElements merges addresses, prefixes and ranges; ok is false for anything else.
func mergeElements(elems []string, v6 bool) ([]string, bool) {
	ss, ok := elemSpans(elems, v6)
	if !ok {
		return nil, false
	}
	var out []string
	for _, s := range ss {
		out = append(out, s.text(v6))
	}
	return out, true
}

func elemSpans(elems []string, v6 bool) ([]ipSpan, bool) {
	var ss []ipSpan
	for _, e := range elems {
		s, is6, ok := parseEntry(e)
		if !ok || is6 != v6 {
			return nil, false
		}
		ss = append(ss, s)
	}
	return mergeSpans(ss, v6), true
}

// nftKV is an element of a set that holds no ranges; Data is what a map gives for it.
type nftKV struct{ Key, Data []byte }

// nftKeyBytes is an address or a MAC address as nftables stores it.
func nftKeyBytes(typ, s string) []byte {
	switch typ {
	case "ipv4_addr", "ipv6_addr":
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() == (typ == "ipv4_addr") && a.Zone() == "" {
			return a.AsSlice()
		}
	case "ether_addr":
		if m, err := net.ParseMAC(s); err == nil && len(m) == 6 {
			return m
		}
	}
	return nil
}

// elementOps turns a script of nothing but element commands into netlink operations.
// list asks nft for its sets or maps. ok is false when the script has to go to nft.
func elementOps(script string, list func(args ...string) ([]byte, error)) (ops []nftSetOp, ok bool) {
	var cmds []nftElemCmd
	for line := range strings.Lines(script) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		c, ok := parseElemCmd(line)
		if !ok {
			return nil, false
		}
		cmds = append(cmds, c)
	}
	if len(cmds) == 0 {
		return nil, false
	}
	type setInfo struct {
		key, data string
		interval  bool
	}
	sets := map[string]setInfo{}
	for _, what := range []string{"sets", "maps"} {
		raw, err := list("list", what)
		if err != nil {
			return nil, false
		}
		var doc struct {
			Nftables []map[string]struct {
				Family string          `json:"family"`
				Table  string          `json:"table"`
				Name   string          `json:"name"`
				Type   json.RawMessage `json:"type"` // a list for concatenations
				Map    string          `json:"map"`
				Flags  json.RawMessage `json:"flags"`
			} `json:"nftables"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return nil, false
		}
		for _, item := range doc.Nftables {
			for kind, s := range item {
				if kind == "set" || kind == "map" {
					sets[s.Family+" "+s.Table+" "+s.Name] = setInfo{strings.Trim(string(s.Type), `"`), s.Map, bytes.Contains(s.Flags, []byte(`"interval"`))}
				}
			}
		}
	}
	for _, c := range cmds {
		info, known := sets[c.set]
		if !known {
			return nil, false
		}
		f := strings.Fields(c.set)
		op := nftSetOp{Family: f[0], Table: f[1], Set: f[2], V6: info.key == "ipv6_addr", Flush: c.op == "flush"}
		if info.interval && c.hasContent {
			if info.key != "ipv4_addr" && info.key != "ipv6_addr" {
				return nil, false
			}
			ss, ok := elemSpans(c.elems, op.V6)
			// adding to or deleting from ranges that are there may need merging or
			// splitting: only a set emptied just before is certain
			if !ok || c.op != "add" || len(ops) == 0 || !ops[len(ops)-1].Flush || ops[len(ops)-1].Set != op.Set || ops[len(ops)-1].Table != op.Table ||
				ops[len(ops)-1].Family != op.Family || len(ops[len(ops)-1].Add) > 0 {
				return nil, false
			}
			ops[len(ops)-1].Add = ss
			continue
		}
		var kvs []nftKV
		for _, e := range c.elems {
			k, d, isMap := strings.Cut(e, " : ")
			kv := nftKV{Key: nftKeyBytes(info.key, k)}
			if isMap {
				kv.Data = nftKeyBytes(info.data, d)
			}
			if kv.Key == nil || isMap && kv.Data == nil || c.op == "add" && isMap != (info.data != "") {
				return nil, false
			}
			kvs = append(kvs, kv)
		}
		if c.op == "delete" {
			op.DelKeys = kvs
		} else {
			op.AddKeys = kvs
		}
		ops = append(ops, op)
	}
	return slices.Clip(ops), true
}
