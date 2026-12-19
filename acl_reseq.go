package main

// "ip access-list resequence NAME START STEP" and "ipv6 access-list resequence ...",
// as on IOS: renumber a list's entries in their current order. It is an action, not
// a setting: configure terminal rewrites the entries in the candidate text and keeps
// no line of its own; in a configuration file the entries already read are renumbered.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// aclResequenceGrammar is the "resequence" keyword under "ip access-list" or
// "ipv6 access-list".
func aclResequenceGrammar(v6 bool) *cliNode {
	top := "<1-2147483647>"
	if v6 {
		top = "<1-4294967295>"
	}
	set := func(b *iosB, t []string) error {
		at := len(t) - 3
		name, start, step := t[at], atoi(t[at+1]), atoi(t[at+2])
		f := b.fw()
		var es []ACE
		if v6 {
			for i := range f.IPv6AccessLists {
				if f.IPv6AccessLists[i].Name == name {
					es = f.IPv6AccessLists[i].Entries
				}
			}
		} else {
			for i := range f.ExtAccessLists {
				if f.ExtAccessLists[i].Name == name {
					es = f.ExtAccessLists[i].Entries
				}
			}
		}
		if es == nil {
			return aclResequenceMissing(f, name, v6)
		}
		return resequenceACEs(es, start, step, v6)
	}
	return kw("resequence", "Renumber the entries of an access list",
		param("WORD", "Access list name",
			param(top, "Starting sequence number",
				param(top, "Step between sequence numbers").set(set).many())))
}

func aclResequenceMissing(f *FirewallConfig, name string, v6 bool) error {
	if !v6 && slices.ContainsFunc(f.AccessLists, func(l AccessList) bool { return l.Name == name }) {
		return fmt.Errorf("access list %s: standard access lists have no sequence numbers", name)
	}
	return fmt.Errorf("access list %s is not configured", name)
}

// aclSeqMax is the largest sequence number of a family's lists.
func aclSeqMax(v6 bool) int {
	if v6 {
		return 4294967295
	}
	return 2147483647
}

// resequenceACEs numbers entries start, start+step, ... in their order (entries
// without a number first get the one numberEntries would give them).
func resequenceACEs(es []ACE, start, step int, v6 bool) error {
	if start < 1 || step < 1 || start+(len(es)-1)*step > aclSeqMax(v6) {
		return fmt.Errorf("resequence %d %d: %d entries exceed the largest sequence number %d", start, step, len(es), aclSeqMax(v6))
	}
	if err := numberEntries("access list", es); err != nil {
		return err
	}
	for i := range es {
		es[i].Sequence = start + i*step
	}
	return nil
}

// aclResequenceEdit handles "ip|ipv6 access-list resequence NAME START STEP" in
// configure terminal: it renumbers the list's entry lines in the candidate and
// stores nothing else. handled is false for any other line.
func (s *cfgSession) aclResequenceEdit(canon []string) (handled bool, err error) {
	if s.mode() != modeGlobal || len(canon) != 6 || canon[1] != "access-list" || canon[2] != "resequence" ||
		(canon[0] != "ip" && canon[0] != "ipv6") {
		return false, nil
	}
	v6 := canon[0] == "ipv6"
	name := canon[3]
	start, _ := strconv.Atoi(canon[4])
	step, _ := strconv.Atoi(canon[5])
	head := "ip access-list extended " + name
	if v6 {
		head = "ipv6 access-list " + name
	}
	var list *cfgLine
	for _, l := range *s.container() {
		if l.text == head {
			list = l
		}
		if !v6 && l.text == "ip access-list standard "+name {
			return true, fmt.Errorf("access list %s: standard access lists have no sequence numbers", name)
		}
	}
	if list == nil {
		return true, fmt.Errorf("access list %s is not configured", name)
	}
	// the entries' numbers as the router gives them, then their order
	type entry struct {
		seq  int
		text string
	}
	var es []entry
	top := 0
	for _, l := range list.children {
		f := strings.Fields(l.text)
		if v6 && len(f) > 2 && f[0] == "sequence" {
			f = f[1:]
		}
		e := entry{text: l.text}
		if n, err := strconv.Atoi(f[0]); err == nil && len(f) > 1 {
			e.seq, e.text = n, strings.Join(f[1:], " ")
		} else {
			e.seq = top + 10
		}
		top = max(top, e.seq)
		es = append(es, e)
	}
	slices.SortStableFunc(es, func(a, b entry) int { return a.seq - b.seq })
	if len(es) > 0 && start+(len(es)-1)*step > aclSeqMax(v6) {
		return true, fmt.Errorf("resequence %d %d: %d entries exceed the largest sequence number %d", start, step, len(es), aclSeqMax(v6))
	}
	list.children = list.children[:0]
	for i, e := range es {
		t := fmt.Sprintf("%d %s", start+i*step, e.text)
		if v6 {
			t = "sequence " + t
		}
		list.children = append(list.children, &cfgLine{text: t})
	}
	return true, nil
}
