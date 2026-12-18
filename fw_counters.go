package main

// Rule counters. Every rule the firewall writes counts packets and bytes under a
// stable comment key ("ip NAME seq 10", "zone-pair P class C"; a rule written once
// per alternative adds "/2", "/3"...). Counters are read from nftables, survive a
// reload of the ruleset (the loader writes each rule's current values into the new
// script), and are cleared in software: "clear access-list counters" records the
// current values and show subtracts them.

import (
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

type fwCount struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// nftListTable is replaced by tests.
var nftListTable = func() ([]byte, error) {
	return exec.Command("nft", "-j", "list", "table", "inet", "bgprouter").Output()
}

// parseNftCounters reads the counters of the rules with a comment from nft -j.
// Keys are the exact comments.
func parseNftCounters(data []byte) map[string]fwCount {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	out := map[string]fwCount{}
	if json.Unmarshal(data, &doc) != nil {
		return out
	}
	for _, item := range doc.Nftables {
		raw, ok := item["rule"]
		if !ok {
			continue
		}
		var r struct {
			Comment string            `json:"comment"`
			Expr    []json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil || r.Comment == "" {
			continue
		}
		for _, e := range r.Expr {
			var c struct {
				Counter *fwCount `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				v := out[r.Comment]
				v.Packets += c.Counter.Packets
				v.Bytes += c.Counter.Bytes
				out[r.Comment] = v
			}
		}
	}
	return out
}

// fwCounterState holds the cleared baselines.
type fwCounterState struct {
	mu   sync.Mutex
	base map[string]fwCount
}

var fwCounters = &fwCounterState{base: map[string]fwCount{}}

// read returns the counters since the last clear, by exact comment.
func (s *fwCounterState) read() map[string]fwCount {
	data, err := nftListTable()
	if err != nil {
		return map[string]fwCount{}
	}
	cur := parseNftCounters(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range cur {
		b := s.base[k]
		if b.Packets <= v.Packets && b.Bytes <= v.Bytes {
			v.Packets -= b.Packets
			v.Bytes -= b.Bytes
		}
		cur[k] = v
	}
	return cur
}

// clear sets the baseline of the keys that match (all with match nil).
func (s *fwCounterState) clear(match func(key string) bool) int {
	data, err := nftListTable()
	if err != nil {
		return 0
	}
	cur := parseNftCounters(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range cur {
		if match == nil || match(k) {
			s.base[k] = v
			n++
		}
	}
	return n
}

// sum adds the counters of a key and its alternatives (KEY/2, KEY/3...).
func sumKey(m map[string]fwCount, key string) fwCount {
	var t fwCount
	for k, v := range m {
		if k == key || strings.HasPrefix(k, key+"/") && !strings.Contains(k[len(key)+1:], " ") {
			t.Packets += v.Packets
			t.Bytes += v.Bytes
		}
	}
	return t
}

var counterRE = regexp.MustCompile(`(^|\s)counter(\s)`)
var commentRE = regexp.MustCompile(`comment ("(?:[^"\\]|\\.)*")\s*$`)

// keepCounters writes the current value of each rule's counter into a new script,
// so that loading it does not reset them. Only rules whose comment is unique in
// the script are carried over; the cleared baselines are kept as they are.
func keepCounters(script string, cur map[string]fwCount) string {
	if len(cur) == 0 {
		return script
	}
	lines := strings.Split(script, "\n")
	uses := map[string]int{}
	for _, l := range lines {
		if m := commentRE.FindStringSubmatch(l); m != nil {
			uses[m[1]]++
		}
	}
	for i, l := range lines {
		m := commentRE.FindStringSubmatch(l)
		if m == nil || uses[m[1]] != 1 {
			continue
		}
		key := strings.Trim(m[1], `"`)
		v, ok := cur[key]
		if !ok || v.Packets == 0 && v.Bytes == 0 {
			continue
		}
		loc := counterRE.FindStringIndex(l)
		if loc == nil {
			continue
		}
		rep := l[loc[0]:loc[1]]
		rep = strings.Replace(rep, "counter", "counter packets "+u64(v.Packets)+" bytes "+u64(v.Bytes), 1)
		lines[i] = l[:loc[0]] + rep + l[loc[1]:]
	}
	return strings.Join(lines, "\n")
}

func u64(v uint64) string {
	b := make([]byte, 0, 20)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
