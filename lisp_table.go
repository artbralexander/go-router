package main

import (
	"net/netip"
	"slices"
)

// lispTable finds the longest prefix of an instance that holds an address. Tables have
// few prefix lengths, so one lookup is a few map reads.
type lispTable[T any] struct {
	m    map[lispEID]T
	lens map[lispKey]*[129]int
}

func (t *lispTable[T]) set(e lispEID, v T) {
	if t.m == nil {
		t.m, t.lens = map[lispEID]T{}, map[lispKey]*[129]int{}
	}
	if _, ok := t.m[e]; !ok {
		k := lispKeyOf(e)
		if t.lens[k] == nil {
			t.lens[k] = &[129]int{}
		}
		t.lens[k][e.Prefix.Bits()]++
	}
	t.m[e] = v
}

func (t *lispTable[T]) del(e lispEID) {
	if _, ok := t.m[e]; ok {
		delete(t.m, e)
		k := lispKeyOf(e)
		if t.lens[k][e.Prefix.Bits()]--; *t.lens[k] == [129]int{} {
			delete(t.lens, k)
		}
	}
}

func (t *lispTable[T]) get(e lispEID) (T, bool) { v, ok := t.m[e]; return v, ok }

// covering finds the longest prefix that covers e, e itself included.
func (t *lispTable[T]) covering(e lispEID) (at lispEID, v T, ok bool) {
	lens := t.lens[lispKeyOf(e)]
	if lens == nil {
		return at, v, false
	}
	for n := e.Prefix.Bits(); n >= 0; n-- {
		if lens[n] == 0 {
			continue
		}
		at = lispEID{e.IID, netip.PrefixFrom(e.Prefix.Addr(), n).Masked()}
		if v, ok = t.m[at]; ok {
			return at, v, true
		}
	}
	return lispEID{}, v, false
}

func (t *lispTable[T]) lookup(iid uint32, a netip.Addr) (lispEID, T, bool) {
	return t.covering(lispHost(iid, a))
}

// inside lists the prefixes covered by e, without e, in order.
func (t *lispTable[T]) inside(e lispEID) (out []lispEID) {
	if lens := t.lens[lispKeyOf(e)]; lens == nil || !slices.ContainsFunc(lens[e.Prefix.Bits()+1:], func(n int) bool { return n > 0 }) {
		return nil
	}
	for k := range t.m {
		if k != e && e.covers(k) {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, lispEIDCmp)
	return out
}

func (t *lispTable[T]) keys() []lispEID {
	out := make([]lispEID, 0, len(t.m))
	for k := range t.m {
		out = append(out, k)
	}
	slices.SortFunc(out, lispEIDCmp)
	return out
}

func lispEIDCmp(a, b lispEID) int {
	if a.IID != b.IID {
		return int(a.IID) - int(b.IID)
	}
	if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
		return c
	}
	return a.Prefix.Bits() - b.Prefix.Bits()
}

// lispHole is the largest prefix around e, of at least from bits, that overlaps none of
// the known prefixes: what one negative answer can say about.
func lispHole(e lispEID, from int, overlaps func(lispEID) bool) lispEID {
	for n := from; n < e.Prefix.Bits(); n++ {
		if p := (lispEID{e.IID, netip.PrefixFrom(e.Prefix.Addr(), n).Masked()}); !overlaps(p) {
			return p
		}
	}
	return e
}
