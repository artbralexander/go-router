package main

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
)

func testSpans(t testing.TB, v6 bool, ss ...string) []ipSpan {
	t.Helper()
	var out []ipSpan
	for _, s := range ss {
		if p, err := ogPrefix(s); err == nil {
			out = append(out, prefixSpan(p))
			continue
		}
		r, err := ogRange(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ipSpan{ipNum(r.Lo), ipNum(r.Hi)})
	}
	return mergeSpans(out, v6)
}

func spanTexts(ss []ipSpan, v6 bool) []string {
	out := []string{}
	for _, s := range ss {
		out = append(out, s.text(v6))
	}
	return out
}

func TestIPRangePrefixSpan(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "10.0.0.0/8", "192.0.2.7/32", "255.255.255.254/31", "::/0", "2001:db8::/32", "2001:db8::/64", "2001:db8::/65", "2001:db8::1/128", "8000::/1"} {
		p := netip.MustParsePrefix(s)
		sp := prefixSpan(p)
		if sp.lo.addr(p.Addr().Is6()) != p.Addr() || sp.hi.addr(p.Addr().Is6()) != lastAddr(p) {
			t.Errorf("%s: %s-%s", s, sp.lo.addr(p.Addr().Is6()), sp.hi.addr(p.Addr().Is6()))
		}
	}
}

func TestIPRangeMerge(t *testing.T) {
	for _, tc := range []struct {
		v6   bool
		in   []string
		want string
	}{
		{false, []string{"10.0.1.0/24", "10.0.0.0/24", "10.0.0.5"}, "[10.0.0.0/23]"},
		{false, []string{"10.0.0.0/8", "10.1.0.0/16", "11.0.0.1"}, "[10.0.0.0/8 11.0.0.1]"},
		{false, []string{"0.0.0.0/0", "255.255.255.255", "1.1.1.1"}, "[0.0.0.0/0]"},
		{false, []string{"192.0.2.1-192.0.2.3", "192.0.2.4"}, "[192.0.2.1-192.0.2.4]"},
		{true, []string{"2001:db8::/33", "2001:db8:8000::/33", "::1"}, "[::1 2001:db8::/32]"},
	} {
		if got := fmt.Sprint(spanTexts(testSpans(t, tc.v6, tc.in...), tc.v6)); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.in, got, tc.want)
		}
	}
}

// The set operations agree with testing every address of a small space.
func TestIPRangeOperationsMatchModel(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const base, size = uint64(1<<32 - 300), 300 // up to the last IPv4 address
	random := func() []ipSpan {
		var out []ipSpan
		for range r.IntN(12) {
			lo := r.Uint64N(size)
			hi := min(size-1, lo+r.Uint64N(30))
			out = append(out, ipSpan{ip128{0, base + lo}, ip128{0, base + hi}})
		}
		return mergeSpans(out, false)
	}
	for range 3000 {
		a, b := random(), random()
		for i := 1; i < len(a); i++ {
			if !a[i-1].hi.next().less(a[i].lo) {
				t.Fatalf("not merged: %v", spanTexts(a, false))
			}
		}
		cut := subtractSpans(a, b)
		gone, added := diffSpans(a, b)
		// removing "gone" and adding "added" turns a into b
		now := mergeSpans(append(subtractSpans(a, gone), added...), false)
		if fmt.Sprint(now) != fmt.Sprint(b) {
			t.Fatalf("diff of %v and %v", spanTexts(a, false), spanTexts(b, false))
		}
		for i := uint64(0); i < size; i++ {
			x := ip128{0, base + i}
			if spansContain(cut, x) != (spansContain(a, x) && !spansContain(b, x)) {
				t.Fatalf("%v minus %v = %v: wrong at %s", spanTexts(a, false), spanTexts(b, false), spanTexts(cut, false), x.addr(false))
			}
			if spansOverlap(a, ipSpan{x, x}) != spansContain(a, x) {
				t.Fatal("overlap")
			}
		}
	}
}
