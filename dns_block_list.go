package main

// ============================================================================
// Lists of names for the DNS filter (dns_block.go): the names of a document fetched from
// a URL (listfetch.go) or written in the configuration, kept as sorted 64-bit hashes.
//
// A list takes 8 bytes for each name, whatever its length. The hash is keyed with a
// random value made at every start, so nobody can prepare a name that collides; with a
// million names, the chance that a name outside the list matches is about 1 in 10^13.
// The text of an entry is not needed: it is the part of the asked name that matched.
//
// Entries: "name and everything below it", "only below it" (*.name) or "this name only".
// The low two bits of the hash hold which.
// ============================================================================

import (
	"bytes"
	"fmt"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
)

const (
	blockSelf  = 1 // the name itself
	blockBelow = 2 // the names below it
	blockBits  = 3
)

var blockSeed = maphash.MakeSeed()

func blockHash(name []byte) uint64 { return maphash.Bytes(blockSeed, name) &^ blockBits }

// nameSet is a set of entries: hash and bits, sorted.
type nameSet []uint64

func (s *nameSet) add(name []byte, bits uint64) { *s = append(*s, blockHash(name)|bits) }

// done sorts the set, joins the entries of the same name and gives spare memory back.
func (s *nameSet) done() {
	v := *s
	slices.Sort(v)
	n := 0
	for _, x := range v {
		if n > 0 && v[n-1]&^blockBits == x&^blockBits {
			v[n-1] |= x
			continue
		}
		v[n] = x
		n++
	}
	if v = v[:n]; cap(v)-n > n/8 {
		v = slices.Clone(v)
	}
	*s = v
}

func (s nameSet) bits(h uint64) uint64 {
	lo, hi := 0, len(s)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if s[m] < h {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo < len(s) && s[lo]&^blockBits == h {
		return s[lo] & blockBits
	}
	return 0
}

// asked is a name prepared for lookups: it and its parents, hashed once for every list.
type asked struct {
	buf    [256]byte
	n      int       // bytes of buf: the name in lower case, no trailing dot
	labels int       // labels of the name
	from   int       // the first label from which on the name can be in a list
	start  [128]byte // where each label begins
	hash   [128]uint64
}

// prepare reads a wire name. A label with characters no list can hold (a dot, for
// example) ends the match there: only the names after it are looked up.
func (a *asked) prepare(wire []byte) {
	a.n, a.labels, a.from = 0, 0, 0
	for i := 0; i < len(wire) && wire[i] != 0; {
		l := int(wire[i])
		if l > 63 || i+1+l > len(wire) || a.n+l+1 > len(a.buf) || a.labels == len(a.start) {
			a.labels, a.from = 0, 0
			return
		}
		if a.n > 0 {
			a.buf[a.n] = '.'
			a.n++
		}
		a.start[a.labels] = byte(a.n)
		a.labels++
		for _, c := range wire[i+1 : i+1+l] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if !blockNameByte(c) {
				a.from = a.labels
			}
			a.buf[a.n] = c
			a.n++
		}
		i += 1 + l
	}
	for i := a.from; i < a.labels; i++ {
		a.hash[i] = blockHash(a.buf[a.start[i]:a.n])
	}
}

func (a *asked) suffix(i int) string { return string(a.buf[a.start[i]:a.n]) }

func blockNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// match returns the label where the entry that covers the name begins, or -1.
func (s nameSet) match(a *asked) int {
	if len(s) == 0 {
		return -1
	}
	want := uint64(blockSelf)
	for i := a.from; i < a.labels; i++ {
		if i > 0 {
			want = blockBelow
		}
		if s.bits(a.hash[i])&want != 0 {
			return i
		}
	}
	return -1
}

// blockSet is a list in use. Except are its own exceptions (@@||name^).
type blockSet struct {
	Names, Except nameSet
	Format        string // what the document was read as
}

func (s *blockSet) size() int {
	if s == nil {
		return 0
	}
	return len(s.Names) + len(s.Except)
}

// matchNames and matchExcept are match on a set that may be missing.
func (s *blockSet) matchNames(a *asked) int {
	if s == nil {
		return -1
	}
	return s.Names.match(a)
}

func (s *blockSet) matchExcept(a *asked) int {
	if s == nil {
		return -1
	}
	return s.Except.match(a)
}

// blockEntry reads one name of a list into buf, in lower case, with what it covers.
// single accepts a name of one label, which means a whole top-level domain.
func blockEntry(buf *[256]byte, s []byte, single bool) (name []byte, bits uint64, ok bool) {
	bits = blockSelf | blockBelow
	if len(s) > 2 && s[0] == '*' && s[1] == '.' {
		s, bits = s[2:], blockBelow
	} else if len(s) > 1 && s[0] == '.' {
		s = s[1:]
	}
	if len(s) > 1 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 || len(s) > 253 {
		return nil, 0, false
	}
	label, dots, digits := 0, 0, true
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' {
			if label == 0 {
				return nil, 0, false
			}
			label, digits = 0, true
			dots++
		} else {
			if label++; label > 63 || !blockNameByte(c) {
				return nil, 0, false
			}
			digits = digits && c >= '0' && c <= '9'
		}
		buf[i] = c
	}
	if label == 0 || digits || dots == 0 && !single { // digits: an IPv4 address
		return nil, 0, false
	}
	return buf[:len(s)], bits, true
}

// hostsNoise are the names every hosts file has for the machine itself.
var hostsNoise = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true,
	"ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true,
	"ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true}

// blocklistLine cuts white space, and says whether the line holds an entry.
func blocklistLine(s []byte, adblock bool) ([]byte, bool) {
	s = bytes.TrimSpace(s)
	if len(s) == 0 {
		return nil, false
	}
	if adblock {
		if s[0] == '!' || s[0] == '[' {
			return nil, false
		}
		// "##.banner" hides an element: a rule, but not of a name
		return s, s[0] != '#' || len(s) > 1 && strings.IndexByte("#@?$%", s[1]) >= 0
	}
	// a comment stands alone or after white space: "site.example##.ad" is an adblock rule,
	// not the name site.example
	for i, c := range s {
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			s = bytes.TrimSpace(s[:i])
			break
		}
	}
	return s, len(s) > 0
}

// cutField returns the first field and what follows it, without the space between.
func cutField(s []byte) (f, rest []byte) {
	i := bytes.IndexAny(s, " \t")
	if i < 0 {
		return s, nil
	}
	return s[:i], bytes.TrimLeft(s[i:], " \t")
}

// detectBlocklist looks at the first lines of a document.
func detectBlocklist(body []byte) string {
	var domains, hosts, adblock int
	var buf [256]byte
	for seen := 0; len(body) > 0 && seen < 200; {
		var line []byte
		line, body, _ = bytes.Cut(body, []byte{'\n'})
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		switch {
		case bytes.HasPrefix(line, []byte("[Adblock")):
			return "adblock"
		case line[0] == '!' || line[0] != '#' && (bytes.Contains(line, []byte("##")) || bytes.Contains(line, []byte("#@#"))) || bytes.HasPrefix(line, []byte("||")) || bytes.HasPrefix(line, []byte("@@||")):
			adblock++
			seen++
			continue
		}
		s, ok := blocklistLine(line, false)
		if !ok {
			continue
		}
		seen++
		f := bytes.Fields(s)
		if len(f) == 1 {
			if _, _, ok := blockEntry(&buf, s, false); ok {
				domains++
			}
		} else if _, err := netip.ParseAddr(string(f[0])); err == nil {
			hosts++
		}
	}
	switch {
	case hosts > domains && hosts >= adblock:
		return "hosts"
	case adblock > domains:
		return "adblock"
	}
	return "domains"
}

// parseBlocklist reads a document. What is not an entry of its format is counted, not
// guessed at.
func parseBlocklist(l *DNSBlocklist, body []byte) (listContent, error) {
	c := listContent{}
	set := &blockSet{Format: l.Format}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if set.Format == "" {
		set.Format = detectBlocklist(body)
	}
	adblock := set.Format == "adblock"
	var buf [256]byte
	wild := 0
	add := func(to *nameSet, s []byte, bits uint64) {
		c.Entries++
		if bits == blockBelow {
			wild++
		}
		switch l.Match {
		case "exact":
			bits = blockSelf
		case "subdomains":
			bits = blockSelf | blockBelow
		}
		to.add(s, bits)
	}
	var lastAddr []byte // most lines repeat it
	null := false
	for len(body) > 0 {
		var line []byte
		line, body, _ = bytes.Cut(body, []byte{'\n'})
		s, ok := blocklistLine(line, adblock)
		if !ok {
			continue
		}
		if c.Entries > l.maxEntries() {
			return c, fmt.Errorf("more than max-entries %d entries", l.maxEntries())
		}
		switch set.Format {
		case "adblock":
			to, r := &set.Names, s
			if bytes.HasPrefix(r, []byte("@@")) {
				to, r = &set.Except, r[2:]
			}
			if len(r) < 4 || r[0] != '|' || r[1] != '|' || r[len(r)-1] != '^' {
				c.badEntry(string(s))
				continue
			}
			if n, bits, ok := blockEntry(&buf, r[2:len(r)-1], false); ok {
				add(to, n, bits)
			} else {
				c.badEntry(string(s))
			}
		case "hosts":
			addr, names := cutField(s)
			if lastAddr == nil || !bytes.Equal(addr, lastAddr) {
				a, err := netip.ParseAddr(string(addr))
				lastAddr, null = bytes.Clone(addr), err == nil && (a.IsUnspecified() || a.IsLoopback())
			}
			good, bad := 0, false
			for len(names) > 0 {
				var f []byte
				f, names = cutField(names)
				if n, _, ok := blockEntry(&buf, f, false); ok && null && f[0] != '*' && f[0] != '.' && !hostsNoise[string(n)] {
					add(&set.Names, n, blockSelf)
					good++
				} else if !hostsNoise[strings.ToLower(string(f))] {
					bad = true
				} else {
					good++
				}
			}
			if bad || good == 0 {
				c.badEntry(string(s))
			}
		default:
			if n, bits, ok := blockEntry(&buf, s, false); ok {
				add(&set.Names, n, bits)
			} else {
				c.badEntry(string(s))
			}
		}
	}
	if c.Entries > l.maxEntries() {
		return c, fmt.Errorf("more than max-entries %d entries", l.maxEntries())
	}
	set.Names.done()
	set.Except.done()
	// filters for web pages hold few rules that DNS can apply: that is no sign of a wrong
	// document
	c.Mixed = adblock
	if l.Match == "" && wild*2 > c.Entries {
		c.Warnings = append(c.Warnings, "most entries are \"*.name\", which covers the names below it but not the name itself; \"match subdomains\" covers both")
	}
	c.Data = set
	return c, nil
}

// blockParseAny feeds the parser anything (resilience and fuzz tests).
func blockParseAny(b []byte) {
	for _, f := range []string{"", "domains", "hosts", "adblock"} {
		parseBlocklist(&DNSBlocklist{Format: f}, b)
	}
}

// configured is the set of the names written in the configuration.
func (l *DNSBlocklist) configured() *blockSet {
	if len(l.Domains)+len(l.Hosts) == 0 {
		return nil
	}
	s := &blockSet{}
	var buf [256]byte
	for _, d := range l.Domains {
		if n, bits, ok := blockEntry(&buf, []byte(d), true); ok {
			s.Names.add(n, bits)
		}
	}
	for _, d := range l.Hosts {
		if n, _, ok := blockEntry(&buf, []byte(d), true); ok {
			s.Names.add(n, blockSelf)
		}
	}
	s.Names.done()
	return s
}
