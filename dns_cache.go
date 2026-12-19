package main

// The forwarder's answer cache: positive and negative answers (RFC 2308) kept for
// their TTL within the configured limits, least recently used entries evicted
// first, expired entries kept for a day to be served stale (RFC 8767) when every
// upstream fails and "ip dns cache serve-stale" is configured.

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"
)

// dnsStaleWindow is how long an expired answer may still be served stale.
const dnsStaleWindow = 24 * time.Hour

// dnsStaleTTL is the TTL of an answer served stale (RFC 8767 section 4).
const dnsStaleTTL = 30

type dnsCacheKey struct {
	View  string // the view's VRF and name: views can have different upstreams
	Name  string
	Type  uint16
	Class uint16
	DO    bool
	CD    bool
	Raw   bool // a DNSSEC validator lookup: the upstream's answer, unvalidated
	Val   bool // a validated answer, with its DNSSEC records and state
}

type dnsCacheEntry struct {
	key      dnsCacheKey
	msg      *dnsMsg // response sections and rcode; EDNS removed
	stored   time.Time
	expires  time.Time
	negative bool
	elem     *list.Element
}

type dnsCache struct {
	mu    sync.Mutex
	size  int
	m     map[dnsCacheKey]*dnsCacheEntry
	lru   *list.List // front: most recently used
	evict uint64
}

func newDNSCache(size int) *dnsCache {
	return &dnsCache{size: size, m: map[dnsCacheKey]*dnsCacheEntry{}, lru: list.New()}
}

// get returns a fresh entry, or with stale set an expired one still in the window.
func (c *dnsCache) get(k dnsCacheKey, now time.Time, stale bool) *dnsCacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[k]
	if e == nil {
		return nil
	}
	if now.Before(e.expires) || stale && now.Before(e.expires.Add(dnsStaleWindow)) {
		c.lru.MoveToFront(e.elem)
		return e
	}
	return nil
}

func (c *dnsCache) put(k dnsCacheKey, m *dnsMsg, now time.Time, ttl time.Duration, negative bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.m[k]; old != nil {
		c.lru.Remove(old.elem)
		delete(c.m, k)
	}
	e := &dnsCacheEntry{key: k, msg: m, stored: now, expires: now.Add(ttl), negative: negative}
	e.elem = c.lru.PushFront(e)
	c.m[k] = e
	c.trim()
}

// trim evicts least recently used entries over the size (c.mu held).
func (c *dnsCache) trim() {
	for len(c.m) > c.size {
		last := c.lru.Back()
		e := last.Value.(*dnsCacheEntry)
		c.lru.Remove(last)
		delete(c.m, e.key)
		c.evict++
	}
}

func (c *dnsCache) resize(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.size = n
	c.trim()
}

// clear removes every entry (name "") or those for a name and the names below it,
// and returns how many went; view limits it to one view.
func (c *dnsCache) clear(name string, view func(string) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, e := range c.m {
		if (name == "" || nameUnder(k.Name, name)) && (view == nil || view(k.View)) {
			c.lru.Remove(e.elem)
			delete(c.m, k)
			n++
		}
	}
	return n
}

func (c *dnsCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// DNSCacheEntry is one cached answer in "show dns cache".
type DNSCacheEntry struct {
	View    string   `json:"view"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	DNSSEC  bool     `json:"dnssec_ok,omitempty"`
	Rcode   string   `json:"rcode"`
	TTL     int      `json:"ttl"` // seconds left; negative: expired, kept to be served stale
	Records []string `json:"records,omitempty"`
}

func (c *dnsCache) list(name string, now time.Time, limit int) ([]DNSCacheEntry, int) {
	c.mu.Lock()
	var out []DNSCacheEntry
	total := 0
	for k, e := range c.m {
		if name != "" && !nameUnder(k.Name, name) {
			continue
		}
		total++
		ce := DNSCacheEntry{View: k.View, Name: k.Name, Type: dnsTypeString(k.Type), DNSSEC: k.DO, Rcode: dnsRcodeString(e.msg.rcode()),
			TTL: int(e.expires.Sub(now).Round(time.Second) / time.Second)}
		for _, rr := range e.msg.Answer {
			ce.Records = append(ce.Records, namePresent(rr.Name)+" "+dnsTypeString(rr.Type)+" "+rr.rdataString())
		}
		out = append(out, ce)
	}
	c.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].View < out[j].View
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// cacheTTLs works out how long a response may be cached: the smallest TTL of the
// answer records for a positive answer, limited to [min, max]; for NXDOMAIN and
// NODATA the SOA's TTL or MINIMUM, whichever is smaller (RFC 2308 section 5),
// limited to negMax. ok is false for answers that must not be cached (no SOA in a
// negative answer, other rcodes, truncation).
func cacheTTLs(m *dnsMsg, minTTL, maxTTL, negMax uint32) (ttl uint32, negative, ok bool) {
	if m.flag(dnsFlagTC) {
		return 0, false, false
	}
	rc := m.rcode()
	if rc != rcodeOK && rc != rcodeNXDomain {
		return 0, false, false
	}
	if rc == rcodeOK && hasAnswerFor(m) {
		ttl = maxTTL
		for _, rr := range m.Answer {
			ttl = min(ttl, rr.TTL)
		}
		return max(ttl, minTTL), false, true
	}
	for _, rr := range m.Auth {
		if rr.Type == dnsTypeSOA {
			mn, ok := soaMinimum(rr)
			if !ok {
				return 0, true, false
			}
			return min(rr.TTL, mn, negMax), true, true
		}
	}
	return 0, true, false
}

// hasAnswerFor reports whether the answer section holds records of the type asked
// for. A CNAME chain that ends in NODATA is a negative answer (RFC 2308 section 2.2).
func hasAnswerFor(m *dnsMsg) bool {
	for _, rr := range m.Answer {
		if rr.Type == m.QType || m.QType == dnsTypeANY {
			return true
		}
	}
	return false
}

func soaMinimum(rr dnsRR) (uint32, bool) {
	_, e1, err := readWireName(rr.Data, 0)
	if err != nil {
		return 0, false
	}
	_, e2, err := readWireName(rr.Data, e1)
	if err != nil || e2+20 > len(rr.Data) {
		return 0, false
	}
	return uint32(rr.Data[e2+16])<<24 | uint32(rr.Data[e2+17])<<16 | uint32(rr.Data[e2+18])<<8 | uint32(rr.Data[e2+19]), true
}

// agedCopy returns the cached message with each TTL reduced by the entry's age;
// stale answers get dnsStaleTTL.
func (e *dnsCacheEntry) agedCopy(now time.Time) *dnsMsg {
	m := e.msg.clone()
	stale := !now.Before(e.expires)
	age := uint32(max(now.Sub(e.stored), 0) / time.Second)
	fix := func(rrs []dnsRR) {
		for i := range rrs {
			if stale {
				rrs[i].TTL = dnsStaleTTL
			} else {
				rrs[i].TTL -= min(age, rrs[i].TTL)
			}
		}
	}
	fix(m.Answer)
	fix(m.Auth)
	fix(m.Extra)
	return m
}

// viewKey names a view for the cache and for show output.
func viewKey(vrf, name string) string {
	if vrf == "" {
		return name
	}
	return vrf + ":" + name
}

func viewKeyVRF(k string) string {
	if v, _, ok := strings.Cut(k, ":"); ok {
		return v
	}
	return ""
}
