package main

// LISP configuration: "router lisp" and its blocks. See docs/lisp.md.
//
// "service ipv4|ipv6" directly under "router lisp" holds what every instance uses;
// "instance-id N" has services of its own, with the prefixes and the table of that
// instance. A setting of an instance's service replaces the common one of the same kind.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type LISPConfig struct {
	Shutdown    bool             `json:"shutdown,omitempty"`
	LocatorVRF  string           `json:"locator_vrf,omitempty"` // locator-table: where the RLOCs are ("" = default table)
	RLOCProbing bool             `json:"rloc_probing,omitempty"`
	LocatorSets []LISPLocatorSet `json:"locator_sets,omitempty"`
	IPv4        *LISPService     `json:"ipv4,omitempty"`
	IPv6        *LISPService     `json:"ipv6,omitempty"`
	Instances   []LISPInstance   `json:"instances,omitempty"`
	Sites       []LISPSite       `json:"sites,omitempty"`
}

type LISPLocatorSet struct {
	Name     string        `json:"name"`
	Locators []LISPLocator `json:"locators,omitempty"`
}

// LISPLocator is an address, or the address of a family on an interface.
type LISPLocator struct {
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	V6        bool   `json:"ipv6,omitempty"` // with Interface
	Priority  int    `json:"priority"`
	Weight    int    `json:"weight"`
}

type LISPInstance struct {
	ID   int          `json:"id"`
	IPv4 *LISPService `json:"ipv4,omitempty"`
	IPv6 *LISPService `json:"ipv6,omitempty"`
}

type LISPService struct {
	Table     string          `json:"eid_table,omitempty"` // instances only: "default" or a VRF
	Database  []LISPDatabase  `json:"database_mapping,omitempty"`
	MapCache  []LISPStaticMap `json:"map_cache,omitempty"`
	ITR       bool            `json:"itr,omitempty"`
	ETR       bool            `json:"etr,omitempty"`
	PITR      []string        `json:"proxy_itr,omitempty"` // our RLOCs as a proxy ITR
	PETR      bool            `json:"proxy_etr,omitempty"`
	Resolvers []string        `json:"map_resolvers,omitempty"`
	Servers   []LISPMapServer `json:"map_servers,omitempty"`
	UsePETR   []LISPLocator   `json:"use_petr,omitempty"` // priority and weight 0: not given

	MapServer   bool `json:"map_server,omitempty"`
	MapResolver bool `json:"map_resolver,omitempty"`
	CacheLimit  int  `json:"map_cache_limit,omitempty"`
	TTL         int  `json:"map_cache_ttl,omitempty"` // of the mappings we answer, minutes
}

type LISPMapServer struct {
	Address    string `json:"address"`
	Key        string `json:"key,omitempty"`
	Hash       string `json:"hash,omitempty"` // sha1, sha2 (default), hkdf
	ProxyReply bool   `json:"proxy_reply,omitempty"`
}

type LISPDatabase struct {
	Prefix     string        `json:"prefix"`
	LocatorSet string        `json:"locator_set,omitempty"`
	Locators   []LISPLocator `json:"locators,omitempty"`
}

// LISPStaticMap is a map-cache line: an action or locators.
type LISPStaticMap struct {
	Prefix   string        `json:"prefix"`
	Action   string        `json:"action,omitempty"` // map-request, native-forward, drop
	Locators []LISPLocator `json:"locators,omitempty"`
}

type LISPSite struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Key         string          `json:"key,omitempty"`
	Hash        string          `json:"hash,omitempty"`         // "": any the ETR uses
	StrictNonce bool            `json:"strict_nonce,omitempty"` // nonces must increase (RFC 9301); many ETRs send random ones
	Records     []LISPEIDRecord `json:"eid_records,omitempty"`
}

type LISPEIDRecord struct {
	Instance      int    `json:"instance,omitempty"`
	Prefix        string `json:"prefix"`
	MoreSpecifics bool   `json:"accept_more_specifics,omitempty"`
}

const (
	lispDefaultCacheLimit = 1000
	lispMaxCacheLimit     = 100000
	lispDefaultTTL        = 1440
	lispDefaultTable      = "default"
)

var lispHashes = map[string]uint8{"": lispAlgSHA256, "sha1": lispAlgSHA1, "sha2": lispAlgSHA256, "hkdf": lispAlgHKDF}
var lispStaticActs = map[string]uint8{"map-request": lispActRequest, "native-forward": lispActNative, "drop": lispActDrop}

// lispRLOC tells whether an address can be a locator somebody else sends us to.
func lispUsableRLOC(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		!(a.Is4() && (a.As4()[0] == 0 || a.As4()[0] >= 224))
}

func lispRLOCOf(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return a, err
	}
	if !lispUsableRLOC(a) {
		return a, fmt.Errorf("%s cannot be a locator", s)
	}
	return a, nil
}

func validLISPKey(k string) error {
	if k == "" || len(k) > 80 || strings.ContainsAny(k, " \t\r\n") {
		return errors.New("the key is 1 to 80 characters without spaces")
	}
	return nil
}

func validLISPLocators(ls []LISPLocator) error {
	for _, l := range ls {
		if (l.Address == "") == (l.Interface == "") {
			return errors.New("a locator is an address or an interface")
		}
		if l.Address != "" {
			if _, err := lispRLOCOf(l.Address); err != nil {
				return err
			}
			if l.V6 {
				return errors.New("ipv6 belongs to an interface locator")
			}
		} else if err := validIfname(l.Interface); err != nil {
			return err
		}
		if l.Priority < 0 || l.Priority > 255 || l.Weight < 0 || l.Weight > 100 {
			return errors.New("priority is 0-255 and weight 0-100")
		}
	}
	return nil
}

func (l *LISPConfig) validate(c *Config) error {
	if l == nil {
		return nil
	}
	fail := func(where string, err error) error { return fmt.Errorf("router lisp: %s: %w", where, err) }
	vrf := func(n string) error {
		if n != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == n }) {
			return fmt.Errorf("vrf %s is not defined", n)
		}
		return nil
	}
	if err := vrf(l.LocatorVRF); err != nil {
		return fail("locator-table", err)
	}
	sets := map[string]bool{}
	for _, s := range l.LocatorSets {
		if err := validObjName(s.Name); err != nil || sets[s.Name] {
			return fail("locator-set "+s.Name, errors.Join(err, errors.New("bad or duplicate name")))
		}
		sets[s.Name] = true
		if err := validLISPLocators(s.Locators); err != nil {
			return fail("locator-set "+s.Name, err)
		}
	}
	for i, s := range []*LISPService{l.IPv4, l.IPv6} {
		if s == nil {
			continue
		}
		name := []string{"service ipv4", "service ipv6"}[i]
		if s.Table != "" || len(s.Database) > 0 || len(s.MapCache) > 0 {
			return fail(name, errors.New("eid-table, database-mapping and map-cache belong under an instance-id"))
		}
		if err := s.validate(i == 1, sets); err != nil {
			return fail(name, err)
		}
	}
	ids, tables := map[int]bool{}, map[string]int{}
	for _, in := range l.Instances {
		where := fmt.Sprintf("instance-id %d", in.ID)
		if in.ID < 0 || in.ID > lispMaxIID || ids[in.ID] {
			return fail(where, errors.New("instance IDs are 0-16777215 and unique"))
		}
		ids[in.ID] = true
		for i, s := range []*LISPService{in.IPv4, in.IPv6} {
			if s == nil {
				continue
			}
			w := where + []string{" service ipv4", " service ipv6"}[i]
			if err := s.validate(i == 1, sets); err != nil {
				return fail(w, err)
			}
			if s.Table == "" {
				continue
			}
			if s.Table != lispDefaultTable {
				if err := vrf(s.Table); err != nil {
					return fail(w+" eid-table", err)
				}
			}
			k := fmt.Sprint(i, s.Table)
			if o, dup := tables[k]; dup {
				return fail(w, fmt.Errorf("eid-table %s is used by instance-id %d", s.Table, o))
			}
			tables[k] = in.ID
		}
	}
	names, recs := map[string]bool{}, map[lispEID]string{}
	for _, s := range l.Sites {
		where := "site " + s.Name
		if err := validObjName(s.Name); err != nil || names[s.Name] {
			return fail(where, errors.Join(err, errors.New("bad or duplicate name")))
		}
		names[s.Name] = true
		if s.Key != "" {
			if err := validLISPKey(s.Key); err != nil {
				return fail(where, err)
			}
		}
		if _, ok := lispHashes[s.Hash]; !ok {
			return fail(where, fmt.Errorf("hash-function %q", s.Hash))
		}
		if strings.ContainsAny(s.Description, "\r\n") {
			return fail(where, errors.New("the description is one line"))
		}
		for _, r := range s.Records {
			p, err := lispPrefix(r.Prefix)
			if err != nil || r.Instance < 0 || r.Instance > lispMaxIID {
				return fail(where, errors.Join(err, fmt.Errorf("eid-record %s", r.Prefix)))
			}
			k := lispEID{uint32(r.Instance), p}
			if o, dup := recs[k]; dup {
				return fail(where, fmt.Errorf("eid-record %s is also in site %s", k, o))
			}
			recs[k] = s.Name
		}
	}
	return nil
}

func lispPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if p != p.Masked() || p.Addr().Is4In6() {
		return p, fmt.Errorf("%s has host bits", s)
	}
	return p, nil
}

func (s *LISPService) validate(v6 bool, sets map[string]bool) error {
	eid := func(str string) error {
		p, err := lispPrefix(str)
		if err == nil && p.Addr().Is6() != v6 {
			err = fmt.Errorf("%s is of the other address family", str)
		}
		return err
	}
	seen := map[string]bool{}
	for _, d := range s.Database {
		if err := eid(d.Prefix); err != nil {
			return err
		}
		if seen[d.Prefix] {
			return fmt.Errorf("database-mapping %s twice", d.Prefix)
		}
		seen[d.Prefix] = true
		if d.LocatorSet != "" && !sets[d.LocatorSet] {
			return fmt.Errorf("database-mapping %s: locator-set %s is not defined", d.Prefix, d.LocatorSet)
		}
		if (d.LocatorSet == "") == (len(d.Locators) == 0) {
			return fmt.Errorf("database-mapping %s needs a locator-set or locators", d.Prefix)
		}
		if err := validLISPLocators(d.Locators); err != nil {
			return fmt.Errorf("database-mapping %s: %w", d.Prefix, err)
		}
	}
	seen = map[string]bool{}
	for _, m := range s.MapCache {
		if err := eid(m.Prefix); err != nil {
			return err
		}
		if seen[m.Prefix] {
			return fmt.Errorf("map-cache %s twice", m.Prefix)
		}
		seen[m.Prefix] = true
		if _, ok := lispStaticActs[m.Action]; ok == (len(m.Locators) > 0) {
			return fmt.Errorf("map-cache %s needs an action or locators", m.Prefix)
		}
		if err := validLISPLocators(m.Locators); err != nil {
			return fmt.Errorf("map-cache %s: %w", m.Prefix, err)
		}
		if slices.ContainsFunc(m.Locators, func(l LISPLocator) bool { return l.Interface != "" }) {
			return fmt.Errorf("map-cache %s: an interface is no remote locator", m.Prefix)
		}
	}
	for _, list := range [][]string{s.PITR, s.Resolvers} {
		for _, a := range list {
			if _, err := lispRLOCOf(a); err != nil {
				return err
			}
		}
	}
	if len(s.PITR) > 2 || len(s.PITR) == 2 && strings.Contains(s.PITR[0], ":") == strings.Contains(s.PITR[1], ":") {
		return errors.New("proxy-itr takes one locator of each family")
	}
	for _, m := range s.Servers {
		if _, err := lispRLOCOf(m.Address); err != nil {
			return err
		}
		if m.Key != "" {
			if err := validLISPKey(m.Key); err != nil {
				return fmt.Errorf("etr map-server %s: %w", m.Address, err)
			}
		}
		if _, ok := lispHashes[m.Hash]; !ok {
			return fmt.Errorf("etr map-server %s: hash-function %q", m.Address, m.Hash)
		}
	}
	if err := validLISPLocators(s.UsePETR); err != nil {
		return fmt.Errorf("use-petr: %w", err)
	}
	if s.CacheLimit < 0 || s.CacheLimit > lispMaxCacheLimit {
		return fmt.Errorf("map-cache-limit is 1-%d", lispMaxCacheLimit)
	}
	if s.TTL < 0 || s.TTL > 10080 {
		return errors.New("etr map-cache-ttl is 1-10080 minutes")
	}
	return nil
}

// ---------------------------------------------------------------- the plan

type lispKey struct {
	IID uint32
	V6  bool
}

func (k lispKey) family() string {
	if k.V6 {
		return "ipv6"
	}
	return "ipv4"
}

func lispKeyOf(e lispEID) lispKey { return lispKey{e.IID, e.Prefix.Addr().Is6()} }

type lispDBPlan struct {
	Prefix   netip.Prefix
	Set      string
	Locators []LISPLocator
}

// lispInstPlan is one address family of one instance, with the common service merged in.
type lispInstPlan struct {
	Key       lispKey
	Table     string // "": no eid-table, so no packets; the default table is "default"
	S         LISPService
	Database  []lispDBPlan
	PITR      []netip.Addr
	Resolvers []netip.Addr
}

func (p *lispInstPlan) itr() bool { return p.S.ITR || len(p.S.PITR) > 0 }

type lispPlan struct {
	LocatorVRF  string
	Probing     bool
	Insts       map[lispKey]*lispInstPlan
	MapServer   [2]bool // by family of the EID
	MapResolver [2]bool
	Sites       []LISPSite
}

func lispFam(v6 bool) int {
	if v6 {
		return 1
	}
	return 0
}

// planLISP is nil when nothing runs.
func planLISP(l *LISPConfig) *lispPlan {
	if l == nil || l.Shutdown {
		return nil
	}
	p := &lispPlan{LocatorVRF: l.LocatorVRF, Probing: l.RLOCProbing, Insts: map[lispKey]*lispInstPlan{}, Sites: l.Sites}
	sets := map[string][]LISPLocator{}
	for _, s := range l.LocatorSets {
		sets[s.Name] = s.Locators
	}
	common := []*LISPService{l.IPv4, l.IPv6}
	role := func(i int, s *LISPService) {
		if s != nil {
			p.MapServer[i] = p.MapServer[i] || s.MapServer
			p.MapResolver[i] = p.MapResolver[i] || s.MapResolver
		}
	}
	role(0, l.IPv4)
	role(1, l.IPv6)
	for _, in := range l.Instances {
		for i, s := range []*LISPService{in.IPv4, in.IPv6} {
			if s == nil {
				continue
			}
			role(i, s)
			ip := &lispInstPlan{Key: lispKey{uint32(in.ID), i == 1}, Table: s.Table, S: mergeLISPService(*s, common[i])}
			for _, d := range s.Database {
				pf, err := lispPrefix(d.Prefix)
				if err != nil {
					continue
				}
				locs := d.Locators
				if d.LocatorSet != "" {
					locs = sets[d.LocatorSet]
				}
				ip.Database = append(ip.Database, lispDBPlan{pf, d.LocatorSet, locs})
			}
			for _, a := range ip.S.PITR {
				if x, err := netip.ParseAddr(a); err == nil {
					ip.PITR = append(ip.PITR, x)
				}
			}
			for _, a := range ip.S.Resolvers {
				if x, err := netip.ParseAddr(a); err == nil {
					ip.Resolvers = append(ip.Resolvers, x)
				}
			}
			p.Insts[ip.Key] = ip
		}
	}
	return p
}

// lispPortTables are the tables ("" is the default one) whose packets go in or out of
// LISP tunnels. VPP has a LISP plugin, but a packet without a mapping goes to the
// plugin's own control plane there and nobody else can have it, so the kernel forwards.
func lispPortTables(c *Config) map[string]bool {
	p := planLISP(c.LISP)
	if p == nil {
		return nil
	}
	out := map[string]bool{}
	for _, in := range p.Insts {
		if in.Table != "" && (in.itr() || in.S.ETR || in.S.PETR) {
			t := in.Table
			if t == lispDefaultTable {
				t = ""
			}
			out[t], out[p.LocatorVRF] = true, true
		}
	}
	return out
}

func mergeLISPService(s LISPService, c *LISPService) LISPService {
	if c == nil {
		return s
	}
	s.ITR, s.ETR, s.PETR = s.ITR || c.ITR, s.ETR || c.ETR, s.PETR || c.PETR
	if len(s.PITR) == 0 {
		s.PITR = c.PITR
	}
	if len(s.Resolvers) == 0 {
		s.Resolvers = c.Resolvers
	}
	if len(s.Servers) == 0 {
		s.Servers = c.Servers
	}
	if len(s.UsePETR) == 0 {
		s.UsePETR = c.UsePETR
	}
	if s.CacheLimit == 0 {
		s.CacheLimit = c.CacheLimit
	}
	if s.TTL == 0 {
		s.TTL = c.TTL
	}
	return s
}
