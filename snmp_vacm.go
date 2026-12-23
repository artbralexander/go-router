package main

// The View-based Access Control Model of the SNMP agent (RFC 3415,
// docs/monitoring.md#snmp-views): views (snmp-server view), the access entries of
// groups (read, write and notify view per context and security level), contexts that
// show one VRF, and the VACM MIB. Everything here is pure: the agent asks access()
// once per request and reads through the view it returns.
//
// Without a view nothing changes for a configuration from before views: a manager
// reads everything except the VACM tables, and writes nothing.

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// SNMPViewRule is "snmp-server view NAME OID included|excluded". The rules with one
// name are a view.
type SNMPViewRule struct {
	Name     string `json:"name"`
	OID      string `json:"oid"` // as written: numbers, a known name first, "*" for any sub-identifier
	Excluded bool   `json:"excluded,omitempty"`
}

// SNMPContext is "snmp-server context NAME".
type SNMPContext struct {
	Name string `json:"name"`
}

// SNMPCommunityMap is "snmp mib community-map COMMUNITY context NAME".
type SNMPCommunityMap struct {
	Community string `json:"community"`
	Context   string `json:"context"`
}

// snmpOIDNames are the names a view's OID may start with.
var snmpOIDNames = map[string]string{
	"iso": "1", "org": "1.3", "dod": "1.3.6", "internet": "1.3.6.1", "mgmt": "1.3.6.1.2", "mib-2": "1.3.6.1.2.1",
	"system": "1.3.6.1.2.1.1", "interfaces": "1.3.6.1.2.1.2", "ip": "1.3.6.1.2.1.4", "snmp": "1.3.6.1.2.1.11",
	"ospf": "1.3.6.1.2.1.14", "bgp": "1.3.6.1.2.1.15", "host": "1.3.6.1.2.1.25", "ifMIB": "1.3.6.1.2.1.31",
	"private": "1.3.6.1.4", "enterprises": "1.3.6.1.4.1", "cisco": "1.3.6.1.4.1.9", "snmpV2": "1.3.6.1.6",
	"snmpModules": "1.3.6.1.6.3", "snmpUsmMIB": "1.3.6.1.6.3.15", "snmpVacmMIB": "1.3.6.1.6.3.16",
	"ifEntry": "1.3.6.1.2.1.2.2.1", "ifXEntry": "1.3.6.1.2.1.31.1.1.1",
	"sysContact": "1.3.6.1.2.1.1.4", "sysName": "1.3.6.1.2.1.1.5", "sysLocation": "1.3.6.1.2.1.1.6",
	"ifAdminStatus": "1.3.6.1.2.1.2.2.1.7", "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
}

// snmpFamily is one compiled view rule: a subtree, with a mask when it has wildcards.
type snmpFamily struct {
	sub      oid
	any      []bool // nil: every sub-identifier must match
	excluded bool
}

// parseViewOID reads the OID of a view rule.
func parseViewOID(s string) (snmpFamily, error) {
	var f snmpFamily
	parts := strings.Split(strings.TrimPrefix(s, "."), ".")
	if len(parts) == 0 || parts[0] == "" {
		return f, fmt.Errorf("empty OID")
	}
	if _, err := strconv.ParseUint(parts[0], 10, 32); err != nil && parts[0] != "*" {
		base := ""
		for n, o := range snmpOIDNames {
			if strings.EqualFold(n, parts[0]) {
				base = o
			}
		}
		if base == "" {
			return f, fmt.Errorf("unknown object name %q: use numbers, or one of %s", parts[0],
				strings.Join(slices.Sorted(maps.Keys(snmpOIDNames)), ", "))
		}
		parts = append(strings.Split(base, "."), parts[1:]...)
	}
	if len(parts) > 128 {
		return f, fmt.Errorf("OID longer than 128 sub-identifiers")
	}
	wild := false
	mask := make([]bool, len(parts))
	for i, p := range parts {
		if p == "*" {
			wild, mask[i] = true, true
			f.sub = append(f.sub, 0)
			continue
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return f, fmt.Errorf("bad sub-identifier %q in OID %s", p, s)
		}
		f.sub = append(f.sub, uint32(n))
	}
	if wild {
		f.any = mask
	}
	return f, nil
}

func (f snmpFamily) matches(o oid) bool {
	if len(o) < len(f.sub) {
		return false
	}
	for i, n := range f.sub {
		if o[i] != n && (f.any == nil || !f.any[i]) {
			return false
		}
	}
	return true
}

// mask is vacmViewTreeFamilyMask: a bit per sub-identifier, 0 for a wildcard; empty
// when all must match.
func (f snmpFamily) mask() []byte {
	if f.any == nil {
		return nil
	}
	out := make([]byte, (len(f.any)+7)/8)
	for i := range out {
		out[i] = 0xff
	}
	for i, w := range f.any {
		if w {
			out[i/8] &^= 0x80 >> (i % 8)
		}
	}
	return out
}

// snmpView is a compiled view. The zero view shows nothing.
type snmpView []snmpFamily

// includes decides on one object (RFC 3415 section 4): of the families that match, the
// one with the most sub-identifiers counts, then the lexicographically greatest.
func (v snmpView) includes(o oid) bool {
	var best *snmpFamily
	for i := range v {
		f := &v[i]
		if !f.matches(o) {
			continue
		}
		if best == nil || len(f.sub) > len(best.sub) || len(f.sub) == len(best.sub) && f.sub.cmp(best.sub) > 0 {
			best = f
		}
	}
	return best != nil && !best.excluded
}

// snmpDefaultRead is what a group or community without a read view reads: everything
// but the access control tables, which name the other managers' groups and users.
var snmpDefaultRead = snmpView{{sub: oid{1}}, {sub: oidVACM, excluded: true}}

// snmpDefaultWrite is what a read-write community without a view may set.
var snmpDefaultWrite = snmpView{{sub: oid{1}}}

// vacm is the compiled access control of a configuration.
type vacm struct {
	views    map[string]snmpView
	groups   []SNMPGroup
	comms    []SNMPCommunity
	ctxOf    map[string]string // community -> context
	contexts map[string]string // context -> VRF ("": bound to none)
	users    []SNMPUser
	rules    []SNMPViewRule
}

// snmpContexts maps the configured contexts to their VRFs: "snmp-server context" and
// "snmp context" of a VRF.
func snmpContexts(c *Config) map[string]string {
	out := map[string]string{}
	if c.SNMP != nil {
		for _, x := range c.SNMP.Contexts {
			out[x.Name] = ""
		}
	}
	for _, v := range c.VRFs {
		if v.SNMPContext != "" {
			out[v.SNMPContext] = v.Name
		}
	}
	return out
}

func compileVACM(s *SNMPConfig, c *Config) *vacm {
	v := &vacm{views: map[string]snmpView{}, groups: s.Groups, comms: s.Communities, users: s.Users, rules: s.Views,
		ctxOf: map[string]string{}, contexts: snmpContexts(c)}
	for _, r := range s.Views {
		f, err := parseViewOID(r.OID)
		if err != nil {
			continue // validated
		}
		f.excluded = r.Excluded
		v.views[r.Name] = append(v.views[r.Name], f)
	}
	for _, m := range s.CommunityMaps {
		v.ctxOf[m.Community] = m.Context
	}
	return v
}

// named is the view of that name; one that is not configured shows nothing.
func (v *vacm) named(name string, def snmpView) snmpView {
	if name == "" {
		return def
	}
	return v.views[name]
}

// snmpAccess is what one request may do.
type snmpAccess struct {
	context     string // the context's name, "" for the default one
	read, write snmpView
	readName    string // names the read view, for the cache of filtered snapshots
	user        string // who asks, for the configuration history
}

// contextKnown reports whether a request's context exists. While none is configured
// any name is served as the default context, as before contexts existed.
func (v *vacm) contextKnown(ctx string) bool {
	if ctx == "" || len(v.contexts) == 0 {
		return true
	}
	_, ok := v.contexts[ctx]
	return ok
}

// settleContext is the context a request is served in.
func (v *vacm) settleContext(ctx string) string {
	if len(v.contexts) == 0 {
		return ""
	}
	return ctx
}

func (v *vacm) community(m *SNMPCommunity) snmpAccess {
	a := snmpAccess{context: v.ctxOf[m.Community], read: v.named(m.View, snmpDefaultRead), readName: m.View, user: "snmp"}
	if m.Write {
		a.write = v.named(m.View, snmpDefaultWrite)
	}
	return a
}

// group finds the access entry for a user's group (RFC 3415 section 4, step 3): the
// context must match, exactly rather than by prefix, a longer prefix rather than a
// shorter one, and then the highest level the request reaches counts.
func (v *vacm) group(name, ctx, level string) (g *SNMPGroup) {
	better := func(a, b *SNMPGroup) bool {
		if b == nil {
			return true
		}
		if x, y := a.Context == ctx, b.Context == ctx; x != y {
			return x
		}
		if len(a.Context) != len(b.Context) {
			return len(a.Context) > len(b.Context)
		}
		return snmpLevelRank(a.Level) > snmpLevelRank(b.Level)
	}
	for i := range v.groups {
		e := &v.groups[i]
		if e.Name != name || e.Context != ctx && !(e.Prefix && strings.HasPrefix(ctx, e.Context)) {
			continue
		}
		if snmpLevelRank(level) >= snmpLevelRank(e.Level) && better(e, g) {
			g = e
		}
	}
	return g
}

func (v *vacm) groupAccess(g *SNMPGroup, ctx, user string) snmpAccess {
	a := snmpAccess{context: ctx, read: v.named(g.Read, snmpDefaultRead), readName: g.Read, user: "snmp:" + user}
	if g.Write != "" {
		a.write = v.named(g.Write, nil)
	}
	return a
}

// mayNotify applies the notify view of a trap receiver's user (RFC 3413 section 3.3):
// the notification and every object in it must be in the view. Without a notify view
// everything is sent, as before views.
func (v *vacm) mayNotify(h SNMPHost, t snmpTrap) bool {
	if h.Version != "3" {
		return true
	}
	i := slices.IndexFunc(v.users, func(u SNMPUser) bool { return u.Name == h.User })
	if i < 0 {
		return true
	}
	g := v.group(v.users[i].Group, "", orStr(h.Level, "noauth"))
	if g == nil || g.Notify == "" {
		return true
	}
	view := v.views[g.Notify]
	if !view.includes(t.trapOID) {
		return false
	}
	return !slices.ContainsFunc(t.vbs, func(vb varBind) bool { return !view.includes(vb.Name) })
}

// filtered is the part of a snapshot that a view shows.
func (m mibView) filtered(v snmpView) mibView {
	out := make(mibView, 0, len(m))
	for _, vb := range m {
		if v.includes(vb.Name) {
			out = append(out, vb)
		}
	}
	return out
}

// ---------------------------------------------------------------- SNMP-VIEW-BASED-ACM-MIB

var (
	oidVACM            = mustOID("1.3.6.1.6.3.16")
	oidVACMContext     = oidVACM.add(1, 1, 1)
	oidVACMSecToGroup  = oidVACM.add(1, 2, 1)
	oidVACMAccess      = oidVACM.add(1, 4, 1)
	oidVACMSpinLock    = oidVACM.add(1, 5, 1, 0)
	oidVACMViewFamily  = oidVACM.add(1, 5, 2, 1)
	oidUnknownContexts = mustOID("1.3.6.1.6.3.12.1.5.0")
)

// lenArcs is a string as an index of variable length.
func lenArcs(s string) []uint32 {
	out := []uint32{uint32(len(s))}
	for i := range len(s) {
		out = append(out, uint32(s[i]))
	}
	return out
}

// mib is the VACM MIB, read-only: the rows come from the configuration. Communities
// appear under made-up names ("community1"), because their strings are passwords.
func (v *vacm) mib() []varBind {
	var out []varBind
	put := func(o oid, val snmpValue) { out = append(out, varBind{o, val}) }
	const storage, active = 4, 1 // permanent(4): not changed through SNMP
	put(oidVACMContext.add(1).add(lenArcs("")...), vStr(""))
	for _, c := range slices.Sorted(maps.Keys(v.contexts)) {
		put(oidVACMContext.add(1).add(lenArcs(c)...), vStr(c))
	}
	member := func(model uint32, sec, group string) {
		idx := append([]uint32{model}, lenArcs(sec)...)
		put(oidVACMSecToGroup.add(3).add(idx...), vStr(group))
		put(oidVACMSecToGroup.add(4).add(idx...), vInt(storage))
		put(oidVACMSecToGroup.add(5).add(idx...), vInt(active))
	}
	access := func(group, ctx string, model, level uint32, prefix bool, read, write, notify string) {
		idx := append(append(lenArcs(group), lenArcs(ctx)...), model, level)
		match := int64(1)
		if prefix {
			match = 2
		}
		put(oidVACMAccess.add(4).add(idx...), vInt(match))
		put(oidVACMAccess.add(5).add(idx...), vStr(read))
		put(oidVACMAccess.add(6).add(idx...), vStr(write))
		put(oidVACMAccess.add(7).add(idx...), vStr(notify))
		put(oidVACMAccess.add(8).add(idx...), vInt(storage))
		put(oidVACMAccess.add(9).add(idx...), vInt(active))
	}
	const readAll, writeAll = "_default_read", "_default_write"
	for i, m := range v.comms {
		name := fmt.Sprintf("community%d", i+1)
		write := ""
		if m.Write {
			write = orStr(m.View, writeAll)
		}
		for model := uint32(1); model <= 2; model++ {
			member(model, name, name)
			access(name, v.ctxOf[m.Community], model, 1, false, orStr(m.View, readAll), write, "")
		}
	}
	for _, u := range v.users {
		member(usmSecurityModel, u.Name, u.Group)
	}
	for _, g := range v.groups {
		access(g.Name, g.Context, usmSecurityModel, uint32(snmpLevelRank(g.Level)+1), g.Prefix, orStr(g.Read, readAll), g.Write, g.Notify)
	}
	put(oidVACMSpinLock, vInt(0))
	family := func(name string, f snmpFamily) {
		idx := append(lenArcs(name), uint32(len(f.sub)))
		idx = append(idx, f.sub...)
		typ := int64(1)
		if f.excluded {
			typ = 2
		}
		put(oidVACMViewFamily.add(3).add(idx...), vBytes(f.mask()))
		put(oidVACMViewFamily.add(4).add(idx...), vInt(typ))
		put(oidVACMViewFamily.add(5).add(idx...), vInt(storage))
		put(oidVACMViewFamily.add(6).add(idx...), vInt(active))
	}
	for name, fs := range v.views {
		for _, f := range fs {
			family(name, f)
		}
	}
	for _, f := range snmpDefaultRead {
		family(readAll, f)
	}
	for _, f := range snmpDefaultWrite {
		family(writeAll, f)
	}
	return out
}

// ---------------------------------------------------------------- show

// SNMPAccessStatus is "show snmp view|group|community|user|context".
type SNMPAccessStatus struct {
	Views       []SNMPViewStatus      `json:"views,omitempty"`
	Groups      []SNMPGroup           `json:"groups,omitempty"`
	Communities []SNMPCommunityStatus `json:"communities,omitempty"`
	Users       []SNMPUserStatus      `json:"users,omitempty"`
	Contexts    []SNMPContextStatus   `json:"contexts,omitempty"`
	Missing     []string              `json:"missing_views,omitempty"` // used but not configured: they show nothing
}

type SNMPViewStatus struct {
	Name     string `json:"name"`
	OID      string `json:"oid"`
	Numeric  string `json:"numeric"`
	Excluded bool   `json:"excluded,omitempty"`
}

type SNMPCommunityStatus struct {
	Community string `json:"community"`
	View      string `json:"view,omitempty"`
	Write     bool   `json:"write,omitempty"`
	Context   string `json:"context,omitempty"`
	ACL       string `json:"acl,omitempty"`
	ACL6      string `json:"acl6,omitempty"`
}

type SNMPUserStatus struct {
	Name  string `json:"name"`
	Group string `json:"group"`
	Auth  string `json:"auth,omitempty"`
	Priv  string `json:"priv,omitempty"`
}

type SNMPContextStatus struct {
	Name string `json:"name"`
	VRF  string `json:"vrf,omitempty"`
}

func (f snmpFamily) String() string {
	var b strings.Builder
	for i, n := range f.sub {
		if i > 0 {
			b.WriteByte('.')
		}
		if f.any != nil && f.any[i] {
			b.WriteByte('*')
		} else {
			b.WriteString(strconv.FormatUint(uint64(n), 10))
		}
	}
	return b.String()
}

func (v *vacm) status() SNMPAccessStatus {
	var s SNMPAccessStatus
	for _, r := range v.rules {
		f, _ := parseViewOID(r.OID)
		s.Views = append(s.Views, SNMPViewStatus{r.Name, r.OID, f.String(), r.Excluded})
	}
	s.Groups = v.groups
	used := func(names ...string) {
		for _, n := range names {
			if _, ok := v.views[n]; n != "" && !ok {
				s.Missing = appendUnique(s.Missing, n)
			}
		}
	}
	for _, g := range v.groups {
		used(g.Read, g.Write, g.Notify)
	}
	for _, m := range v.comms {
		used(m.View)
		s.Communities = append(s.Communities, SNMPCommunityStatus{m.Community, m.View, m.Write, v.ctxOf[m.Community], m.ACL, m.ACL6})
	}
	for _, u := range v.users {
		s.Users = append(s.Users, SNMPUserStatus{u.Name, u.Group, u.Auth, u.Priv})
	}
	for _, n := range slices.Sorted(maps.Keys(v.contexts)) {
		s.Contexts = append(s.Contexts, SNMPContextStatus{n, v.contexts[n]})
	}
	return s
}
