package main

// Grammar and rendering of "router lisp" (lisp_config.go), with the commands of IOS XE.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	modeLISP     = "config-router-lisp"
	modeLISPSet  = "config-router-lisp-locator-set"
	modeLISPSvc  = "config-router-lisp-service"
	modeLISPInst = "config-router-lisp-instance"
	modeLISPISvc = "config-router-lisp-instance-service"
	modeLISPSite = "config-router-lisp-site"
)

func init() {
	for _, m := range []string{modeLISP, modeLISPSet, modeLISPSvc, modeLISPInst, modeLISPISvc, modeLISPSite} {
		modePrompt[m] = m
	}
}

// lispExit are the words that leave a block, as IOS prints them at its end.
var lispExit = map[string][]string{
	modeLISP: {"exit-router-lisp"}, modeLISPSet: {"exit-locator-set"}, modeLISPInst: {"exit-instance-id"}, modeLISPSite: {"exit-site"},
	modeLISPSvc: {"exit-service-ipv4", "exit-service-ipv6"}, modeLISPISvc: {"exit-service-ipv4", "exit-service-ipv6"},
}

func isLISPExit(mode, word string) bool {
	return slices.ContainsFunc(lispExit[mode], func(w string) bool { return strings.EqualFold(w, word) })
}

func isLISPExitLine(line string) bool {
	for m := range lispExit {
		if isLISPExit(m, line) {
			return true
		}
	}
	return false
}

func lispExitNodes(mode string) (out []*cliNode) {
	for _, w := range lispExit[mode] {
		out = append(out, kw(w, "Exit from this block"))
	}
	return out
}

// iosLISP is where the parser stands inside "router lisp".
type iosLISP struct {
	set, inst, site int
	svc             *LISPService
}

func (b *iosB) lisp() *LISPConfig {
	if b.c.LISP == nil {
		b.c.LISP = &LISPConfig{}
	}
	return b.c.LISP
}

func lispBlock[T any](list *[]T, is func(*T) bool, add T) int {
	for i := range *list {
		if is(&(*list)[i]) {
			return i
		}
	}
	*list = append(*list, add)
	return len(*list) - 1
}

// lispLocOpts reads "priority P weight W".
func lispLocOpts(l *LISPLocator, t []string) {
	for i := 0; i+1 < len(t); i++ {
		switch t[i] {
		case "priority":
			l.Priority = atoi(t[i+1])
		case "weight":
			l.Weight = atoi(t[i+1])
		}
	}
}

// addLISPLocator replaces a locator that is there already.
func addLISPLocator(list *[]LISPLocator, l LISPLocator) {
	i := lispBlock(list, func(o *LISPLocator) bool { return o.Address == l.Address && o.Interface == l.Interface && o.V6 == l.V6 }, l)
	(*list)[i] = l
}

// lispLocatorNodes are the forms of a locator with priority and weight, at token at of
// the line. keyed makes a second line for the same locator replace the first.
func lispLocatorNodes(at int, ifaces bool, f func(b *iosB, t []string, l LISPLocator) error) []*cliNode {
	opts := func(iface bool) *cliNode {
		n := at + 1
		if iface {
			n++
		}
		return kw("priority", "Priority: the lowest is used, 255 never", param("<0-255>", "Priority",
			kw("weight", "Share of the traffic among locators of equal priority", param("<0-100>", "Weight").set(func(b *iosB, t []string) error {
				var l LISPLocator
				if iface {
					l.Interface, l.V6 = t[at+1], strings.EqualFold(t[at], "IPv6-interface")
				} else {
					l.Address = ipCanon(t[at])
				}
				lispLocOpts(&l, t[n:])
				return f(b, t, l)
			}).many().key(n))))
	}
	out := []*cliNode{param("A.B.C.D", "IPv4 locator", opts(false)), param("X:X::X", "IPv6 locator", opts(false))}
	if ifaces {
		out = append(out, kw("IPv4-interface", "The IPv4 address of an interface", interfaceParam("Interface name").with(opts(true))).folded(),
			kw("IPv6-interface", "The IPv6 address of an interface", interfaceParam("Interface name").with(opts(true))).folded())
	}
	return out
}

func ipCanon(s string) string {
	if a, err := lispRLOCOf(s); err == nil {
		return a.String()
	}
	return s
}

// lispKeyNodes is "KEY [hash-function ...]"; the key is token at.
func lispKeyNodes(at, key int, f func(b *iosB, t []string, key, hash string) error) []*cliNode {
	node := func(at int) *cliNode {
		set := func(b *iosB, t []string) error {
			h := ""
			if len(t) > at+2 {
				h = t[at+2]
			}
			return f(b, t, t[at], h)
		}
		return param("WORD", "The key", kw("hash-function", "Authentication algorithm",
			kw("hkdf", "HMAC-SHA-256 with a key for each message (RFC 9301)").set(set).key(key),
			kw("sha1", "HMAC-SHA-1").set(set).key(key),
			kw("sha2", "HMAC-SHA-256").set(set).key(key))).set(set).key(key)
	}
	return []*cliNode{kw("0", "The key follows unencrypted", node(at+1)), node(at)}
}

// lispServiceNodes are the commands of "service ipv4|ipv6".
func lispServiceNodes(inst bool) []*cliNode {
	svc := func(f func(s *LISPService, t []string) error) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { return f(b.lispst.svc, t) }
	}
	on := func(f func(s *LISPService)) func(*iosB, []string) error {
		return svc(func(s *LISPService, _ []string) error { f(s); return nil })
	}
	server := func(s *LISPService, addr string) *LISPMapServer {
		addr = ipCanon(addr)
		return &s.Servers[lispBlock(&s.Servers, func(m *LISPMapServer) bool { return m.Address == addr }, LISPMapServer{Address: addr})]
	}
	msAddr := func(w string) *cliNode {
		return param(w, "Locator of the map server",
			kw("key", "Key shared with the map server", lispKeyNodes(4, 4, func(b *iosB, t []string, key, hash string) error {
				m := server(b.lispst.svc, t[2])
				m.Key, m.Hash = key, hash
				return validLISPKey(key)
			})...),
			kw("proxy-reply", "Ask the map server to answer for us").set(svc(func(s *LISPService, t []string) error {
				server(s, t[2]).ProxyReply = true
				return nil
			})).many())
	}
	resolver := svc(func(s *LISPService, t []string) error {
		s.Resolvers = appendUnique(s.Resolvers, ipCanon(t[2]))
		return nil
	})
	pitr := svc(func(s *LISPService, t []string) error {
		s.PITR = nil
		for _, a := range t[1:] {
			s.PITR = append(s.PITR, ipCanon(a))
		}
		return nil
	})
	petr := func(w string) *cliNode {
		set := svc(func(s *LISPService, t []string) error {
			l := LISPLocator{Address: ipCanon(t[1])}
			lispLocOpts(&l, t[2:])
			addLISPLocator(&s.UsePETR, l)
			return nil
		})
		return param(w, "Locator of the proxy ETR", kw("priority", "Priority: the lowest is used", param("<0-255>", "Priority",
			kw("weight", "Share of the traffic", param("<0-100>", "Weight").set(set).many().key(2))))).set(set).many().key(2)
	}
	out := []*cliNode{
		kw("etr", "Egress tunnel router: take traffic for our prefixes from the tunnels, register and answer for them",
			kw("map-cache-ttl", "How long others may keep our mappings (default 1440)", param("<1-10080>", "Minutes").set(svc(func(s *LISPService, t []string) error {
				s.TTL = atoi(t[2])
				return nil
			}))),
			kw("map-server", "Map server to register our prefixes with", msAddr("A.B.C.D"), msAddr("X:X::X"))).
			set(on(func(s *LISPService) { s.ETR = true })).many(), // many: "etr" replaces no "etr map-cache-ttl"
		kw("itr", "Ingress tunnel router: send traffic of our prefixes to other sites",
			kw("map-resolver", "Map resolver to ask for mappings",
				param("A.B.C.D", "Locator of the map resolver").set(resolver).many(), param("X:X::X", "Locator of the map resolver").set(resolver).many())).
			set(on(func(s *LISPService) { s.ITR = true })),
		kw("map-cache-limit", "Most entries in the map cache (default 1000)", param("<1-100000>", "Entries").set(svc(func(s *LISPService, t []string) error {
			s.CacheLimit = atoi(t[1])
			return nil
		}))),
		kw("map-resolver", "Answer encapsulated map requests").set(on(func(s *LISPService) { s.MapResolver = true })),
		kw("map-server", "Accept the registrations of the configured sites").set(on(func(s *LISPService) { s.MapServer = true })),
		kw("proxy-etr", "Take traffic from LISP sites to anywhere else out of the tunnels").set(on(func(s *LISPService) { s.PETR = true })),
		kw("proxy-itr", "Send traffic of non-LISP sources to LISP sites",
			param("A.B.C.D", "Our IPv4 locator", param("X:X::X", "Our IPv6 locator").set(pitr).key(1)).set(pitr).key(1),
			param("X:X::X", "Our IPv6 locator").set(pitr).key(1)),
		kw("use-petr", "Send what leads to no LISP site through a proxy ETR", petr("A.B.C.D"), petr("X:X::X")),
	}
	if !inst {
		return out
	}
	static := func(w string) *cliNode {
		act := func(name, help string) *cliNode {
			return kw(name, help).set(svc(func(s *LISPService, t []string) error {
				i := lispBlock(&s.MapCache, func(m *LISPStaticMap) bool { return m.Prefix == t[1] }, LISPStaticMap{Prefix: t[1]})
				if len(s.MapCache[i].Locators) > 0 {
					return errors.New("the prefix has locators")
				}
				s.MapCache[i].Action = t[2]
				return nil
			})).key(2)
		}
		return param(w, "EID prefix", append(lispLocatorNodes(2, false, func(b *iosB, t []string, l LISPLocator) error {
			s := b.lispst.svc
			i := lispBlock(&s.MapCache, func(m *LISPStaticMap) bool { return m.Prefix == t[1] }, LISPStaticMap{Prefix: t[1]})
			if s.MapCache[i].Action != "" {
				return errors.New("the prefix has an action")
			}
			addLISPLocator(&s.MapCache[i].Locators, l)
			return nil
		}), act("drop", "Drop the traffic"), act("map-request", "Ask the map resolver about addresses in it"), act("native-forward", "Route it as if there was no LISP"))...)
	}
	db := func(w string) *cliNode {
		at := func(s *LISPService, p string) *LISPDatabase {
			return &s.Database[lispBlock(&s.Database, func(d *LISPDatabase) bool { return d.Prefix == p }, LISPDatabase{Prefix: p})]
		}
		return param(w, "Our EID prefix", append(lispLocatorNodes(2, true, func(b *iosB, t []string, l LISPLocator) error {
			d := at(b.lispst.svc, t[1])
			if d.LocatorSet != "" {
				return errors.New("the prefix has a locator-set")
			}
			addLISPLocator(&d.Locators, l)
			return nil
		}), kw("locator-set", "Locators by the name of a locator-set", param("WORD", "Name of the locator-set").set(svc(func(s *LISPService, t []string) error {
			d := at(s, t[1])
			if len(d.Locators) > 0 {
				return errors.New("the prefix has locators")
			}
			d.LocatorSet = t[3]
			return nil
		})).key(3)))...)
	}
	return append(out,
		kw("database-mapping", "Our EID prefix and the locators it is reached through", db("A.B.C.D/M"), db("X:X::X/M")),
		kw("eid-table", "Table the EIDs of this instance are in",
			kw("default", "The default table").set(svc(func(s *LISPService, _ []string) error { s.Table = lispDefaultTable; return nil })).key(1),
			kw("vrf", "A VRF", vrfNameParam("VRF name").set(svc(func(s *LISPService, t []string) error {
				if s.Table = t[2]; s.Table == lispDefaultTable {
					return errors.New("a VRF cannot have this name here")
				}
				return nil
			})).key(1))),
		kw("map-cache", "Static map-cache entry", static("A.B.C.D/M"), static("X:X::X/M")))
}

func addLISPGrammar(g map[string]*cliNode) {
	service := func(mode string, of func(b *iosB) (v4, v6 **LISPService)) *cliNode {
		fam := func(w, help string, pick func(v4, v6 **LISPService) **LISPService) *cliNode {
			return kw(w, help).enter(mode).set(func(b *iosB, _ []string) error {
				p := pick(of(b))
				if *p == nil {
					*p = &LISPService{}
				}
				b.lispst.svc = *p
				return nil
			}).many()
		}
		return kw("service", "Address family of the EIDs",
			fam("ipv4", "IPv4 EIDs", func(a, _ **LISPService) **LISPService { return a }),
			fam("ipv6", "IPv6 EIDs", func(_, b **LISPService) **LISPService { return b }))
	}
	router := childNamed(g[modeGlobal], "router")
	router.children = append(router.children, kw("lisp", "Locator/ID Separation Protocol").enter(modeLISP).set(func(b *iosB, _ []string) error {
		b.lisp()
		return nil
	}))
	g[modeLISP] = kw("", "",
		kw("instance-id", "An instance: a set of EIDs of its own", param("<0-16777215>", "Instance ID").enter(modeLISPInst).many().set(func(b *iosB, t []string) error {
			id := atoi(t[1])
			b.lispst.inst = lispBlock(&b.lisp().Instances, func(i *LISPInstance) bool { return i.ID == id }, LISPInstance{ID: id})
			return nil
		})),
		kw("loc-reach-algorithm", "How to find out which locators are reachable",
			kw("rloc-probing", "Ask each locator in the map cache regularly").set(func(b *iosB, _ []string) error { b.lisp().RLOCProbing = true; return nil })),
		kw("locator-set", "Named set of our locators", param("WORD", "Name").enter(modeLISPSet).many().set(func(b *iosB, t []string) error {
			b.lispst.set = lispBlock(&b.lisp().LocatorSets, func(s *LISPLocatorSet) bool { return s.Name == t[1] }, LISPLocatorSet{Name: t[1]})
			return nil
		})),
		kw("locator-table", "Table the locators are in",
			kw("default", "The default table").set(func(b *iosB, _ []string) error { b.lisp().LocatorVRF = ""; return nil }).key(1),
			kw("vrf", "A VRF", vrfNameParam("VRF name").set(func(b *iosB, t []string) error { b.lisp().LocatorVRF = t[2]; return nil }).key(1))),
		service(modeLISPSvc, func(b *iosB) (_, _ **LISPService) { return &b.lisp().IPv4, &b.lisp().IPv6 }),
		kw("shutdown", "Stop LISP and keep its configuration").set(func(b *iosB, _ []string) error { b.lisp().Shutdown = true; return nil }),
		kw("site", "A site whose prefixes this map server accepts", param("WORD", "Name").enter(modeLISPSite).many().set(func(b *iosB, t []string) error {
			b.lispst.site = lispBlock(&b.lisp().Sites, func(s *LISPSite) bool { return s.Name == t[1] }, LISPSite{Name: t[1]})
			return nil
		})))
	g[modeLISPSet] = kw("", "", lispLocatorNodes(0, true, func(b *iosB, _ []string, l LISPLocator) error {
		addLISPLocator(&b.c.LISP.LocatorSets[b.lispst.set].Locators, l)
		return nil
	})...)
	g[modeLISPInst] = kw("", "", service(modeLISPISvc, func(b *iosB) (_, _ **LISPService) {
		i := &b.c.LISP.Instances[b.lispst.inst]
		return &i.IPv4, &i.IPv6
	}))
	g[modeLISPSvc] = kw("", "", lispServiceNodes(false)...)
	g[modeLISPISvc] = kw("", "", lispServiceNodes(true)...)
	site := func(b *iosB) *LISPSite { return &b.c.LISP.Sites[b.lispst.site] }
	record := func(at int, w string) *cliNode {
		set := func(b *iosB, t []string) error {
			r := LISPEIDRecord{Prefix: t[at], MoreSpecifics: len(t) > at+1}
			if at == 3 {
				r.Instance = atoi(t[2])
			}
			s := site(b)
			i := lispBlock(&s.Records, func(o *LISPEIDRecord) bool { return o.Prefix == r.Prefix && o.Instance == r.Instance }, r)
			s.Records[i] = r
			return nil
		}
		return param(w, "EID prefix", kw("accept-more-specifics", "Also accept prefixes inside it").set(set).many().key(at+1)).set(set).many().key(at + 1)
	}
	g[modeLISPSite] = kw("", "",
		kw("authentication-key", "Key the site's routers register with", lispKeyNodes(1, 1, func(b *iosB, _ []string, key, hash string) error {
			s := site(b)
			s.Key, s.Hash = key, hash
			return validLISPKey(key)
		})...),
		kw("description", "What the site is", param("LINE", "Text").set(func(b *iosB, t []string) error {
			site(b).Description = strings.Join(t[1:], " ")
			return nil
		})),
		kw("eid-record", "Prefix the site may register", record(1, "A.B.C.D/M"), record(1, "X:X::X/M"),
			kw("instance-id", "Instance the prefix is in", param("<0-16777215>", "Instance ID", record(3, "A.B.C.D/M"), record(3, "X:X::X/M")))),
		kw("nonce-check", "Protection against replayed registrations",
			kw("strict", "Nonces must increase, as RFC 9301 asks (default: no message is taken twice)").set(func(b *iosB, _ []string) error {
				site(b).StrictNonce = true
				return nil
			})))
}

func lispLocatorText(l LISPLocator) string {
	who := l.Address
	if l.Interface != "" {
		who = "IPv4-interface " + l.Interface
		if l.V6 {
			who = "IPv6-interface " + l.Interface
		}
	}
	return fmt.Sprintf("%s priority %d weight %d", who, l.Priority, l.Weight)
}

func lispKeyText(key, hash string) string {
	if hash != "" {
		return key + " hash-function " + hash
	}
	return key
}

func renderLISP(w func(int, string, ...any), sep func(), l *LISPConfig) {
	if l == nil {
		return
	}
	w(0, "router lisp")
	if l.Shutdown {
		w(1, "shutdown")
	}
	if l.LocatorVRF != "" {
		w(1, "locator-table vrf %s", l.LocatorVRF)
	}
	if l.RLOCProbing {
		w(1, "loc-reach-algorithm rloc-probing")
	}
	for _, s := range l.LocatorSets {
		w(1, "locator-set %s", s.Name)
		for _, x := range s.Locators {
			w(2, "%s", lispLocatorText(x))
		}
	}
	services := func(d int, v4, v6 *LISPService) {
		for i, s := range []*LISPService{v4, v6} {
			if s != nil {
				w(d, "service %s", []string{"ipv4", "ipv6"}[i])
				renderLISPService(func(f string, a ...any) { w(d+1, f, a...) }, s)
			}
		}
	}
	services(1, l.IPv4, l.IPv6)
	for _, i := range l.Instances {
		w(1, "instance-id %d", i.ID)
		services(2, i.IPv4, i.IPv6)
	}
	for _, s := range l.Sites {
		w(1, "site %s", s.Name)
		if s.Description != "" {
			w(2, "description %s", s.Description)
		}
		if s.Key != "" {
			w(2, "authentication-key %s", lispKeyText(s.Key, s.Hash))
		}
		if s.StrictNonce {
			w(2, "nonce-check strict")
		}
		for _, r := range s.Records {
			line := "eid-record "
			if r.Instance != 0 {
				line += fmt.Sprintf("instance-id %d ", r.Instance)
			}
			line += r.Prefix
			if r.MoreSpecifics {
				line += " accept-more-specifics"
			}
			w(2, "%s", line)
		}
	}
	sep()
}

func renderLISPService(w func(string, ...any), s *LISPService) {
	switch s.Table {
	case "":
	case lispDefaultTable:
		w("eid-table default")
	default:
		w("eid-table vrf %s", s.Table)
	}
	for _, d := range s.Database {
		if d.LocatorSet != "" {
			w("database-mapping %s locator-set %s", d.Prefix, d.LocatorSet)
		}
		for _, l := range d.Locators {
			w("database-mapping %s %s", d.Prefix, lispLocatorText(l))
		}
	}
	for _, m := range s.MapCache {
		if m.Action != "" {
			w("map-cache %s %s", m.Prefix, m.Action)
		}
		for _, l := range m.Locators {
			w("map-cache %s %s", m.Prefix, lispLocatorText(l))
		}
	}
	if s.CacheLimit != 0 {
		w("map-cache-limit %d", s.CacheLimit)
	}
	for _, r := range s.Resolvers {
		w("itr map-resolver %s", r)
	}
	if s.ITR {
		w("itr")
	}
	for _, m := range s.Servers {
		if m.Key != "" {
			w("etr map-server %s key %s", m.Address, lispKeyText(m.Key, m.Hash))
		}
		if m.ProxyReply {
			w("etr map-server %s proxy-reply", m.Address)
		}
	}
	if s.TTL != 0 {
		w("etr map-cache-ttl %d", s.TTL)
	}
	if s.ETR {
		w("etr")
	}
	if len(s.PITR) > 0 {
		w("proxy-itr %s", strings.Join(s.PITR, " "))
	}
	if s.PETR {
		w("proxy-etr")
	}
	for _, p := range s.UsePETR {
		if p.Priority == 0 && p.Weight == 0 {
			w("use-petr %s", p.Address)
		} else {
			w("use-petr %s", lispLocatorText(p))
		}
	}
	if s.MapServer {
		w("map-server")
	}
	if s.MapResolver {
		w("map-resolver")
	}
}
