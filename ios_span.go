package main

// IOS grammar of port mirroring (span.go): "monitor session N ..." for local sessions,
// and the modes of "monitor session N type erspan-source|erspan-destination".

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	modeMonSrc    = "config-mon-erspan-src"
	modeMonSrcDst = "config-mon-erspan-src-dst"
	modeMonDst    = "config-mon-erspan-dst"
	modeMonDstSrc = "config-mon-erspan-dst-src"
)

func init() {
	for _, m := range []string{modeMonSrc, modeMonSrcDst, modeMonDst, modeMonDstSrc} {
		modePrompt[m] = m
	}
}

func (b *iosB) monSession() *MonitorSession {
	for i := range b.c.MonitorSessions {
		if b.c.MonitorSessions[i].ID == b.monID {
			return &b.c.MonitorSessions[i]
		}
	}
	b.c.MonitorSessions = append(b.c.MonitorSessions, MonitorSession{ID: b.monID})
	return &b.c.MonitorSessions[len(b.c.MonitorSessions)-1]
}

func (s *MonitorSession) erspan() *ERSPANConf {
	if s.ERSPAN == nil {
		s.ERSPAN = &ERSPANConf{}
	}
	return s.ERSPAN
}

func addMonitorGrammar(g map[string]*cliNode) {
	// n is how many words come before "source", "destination" or "filter"
	source := func(n int) *cliNode {
		set := func(b *iosB, t []string) error {
			if n > 0 {
				b.monID = atoi(t[2])
			}
			x := MonitorSource{}
			if t[n+1] == "vlan" {
				x.VLAN = atoi(t[n+2])
			} else {
				x.Interface = t[n+2]
			}
			if len(t) > n+3 && t[n+3] != "both" {
				x.Direction = t[n+3]
			}
			s := b.monSession()
			s.Sources = append(slices.DeleteFunc(s.Sources, func(o MonitorSource) bool { return o.Interface == x.Interface && o.VLAN == x.VLAN }), x)
			return nil
		}
		leaf := func(c *cliNode) *cliNode { return c.set(set).many().key(n + 3) }
		dirs := func() []*cliNode {
			return []*cliNode{
				leaf(kw("both", "Copy received and transmitted frames (the default)")),
				leaf(kw("rx", "Copy received frames only")),
				leaf(kw("tx", "Copy transmitted frames only")),
			}
		}
		return kw("source", "What is copied",
			kw("interface", "Frames of an interface", leaf(interfaceParam("Source interface", dirs()...))),
			kw("vlan", "Frames of a VLAN, on every switch port that carries it", leaf(param("<1-4094>", "Source VLAN", dirs()...))))
	}
	filter := func(n int) *cliNode {
		return kw("filter", "Copy only some VLANs of the source interfaces",
			kw("vlan", "VLAN filter", param("WORD", "VLAN IDs, e.g. 10,20,30-40").set(func(b *iosB, t []string) error {
				if n > 0 {
					b.monID = atoi(t[2])
				}
				list, err := canonVLANList(t[len(t)-1])
				b.monSession().FilterVLAN = list
				return err
			})))
	}
	dest := func(n int) *cliNode {
		set := func(b *iosB, t []string) error {
			if n > 0 {
				b.monID = atoi(t[2])
			}
			d := MonitorDest{Interface: t[n+2], Replicate: t[len(t)-1] == "replicate"}
			s := b.monSession()
			s.Destinations = append(slices.DeleteFunc(s.Destinations, func(o MonitorDest) bool { return o.Interface == d.Interface }), d)
			return nil
		}
		leaf := func(c *cliNode) *cliNode { return c.set(set).many().key(n + 3) }
		var enc []*cliNode
		if n > 0 {
			enc = []*cliNode{kw("encapsulation", "How the copies are sent",
				leaf(kw("replicate", "With the VLAN tag they had (without this, untagged)")))}
		}
		return kw("destination", "Where the copies go",
			kw("interface", "Port the copies are sent out of; it carries nothing else",
				leaf(interfaceParam("Destination interface", enc...))))
	}
	typ := func(t, help, mode string) *cliNode {
		return kw(t, help).enter(mode).set(func(b *iosB, w []string) error {
			b.monID = atoi(w[2])
			b.monSession().Type = t
			return nil
		})
	}
	g[modeGlobal].children = append(g[modeGlobal].children, kw("monitor", "Copy the traffic of ports to another port or router",
		kw("session", "Mirroring session", param(fmt.Sprintf("<1-%d>", spanMaxSessions), "Session number",
			source(3), filter(3), dest(3),
			kw("description", "Description of the session", param("LINE", "Text").set(func(b *iosB, t []string) error {
				b.monID = atoi(t[2])
				b.monSession().Description = strings.Join(t[4:], " ")
				return nil
			})),
			kw("type", "ERSPAN session: the copies travel in GRE packets",
				typ(spanERSource, "Send copies to another device", modeMonSrc),
				typ(spanERDest, "Receive copies and send them out of a port", modeMonDst))))))

	common := func() []*cliNode {
		return []*cliNode{
			kw("description", "Description of the session", param("LINE", "Text").set(func(b *iosB, t []string) error {
				b.monSession().Description = strings.Join(t[1:], " ")
				return nil
			})),
			kw("shutdown", "Stop the session (the default; \"no shutdown\" starts it)").negatable().set(func(b *iosB, t []string) error {
				b.monSession().NoShutdown = t[0] == "no"
				return nil
			}),
		}
	}
	er := func(f func(e *ERSPANConf, last string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.monSession().erspan(), t[len(t)-1]); return nil }
	}
	id := func() *cliNode {
		return kw("erspan-id", "ERSPAN session ID, the same on both ends",
			param("<1-1023>", "ID").set(er(func(e *ERSPANConf, v string) { e.ID = atoi(v) })))
	}
	vrf := func() *cliNode {
		return kw("vrf", "VRF of the ERSPAN packets", param("WORD", "VRF name").set(er(func(e *ERSPANConf, v string) { e.VRF = v })))
	}
	addr := func(help string) *cliNode {
		return kw("address", help, param("A.B.C.D", "IPv4 address").set(er(func(e *ERSPANConf, v string) { e.Address = v })))
	}
	g[modeMonSrc] = kw("", "", append(common(), source(0), filter(0),
		kw("header-type", "ERSPAN header", kw("3", "Type III, with timestamps (type II is the default)").set(er(func(e *ERSPANConf, _ string) { e.HeaderType = 3 }))),
		kw("destination", "Where the ERSPAN packets go").enter(modeMonSrcDst).set(func(b *iosB, _ []string) error { b.monSession(); return nil }),
	)...)
	g[modeMonSrcDst] = kw("", "", id(), vrf(),
		kw("ip", "IP settings of the ERSPAN packets", addr("Address of the receiving device"),
			kw("ttl", "Time to live", param("<1-255>", "TTL (default 255)").set(er(func(e *ERSPANConf, v string) {
				if e.TTL = atoi(v); e.TTL == 255 {
					e.TTL = 0
				}
			}))),
			kw("dscp", "DSCP", param("<0-63>", "DSCP (default 0)").set(er(func(e *ERSPANConf, v string) { e.DSCP = atoi(v) })))),
		kw("mtu", "Cut longer frames", param("<64-9216>", "Bytes of each frame copied (default 1500)").set(er(func(e *ERSPANConf, v string) {
			if e.MTU = atoi(v); e.MTU == 1500 {
				e.MTU = 0
			}
		}))),
		kw("origin", "Source of the ERSPAN packets", kw("ip", "IP", kw("address", "Source address; it must be one of this router's",
			param("A.B.C.D", "IPv4 address").set(er(func(e *ERSPANConf, v string) { e.Origin = v }))))))
	g[modeMonDst] = kw("", "", append(common(), dest(0),
		kw("source", "Which ERSPAN packets are taken").enter(modeMonDstSrc).set(func(b *iosB, _ []string) error { b.monSession(); return nil }))...)
	g[modeMonDstSrc] = kw("", "", id(), vrf(),
		kw("ip", "IP settings of the ERSPAN packets", addr("Address the packets are sent to; it must be one of this router's")))
}

func (x MonitorSource) line() string {
	l := "source interface " + x.Interface
	if x.VLAN != 0 {
		l = "source vlan " + strconv.Itoa(x.VLAN)
	}
	if x.Direction != "" {
		l += " " + x.Direction
	}
	return l
}

func renderMonitor(w func(depth int, f string, a ...any), sep func(), c *Config) {
	ss := slices.Clone(c.MonitorSessions)
	slices.SortStableFunc(ss, func(a, b MonitorSession) int { return a.ID - b.ID })
	for _, s := range ss {
		head := fmt.Sprintf("monitor session %d ", s.ID)
		at := func(l string) { w(0, "%s", head+l) }
		if s.Type != "" {
			at("type " + s.Type)
			at = func(l string) { w(1, "%s", l) }
		}
		if s.Description != "" {
			at("description " + s.Description)
		}
		for _, x := range s.Sources {
			at(x.line())
		}
		if s.FilterVLAN != "" {
			at("filter vlan " + s.FilterVLAN)
		}
		for _, d := range s.Destinations {
			l := "destination interface " + d.Interface
			if d.Replicate {
				l += " encapsulation replicate"
			}
			at(l)
		}
		if s.Type != "" {
			if e := s.ERSPAN; e != nil {
				if e.HeaderType != 0 {
					at(fmt.Sprintf("header-type %d", e.HeaderType))
				}
				peer := *e
				if peer.HeaderType = 0; peer != (ERSPANConf{}) {
					at(map[string]string{spanERSource: "destination", spanERDest: "source"}[s.Type])
				}
				for _, l := range e.lines() {
					w(2, "%s", l)
				}
			}
			if s.NoShutdown {
				at("no shutdown")
			}
		}
		sep()
	}
}

func (e *ERSPANConf) lines() []string {
	var out []string
	add := func(on bool, f string, a ...any) {
		if on {
			out = append(out, fmt.Sprintf(f, a...))
		}
	}
	add(e.ID != 0, "erspan-id %d", e.ID)
	add(e.VRF != "", "vrf %s", e.VRF)
	add(e.Address != "", "ip address %s", e.Address)
	add(e.TTL != 0, "ip ttl %d", e.TTL)
	add(e.DSCP != 0, "ip dscp %d", e.DSCP)
	add(e.MTU != 0, "mtu %d", e.MTU)
	add(e.Origin != "", "origin ip address %s", e.Origin)
	return out
}
