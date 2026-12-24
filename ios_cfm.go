package main

// IOS XE grammar of Ethernet OAM. This file has the root "ethernet" of the global and the
// interface mode and connectivity fault management (cfm.go):
//
//	ethernet cfm ieee
//	ethernet cfm global
//	ethernet cfm traceroute cache size N | hold-time MINUTES
//	ethernet cfm alarm notification KIND | delay MS | reset MS
//	ethernet cfm domain NAME level 0-7
//	 id null | dns NAME | mac MAC N
//	 mep archive-hold-time MINUTES
//	 mip auto-create [lower-mep-only]
//	 service NAME|vlan-id N|vpn-id OUI:N|icc CODE ID vlan V|port|bridge-domain N|xconnect [direction down]
//	  continuity-check
//	  continuity-check interval 100ms|1s|10s|1m|10m
//	  continuity-check loss-threshold N
//	  continuity-check static rmep
//	  mep mpid N
//	  maximum meps N
//	  mip auto-create [lower-mep-only|none]
//	  cos N                                                      (extension)
//	!
//	interface eth1
//	 ethernet cfm mep domain NAME mpid N vlan V|port|service NAME
//	 ethernet cfm mip level N [vlan LIST]

import (
	"fmt"
	"slices"
	"strings"
)

const (
	modeCFMDomain  = "config-ecfm"
	modeCFMService = "config-ecfm-srv"
)

func init() {
	modePrompt[modeCFMDomain], modePrompt[modeCFMService] = "config-ecfm", "config-ecfm-srv"
}

// iosOAM is the current block of the Ethernet OAM area.
type iosOAM struct {
	domain, service string
	ring            string // ios_erps.go
	instance, port  int
}

func (b *iosB) cfm() *CFMConfig {
	if b.c.CFM == nil {
		b.c.CFM = &CFMConfig{}
	}
	return b.c.CFM
}

// addOAMGrammar adds the commands that begin with "ethernet".
func addOAMGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children, kw("ethernet", "Ethernet operations, administration and maintenance",
		cfmGlobalGrammar(g), erpsGrammar(g)))
	g[modeIf].children = append(g[modeIf].children, kw("ethernet", "Ethernet operations, administration and maintenance",
		cfmInterfaceGrammar(), linkOAMGrammar()))
}

// cfmServiceWords is how many words a service name has that begins with w.
func cfmServiceWords(w string) int {
	return max(map[string]int{"vlan-id": 2, "vpn-id": 2, "icc": 3}[w], 1)
}

// cfmServiceNames are the four ways to write a service name. leaf gets the node behind
// which the rest of the line follows and the number of words of the name.
func cfmServiceNames(leaf func(n *cliNode, words int) *cliNode) []*cliNode {
	return []*cliNode{
		kw("vlan-id", "Name by a VLAN ID", leaf(param("<1-4094>", "VLAN ID"), 2)),
		kw("vpn-id", "Name by a VPN ID (RFC 2685)", leaf(param("WORD", "OUI:INDEX, hexadecimal"), 2)),
		kw("icc", "ITU carrier code based name (Y.1731)", param("WORD", "ITU carrier code, at most 6 characters", leaf(param("WORD", "MEG ID code, at most 12 characters"), 3))),
		leaf(param("WORD", "Short name, or a number 0-65535"), 1),
	}
}

func cfmGlobalGrammar(g map[string]*cliNode) *cliNode {
	set := func(f func(c *CFMConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.cfm(), t); return nil }
	}
	dom := func(f func(d *CFMDomain, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			d := b.cfm().domain(b.oam.domain)
			if d == nil {
				return fmt.Errorf("outside a domain")
			}
			f(d, t)
			return nil
		}
	}
	svc := func(f func(s *CFMService, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if d := b.cfm().domain(b.oam.domain); d != nil {
				if s := d.service(b.oam.service); s != nil {
					f(s, t)
					return nil
				}
			}
			return fmt.Errorf("outside a service")
		}
	}
	mip := func(f func(how string) func(b *iosB, t []string) error, none bool) *cliNode {
		n := kw("auto-create", "Make the maintenance intermediate points by themselves",
			kw("lower-mep-only", "Only on ports with a MEP of the next lower level").set(f(cfmMIPLower)).key(2)).set(f(cfmMIPAll)).key(2)
		if none {
			n.with(kw("none", "None, whatever the domain says").set(f(cfmMIPNone)).key(2))
		}
		return kw("mip", "Maintenance intermediate points", n)
	}

	// service NAME ON [direction down]
	service := func(words int) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			d := b.cfm().domain(b.oam.domain)
			if d == nil {
				return fmt.Errorf("service outside a domain")
			}
			b.oam.service = strings.Join(t[1:1+words], " ")
			s := d.service(b.oam.service)
			if s == nil {
				d.Services = append(d.Services, CFMService{Name: b.oam.service})
				s = &d.Services[len(d.Services)-1]
			}
			s.VLAN, s.Port, s.BridgeDomain, s.Xconnect, s.Down = 0, false, 0, false, slices.Contains(t[1+words:], "down")
			switch rest := t[1+words:]; rest[0] {
			case "vlan":
				s.VLAN = atoi(rest[1])
			case "bridge-domain":
				s.BridgeDomain = atoi(rest[1])
			case "port":
				s.Port = true
			case "xconnect":
				s.Xconnect = true
			}
			return nil
		}
	}
	names := cfmServiceNames(func(n *cliNode, words int) *cliNode {
		end := func(n *cliNode) *cliNode {
			return n.enter(modeCFMService).set(service(words)).many().key(1 + words)
		}
		down := func() *cliNode {
			return kw("direction", "Where the maintenance end points look (default up: into the bridge)", end(kw("down", "Out of their port, to the wire")))
		}
		return n.with(
			kw("vlan", "A VLAN", end(param("<1-4094>", "VLAN ID", down()))),
			end(kw("port", "A link: frames without a tag, from port to port")),
			kw("bridge-domain", "A bridge domain (VPLS, EVPN over MPLS)", end(param("<1-65535>", "Bridge domain", down()))),
			end(kw("xconnect", "The circuit of an interface with xconnect", down())),
		)
	})

	g[modeCFMDomain] = kw("", "",
		kw("id", "Domain name in the frames (default: the name of the domain)",
			kw("null", "None").set(dom(func(d *CFMDomain, _ []string) { d.ID = "null" })).key(1),
			kw("dns", "A domain name", param("WORD", "Name").set(dom(func(d *CFMDomain, t []string) { d.ID = "dns " + t[2] })).key(1)),
			kw("mac", "A MAC address and a number", param("H.H.H", "MAC address", param("<0-65535>", "Number").set(dom(func(d *CFMDomain, t []string) {
				d.ID = "mac " + t[2] + " " + t[3]
			})).key(1)))),
		kw("mep", "Maintenance end points",
			kw("archive-hold-time", "How long a lost remote MEP stays listed", param("<1-65535>", "Minutes (default 100)").set(dom(func(d *CFMDomain, t []string) { d.Archive = atoi(t[2]) })))),
		mip(func(how string) func(b *iosB, t []string) error {
			return dom(func(d *CFMDomain, _ []string) { d.MIPAuto = how })
		}, false),
		kw("service", "A maintenance association", names...),
	)

	var intervals []*cliNode
	for _, i := range cfmIntervals {
		intervals = append(intervals, kw(i.name, map[int]string{3: "100 milliseconds", 4: "1 second", 5: "10 seconds (default)", 6: "1 minute", 7: "10 minutes"}[i.code]).
			set(svc(func(s *CFMService, t []string) { s.Interval = t[2] })).key(2))
	}
	g[modeCFMService] = kw("", "",
		kw("continuity-check", "Send continuity checks, and watch those of the others",
			kw("interval", "Time between two of them; all MEPs of the service need the same", intervals...),
			kw("loss-threshold", "How many may be missing before a remote MEP counts as lost", param("<2-255>", "Continuity checks (default 3)").set(svc(func(s *CFMService, t []string) { s.Loss = atoi(t[2]) }))),
			kw("static", "Remote MEPs that must be there",
				kw("rmep", "Report a listed MEP (mep mpid) that was never heard").set(svc(func(s *CFMService, _ []string) { s.Static = true })).key(3)),
		).set(svc(func(s *CFMService, _ []string) { s.CC = true })).key(1),
		kw("mep", "Maintenance end points",
			kw("mpid", "A MEP of the service; with one listed, others are refused", param("<1-8191>", "MEP ID").set(svc(func(s *CFMService, t []string) {
				if n := atoi(t[2]); !slices.Contains(s.MPIDs, n) {
					s.MPIDs = append(s.MPIDs, n)
					slices.Sort(s.MPIDs)
				}
			})).many())),
		kw("maximum", "Limits", kw("meps", "Remote MEPs", param("<1-1000>", "Number (default 100)").set(svc(func(s *CFMService, t []string) { s.MaxMEPs = atoi(t[2]) })))),
		mip(func(how string) func(b *iosB, t []string) error {
			return svc(func(s *CFMService, _ []string) { s.MIPAuto = how })
		}, true),
		kw("cos", "Priority of the frames, in their VLAN tag", param("<0-7>", "802.1p priority (default 7)").set(svc(func(s *CFMService, t []string) { n := atoi(t[1]); s.Cos = &n }))),
	)

	var kinds []*cliNode
	for _, n := range cfmNotifications {
		kinds = append(kinds, kw(n.name, n.help).set(set(func(c *CFMConfig, t []string) { c.Alarm.Notification = t[4] })).key(4))
	}
	return kw("cfm", "Connectivity fault management (IEEE 802.1ag)",
		kw("global", "Turn it on").set(set(func(c *CFMConfig, _ []string) { c.Enabled = true })).key(3),
		kw("ieee", "Frames of the IEEE standard (always)").set(set(func(c *CFMConfig, _ []string) { c.IEEE = true })).key(3),
		kw("domain", "A maintenance domain", param("WORD", "Name", kw("level", "Maintenance level",
			param("<0-7>", "Level").enter(modeCFMDomain).set(func(b *iosB, t []string) error {
				c := b.cfm()
				d := c.domain(t[3])
				if d == nil {
					c.Domains = append(c.Domains, CFMDomain{Name: t[3]})
					d = &c.Domains[len(c.Domains)-1]
				}
				d.Level, b.oam.domain, b.oam.service = atoi(t[5]), t[3], ""
				return nil
			}).many().key(4)))),
		kw("alarm", "When a MEP reports a defect (log, call-home, SNMP)",
			kw("notification", "Which defects", kinds...),
			kw("delay", "How long a defect lasts before the report", param("<2500-10000>", "Milliseconds (default 2500)").set(set(func(c *CFMConfig, t []string) { c.Alarm.Delay = atoi(t[4]) }))),
			kw("reset", "How long it must be gone before a new report", param("<2500-10000>", "Milliseconds (default 10000)").set(set(func(c *CFMConfig, t []string) { c.Alarm.Reset = atoi(t[4]) })))),
		kw("traceroute", "Linktrace", kw("cache", "What traceroutes found",
			kw("size", "Entries", param("<1-4095>", "Traceroutes (default 100)").set(set(func(c *CFMConfig, t []string) { c.CacheSize = atoi(t[5]) }))),
			kw("hold-time", "How long they stay", param("<1-65535>", "Minutes (default 100)").set(set(func(c *CFMConfig, t []string) { c.CacheHold = atoi(t[5]) }))))),
	)
}

func cfmInterfaceGrammar() *cliNode {
	mep := func(f func(m *CFMMEP, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			m := CFMMEP{Interface: b.iface, Domain: t[4], MPID: atoi(t[6])}
			f(&m, t[8:])
			b.cfm().MEPs = append(b.cfm().MEPs, m)
			return nil
		}
	}
	names := cfmServiceNames(func(n *cliNode, words int) *cliNode {
		return n.set(mep(func(m *CFMMEP, t []string) { m.Service = strings.Join(t[:words], " ") })).many()
	})
	mip := func(b *iosB, t []string) error {
		m := CFMMIP{Interface: b.iface, Level: atoi(t[4])}
		if len(t) > 6 {
			v, err := canonVLANList(t[6])
			if err != nil {
				return err
			}
			m.VLANs = v
		}
		c := b.cfm()
		c.MIPs = append(slices.DeleteFunc(c.MIPs, func(x CFMMIP) bool { return x.Interface == m.Interface && x.Level == m.Level }), m)
		return nil
	}
	return kw("cfm", "Connectivity fault management",
		kw("mep", "Maintenance end point", kw("domain", "Domain", param("WORD", "Domain name", kw("mpid", "MEP ID", param("<1-8191>", "MEP ID, one of its own in the service",
			kw("vlan", "The service of the domain on a VLAN", param("<1-4094>", "VLAN ID").set(mep(func(m *CFMMEP, t []string) { m.VLAN = atoi(t[0]) })).many()),
			kw("port", "The service of the domain on the port").set(mep(func(m *CFMMEP, _ []string) { m.Port = true })).many(),
			kw("service", "A service of the domain by its name", names...)))))),
		kw("mip", "Maintenance intermediate point", kw("level", "Its level", param("<0-7>", "Level",
			kw("vlan", "Only for these VLANs", param("LIST", "VLAN IDs, such as 10,20-30").set(mip).many().key(5))).set(mip).many().key(5))))
}

func renderCFM(w func(depth int, f string, a ...any), sep func(), c *CFMConfig) {
	if c == nil {
		return
	}
	lines := false
	line := func(on bool, f string, a ...any) {
		if on {
			w(0, f, a...)
			lines = true
		}
	}
	line(c.IEEE, "ethernet cfm ieee")
	line(c.Enabled, "ethernet cfm global")
	line(c.CacheSize != 0, "ethernet cfm traceroute cache size %d", c.CacheSize)
	line(c.CacheHold != 0, "ethernet cfm traceroute cache hold-time %d", c.CacheHold)
	line(c.Alarm.Notification != "", "ethernet cfm alarm notification %s", c.Alarm.Notification)
	line(c.Alarm.Delay != 0, "ethernet cfm alarm delay %d", c.Alarm.Delay)
	line(c.Alarm.Reset != 0, "ethernet cfm alarm reset %d", c.Alarm.Reset)
	if lines {
		sep()
	}
	auto := func(depth int, how string) {
		switch how {
		case "":
		case cfmMIPAll:
			w(depth, "mip auto-create")
		default:
			w(depth, "mip auto-create %s", how)
		}
	}
	for _, d := range c.Domains {
		w(0, "ethernet cfm domain %s level %d", d.Name, d.Level)
		if d.ID != "" {
			w(1, "id %s", d.ID)
		}
		if d.Archive != 0 {
			w(1, "mep archive-hold-time %d", d.Archive)
		}
		auto(1, d.MIPAuto)
		for _, s := range d.Services {
			dir := ""
			if s.Down {
				dir = " direction down"
			}
			w(1, "service %s %s%s", s.Name, s.of(), dir)
			if s.CC {
				w(2, "continuity-check")
			}
			if s.Interval != "" {
				w(2, "continuity-check interval %s", s.Interval)
			}
			if s.Loss != 0 {
				w(2, "continuity-check loss-threshold %d", s.Loss)
			}
			if s.Static {
				w(2, "continuity-check static rmep")
			}
			for _, id := range s.MPIDs {
				w(2, "mep mpid %d", id)
			}
			if s.MaxMEPs != 0 {
				w(2, "maximum meps %d", s.MaxMEPs)
			}
			auto(2, s.MIPAuto)
			if s.Cos != nil {
				w(2, "cos %d", *s.Cos)
			}
		}
		sep()
	}
}

func cfmInterfaceLines(c *CFMConfig, add func(ref, line string)) {
	if c == nil {
		return
	}
	for _, m := range c.MEPs {
		on := "port"
		switch {
		case m.VLAN != 0:
			on = fmt.Sprint("vlan ", m.VLAN)
		case m.Service != "":
			on = "service " + m.Service
		}
		add(m.Interface, fmt.Sprintf("ethernet cfm mep domain %s mpid %d %s", m.Domain, m.MPID, on))
	}
	for _, m := range c.MIPs {
		l := fmt.Sprintf("ethernet cfm mip level %d", m.Level)
		if m.VLANs != "" {
			l += " vlan " + m.VLANs
		}
		add(m.Interface, l)
	}
}
