package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// IOS grammar and rendering for "ip sla" operations and "track" objects.

const (
	modeSLA     = "config-ip-sla"
	modeSLAEcho = "config-ip-sla-echo"
	modeSLATCP  = "config-ip-sla-tcp"
	modeSLAHTTP = "config-ip-sla-http"
	modeTrack   = "config-track"
)

func init() {
	modePrompt[modeSLA] = "config-ip-sla"
	modePrompt[modeSLAEcho] = "config-ip-sla-echo"
	modePrompt[modeSLATCP] = "config-ip-sla-tcp"
	modePrompt[modeSLAHTTP] = "config-ip-sla-http"
	modePrompt[modeTrack] = "config-track"
}

// iosRouting is the parser state of the routing area.
type iosRouting struct {
	sla   int // current "ip sla N"
	track int // current "track N"
}

func (b *iosB) ipSLA(id int) *IPSLAConfig {
	for i := range b.c.IPSLA {
		if b.c.IPSLA[i].ID == id {
			return &b.c.IPSLA[i]
		}
	}
	b.c.IPSLA = append(b.c.IPSLA, IPSLAConfig{ID: id})
	return &b.c.IPSLA[len(b.c.IPSLA)-1]
}

func (b *iosB) trackObj(id int) *TrackConfig {
	for i := range b.c.Tracks {
		if b.c.Tracks[i].ID == id {
			return &b.c.Tracks[i]
		}
	}
	b.c.Tracks = append(b.c.Tracks, TrackConfig{ID: id})
	return &b.c.Tracks[len(b.c.Tracks)-1]
}

// slaGrammar is "ip sla N" and "ip sla schedule N ...", under the global "ip".
func slaGrammar() *cliNode {
	schedule := func(b *iosB, t []string) error {
		// ip sla schedule N [life forever|L] [start-time now|pending|after HH:MM:SS]
		sc := &IPSLASchedule{Life: slaDefaultLife}
		for i := 4; i < len(t); i++ {
			switch t[i] {
			case "life":
				i++
				if t[i] == "forever" {
					sc.Life = 0
				} else {
					sc.Life = atoi(t[i])
				}
			case "start-time":
				i++
				sc.Start = t[i]
				if t[i] == "after" {
					i++
					secs, err := parseHMS(t[i])
					if err != nil {
						return err
					}
					sc.StartAfter = secs
				}
			}
		}
		if sc.Start == "pending" {
			sc.Start = ""
		}
		b.ipSLA(atoi(t[3])).Schedule = sc
		return nil
	}
	var lifeNode, startNode func(next bool) *cliNode
	lifeNode = func(next bool) *cliNode {
		var ch []*cliNode
		if next {
			ch = []*cliNode{startNode(false)}
		}
		return kw("life", "Length of time to execute in seconds",
			kw("forever", "Continue running forever", ch...).set(schedule).many().key(4),
			param("<0-2147483647>", "Life seconds (default 3600)", ch...).set(schedule).many().key(4))
	}
	startNode = func(next bool) *cliNode {
		var ch []*cliNode
		if next {
			ch = []*cliNode{lifeNode(false)}
		}
		return kw("start-time", "When to start the operation",
			kw("now", "Start now", ch...).set(schedule).many().key(4),
			kw("pending", "Do not start (the default)", ch...).set(schedule).many().key(4),
			kw("after", "Start after a time",
				param("hh:mm:ss", "Time to wait", ch...).set(schedule).many().key(4)))
	}
	return kw("sla", "IP Service Level Agreement operations",
		kw("schedule", "Schedule an operation",
			param("<1-2147483647>", "Operation number", lifeNode(true), startNode(true)).set(schedule).many().key(4)),
		param("<1-2147483647>", "Operation number").enter(modeSLA).set(func(b *iosB, t []string) error {
			b.rtg.sla = atoi(t[2])
			b.ipSLA(b.rtg.sla)
			return nil
		})).with(slaMoreGrammar()...)
}

// slaModes returns the grammars of the operation modes.
func slaModes() map[string]*cliNode {
	set := func(f func(s *IPSLAConfig, v string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			f(b.ipSLA(b.rtg.sla), t[len(t)-1])
			return nil
		}
	}
	common := func() []*cliNode {
		return []*cliNode{
			kw("frequency", "Frequency of the operation",
				param("<1-604800>", "Seconds between operations (default 60)").set(set(func(s *IPSLAConfig, v string) { s.Frequency = atoi(v) }))),
			kw("timeout", "Time to wait for a response",
				param("<0-604800000>", "Milliseconds (default 5000)").set(set(func(s *IPSLAConfig, v string) { s.Timeout = atoi(v) }))),
			kw("threshold", "Round trip time above which the result is \"over threshold\"",
				param("<0-2147483647>", "Milliseconds (default 5000)").set(set(func(s *IPSLAConfig, v string) { s.Threshold = atoi(v) }))),
			kw("vrf", "Run the operation in a VRF",
				param("WORD", "VRF name").set(set(func(s *IPSLAConfig, v string) { s.VRF = v }))),
		}
	}
	out := map[string]*cliNode{
		modeSLAEcho: kw("", "", common()...),
		modeSLATCP:  kw("", "", common()...),
		modeSLAHTTP: kw("", "", common()...),
	}
	for _, m := range slaMoreModes {
		out[m] = kw("", "", common()...)
	}
	maps.Copy(out, slaEthModes(set))
	for m, n := range out {
		n.with(slaOptionNodes(m, set)...)
	}
	return out
}

// slaOperationMode is the grammar of "ip sla N" mode.
func slaOperationMode() *cliNode {
	op := func(typ string) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			s := b.ipSLA(b.rtg.sla)
			if s.Type != "" {
				return fmt.Errorf("ip sla %d already has an operation (%s); remove it with \"no ip sla %d\" first", s.ID, s.Type, s.ID)
			}
			s.Type = typ
			i := 2
			switch typ {
			case "icmp-echo":
				s.Target = t[1]
			case "tcp-connect":
				s.Target, s.Port = t[1], atoi(t[2])
				i = 3
			case "http-get":
				s.Target = t[2]
				i = 3
			}
			for ; i+1 < len(t); i += 2 {
				switch t[i] {
				case "source-ip":
					s.SourceIP = t[i+1]
				case "source-interface":
					s.SourceInterface = t[i+1]
				}
			}
			return nil
		}
	}
	srcIP := func(f func(b *iosB, t []string) error, mode string) *cliNode {
		return kw("source-ip", "Source address",
			param("A.B.C.D", "Source IPv4 address").enter(mode).set(f),
			param("X:X::X", "Source IPv6 address").enter(mode).set(f))
	}
	echo := op("icmp-echo")
	echoOpts := []*cliNode{srcIP(echo, modeSLAEcho),
		kw("source-interface", "Source interface", interfaceNameParam("Interface name").enter(modeSLAEcho).set(echo))}
	tcp := op("tcp-connect")
	tcpPort := param("<1-65535>", "Destination port", srcIP(tcp, modeSLATCP)).enter(modeSLATCP).set(tcp)
	http := op("http-get")
	return kw("", "",
		kw("icmp-echo", "ICMP echo (ping) operation",
			param("A.B.C.D", "Destination IPv4 address", echoOpts...).enter(modeSLAEcho).set(echo),
			param("X:X::X", "Destination IPv6 address", echoOpts...).enter(modeSLAEcho).set(echo)),
		kw("tcp-connect", "TCP connection operation",
			param("A.B.C.D", "Destination IPv4 address", tcpPort),
			param("X:X::X", "Destination IPv6 address", tcpPort)),
		kw("http", "HTTP operation",
			kw("get", "HTTP GET",
				param("URL", "http://HOST[:PORT]/PATH or https://...", srcIP(http, modeSLAHTTP)).enter(modeSLAHTTP).set(http)))).with(slaMoreOperations()...)
}

// parseHMS reads hh:mm:ss as seconds.
func parseHMS(s string) (int, error) {
	f := strings.Split(s, ":")
	if len(f) != 3 {
		return 0, fmt.Errorf("bad time %q, want hh:mm:ss", s)
	}
	var v [3]int
	for i, x := range f {
		n, err := strconv.Atoi(x)
		if err != nil || n < 0 || i > 0 && n > 59 || i == 0 && n > 23 {
			return 0, fmt.Errorf("bad time %q, want hh:mm:ss", s)
		}
		v[i] = n
	}
	return v[0]*3600 + v[1]*60 + v[2], nil
}

func hms(secs int) string {
	return fmt.Sprintf("%02d:%02d:%02d", secs/3600, secs/60%60, secs%60)
}

// trackGrammar is the global "track N ..." command.
func trackGrammar() *cliNode {
	enter := func(f func(o *TrackConfig, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			id := atoi(t[1])
			o := b.trackObj(id)
			if o.Type != "" {
				return fmt.Errorf("track %d is already configured as %s; remove it with \"no track %d\" first", id, o.Type, id)
			}
			b.rtg.track = id
			return f(o, t)
		}
	}
	sla := enter(func(o *TrackConfig, t []string) error {
		o.Type, o.SLA = "ip-sla", atoi(t[4])
		if len(t) > 5 && t[5] == "state" {
			o.SLAMode = "state"
		}
		return nil
	})
	route := enter(func(o *TrackConfig, t []string) error {
		// track N ip route A.B.C.D M reachability | track N ip|ipv6 route P/L reachability
		o.Type = "ip-route"
		if strings.Contains(t[4], "/") {
			p, err := netip.ParsePrefix(t[4])
			if err != nil {
				return err
			}
			o.Route = p.Masked().String()
			return nil
		}
		bits, err := maskToBits(t[5])
		if err != nil {
			return err
		}
		o.Route = netip.PrefixFrom(netip.MustParseAddr(t[4]), bits).Masked().String()
		return nil
	})
	reach := func() *cliNode {
		return kw("reachability", "Up while a route covers the prefix").enter(modeTrack).set(route)
	}
	return kw("track", "Object tracking",
		param("<1-1000>", "Track object number",
			kw("ip", "IP protocol",
				kw("sla", "IP SLA operation",
					param("<1-2147483647>", "Operation number",
						kw("reachability", "Up while the operation succeeds, over threshold or not (the default)").enter(modeTrack).set(sla),
						kw("state", "Up only while the operation's return code is OK").enter(modeTrack).set(sla),
					).enter(modeTrack).set(sla)),
				kw("route", "IP route",
					param("A.B.C.D", "Destination prefix", param("A.B.C.D", "Destination prefix mask", reach())),
					param("A.B.C.D/M", "Destination prefix", reach()))),
			kw("ipv6", "IPv6 protocol",
				kw("route", "IPv6 route", param("X:X::X/M", "Destination prefix", reach()))),
			kw("interface", "Interface",
				interfaceNameParam("Interface name",
					kw("line-protocol", "Up while the link is up").enter(modeTrack).set(enter(func(o *TrackConfig, t []string) error {
						o.Type, o.Interface = "interface", t[3]
						return nil
					})))),
			kw("ethernet", "Ethernet OAM", kw("cfm", "Connectivity fault management", kw("mep", "Remote maintenance end points",
				kw("domain", "Domain", param("WORD", "Domain name", kw("service", "Service", cfmServiceNames(func(n *cliNode, words int) *cliNode {
					set := enter(func(o *TrackConfig, t []string) error {
						o.Type, o.CFMDomain, o.CFMService = "ethernet-cfm", t[6], strings.Join(t[8:8+words], " ")
						if rest := t[8+words:]; len(rest) > 1 {
							o.CFMMPID = atoi(rest[1])
						}
						return nil
					})
					return n.with(kw("mpid", "Up while this MEP is heard (default: while the service has no defect)",
						param("<1-8191>", "MEP ID").enter(modeTrack).set(set))).enter(modeTrack).set(set)
				})...)))))),
			kw("list", "Group of objects",
				kw("boolean", "Boolean combination of the objects",
					kw("and", "Up while every object is").enter(modeTrack).set(enter(func(o *TrackConfig, t []string) error {
						o.Type, o.ListOp = "list", "and"
						return nil
					})),
					kw("or", "Up while any object is").enter(modeTrack).set(enter(func(o *TrackConfig, t []string) error {
						o.Type, o.ListOp = "list", "or"
						return nil
					}))))))
}

// trackMode is the grammar inside "track N".
func trackMode() *cliNode {
	cur := func(b *iosB) *TrackConfig { return b.trackObj(b.rtg.track) }
	delay := func(b *iosB, t []string) error {
		o := cur(b)
		o.DelayUp, o.DelayDown = 0, 0
		for i := 1; i+1 < len(t); i += 2 {
			if t[i] == "up" {
				o.DelayUp = atoi(t[i+1])
			} else {
				o.DelayDown = atoi(t[i+1])
			}
		}
		return nil
	}
	return kw("", "",
		kw("delay", "Hold state changes back",
			kw("up", "Delay before reporting up",
				param("<0-180>", "Seconds",
					kw("down", "Delay before reporting down", param("<0-180>", "Seconds").set(delay).key(1)),
				).set(delay).key(1)),
			kw("down", "Delay before reporting down",
				param("<0-180>", "Seconds",
					kw("up", "Delay before reporting up", param("<0-180>", "Seconds").set(delay).key(1)),
				).set(delay).key(1))),
		kw("ip", "IP parameters",
			kw("vrf", "VRF whose table the route is looked up in",
				param("WORD", "VRF name").set(func(b *iosB, t []string) error { cur(b).VRF = t[2]; return nil }))),
		kw("object", "Member of a list",
			param("<1-1000>", "Track object number",
				kw("not", "Negate the object's state").set(func(b *iosB, t []string) error {
					o := cur(b)
					o.Objects = append(o.Objects, TrackListObject{ID: atoi(t[1]), Not: true})
					return nil
				}).many().key(2),
			).set(func(b *iosB, t []string) error {
				o := cur(b)
				o.Objects = append(o.Objects, TrackListObject{ID: atoi(t[1])})
				return nil
			}).many().key(2)))
}

// routingGrammar registers the routing area's configuration modes.
func routingGrammar(g map[string]*cliNode) {
	g[modeSLA] = slaOperationMode()
	for k, v := range slaModes() {
		g[k] = v
	}
	g[modeTrack] = trackMode()
	twampModes(g)
	pbrGrammar(g)
}

// renderTracking writes the "ip sla" operations, their schedules and the track objects.
func renderTracking(c *Config, w func(depth int, f string, a ...any), sep func()) {
	renderPBRGlobal(c, w, sep)
	slas := slices.Clone(c.IPSLA)
	slices.SortFunc(slas, func(a, b IPSLAConfig) int { return a.ID - b.ID })
	for _, s := range slas {
		w(0, "ip sla %d", s.ID)
		src := ""
		if s.SourceIP != "" {
			src = " source-ip " + s.SourceIP
		}
		if s.SourcePort != 0 {
			src += " source-port " + strconv.Itoa(s.SourcePort)
		}
		if s.SourceInterface != "" {
			src = " source-interface " + s.SourceInterface
		}
		switch s.Type {
		case "icmp-echo":
			w(1, "icmp-echo %s%s", s.Target, src)
		case "tcp-connect":
			w(1, "tcp-connect %s %d%s", s.Target, s.Port, src)
		case "http-get":
			w(1, "http get %s%s", s.Target, src)
		default:
			if l := s.iosLine(src); l != "" {
				w(1, "%s", l)
				break
			}
			continue
		}
		if s.Frequency != 0 {
			w(2, "frequency %d", s.Frequency)
		}
		if s.Timeout != 0 {
			w(2, "timeout %d", s.Timeout)
		}
		if s.Threshold != 0 {
			w(2, "threshold %d", s.Threshold)
		}
		if s.VRF != "" {
			w(2, "vrf %s", s.VRF)
		}
		renderSLAOptions(s, w)
	}
	for _, s := range slas {
		if sc := s.Schedule; sc != nil {
			life := "forever"
			if sc.Life > 0 {
				life = strconv.Itoa(sc.Life)
			}
			start := "pending"
			switch sc.Start {
			case "now":
				start = "now"
			case "after":
				start = "after " + hms(sc.StartAfter)
			}
			w(0, "ip sla schedule %d life %s start-time %s", s.ID, life, start)
		}
	}
	renderSLAReactions(c, w)
	if len(slas) > 0 || c.SLAResponder != nil || c.TWAMP != nil || c.SLAKeyChain != "" {
		sep()
	}
	tracks := slices.Clone(c.Tracks)
	slices.SortFunc(tracks, func(a, b TrackConfig) int { return a.ID - b.ID })
	for _, t := range tracks {
		switch t.Type {
		case "ip-sla":
			mode := "reachability"
			if t.SLAMode == "state" {
				mode = "state"
			}
			w(0, "track %d ip sla %d %s", t.ID, t.SLA, mode)
		case "interface":
			w(0, "track %d interface %s line-protocol", t.ID, t.Interface)
		case "ethernet-cfm":
			l := fmt.Sprintf("track %d ethernet cfm mep domain %s service %s", t.ID, t.CFMDomain, t.CFMService)
			if t.CFMMPID != 0 {
				l += fmt.Sprintf(" mpid %d", t.CFMMPID)
			}
			w(0, "%s", l)
		case "ip-route":
			p := netip.MustParsePrefix(t.Route)
			if p.Addr().Is4() {
				w(0, "track %d ip route %s %s reachability", t.ID, p.Addr(), maskString(p.Bits()))
			} else {
				w(0, "track %d ipv6 route %s reachability", t.ID, p)
			}
			if t.VRF != "" {
				w(1, "ip vrf %s", t.VRF)
			}
		case "list":
			w(0, "track %d list boolean %s", t.ID, t.ListOp)
			for _, o := range t.Objects {
				if o.Not {
					w(1, "object %d not", o.ID)
				} else {
					w(1, "object %d", o.ID)
				}
			}
		default:
			continue
		}
		switch {
		case t.DelayUp != 0 && t.DelayDown != 0:
			w(1, "delay up %d down %d", t.DelayUp, t.DelayDown)
		case t.DelayUp != 0:
			w(1, "delay up %d", t.DelayUp)
		case t.DelayDown != 0:
			w(1, "delay down %d", t.DelayDown)
		}
	}
	if len(tracks) > 0 {
		sep()
	}
}
