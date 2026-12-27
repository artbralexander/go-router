package main

// IOS grammar and rendering of what sla_config.go adds to "ip sla": the UDP, DNS, ICMP
// jitter and path operations, their options, reactions, triggers and the responder.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	modeSLAUDP    = "config-ip-sla-udp"
	modeSLAJitter = "config-ip-sla-jitter"
	modeSLAICMPJ  = "config-ip-sla-icmpjitter"
	modeSLAPath   = "config-ip-sla-pathEcho"
	modeSLADNS    = "config-ip-sla-dns"
	modeSLATWAMP  = "config-ip-sla-twamp"
)

var slaMoreModes = []string{modeSLAUDP, modeSLAJitter, modeSLAICMPJ, modeSLAPath, modeSLADNS, modeSLATWAMP}

func init() {
	for _, m := range slaMoreModes {
		modePrompt[m] = m
	}
}

// folded makes a keyword with capitals match in either case.
func (n *cliNode) folded() *cliNode { n.fold = true; return n }

// slaOpts are "keyword value" options that may follow in any order: each leads back to all.
// An option is a keyword and the nodes that are its value.
func slaOpts(mode string, set func(b *iosB, t []string) error, opts ...*cliNode) []*cliNode {
	for _, o := range opts {
		for _, v := range o.children {
			v.enter(mode).set(set).children = opts
		}
	}
	return opts
}

// slaMoreOperations are the operations of "ip sla N" that need more than an address.
func slaMoreOperations() []*cliNode {
	op := func(typ string, args int) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			s := b.ipSLA(b.rtg.sla)
			if s.Type != "" {
				return fmt.Errorf("ip sla %d already has an operation (%s); remove it with \"no ip sla %d\" first", s.ID, s.Type, s.ID)
			}
			for i := args; i < len(t); i += 2 {
				if strings.HasPrefix(t[i], "codec-") && !slices.Contains(t, "codec") {
					return fmt.Errorf("ip sla %d: %s needs a codec", s.ID, t[i])
				}
			}
			s.Type, s.Target = typ, t[1]
			if s.isUDP() || typ == "twamp-light" {
				s.Port = atoi(t[2])
			}
			for i := args; i+1 < len(t); i += 2 {
				v := t[i+1]
				switch t[i] {
				case "source-ip":
					s.SourceIP = v
				case "source-port":
					s.SourcePort = atoi(v)
				case "control-port":
					s.Port = atoi(v)
				case "reflector-mode":
					s.Stateless = v == "stateless"
				case "name-server":
					s.NameServer = v
				case "control":
					s.NoControl = v == "disable"
				case "num-packets", "codec-numpackets":
					s.NumPackets = atoi(v)
				case "interval", "codec-interval":
					s.Interval = atoi(v)
				case "codec":
					s.Codec = v
				case "codec-size":
					s.RequestSize = atoi(v)
				case "advantage-factor":
					s.AdvantageFactor = atoi(v)
				}
			}
			return nil
		}
	}
	src := func() *cliNode {
		return kw("source-ip", "Source address", param("A.B.C.D", "Source IPv4 address"), param("X:X::X", "Source IPv6 address"))
	}
	sport := func() *cliNode { return kw("source-port", "Source port", param("<1-65535>", "Port number")) }
	ctl := func() *cliNode {
		return kw("control", "Ask the responder to open the port (IP SLA control protocol)",
			kw("enable", "Ask it (the default)"), kw("disable", "Send at once: the port must be open"))
	}
	packets := func() []*cliNode {
		return []*cliNode{kw("num-packets", "Number of packets", param("<1-60000>", "Packets (default 10)")),
			kw("interval", "Time between packets", param("<4-60000>", "Milliseconds (default 20)"))}
	}
	codec := func() []*cliNode {
		c := kw("codec", "Simulate a voice codec and calculate MOS and ICPIF")
		for _, n := range slaCodecNames {
			c.with(kw(n, "Voice codec "+n))
		}
		return []*cliNode{c,
			kw("codec-numpackets", "Number of packets of the codec", param("<1-60000>", "Packets (default 1000)")),
			kw("codec-size", "Bytes in a packet of the codec", param("<16-1500>", "Bytes")),
			kw("codec-interval", "Time between packets of the codec", param("<4-60000>", "Milliseconds (default 20)")),
			kw("advantage-factor", "What users of this kind of access put up with", param("<1-20>", "ICPIF points taken off"))}
	}
	// dst is an address, with a port behind it when args is 3, and the options
	dst := func(typ string, args int, mode string, opts ...*cliNode) []*cliNode {
		f := op(typ, args)
		slaOpts(mode, f, opts...)
		if args == 3 {
			port := param("<1-65535>", "Destination port", opts...).enter(mode).set(f)
			return []*cliNode{param("A.B.C.D", "Destination IPv4 address", port), param("X:X::X", "Destination IPv6 address", port)}
		}
		return []*cliNode{param("A.B.C.D", "Destination IPv4 address", opts...).enter(mode).set(f),
			param("X:X::X", "Destination IPv6 address", opts...).enter(mode).set(f)}
	}
	dns := op("dns", 2)
	dnsOpts := slaOpts(modeSLADNS, dns, src(), sport())
	return []*cliNode{
		kw("udp-echo", "UDP echo operation", dst("udp-echo", 3, modeSLAUDP, src(), sport(), ctl())...),
		kw("udp-jitter", "UDP jitter operation: loss, delay variation and one-way delay with a responder",
			dst("udp-jitter", 3, modeSLAJitter, append(append([]*cliNode{src(), sport(), ctl()}, packets()...), codec()...)...)...),
		kw("icmp-jitter", "ICMP jitter operation: delay variation without a responder",
			dst("icmp-jitter", 2, modeSLAICMPJ, append([]*cliNode{src()}, packets()...)...)...),
		kw("path-echo", "Path discovered ICMP echo operation: round trip time of every router on the way",
			dst("path-echo", 2, modeSLAPath, src())...),
		kw("twamp", "TWAMP operation: loss, delay variation and one-way delay, set up with a TWAMP server",
			dst("twamp", 2, modeSLATWAMP, append([]*cliNode{kw("control-port", "TCP port of the server", param("<1-65535>", "Port (default 862)")),
				src(), sport()}, packets()...)...)...),
		kw("twamp-light", "TWAMP Light and STAMP operation: the same toward a reflector that needs no set-up",
			dst("twamp-light", 3, modeSLATWAMP, append([]*cliNode{src(), sport(),
				kw("reflector-mode", "Whether the reflector counts the packets it gets",
					kw("stateful", "It does: loss is told apart by direction (the default)"),
					kw("stateless", "It returns the sender's numbers: the direction of loss is unknown"))}, packets()...)...)...),
		kw("dns", "DNS query operation",
			param("WORD", "Name to look up, or an address whose name is wanted",
				kw("name-server", "The server to ask",
					param("A.B.C.D", "IPv4 address", dnsOpts...).enter(modeSLADNS).set(dns),
					param("X:X::X", "IPv6 address", dnsOpts...).enter(modeSLADNS).set(dns)))),
		slaEthNode(),
	}
}

// iosLine is the operation's own line; src are its source options.
func (s IPSLAConfig) iosLine(src string) string {
	opt := func(name string, v int) string {
		if v == 0 {
			return ""
		}
		return fmt.Sprintf(" %s %d", name, v)
	}
	switch s.Type {
	case "udp-echo", "udp-jitter":
		l := fmt.Sprintf("%s %s %d%s", s.Type, s.Target, s.Port, src)
		if s.NoControl {
			l += " control disable"
		}
		if s.Codec != "" {
			return l + " codec " + s.Codec + opt("codec-numpackets", s.NumPackets) + opt("codec-size", s.RequestSize) +
				opt("codec-interval", s.Interval) + opt("advantage-factor", s.AdvantageFactor)
		}
		return l + opt("num-packets", s.NumPackets) + opt("interval", s.Interval)
	case "twamp":
		return "twamp " + s.Target + opt("control-port", s.Port) + src + opt("num-packets", s.NumPackets) + opt("interval", s.Interval)
	case "twamp-light":
		l := fmt.Sprintf("twamp-light %s %d%s", s.Target, s.Port, src)
		if s.Stateless {
			l += " reflector-mode stateless"
		}
		return l + opt("num-packets", s.NumPackets) + opt("interval", s.Interval)
	case "icmp-jitter":
		return "icmp-jitter " + s.Target + src + opt("num-packets", s.NumPackets) + opt("interval", s.Interval)
	case "path-echo":
		return "path-echo " + s.Target + src
	case "dns":
		return "dns " + s.Target + " name-server " + s.NameServer + src
	case slaEthDelay, slaEthLoss:
		return s.ethLine()
	}
	return ""
}

// slaOptionNodes are the commands inside an operation that sla_config.go adds.
func slaOptionNodes(mode string, set func(f func(s *IPSLAConfig, v string)) func(b *iosB, t []string) error) []*cliNode {
	out := []*cliNode{
		kw("tag", "User defined tag", param("LINE", "Text of up to 128 characters").set(set(func(s *IPSLAConfig, v string) { s.Tag = v }))),
		kw("history", "Statistics and history to keep",
			kw("hours-of-statistics-kept", "Hours of aggregated statistics", param("<1-25>", "Hours (default 2)").
				set(set(func(s *IPSLAConfig, v string) { s.HoursKept = atoi(v) }))),
			kw("lives-kept", "Turn the history of single results on", param("<0-2>", "Lives (default 0: off)").
				set(set(func(s *IPSLAConfig, v string) { s.LivesKept = atoi(v) }))),
			kw("buckets-kept", "Results in the history", param("<1-60>", "Results for each life (default 15)").
				set(set(func(s *IPSLAConfig, v string) { s.BucketsKept = atoi(v) }))),
			kw("filter", "Results that go into the history",
				kw("none", "None (the default)").set(set(func(s *IPSLAConfig, _ string) { s.HistoryFilter = "" })).key(2),
				kw("all", "All").set(set(func(s *IPSLAConfig, v string) { s.HistoryFilter = v })).key(2),
				kw("overThreshold", "Those over the threshold").folded().set(set(func(s *IPSLAConfig, v string) { s.HistoryFilter = v })).key(2),
				kw("failures", "Those that failed").set(set(func(s *IPSLAConfig, v string) { s.HistoryFilter = v })).key(2))),
	}
	in := func(ms ...string) bool { return slices.Contains(ms, mode) }
	if !in(modeSLAHTTP, modeSLADNS, modeSLAEthDelay, modeSLAEthLoss) {
		n := set(func(s *IPSLAConfig, v string) { s.TOS = atoi(v) })
		out = append(out, kw("tos", "Type of service of the packets", param("<0-255>", "TOS byte").set(n)),
			kw("traffic-class", "IPv6 traffic class of the packets", param("<0-255>", "Traffic class byte").set(n)))
	}
	if in(modeSLAEcho, modeSLAUDP, modeSLAJitter, modeSLAPath, modeSLATWAMP) {
		out = append(out, kw("request-data-size", "Bytes of data in a packet",
			param("<1-16384>", "Bytes").set(set(func(s *IPSLAConfig, v string) { s.RequestSize = atoi(v) }))))
	}
	if in(modeSLAEcho, modeSLAUDP, modeSLAJitter) {
		out = append(out, kw("verify-data", "Check the data of the answers").set(set(func(s *IPSLAConfig, _ string) { s.VerifyData = true })))
	}
	return out
}

func renderSLAOptions(s IPSLAConfig, w func(depth int, f string, a ...any)) {
	s.Ethernet.render(w)
	num := func(name string, v int) {
		if v != 0 {
			w(2, "%s %d", name, v)
		}
	}
	if s.Codec == "" {
		num("request-data-size", s.RequestSize)
	}
	fam := s.Target
	if s.Type == "dns" {
		fam = s.NameServer
	}
	if strings.Contains(fam, ":") {
		num("traffic-class", s.TOS)
	} else {
		num("tos", s.TOS)
	}
	if s.VerifyData {
		w(2, "verify-data")
	}
	if s.Tag != "" {
		w(2, "tag %s", s.Tag)
	}
	num("history hours-of-statistics-kept", s.HoursKept)
	num("history lives-kept", s.LivesKept)
	num("history buckets-kept", s.BucketsKept)
	if s.HistoryFilter != "" && s.HistoryFilter != "none" {
		w(2, "history filter %s", s.HistoryFilter)
	}
}

// slaMoreGrammar are the "ip sla ..." commands about reactions, keys and the responder.
func slaMoreGrammar() []*cliNode {
	react := func(b *iosB, t []string) error {
		// ip sla reaction-configuration N react ELEMENT [threshold-value U L] [threshold-type T [X [Y]]] [action-type A]
		r := SLAReaction{SLA: atoi(t[3]), Element: t[5]}
		for i := 6; i < len(t); i++ {
			switch t[i] {
			case "threshold-value":
				up := atoi(t[i+1])
				r.Upper, r.Lower = &up, atoi(t[i+2])
				i += 2
			case "threshold-type":
				i++
				if r.Type = t[i]; r.Type == "never" {
					r.Type = ""
				}
				for _, p := range []*int{&r.X, &r.Y} {
					if i+1 < len(t) && t[i+1][0] >= '0' && t[i+1][0] <= '9' {
						i++
						*p = atoi(t[i])
					}
				}
				if r.Type == "xOfy" && r.X == 0 {
					r.X, r.Y = 5, 5
				}
				if (r.Type == "consecutive" || r.Type == "average") && r.X == 0 {
					r.X = 5
				}
			case "action-type":
				i++
				if r.Action = t[i]; r.Action == "none" {
					r.Action = ""
				}
			}
		}
		b.c.SLAReactions = append(slices.DeleteFunc(b.c.SLAReactions, func(x SLAReaction) bool { return x.SLA == r.SLA && x.Element == r.Element }), r)
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.set(react).many().key(6) }
	// the options may come in any order; each value leads back to all of them
	tval, ttype, act := kw("threshold-value", "Thresholds: where the reaction occurs and where it clears"),
		kw("threshold-type", "When a threshold counts as crossed"), kw("action-type", "What to do")
	withValue := []*cliNode{tval, ttype, act}
	count := func(help string) *cliNode { return end(param("<1-16>", help, withValue...)) }
	tval.with(param("<0-60000000>", "Upper threshold", end(param("<0-60000000>", "Lower threshold", withValue...))))
	ttype.with(end(kw("never", "Never (the default)", withValue...)), end(kw("immediate", "At once", withValue...)),
		end(kw("consecutive", "After a number of results in a row (default 5)", append([]*cliNode{count("Results")}, withValue...)...)),
		end(kw("xOfy", "After X of the last Y results (default 5 of 5)", append([]*cliNode{
			param("<1-16>", "X", count("Y"))}, withValue...)...).folded()),
		end(kw("average", "When the average of the last results crosses it (default 5)", append([]*cliNode{count("Results")}, withValue...)...)))
	act.with(end(kw("none", "Nothing: only shown (the default)", withValue...)),
		end(kw("trapOnly", "Log it, and send an SNMP notification and an alert where they are configured", withValue...).folded()),
		end(kw("triggerOnly", "Start the operations of \"ip sla reaction-trigger\"", withValue...).folded()),
		end(kw("trapAndTrigger", "Both", withValue...).folded()))
	elements := kw("react", "What to watch")
	for _, n := range slaElementNames() {
		opts := withValue
		if slaElements[n].event {
			opts = []*cliNode{ttype, act}
		}
		elements.with(end(kw(n, slaElements[n].help, opts...).folded()))
	}
	resp := func(b *iosB) *SLAResponderConfig {
		if b.c.SLAResponder == nil {
			b.c.SLAResponder = &SLAResponderConfig{}
		}
		return b.c.SLAResponder
	}
	port := func(typ, help string) *cliNode {
		set := func(b *iosB, t []string) error {
			p := SLAResponderPort{Type: typ}
			for i := 4; i+1 < len(t); i += 2 {
				switch t[i] {
				case "ipaddress":
					p.Address = t[i+1]
				case "port":
					p.Port = atoi(t[i+1])
				case "vrf":
					p.VRF = t[i+1]
				}
			}
			r := resp(b)
			if !slices.Contains(r.Ports, p) {
				r.Ports = append(r.Ports, p)
			}
			return nil
		}
		vrf := param("WORD", "VRF name").set(set).many()
		vrf.vrfArg = true
		num := func() *cliNode {
			return kw("port", "Port number", param("<1-65535>", "Port", kw("vrf", "VRF of the address (default: the global table)", vrf)).set(set).many())
		}
		return kw(typ, help, num(),
			kw("ipaddress", "Address to answer on (default: every one)", param("A.B.C.D", "IPv4 address", num()), param("X:X::X", "IPv6 address", num())))
	}
	return []*cliNode{
		twampServerNode(), // ios_twamp.go
		kw("reaction-configuration", "What follows from the results of an operation",
			param("<1-2147483647>", "Operation number", elements)),
		kw("reaction-trigger", "Start a pending operation when a reaction of another occurs",
			param("<1-2147483647>", "Operation with the reaction",
				param("<1-2147483647>", "Pending operation to start").set(func(b *iosB, t []string) error {
					x := SLATrigger{atoi(t[3]), atoi(t[4])}
					if !slices.Contains(b.c.SLATriggers, x) {
						b.c.SLATriggers = append(b.c.SLATriggers, x)
					}
					return nil
				}).many())),
		kw("key-chain", "Sign the control protocol of the UDP operations and accept only signed requests",
			param("WORD", "Key chain name").set(func(b *iosB, t []string) error { b.c.SLAKeyChain = t[3]; return nil })),
		kw("responder", "Answer the UDP operations of other routers (UDP port 1167 and the ports they ask for)",
			port("udp-echo", "Keep a UDP port open, for operations with \"control disable\""),
			port("tcp-connect", "Accept TCP connections on a port, for tcp-connect operations"),
			svcVRFNode("Answer in this VRF only (repeat for more)", func(b *iosB, vrf string) {
				r := resp(b)
				r.VRFs = appendUnique(svcVRFsOf(r.VRF, r.VRFs), vrf)
				r.VRF = ""
			})).with(twampResponderNodes()...).set(func(b *iosB, _ []string) error { resp(b).Enabled = true; return nil }).key(3),
	}
}

func renderSLAReactions(c *Config, w func(depth int, f string, a ...any)) {
	rs := slices.Clone(c.SLAReactions)
	slices.SortStableFunc(rs, func(a, b SLAReaction) int { return a.SLA - b.SLA })
	for _, r := range rs {
		w(0, "%s", r.line())
	}
	for _, t := range c.SLATriggers {
		w(0, "ip sla reaction-trigger %d %d", t.SLA, t.Target)
	}
	if c.SLAKeyChain != "" {
		w(0, "ip sla key-chain %s", c.SLAKeyChain)
	}
	if r := c.SLAResponder; r != nil {
		if r.Enabled {
			w(0, "ip sla responder")
		}
		for _, v := range r.bind() {
			w(0, "ip sla responder vrf %s", v)
		}
		for _, p := range r.Ports {
			l := "ip sla responder " + p.Type
			if p.Address != "" {
				l += " ipaddress " + p.Address
			}
			l += " port " + strconv.Itoa(p.Port)
			if p.VRF != "" {
				l += " vrf " + p.VRF
			}
			w(0, "%s", l)
		}
	}
	renderTWAMP(c, w)
}

func (r SLAReaction) line() string {
	l := fmt.Sprintf("ip sla reaction-configuration %d react %s", r.SLA, r.Element)
	if r.Upper != nil {
		l += fmt.Sprintf(" threshold-value %d %d", *r.Upper, r.Lower)
	}
	if t := r.typeText(); t != "never" {
		l += " threshold-type " + t
	}
	if r.Action != "" && r.Action != "none" {
		l += " action-type " + r.Action
	}
	return l
}

func (r SLAReaction) typeText() string {
	switch r.Type {
	case "", "never":
		return "never"
	case "consecutive", "average":
		return fmt.Sprintf("%s %d", r.Type, r.X)
	case "xOfy":
		return fmt.Sprintf("xOfy %d %d", r.X, r.Y)
	}
	return r.Type
}

// slaEEMNode is "event ipsla operation-id N [reaction-type ELEMENT] [maxrun S]".
func slaEEMNode(setEvent func(f func(t []string) (*EEMEvent, error)) func(b *iosB, t []string) error,
	maxrun func(f func(b *iosB, t []string) error) *cliNode, maxrunOf func(t []string) int) *cliNode {
	set := setEvent(func(t []string) (*EEMEvent, error) {
		e := &EEMEvent{Type: "ipsla", SLA: atoi(t[3]), MaxRun: maxrunOf(t)}
		if len(t) > 5 && t[4] == "reaction-type" {
			e.React = t[5]
		}
		return e, nil
	})
	rt := kw("reaction-type", "Only for this element")
	for _, n := range slaElementNames() {
		rt.with(kw(n, slaElements[n].help, maxrun(set)).folded().set(set))
	}
	return kw("ipsla", "A reaction of an IP SLA operation occurs or clears (its action-type is not none)",
		kw("operation-id", "The operation", param("<1-2147483647>", "Operation number", rt, maxrun(set)).set(set)))
}
