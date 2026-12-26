package main

// Grammar and rendering of PTP (ptp_config.go): Cisco's "ptp clock" of IOS XE with its clock
// ports. Our own are "transport ipv6", "transport ipv4 multicast", "delay-mechanism",
// "time-stamping" and "clock protocol ptp" without NX-OS's vdc.

import (
	"slices"
	"strconv"
	"strings"
)

const (
	modePTPClock = "config-ptp-clk"
	modePTPPort  = "config-ptp-port"
)

func init() {
	modePrompt[modePTPClock] = modePTPClock
	modePrompt[modePTPPort] = modePTPPort
}

func (b *iosB) ptp() *PTPConfig {
	if b.c.PTP == nil {
		b.c.PTP = &PTPConfig{}
	}
	return b.c.PTP
}

func (b *iosB) ptpPort() *PTPPort {
	p := b.ptp()
	i := slices.IndexFunc(p.Ports, func(q PTPPort) bool { return q.Name == b.ptpPortName })
	if i < 0 {
		p.Ports = append(p.Ports, PTPPort{Name: b.ptpPortName})
		i = len(p.Ports) - 1
	}
	return &p.Ports[i]
}

// clockProtocolNode is "clock protocol {ntp | ptp}".
func clockProtocolNode() *cliNode {
	set := func(b *iosB, t []string) error { b.sysCfg().ClockProtocol = t[2]; return nil }
	return kw("protocol", "Who sets the system clock",
		kw("ntp", "NTP (default)").set(set).key(2),
		kw("ptp", "PTP, once it follows a master; NTP takes over when it does not").set(set).key(2))
}

func addPTPGrammar(g map[string]*cliNode) {
	clock := func(b *iosB, t []string) error { // ptp clock ordinary|boundary domain N
		p := b.ptp()
		p.Boundary, p.Domain = t[2] == "boundary", atoi(t[4])
		return nil
	}
	kind := func(word, help string) *cliNode {
		return kw(word, help, kw("domain", "PTP domain", param("<0-127>", "Domain number (G.8275.1: 24-43)").enter(modePTPClock).set(clock)))
	}
	g[modeGlobal].children = append(g[modeGlobal].children, kw("ptp", "Precision Time Protocol (IEEE 1588)",
		kw("clock", "The PTP clock of this router",
			kind("ordinary", "A clock with one port, master or slave"),
			kind("boundary", "A clock with several ports: slave on one, master on the others"))))

	num := func(word, help, rng string, f func(p *PTPConfig, v int)) *cliNode {
		return kw(word, help, param(rng, help).set(func(b *iosB, t []string) error { f(b.ptp(), atoi(t[len(t)-1])); return nil }))
	}
	port := func(b *iosB, t []string) error { // clock-port NAME [master|slave] [profile g8275.1] [local-priority N]
		b.ptpPortName = t[1]
		q := b.ptpPort()
		for i := 2; i < len(t); i++ {
			switch t[i] {
			case "master", "slave":
				q.Role = t[i]
			case "profile":
				q.Profile = t[i+1]
				i++
			case "local-priority":
				q.LocalPriority = atoi(t[i+1])
				i++
			}
		}
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.enter(modePTPPort).set(port) }
	prio := func() *cliNode {
		return kw("local-priority", "Priority of this port among equally good ones (G.8275.1)", end(param("<1-255>", "Lower is preferred (default 128)")))
	}
	profile := func() *cliNode {
		return kw("profile", "PTP profile", end(kw(ptpTelecom, "Telecom profile for phase and time with full timing support", prio())))
	}
	g[modePTPClock] = kw("", "",
		num("priority1", "Preference of this clock before its quality (default 128)", "<0-255>", func(p *PTPConfig, v int) { p.Priority1 = &v }),
		num("priority2", "Preference of this clock after its quality (default 128)", "<0-255>", func(p *PTPConfig, v int) { p.Priority2 = &v }),
		num("local-priority", "Preference of this clock, not told to others (G.8275.1, default 128)", "<1-255>", func(p *PTPConfig, v int) { p.LocalPriority = v }),
		num("utc-offset", "Seconds that PTP time is ahead of UTC, when no master tells (default 37)", "<0-255>", func(p *PTPConfig, v int) { p.UTCOffset = &v }),
		kw("time-properties", "What is told about the time", num("persist", "Seconds that the time counts as good after the last master is gone (default 300)", "<1-1000000>",
			func(p *PTPConfig, v int) { p.Persist = v })),
		kw("clock-port", "A port of the clock", end(param("WORD", "Port name",
			end(kw("master", "Always master", profile(), prio())),
			end(kw("slave", "Always slave", profile(), prio())),
			profile(), prio()))))

	pnum := func(word, help, rng string, f func(p *PTPPort, v int)) *cliNode {
		return kw(word, help, param(rng, help).set(func(b *iosB, t []string) error { f(b.ptpPort(), atoi(t[len(t)-1])); return nil }))
	}
	transport := func(b *iosB, t []string) error { // transport ipv4|ipv6|ethernet unicast|multicast interface IF
		q := b.ptpPort()
		q.Transport, q.Unicast, q.Interface = t[1], t[2] == "unicast", t[4]
		return nil
	}
	cast := func(word, help string) *cliNode {
		return kw(word, help, kw("interface", "Interface of this port", newIfaceParam("Interface name").set(transport).key(1)))
	}
	uni := func(addr string) *cliNode {
		return cast("unicast", "To the configured "+addr+" addresses only (clock source, clock destination)")
	}
	multi := func(addr string) *cliNode { return cast("multicast", "To "+addr) }
	source := func(b *iosB, t []string) error {
		s := PTPSource{Address: t[2]}
		if len(t) > 3 {
			s.Priority = atoi(t[3])
		}
		q := b.ptpPort()
		q.Sources = append(slices.DeleteFunc(q.Sources, func(o PTPSource) bool { return o.Address == s.Address }), s)
		return nil
	}
	dest := func(b *iosB, t []string) error {
		q := b.ptpPort()
		q.Destinations = appendUnique(q.Destinations, t[2])
		return nil
	}
	src := func(word string) *cliNode {
		return param(word, "Address of a master", param("<0-2>", "Priority, 2 is preferred (default 0)").set(source).many().key(3)).set(source).many().key(3)
	}
	g[modePTPPort] = kw("", "",
		kw("transport", "How the messages travel",
			kw("ipv4", "UDP over IPv4", uni("IPv4"), multi("224.0.1.129")),
			kw("ipv6", "UDP over IPv6", uni("IPv6"), multi("ff0e::181")),
			kw("ethernet", "Ethernet frames (0x88F7)", multi("01-1B-19-00-00-00"))),
		kw("clock", "Clocks to talk to (unicast)",
			kw("source", "A master of this port", src("A.B.C.D"), src("X:X::X")),
			kw("destination", "A slave of this port", param("A.B.C.D", "Address of a slave").set(dest).many(), param("X:X::X", "Address of a slave").set(dest).many())),
		kw("delay-mechanism", "How the delay is measured",
			kw("e2e", "To the master (default)").set(func(b *iosB, _ []string) error { b.ptpPort().P2P = false; return nil }).key(1),
			kw("p2p", "To the neighbor").set(func(b *iosB, _ []string) error { b.ptpPort().P2P = true; return nil }).key(1)),
		pnum("delay-asymmetry", "Nanoseconds that master to slave takes longer than the mean delay", "<-1000000000-1000000000>", func(p *PTPPort, v int) { p.Asymmetry = v }),
		kw("sync", "Sync messages", pnum("interval", "Seconds between them, as a power of two (default 0)", "<-7-1>", func(p *PTPPort, v int) { p.Sync = &v })),
		kw("announce", "Announce messages",
			pnum("interval", "Seconds between them, as a power of two (default 1)", "<-3-3>", func(p *PTPPort, v int) { p.Announce = &v }),
			pnum("timeout", "Announce intervals without a message until a master is gone (default 3)", "<2-10>", func(p *PTPPort, v int) { p.Timeout = v })),
		kw("delay-req", "Delay requests", pnum("interval", "Seconds between them, as a power of two (default 0)", "<-7-3>", func(p *PTPPort, v int) { p.DelayReq = &v })),
		kw("time-stamping", "Where time stamps are taken (default: in the network card if it can)",
			kw("software", "In the kernel").set(func(b *iosB, _ []string) error { b.ptpPort().Software = true; return nil })))
}

func renderPTP(w func(depth int, f string, a ...any), sep func(), c *Config) {
	p := c.PTP
	if p == nil {
		return
	}
	kind := "ordinary"
	if p.Boundary {
		kind = "boundary"
	}
	w(0, "ptp clock %s domain %d", kind, p.Domain)
	opt := func(d int, word string, v *int) {
		if v != nil {
			w(d, "%s %d", word, *v)
		}
	}
	opt(1, "priority1", p.Priority1)
	opt(1, "priority2", p.Priority2)
	if p.LocalPriority != 0 {
		w(1, "local-priority %d", p.LocalPriority)
	}
	opt(1, "utc-offset", p.UTCOffset)
	if p.Persist != 0 {
		w(1, "time-properties persist %d", p.Persist)
	}
	for _, q := range p.Ports {
		s := []string{"clock-port", q.Name}
		if q.Role != "" {
			s = append(s, q.Role)
		}
		if q.Profile != "" {
			s = append(s, "profile", q.Profile)
		}
		if q.LocalPriority != 0 {
			s = append(s, "local-priority", strconv.Itoa(q.LocalPriority))
		}
		w(1, "%s", strings.Join(s, " "))
		if q.Transport != "" {
			cast := "multicast"
			if q.Unicast {
				cast = "unicast"
			}
			w(2, "transport %s %s interface %s", q.Transport, cast, q.Interface)
		}
		for _, s := range q.Sources {
			if s.Priority != 0 {
				w(2, "clock source %s %d", s.Address, s.Priority)
			} else {
				w(2, "clock source %s", s.Address)
			}
		}
		for _, d := range q.Destinations {
			w(2, "clock destination %s", d)
		}
		if q.P2P {
			w(2, "delay-mechanism p2p")
		}
		if q.Asymmetry != 0 {
			w(2, "delay-asymmetry %d", q.Asymmetry)
		}
		opt(2, "sync interval", q.Sync)
		opt(2, "announce interval", q.Announce)
		if q.Timeout != 0 {
			w(2, "announce timeout %d", q.Timeout)
		}
		opt(2, "delay-req interval", q.DelayReq)
		if q.Software {
			w(2, "time-stamping software")
		}
	}
	sep()
}
