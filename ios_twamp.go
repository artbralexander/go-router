package main

// Grammar and rendering of the TWAMP server and the reflectors (twamp_config.go). The
// operations "twamp" and "twamp-light" are in ios_sla.go.

import (
	"slices"
	"strconv"
	"strings"
)

const (
	modeTWAMPServer = "config-twamp-srvr"
	modeTWAMPRef    = "config-twamp-ref"
)

func init() {
	modePrompt[modeTWAMPServer] = modeTWAMPServer
	modePrompt[modeTWAMPRef] = modeTWAMPRef
}

func (b *iosB) twamp() *TWAMPConfig {
	if b.c.TWAMP == nil {
		b.c.TWAMP = &TWAMPConfig{}
	}
	return b.c.TWAMP
}

func (b *iosB) twampServer() *TWAMPServer {
	if t := b.twamp(); t.Server == nil {
		t.Server = &TWAMPServer{}
	}
	return b.c.TWAMP.Server
}

func (b *iosB) twampResponder() *TWAMPResponder {
	if t := b.twamp(); t.Responder == nil {
		t.Responder = &TWAMPResponder{}
	}
	return b.c.TWAMP.Responder
}

// twampServerNode is "ip sla server twamp".
func twampServerNode() *cliNode {
	return kw("server", "Servers of measurement protocols",
		kw("twamp", "TWAMP control server (RFC 5357, unauthenticated mode); it needs \"ip sla responder twamp\" too").
			enter(modeTWAMPServer).set(func(b *iosB, _ []string) error { b.twampServer(); return nil }))
}

// twampResponderNodes follow "ip sla responder".
func twampResponderNodes() []*cliNode {
	light := func(b *iosB, t []string) error {
		// ip sla responder twamp-light test-session N local-ip A local-port P remote-ip B [remote-port Q] [vrf V]
		l := TWAMPLight{ID: atoi(t[5])}
		for i := 6; i+1 < len(t); i += 2 {
			switch v := t[i+1]; t[i] {
			case "local-ip":
				l.LocalIP = v
			case "local-port":
				l.LocalPort = atoi(v)
			case "remote-ip":
				l.RemoteIP = v
			case "remote-port":
				l.RemotePort = atoi(v)
			case "vrf":
				l.VRF = v
			}
		}
		c := b.twamp()
		c.Light = append(slices.DeleteFunc(c.Light, func(x TWAMPLight) bool { return x.ID == l.ID }), l)
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.set(light).many().key(6) }
	vrf := func() *cliNode {
		n := end(param("WORD", "VRF name"))
		n.vrfArg = true
		return kw("vrf", "VRF of the session (default: the global table)", n)
	}
	remote := func(word, help string) *cliNode {
		return end(param(word, help,
			kw("remote-port", "The sender's port (default: any)", end(param("<1-65535>", "UDP port", vrf()))), vrf()))
	}
	local := func(word, help, rhelp string) *cliNode {
		return param(word, help, kw("local-port", "Port to answer on", param("<1-65535>", "UDP port (862 is TWAMP's and STAMP's)",
			kw("remote-ip", "The sender's address", remote(word, rhelp)))))
	}
	return []*cliNode{
		kw("twamp", "Reflect the test packets of the TWAMP server's clients").enter(modeTWAMPRef).
			set(func(b *iosB, _ []string) error { b.twampResponder(); return nil }),
		kw("twamp-light", "Reflect test packets without a control protocol (TWAMP Light, STAMP)",
			kw("test-session", "A session", param("<1-65535>", "Session number",
				kw("local-ip", "Address of this router", local("A.B.C.D", "IPv4 address", "IPv4 address"), local("X:X::X", "IPv6 address", "IPv6 address"))))),
	}
}

// twampOwnLine reports whether a line only looks like a part of what "no" removes: "no ip sla
// responder" turns RFC 6812's responder off, and TWAMP's lines begin with the same words.
func twampOwnLine(canon []string, line string) bool {
	return slices.Equal(canon, []string{"ip", "sla", "responder"}) && strings.HasPrefix(line, "ip sla responder twamp")
}

func twampModes(g map[string]*cliNode) {
	g[modeTWAMPServer] = kw("", "",
		kw("port", "TCP port of the control protocol", param("<1-65535>", "Port (default 862)").
			set(func(b *iosB, t []string) error { b.twampServer().Port = atoi(t[1]); return nil })),
		kw("timer", "Timers", kw("inactivity", "Close a connection on which nothing happens", param("<1-6000>", "Seconds (default 900)").
			set(func(b *iosB, t []string) error { b.twampServer().Inactivity = atoi(t[2]); return nil }))),
		kw("access-group", "Clients that may connect (default: everybody)", param("WORD", "Standard or IPv6 access list").
			set(func(b *iosB, t []string) error { b.twampServer().Access = t[1]; return nil })),
		svcVRFNode("Answer in this VRF only (repeat for more)", func(b *iosB, vrf string) {
			s := b.twampServer()
			s.VRFs = appendUnique(s.bind(), vrf)
			s.VRF = ""
		}))
	g[modeTWAMPRef] = kw("", "",
		kw("timeout", "Forget a test session that gets no packets", param("<1-604800>", "Seconds (default 900)").
			set(func(b *iosB, t []string) error { b.twampResponder().Timeout = atoi(t[1]); return nil })))
}

func renderTWAMP(c *Config, w func(depth int, f string, a ...any)) {
	t := c.TWAMP
	if t == nil {
		return
	}
	if s := t.Server; s != nil {
		w(0, "ip sla server twamp")
		if s.Port != 0 {
			w(1, "port %d", s.Port)
		}
		if s.Inactivity != 0 {
			w(1, "timer inactivity %d", s.Inactivity)
		}
		if s.Access != "" {
			w(1, "access-group %s", s.Access)
		}
		for _, v := range s.bind() {
			w(1, "vrf %s", v)
		}
	}
	if r := t.Responder; r != nil {
		w(0, "ip sla responder twamp")
		if r.Timeout != 0 {
			w(1, "timeout %d", r.Timeout)
		}
	}
	for _, l := range t.Light {
		w(0, "%s", l.line())
	}
}

func (l TWAMPLight) line() string {
	s := "ip sla responder twamp-light test-session " + strconv.Itoa(l.ID) + " local-ip " + l.LocalIP + " local-port " + strconv.Itoa(l.LocalPort) +
		" remote-ip " + l.RemoteIP
	if l.RemotePort != 0 {
		s += " remote-port " + strconv.Itoa(l.RemotePort)
	}
	if l.VRF != "" {
		s += " vrf " + l.VRF
	}
	return s
}
