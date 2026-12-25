package main

// IOS grammar of port access control: the "authentication", "dot1x" and "mab" lines of an
// interface, "dot1x system-auth-control", the default lists of "aaa authentication
// dot1x", "aaa authorization network" and "aaa accounting dot1x", and "aaa server radius
// dynamic-author" (dot1x_config.go, dot1x_coa.go).

import (
	"fmt"
	"strings"
)

const modeDynAuthor = "config-locsvr-da-radius"

func init() { modePrompt[modeDynAuthor] = "config-locsvr-da-radius" }

func (b *iosB) dot1x() *Dot1xConfig {
	if b.c.Dot1x == nil {
		b.c.Dot1x = &Dot1xConfig{}
	}
	return b.c.Dot1x
}

func (b *iosB) dot1xPort() *Dot1xPort {
	d := b.dot1x()
	if p := d.port(b.iface); p != nil {
		return p
	}
	d.Ports = append(d.Ports, Dot1xPort{Interface: b.iface})
	return &d.Ports[len(d.Ports)-1]
}

func addDot1xGrammar(g map[string]*cliNode) {
	set := func(f func(p *Dot1xPort, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.dot1xPort(), t); return nil }
	}
	last := func(t []string) int { return atoi(t[len(t)-1]) }
	// a choice of words of one setting; def is not stored
	choice := func(def string, field func(p *Dot1xPort) *string, words ...string) (out []*cliNode) {
		for i := 0; i < len(words); i += 2 {
			w := words[i]
			out = append(out, kw(w, words[i+1]).set(set(func(p *Dot1xPort, _ []string) {
				*field(p) = w
				if w == def {
					*field(p) = ""
				}
			})).key(2))
		}
		return out
	}
	methods := func(field func(p *Dot1xPort) *[]string) []*cliNode {
		f := set(func(p *Dot1xPort, t []string) { *field(p) = append([]string(nil), t[2:]...) })
		return []*cliNode{
			kw(dot1xMethod, "802.1X", kw(dot1xMAB, "MAC authentication bypass").set(f).many().key(2)).set(f).many().key(2),
			kw(dot1xMAB, "MAC authentication bypass", kw(dot1xMethod, "802.1X").set(f).many().key(2)).set(f).many().key(2),
		}
	}
	vlan := func(key int, field func(p *Dot1xPort) *int) *cliNode {
		return kw("vlan", "VLAN to put the host into",
			param("<1-4094>", "VLAN ID").set(set(func(p *Dot1xPort, t []string) { *field(p) = last(t) })).many().key(key))
	}
	seconds := func(help string, field func(p *Dot1xPort) *int, server func(p *Dot1xPort) *bool) []*cliNode {
		out := []*cliNode{param("<1-65535>", help).set(set(func(p *Dot1xPort, t []string) { *field(p) = last(t) })).many().key(3)}
		if server != nil {
			out = append(out, kw("server", "The time the RADIUS server sends").set(set(func(p *Dot1xPort, _ []string) { *server(p) = true })).many().key(3))
		}
		return out
	}
	failAction := func() *cliNode {
		retry := func(p *Dot1xPort, t []string) {
			if t[3] == "retry" {
				n := atoi(t[4])
				p.FailRetry = &n
			}
		}
		return kw("action", "What to do then",
			kw("authorize", "Authorize the port", kw("vlan", "VLAN to put the host into",
				param("<1-4094>", "VLAN ID").set(set(func(p *Dot1xPort, t []string) { retry(p, t); p.FailVLAN = last(t) })).many().key(3))),
			kw("next-method", "Go on with the next authentication method").set(set(func(p *Dot1xPort, t []string) { retry(p, t); p.FailNext = true })).many().key(3))
	}
	ifc, glob := g[modeIf], g[modeGlobal]
	ifc.children = append(ifc.children,
		kw("authentication", "Authentication manager: port access control",
			kw("port-control", "Set the port-control value", choice(dot1xForceAuth, func(p *Dot1xPort) *string { return &p.Control },
				dot1xAuto, "Open the port to hosts that authenticate", dot1xForceAuth, "Open for everybody (the default)",
				dot1xForceUnauth, "Closed for everybody")...),
			kw("host-mode", "How many hosts may use the port", choice(dot1xSingleHost, func(p *Dot1xPort) *string { return &p.HostMode },
				dot1xSingleHost, "One host (the default)", dot1xMultiHost, "The first host that authenticates opens the port for all",
				dot1xMultiDomain, "One data device and one voice device", dot1xMultiAuth, "Many hosts, each authenticates")...),
			kw("open", "Let traffic pass before authentication too").set(set(func(p *Dot1xPort, _ []string) { p.Open = true })),
			kw("order", "Order the authentication methods are tried in", methods(func(p *Dot1xPort) *[]string { return &p.Order })...),
			kw("priority", "Which method may take over a host from the other", methods(func(p *Dot1xPort) *[]string { return &p.Priority })...),
			kw("violation", "What to do with a host too many", choice(dot1xViolShutdown, func(p *Dot1xPort) *string { return &p.Violation },
				dot1xViolShutdown, "Err-disable the port (the default)", dot1xViolRestrict, "Refuse the host and log it",
				dot1xViolProtect, "Refuse the host silently", dot1xViolReplace, "End the current session and authenticate the new host")...),
			kw("control-direction", "Directions that are blocked before authentication",
				kw("both", "Both (the default)").set(set(func(p *Dot1xPort, _ []string) { p.ControlIn = false })).key(2),
				kw("in", "Only what the hosts send").set(set(func(p *Dot1xPort, _ []string) { p.ControlIn = true })).key(2)),
			kw("periodic", "Authenticate the hosts again from time to time").set(set(func(p *Dot1xPort, _ []string) { p.Periodic = true })),
			kw("timer", "Timers",
				kw("reauthenticate", "Time until a host authenticates again (with \"authentication periodic\")",
					seconds("Seconds (default 3600)", func(p *Dot1xPort) *int { return &p.Reauth }, func(p *Dot1xPort) *bool { return &p.ReauthServer })...),
				kw("restart", "Time until an unauthorized host is tried again",
					seconds("Seconds (default 60)", func(p *Dot1xPort) *int { return &p.Restart }, nil)...),
				kw("inactivity", "Time without traffic after which a session ends",
					seconds("Seconds", func(p *Dot1xPort) *int { return &p.Inactivity }, func(p *Dot1xPort) *bool { return &p.InactivityServer })...)),
			kw("event", "Actions for authentication events",
				kw("fail", "The server rejected the host", kw("retry", "Retries before the action",
					param("<0-5>", "Retries after the first failure (default 2)", failAction())), failAction()),
				kw("no-response", "The host does not speak 802.1X", kw("action", "What to do then",
					kw("authorize", "Authorize the port", vlan(3, func(p *Dot1xPort) *int { return &p.GuestVLAN })))),
				kw("server", "The RADIUS servers",
					kw("dead", "No server answers", kw("action", "What to do then",
						kw("authorize", "Authorize the port", kw("vlan", "VLAN to put the host into",
							param("<1-4094>", "VLAN ID").set(set(func(p *Dot1xPort, t []string) { p.Critical, p.CriticalVLAN = true, last(t) })).many().key(7)),
							kw("voice", "Authorize devices in the voice VLAN").set(set(func(p *Dot1xPort, _ []string) { p.Critical, p.CriticalVoice = true, true })).many().key(7),
						).set(set(func(p *Dot1xPort, _ []string) { p.Critical = true })).many(),
						kw("reinitialize", "Move the hosts that are authorized", vlan(7, func(p *Dot1xPort) *int { return &p.CriticalReinit })))),
					kw("alive", "A server answers again", kw("action", "What to do then",
						kw("reinitialize", "Authenticate the critical hosts again").set(set(func(p *Dot1xPort, _ []string) { p.AliveReinit = true }))))))),
		kw("mab", "MAC authentication bypass: ask the RADIUS server about the host's address").set(set(func(p *Dot1xPort, _ []string) { p.MAB = true })),
		kw("dot1x", "IEEE 802.1X",
			kw("pae", "Role of the port", kw("authenticator", "Ask hosts to authenticate").set(set(func(p *Dot1xPort, _ []string) { p.PAE = true }))),
			kw("timeout", "Timeouts",
				kw("tx-period", "Time between identity requests", seconds("Seconds (default 30)", func(p *Dot1xPort) *int { return &p.TxPeriod }, nil)...),
				kw("quiet-period", "Pause after a failure", seconds("Seconds (default 60)", func(p *Dot1xPort) *int { return &p.QuietPeriod }, nil)...),
				kw("supp-timeout", "Time for the host's answer", seconds("Seconds (default 30)", func(p *Dot1xPort) *int { return &p.SuppTimeout }, nil)...),
				kw("server-timeout", "Time for the servers' answer", seconds("Seconds (default: the servers' own timeouts)", func(p *Dot1xPort) *int { return &p.ServerTimeout }, nil)...)),
			kw("max-req", "Repetitions of a request to the host",
				param("<1-10>", "Number (default 2)").set(set(func(p *Dot1xPort, t []string) { p.MaxReq = last(t) }))),
			kw("max-reauth-req", "Repetitions of the identity request",
				param("<1-10>", "Number (default 2)").set(set(func(p *Dot1xPort, t []string) { p.MaxReauthReq = last(t) })))),
	)
	glob.children = append(glob.children, kw("dot1x", "IEEE 802.1X",
		kw("system-auth-control", "Turn 802.1X on").set(func(b *iosB, _ []string) error { b.dot1x().SystemAuthControl = true; return nil }),
		kw("critical", "Hosts authorized while no server answers", kw("eapol", "Tell them that they succeeded").set(func(b *iosB, _ []string) error {
			b.dot1x().CriticalEAPOL = true
			return nil
		})),
		kw("guest-vlan", "The guest VLAN", kw("supplicant", "Also for hosts that have spoken 802.1X").set(func(b *iosB, _ []string) error {
			b.dot1x().GuestSupplicant = true
			return nil
		}))),
		kw("authentication", "Authentication manager: port access control", kw("critical", "Hosts authorized while no server answers",
			kw("recovery", "When a server answers again", kw("delay", "Pause between two hosts that authenticate again",
				param("<1-10000>", "Milliseconds").set(func(b *iosB, t []string) error { b.dot1x().RecoveryDelay = atoi(t[4]); return nil }))))))
	vrf := param("WORD", "VRF name", clientKey(4)).set(dynClient).many().key(4)
	vrf.vrfArg = true
	g[modeDynAuthor] = kw("", "",
		kw("client", "A RADIUS server that may send requests",
			param("WORD", "Address", clientKey(2), kw("vrf", "VRF the server is in", vrf)).
				set(dynClient).many().key(2)),
		kw("server-key", "Key of clients without their own", param("WORD", "The key").set(func(b *iosB, t []string) error {
			b.dynAuthor().Key = t[1]
			return nil
		})),
		kw("port", "UDP port", param("<1-65535>", "Port (default 1700)").set(func(b *iosB, t []string) error {
			b.dynAuthor().Port = atoi(t[1])
			return nil
		})))
}

// clientKey is "server-key KEY" of a client line. Lines are told apart by address and VRF.
func clientKey(key int) *cliNode {
	return kw("server-key", "Key shared with this server", param("WORD", "The key").set(dynClient).many().key(key))
}

func dynClient(b *iosB, t []string) error {
	x := RadiusDynClient{Address: t[1]}
	for i := 2; i+1 < len(t); i += 2 {
		if t[i] == "vrf" {
			x.VRF = t[i+1]
		} else {
			x.Key = t[i+1]
		}
	}
	d := b.dynAuthor()
	d.Clients = append(d.Clients, x)
	return nil
}

func (b *iosB) dynAuthor() *RadiusDynAuthor {
	a := b.aaaCfg()
	if a.DynAuthor == nil {
		a.DynAuthor = &RadiusDynAuthor{}
	}
	return a.DynAuthor
}

func dynAuthorNode() *cliNode {
	return kw("dynamic-author", "Servers that may end and change sessions (RFC 5176)").enter(modeDynAuthor).set(func(b *iosB, _ []string) error {
		b.dynAuthor()
		return nil
	})
}

// ---------------------------------------------------------------- the lists

// dot1xGroups is "group NAME [group NAME...]", at most four.
func dot1xGroups(depth, key int, apply func(b *iosB, t []string) error) *cliNode {
	var next []*cliNode
	if depth < 3 {
		next = []*cliNode{dot1xGroups(depth+1, key, apply)}
	}
	return kw("group", "Use a server group", param("WORD", "Server group: radius or a group name", next...).set(apply).many().key(key))
}

func dot1xList(apply func(b *iosB, t []string) error) []*cliNode {
	return []*cliNode{kw("default", "The default list", dot1xGroups(0, 4, apply))}
}

func setDot1x(b *iosB, t []string) error {
	setAAAList(&b.aaaCfg().Dot1x, AAAList{Name: t[3], Methods: aaaMethods(t[4:])})
	return nil
}

func setNetwork(b *iosB, t []string) error {
	setAAAList(&b.aaaCfg().AuthorNetwork, AAAList{Name: t[3], Methods: aaaMethods(t[4:])})
	return nil
}

func acctDot1x() []*cliNode {
	apply := func(b *iosB, t []string) error {
		setAAAList(&b.aaaCfg().AcctDot1x, AAAList{Name: t[3], Mode: t[4], Methods: aaaMethods(t[5:])})
		return nil
	}
	return []*cliNode{
		kw("start-stop", "Record the start and the stop", dot1xGroups(0, 4, apply)),
		kw("stop-only", "Record the stop only", dot1xGroups(0, 4, apply)),
	}
}

func acctUpdateNode() *cliNode {
	return kw("update", "Interim records of port access control, VPN clients and PPP users",
		kw("newinfo", "When a session gets something new", kw("periodic", "And at an interval",
			param("<1-71582>", "Minutes").set(func(b *iosB, t []string) error {
				a := b.aaaCfg()
				a.AcctNewInfo, a.AcctUpdate = true, atoi(t[5])
				return nil
			}).many().key(3))).set(func(b *iosB, _ []string) error {
			a := b.aaaCfg()
			a.AcctNewInfo, a.AcctUpdate = true, 0 // one setting: the last line counts
			return nil
		}).many().key(3),
		kw("periodic", "At an interval", param("<1-71582>", "Minutes").set(func(b *iosB, t []string) error {
			a := b.aaaCfg()
			a.AcctNewInfo, a.AcctUpdate = false, atoi(t[4])
			return nil
		}).many().key(3)))
}

func renderDot1xAAA(w func(int, string, ...any), a *AAAConfig) {
	for _, l := range a.Dot1x {
		w(0, "aaa authentication dot1x %s %s", l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AuthPPP {
		w(0, "aaa authentication ppp %s %s", l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AuthorNetwork {
		w(0, "aaa authorization network %s %s", l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AcctDot1x {
		w(0, "aaa accounting dot1x %s %s %s", l.Name, l.Mode, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AcctNetwork {
		w(0, "aaa accounting network %s %s %s", l.Name, l.Mode, renderAAAMethods(l.Methods))
	}
	renderAttrLists(w, a)
	line := "aaa accounting update"
	if a.AcctNewInfo {
		line += " newinfo"
	}
	if a.AcctUpdate != 0 {
		line += fmt.Sprintf(" periodic %d", a.AcctUpdate)
	}
	if a.AcctNewInfo || a.AcctUpdate != 0 {
		w(0, "%s", line)
	}
	if d := a.DynAuthor; d != nil {
		w(0, "aaa server radius dynamic-author")
		for _, x := range d.Clients {
			l := "client " + x.Address
			if x.VRF != "" {
				l += " vrf " + x.VRF
			}
			if x.Key != "" {
				l += " server-key " + x.Key
			}
			w(1, "%s", l)
		}
		if d.Key != "" {
			w(1, "server-key %s", d.Key)
		}
		if d.Port != 0 {
			w(1, "port %d", d.Port)
		}
	}
}

func renderDot1x(w func(int, string, ...any), sep func(), d *Dot1xConfig) {
	if d == nil || !d.global() {
		return
	}
	if d.SystemAuthControl {
		w(0, "dot1x system-auth-control")
	}
	if d.CriticalEAPOL {
		w(0, "dot1x critical eapol")
	}
	if d.GuestSupplicant {
		w(0, "dot1x guest-vlan supplicant")
	}
	if d.RecoveryDelay != 0 {
		w(0, "authentication critical recovery delay %d", d.RecoveryDelay)
	}
	sep()
}

func dot1xInterfaceLines(d *Dot1xConfig, add func(ref, line string)) {
	if d == nil {
		return
	}
	for i := range d.Ports {
		p := &d.Ports[i]
		word := func(v, line string) {
			if v != "" {
				add(p.Interface, line+" "+v)
			}
		}
		flag := func(on bool, line string) {
			if on {
				add(p.Interface, line)
			}
		}
		num := func(n int, line string) {
			if n != 0 {
				add(p.Interface, fmt.Sprintf("%s %d", line, n))
			}
		}
		flag(p.ControlIn, "authentication control-direction in")
		retry := ""
		if p.FailRetry != nil {
			retry = fmt.Sprintf(" retry %d", *p.FailRetry)
		}
		num(p.FailVLAN, "authentication event fail"+retry+" action authorize vlan")
		flag(p.FailNext, "authentication event fail"+retry+" action next-method")
		flag(p.Critical && p.CriticalVLAN == 0 && !p.CriticalVoice, "authentication event server dead action authorize")
		num(p.CriticalVLAN, "authentication event server dead action authorize vlan")
		flag(p.CriticalVoice, "authentication event server dead action authorize voice")
		num(p.CriticalReinit, "authentication event server dead action reinitialize vlan")
		num(p.GuestVLAN, "authentication event no-response action authorize vlan")
		flag(p.AliveReinit, "authentication event server alive action reinitialize")
		word(p.HostMode, "authentication host-mode")
		flag(p.Open, "authentication open")
		word(strings.Join(p.Order, " "), "authentication order")
		word(strings.Join(p.Priority, " "), "authentication priority")
		word(p.Control, "authentication port-control")
		flag(p.Periodic, "authentication periodic")
		num(p.Reauth, "authentication timer reauthenticate")
		flag(p.ReauthServer, "authentication timer reauthenticate server")
		num(p.Restart, "authentication timer restart")
		num(p.Inactivity, "authentication timer inactivity")
		flag(p.InactivityServer, "authentication timer inactivity server")
		word(p.Violation, "authentication violation")
		flag(p.MAB, "mab")
		flag(p.PAE, "dot1x pae authenticator")
		num(p.TxPeriod, "dot1x timeout tx-period")
		num(p.QuietPeriod, "dot1x timeout quiet-period")
		num(p.SuppTimeout, "dot1x timeout supp-timeout")
		num(p.ServerTimeout, "dot1x timeout server-timeout")
		num(p.MaxReq, "dot1x max-req")
		num(p.MaxReauthReq, "dot1x max-reauth-req")
	}
}
