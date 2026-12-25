package main

// IOS grammar and rendering of the AAA area (docs/aaa.md):
//
//	aaa new-model
//	radius server NAME
//	 address ipv4|ipv6 ADDR [auth-port N] [acct-port N] / key KEY / timeout N / retransmit N
//	tacacs server NAME
//	 address ipv4|ipv6 ADDR / port N / key KEY / timeout N / login-type ascii|pap
//	aaa group server radius|tacacs+ NAME
//	 server name NAME / ip vrf forwarding VRF / ip radius|tacacs source-interface IF
//	ip radius|tacacs source-interface IF
//	aaa authentication login default|LIST METHOD...
//	aaa authorization exec default|LIST METHOD...
//	aaa authorization commands LEVEL default|LIST METHOD...
//	aaa accounting exec|commands [LEVEL] default|LIST start-stop|stop-only METHOD...
//	aaa local authentication attempts max-fail N
//	ip http authentication aaa / ... login-authentication LIST / ... exec-authorization LIST
//	ip ssh server vrf NAME|default (repeated: several)
//	line vty 0 4
//	 authorization exec|commands 15 LIST / accounting exec|commands 15 LIST
//
// METHOD is "group NAME" (radius and tacacs+ are the built-in groups), local,
// if-authenticated or none, as each list allows.

import (
	"fmt"
	"slices"
	"strings"
)

const (
	modeRadiusSrv = "config-radius-server"
	modeTacacsSrv = "config-server-tacacs"
	modeSGRadius  = "config-sg-radius"
	modeSGTacacs  = "config-sg-tacacs+"
)

func init() {
	modePrompt[modeRadiusSrv] = "config-radius-server"
	modePrompt[modeTacacsSrv] = "config-server-tacacs"
	modePrompt[modeSGRadius] = "config-sg-radius"
	modePrompt[modeSGTacacs] = "config-sg-tacacs+"
}

// iosAAA is the parser state of the AAA area.
type iosAAA struct {
	server string // current "radius server" or "tacacs server"
	group  string // current "aaa group server"
	attr   int    // current "aaa attribute list"
}

func (b *iosB) aaaCfg() *AAAConfig {
	if b.c.AAA == nil {
		b.c.AAA = &AAAConfig{}
	}
	return b.c.AAA
}

func (b *iosB) aaaHTTP() *AAAHTTP {
	a := b.aaaCfg()
	if a.HTTP == nil {
		a.HTTP = &AAAHTTP{}
	}
	return a.HTTP
}

func (b *iosB) radiusSrv() *RadiusServer {
	a := b.aaaCfg()
	for i := range a.Radius {
		if a.Radius[i].Name == b.aaast.server {
			return &a.Radius[i]
		}
	}
	a.Radius = append(a.Radius, RadiusServer{Name: b.aaast.server})
	return &a.Radius[len(a.Radius)-1]
}

func (b *iosB) tacacsSrv() *TacacsServer {
	a := b.aaaCfg()
	for i := range a.Tacacs {
		if a.Tacacs[i].Name == b.aaast.server {
			return &a.Tacacs[i]
		}
	}
	a.Tacacs = append(a.Tacacs, TacacsServer{Name: b.aaast.server})
	return &a.Tacacs[len(a.Tacacs)-1]
}

func (b *iosB) aaaGroup() *AAAGroup {
	a := b.aaaCfg()
	for i := range a.Groups {
		if a.Groups[i].Name == b.aaast.group {
			return &a.Groups[i]
		}
	}
	return nil
}

func (b *iosB) aaaLine() (*AAALine, error) {
	if b.sysst.line != "vty" {
		return nil, fmt.Errorf("AAA lists apply to line vty only")
	}
	a := b.aaaCfg()
	if a.VTY == nil {
		a.VTY = &AAALine{}
	}
	return a.VTY, nil
}

// aaaMethodNodes is METHOD [METHOD...] (up to four); every node ends the line. apply
// gets the canonical tokens and where the methods start.
func aaaMethodNodes(depth, keyLen int, apply func(b *iosB, t []string) error) []*cliNode {
	if depth == 4 {
		return nil
	}
	end := func(n *cliNode) *cliNode { return n.set(apply).many().key(keyLen) }
	next := aaaMethodNodes(depth+1, keyLen, apply)
	return []*cliNode{
		kw("group", "Use a server group", end(param("WORD", "Server group: radius, tacacs+ or a group name", next...))),
		end(kw("local", "Use the local user database", next...)),
		end(kw("if-authenticated", "Succeed if the user is authenticated (authorization)", next...)),
		end(kw("none", "No authorization or accounting: always succeed", next...)),
	}
}

// aaaMethods reads methods from canonical tokens.
func aaaMethods(t []string) []string {
	var out []string
	for i := 0; i < len(t); i++ {
		if t[i] == "group" && i+1 < len(t) {
			out = append(out, "group "+t[i+1])
			i++
			continue
		}
		out = append(out, t[i])
	}
	return out
}

func setAAAList(lists *[]AAAList, l AAAList) {
	for i := range *lists {
		if (*lists)[i].Name == l.Name && (*lists)[i].Level == l.Level {
			(*lists)[i] = l
			return
		}
	}
	*lists = append(*lists, l)
}

func addAAAGrammar(g map[string]*cliNode) {
	global := g[modeGlobal]
	listName := func(keyLen int, apply func(b *iosB, t []string) error, first ...*cliNode) []*cliNode {
		methods := aaaMethodNodes(0, keyLen, apply)
		if len(first) > 0 { // accounting: the mode comes before the methods
			for _, f := range first {
				f.children = methods
			}
			methods = first
		}
		return []*cliNode{
			kw("default", "The default list", methods...),
			param("WORD", "Named list", methods...),
		}
	}
	acctModes := func() []*cliNode {
		return []*cliNode{kw("start-stop", "Record the start and the stop"), kw("stop-only", "Record the stop only")}
	}
	authen := func(b *iosB, t []string) error {
		a := b.aaaCfg()
		setAAAList(&a.Authentication, AAAList{Name: t[3], Methods: aaaMethods(t[4:])})
		return nil
	}
	authorExec := func(b *iosB, t []string) error {
		a := b.aaaCfg()
		setAAAList(&a.AuthorExec, AAAList{Name: t[3], Methods: aaaMethods(t[4:])})
		return nil
	}
	authorCmd := func(b *iosB, t []string) error {
		a := b.aaaCfg()
		setAAAList(&a.AuthorCommands, AAAList{Name: t[4], Level: atoi(t[3]), Methods: aaaMethods(t[5:])})
		return nil
	}
	acctExec := func(b *iosB, t []string) error {
		a := b.aaaCfg()
		setAAAList(&a.AcctExec, AAAList{Name: t[3], Mode: t[4], Methods: aaaMethods(t[5:])})
		return nil
	}
	acctCmd := func(b *iosB, t []string) error {
		a := b.aaaCfg()
		setAAAList(&a.AcctCommands, AAAList{Name: t[4], Level: atoi(t[3]), Mode: t[5], Methods: aaaMethods(t[6:])})
		return nil
	}
	global.children = append(global.children,
		kw("aaa", "Authentication, authorization and accounting",
			kw("new-model", "Enable the AAA access control model").set(func(b *iosB, _ []string) error {
				b.aaaCfg().NewModel = true
				return nil
			}),
			kw("group", "AAA group definition",
				kw("server", "AAA server group",
					kw("radius", "RADIUS server group", param("WORD", "Server group name").enter(modeSGRadius).set(aaaGroupEnter("radius"))),
					kw("tacacs+", "TACACS+ server group", param("WORD", "Server group name").enter(modeSGTacacs).set(aaaGroupEnter("tacacs+"))))),
			kw("authentication", "Authentication configuration",
				kw("login", "Login authentication (web UI)", listName(4, authen)...),
				kw("dot1x", "Port access control: 802.1X and MAC authentication bypass", dot1xList(setDot1x)...),
				kw("ppp", "Users of the PPPoE server and of L2TP", listName(4, func(b *iosB, t []string) error {
					setAAAList(&b.aaaCfg().AuthPPP, AAAList{Name: t[3], Methods: aaaMethods(t[4:])})
					return nil
				})...)),
			kw("authorization", "Authorization configuration",
				kw("exec", "Starting an exec (CLI or web UI session)", listName(4, authorExec)...),
				kw("commands", "Commands of a privilege level",
					param("<0-15>", "Privilege level", listName(5, authorCmd)...)),
				kw("network", "What a user gets: port access control (VLAN, access list), PPP users (address, routes, times)", listName(4, setNetwork)...)),
			kw("accounting", "Accounting configuration",
				kw("exec", "Exec sessions", listName(4, acctExec, acctModes()...)...),
				kw("commands", "Commands of a privilege level",
					param("<0-15>", "Privilege level", listName(5, acctCmd, acctModes()...)...)),
				kw("dot1x", "Sessions of port access control", kw("default", "The default list", acctDot1x()...)),
				kw("network", "Sessions of VPN clients and PPP users", listName(4, func(b *iosB, t []string) error {
					setAAAList(&b.aaaCfg().AcctNetwork, AAAList{Name: t[3], Mode: t[4], Methods: aaaMethods(t[5:])})
					return nil
				}, acctModes()...)...),
				acctUpdateNode()),
			attrListNode(),
			kw("server", "Local AAA server", kw("radius", "RADIUS", dynAuthorNode())),
			kw("local", "Local user database options",
				kw("authentication", "Local authentication",
					kw("attempts", "Failed attempts",
						kw("max-fail", "Lock a local user out after this many failed logins in a row",
							param("<1-65535>", "Failed attempts").set(func(b *iosB, t []string) error {
								b.aaaCfg().MaxFail = atoi(t[5])
								return nil
							})))))),
		kw("radius", "RADIUS server configuration",
			kw("server", "A RADIUS server", param("WORD", "Server name").enter(modeRadiusSrv).set(func(b *iosB, t []string) error {
				b.aaast.server = t[2]
				b.radiusSrv()
				return nil
			}).many())),
		kw("tacacs", "TACACS+ server configuration",
			kw("server", "A TACACS+ server", param("WORD", "Server name").enter(modeTacacsSrv).set(func(b *iosB, t []string) error {
				b.aaast.server = t[2]
				b.tacacsSrv()
				return nil
			}).many())),
	)
	ip := childNamed(global, "ip")
	ip.children = append(ip.children,
		kw("radius", "RADIUS options", kw("source-interface", "Source of the built-in group radius",
			newIfaceParam("Interface name").set(func(b *iosB, t []string) error { b.aaaCfg().RadiusSource = t[3]; return nil }))),
		kw("tacacs", "TACACS+ options", kw("source-interface", "Source of the built-in group tacacs+",
			newIfaceParam("Interface name").set(func(b *iosB, t []string) error { b.aaaCfg().TacacsSource = t[3]; return nil }))))
	http := childNamed(ip, "http")
	http.children = append(http.children, kw("authentication", "Web UI authentication",
		kw("aaa", "Log in through AAA",
			kw("login-authentication", "The login list",
				param("WORD", "Authentication list name").set(func(b *iosB, t []string) error {
					b.aaaHTTP().Login = t[5]
					return nil
				})),
			kw("exec-authorization", "The exec authorization list",
				param("WORD", "Authorization list name").set(func(b *iosB, t []string) error {
					b.aaaHTTP().Exec = t[5]
					return nil
				})),
		).set(func(b *iosB, _ []string) error { b.aaaHTTP(); return nil })))
	if server := childNamed(childNamed(ip, "ssh"), "server"); server != nil {
		server.children = append(server.children, svcVRFNode("Listen only in this VRF (repeat for more)", func(b *iosB, v string) {
			b.sshOn = true
			b.ssh().VRFs = appendUnique(b.ssh().VRFs, v)
		}))
	}
	addr := func(set func(b *iosB, a string)) *cliNode {
		f := func(b *iosB, t []string) error { set(b, t[2]); return nil }
		return kw("address", "Server address",
			kw("ipv4", "IPv4 address", param("A.B.C.D", "Address").set(f)),
			kw("ipv6", "IPv6 address", param("X:X::X", "Address").set(f)))
	}
	portOpts := func(f func(b *iosB, t []string) error) []*cliNode {
		acct := kw("acct-port", "UDP port for accounting (default 1813)", param("<0-65535>", "Port").set(f))
		return []*cliNode{
			kw("auth-port", "UDP port for authentication (default 1812)", param("<0-65535>", "Port", acct).set(f)),
			acct,
		}
	}
	radiusAddr := func(b *iosB, t []string) error {
		s := b.radiusSrv()
		s.Address, s.AuthPort, s.AcctPort = t[2], 0, 0
		for i := 3; i+1 < len(t); i += 2 {
			switch t[i] {
			case "auth-port":
				s.AuthPort = atoi(t[i+1])
			case "acct-port":
				s.AcctPort = atoi(t[i+1])
			}
		}
		return nil
	}
	ra := portOpts(radiusAddr)
	g[modeRadiusSrv] = kw("", "",
		kw("address", "Server address",
			kw("ipv4", "IPv4 address", param("A.B.C.D", "Address", ra...).set(radiusAddr)),
			kw("ipv6", "IPv6 address", param("X:X::X", "Address", ra...).set(radiusAddr))),
		kw("key", "Shared secret", param("WORD", "The key").set(func(b *iosB, t []string) error { b.radiusSrv().Key = t[1]; return nil })),
		kw("timeout", "Seconds to wait for an answer (default 5)",
			param("<1-1000>", "Seconds").set(func(b *iosB, t []string) error { b.radiusSrv().Timeout = atoi(t[1]); return nil })),
		kw("retransmit", "Tries after the first (default 3)",
			param("<0-100>", "Retransmissions").set(func(b *iosB, t []string) error {
				n := atoi(t[1])
				if n == 0 {
					n = -1
				}
				b.radiusSrv().Retransmit = n
				return nil
			})))
	g[modeTacacsSrv] = kw("", "",
		addr(func(b *iosB, a string) { b.tacacsSrv().Address = a }),
		kw("port", "TCP port (default 49)", param("<1-65535>", "Port").set(func(b *iosB, t []string) error { b.tacacsSrv().Port = atoi(t[1]); return nil })),
		kw("key", "Shared secret", param("WORD", "The key").set(func(b *iosB, t []string) error { b.tacacsSrv().Key = t[1]; return nil })),
		kw("timeout", "Seconds to wait for an answer (default 5)",
			param("<1-1000>", "Seconds").set(func(b *iosB, t []string) error { b.tacacsSrv().Timeout = atoi(t[1]); return nil })),
		kw("login-type", "How logins are sent (default ascii)",
			kw("ascii", "ASCII login").set(func(b *iosB, _ []string) error { b.tacacsSrv().Login = ""; return nil }),
			kw("pap", "PAP: the password in the first packet").set(func(b *iosB, _ []string) error { b.tacacsSrv().Login = "pap"; return nil })))
	group := func(typ string) *cliNode {
		word := strings.TrimSuffix(typ, "+")
		return kw("", "",
			kw("server", "A server of the group",
				kw("name", "Server by name", param("WORD", "Server name").set(func(b *iosB, t []string) error {
					if gr := b.aaaGroup(); gr != nil && !slices.Contains(gr.Servers, t[2]) {
						gr.Servers = append(gr.Servers, t[2])
					}
					return nil
				}).many())),
			kw("ip", "IP options",
				kw("vrf", "VRF", kw("forwarding", "Reach the servers in this VRF",
					param("WORD", "VRF name").set(func(b *iosB, t []string) error {
						if gr := b.aaaGroup(); gr != nil {
							gr.VRF = t[3]
						}
						return nil
					}))),
				kw(word, typ+" options", kw("source-interface", "Interface for the source address",
					newIfaceParam("Interface name").set(func(b *iosB, t []string) error {
						if gr := b.aaaGroup(); gr != nil {
							gr.Source = t[3]
						}
						return nil
					})))))
	}
	g[modeAttrList] = attrListGrammar()
	g[modeSGRadius] = group("radius")
	g[modeSGTacacs] = group("tacacs+")
	lineList := func(set func(l *AAALine, name string), level bool) []*cliNode {
		f := func(b *iosB, t []string) error {
			l, err := b.aaaLine()
			if err != nil {
				return err
			}
			set(l, t[len(t)-1])
			return nil
		}
		k := 2
		if level {
			k = 3
		}
		names := []*cliNode{kw("default", "The default list").set(f).key(k), param("WORD", "Named list").set(f).key(k)}
		if level {
			return []*cliNode{param("<15-15>", "Privilege level (15)", names...)}
		}
		return names
	}
	g[modeLine].children = append(g[modeLine].children,
		kw("authorization", "Authorization lists of this line",
			kw("exec", "Exec authorization", lineList(func(l *AAALine, n string) { l.AuthorExec = n }, false)...),
			kw("commands", "Command authorization", lineList(func(l *AAALine, n string) { l.AuthorCommands = n }, true)...)),
		kw("accounting", "Accounting lists of this line",
			kw("exec", "Exec accounting", lineList(func(l *AAALine, n string) { l.AcctExec = n }, false)...),
			kw("commands", "Command accounting", lineList(func(l *AAALine, n string) { l.AcctCommands = n }, true)...)))
}

func aaaGroupEnter(typ string) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error {
		b.aaast.group = t[4]
		if b.aaaGroup() == nil {
			a := b.aaaCfg()
			a.Groups = append(a.Groups, AAAGroup{Name: t[4], Type: typ})
		}
		return nil
	}
}

func renderAAAMethods(m []string) string { return strings.Join(m, " ") }

// renderAAA prints the AAA area (and the VRFs of sshd).
func renderAAA(w func(depth int, f string, a ...any), c *Config) {
	if s := c.SSH; s != nil {
		for _, v := range s.bind() {
			w(0, "ip ssh server vrf %s", v)
		}
	}
	a := c.AAA
	if a == nil {
		return
	}
	if a.NewModel {
		w(0, "aaa new-model")
	}
	for _, s := range a.Radius {
		w(0, "radius server %s", s.Name)
		if s.Address != "" {
			fam := "ipv4"
			if strings.Contains(s.Address, ":") {
				fam = "ipv6"
			}
			line := fmt.Sprintf("address %s %s", fam, s.Address)
			if s.AuthPort != 0 {
				line += fmt.Sprintf(" auth-port %d", s.AuthPort)
			}
			if s.AcctPort != 0 {
				line += fmt.Sprintf(" acct-port %d", s.AcctPort)
			}
			w(1, "%s", line)
		}
		if s.Key != "" {
			w(1, "key %s", s.Key)
		}
		if s.Timeout != 0 {
			w(1, "timeout %d", s.Timeout)
		}
		switch {
		case s.Retransmit > 0:
			w(1, "retransmit %d", s.Retransmit)
		case s.Retransmit < 0:
			w(1, "retransmit 0")
		}
	}
	for _, s := range a.Tacacs {
		w(0, "tacacs server %s", s.Name)
		if s.Address != "" {
			fam := "ipv4"
			if strings.Contains(s.Address, ":") {
				fam = "ipv6"
			}
			w(1, "address %s %s", fam, s.Address)
		}
		if s.Port != 0 {
			w(1, "port %d", s.Port)
		}
		if s.Key != "" {
			w(1, "key %s", s.Key)
		}
		if s.Timeout != 0 {
			w(1, "timeout %d", s.Timeout)
		}
		if s.Login != "" {
			w(1, "login-type %s", s.Login)
		}
	}
	for _, g := range a.Groups {
		w(0, "aaa group server %s %s", g.Type, g.Name)
		for _, s := range g.Servers {
			w(1, "server name %s", s)
		}
		if g.VRF != "" {
			w(1, "ip vrf forwarding %s", g.VRF)
		}
		if g.Source != "" {
			w(1, "ip %s source-interface %s", strings.TrimSuffix(g.Type, "+"), g.Source)
		}
	}
	if a.RadiusSource != "" {
		w(0, "ip radius source-interface %s", a.RadiusSource)
	}
	if a.TacacsSource != "" {
		w(0, "ip tacacs source-interface %s", a.TacacsSource)
	}
	for _, l := range a.Authentication {
		w(0, "aaa authentication login %s %s", l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AuthorExec {
		w(0, "aaa authorization exec %s %s", l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AuthorCommands {
		w(0, "aaa authorization commands %d %s %s", l.Level, l.Name, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AcctExec {
		w(0, "aaa accounting exec %s %s %s", l.Name, l.Mode, renderAAAMethods(l.Methods))
	}
	for _, l := range a.AcctCommands {
		w(0, "aaa accounting commands %d %s %s %s", l.Level, l.Name, l.Mode, renderAAAMethods(l.Methods))
	}
	renderDot1xAAA(w, a) // ios_dot1x.go
	if a.MaxFail != 0 {
		w(0, "aaa local authentication attempts max-fail %d", a.MaxFail)
	}
	if h := a.HTTP; h != nil {
		w(0, "ip http authentication aaa")
		if h.Login != "" {
			w(0, "ip http authentication aaa login-authentication %s", h.Login)
		}
		if h.Exec != "" {
			w(0, "ip http authentication aaa exec-authorization %s", h.Exec)
		}
	}
	if v := a.VTY; v != nil {
		w(0, "line vty 0 4")
		for _, x := range []struct{ f, name string }{{"authorization exec %s", v.AuthorExec}, {"authorization commands 15 %s", v.AuthorCommands},
			{"accounting exec %s", v.AcctExec}, {"accounting commands 15 %s", v.AcctCommands}} {
			if x.name != "" {
				w(1, x.f, x.name)
			}
		}
	}
}
