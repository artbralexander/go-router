package main

import (
	"fmt"
	"slices"
	"strings"
)

// IOS XE's commands of L2TPv3 pseudowires (l2tp_config.go has the model):
//
//	l2tp-class CORE
//	 hostname PE1
//	 password SECRET
//	 digest secret SECRET hash sha
//	 hidden
//	 cookie size 8
//	 hello 60
//	 receive-window 512
//	 retransmit retries 15
//	 retransmit timeout min 1
//	 retransmit initial retries 2
//	 timeout setup 300
//	pseudowire-class SITES
//	 encapsulation l2tpv3
//	 protocol l2tpv3 CORE
//	 ip local interface Loopback0
//	 ip pmtu
//	 ip tos value 160
//	 ip ttl 64
//	 sequencing both
//	interface eth1
//	 xconnect 192.0.2.2 100 encapsulation l2tpv3 pw-class SITES
//	interface eth2
//	 xconnect 192.0.2.2 101 encapsulation l2tpv3 manual pw-class STATIC
//	  l2tp id 101 201
//	  l2tp cookie local 8 1 2
//	  l2tp cookie remote 8 3 4
//	  l2tp hello CORE

const (
	modeL2TPClass = "config-l2tp-class"
	modeXconn     = "config-if-xconn"
)

func init() {
	modePrompt[modeL2TPClass] = "config-l2tp-class"
	modePrompt[modeXconn] = "config-if-xconn"
}

func (b *iosB) l2tpClassDef(name string) *L2TPClassConfig {
	l := b.l2vpn()
	for i := range l.L2TPClasses {
		if l.L2TPClasses[i].Name == name {
			return &l.L2TPClasses[i]
		}
	}
	l.L2TPClasses = append(l.L2TPClasses, L2TPClassConfig{Name: name})
	return &l.L2TPClasses[len(l.L2TPClasses)-1]
}

// l2tpPWClassNodes are the L2TPv3 commands of "pseudowire-class NAME".
func l2tpPWClassNodes(cls func(f func(k *PWClassConfig, t []string)) func(b *iosB, t []string) error) []*cliNode {
	seq := func(word, help string) *cliNode {
		return kw(word, help).set(cls(func(k *PWClassConfig, t []string) { k.Sequencing = t[1] })).key(1)
	}
	signalled := cls(func(k *PWClassConfig, t []string) {
		k.Protocol, k.L2TPClass = "", ""
		if len(t) > 2 {
			k.L2TPClass = t[2]
		}
	})
	return []*cliNode{
		kw("protocol", "Signalling of L2TPv3 pseudowires",
			kw("l2tpv3", "L2TPv3 control connection (the default)",
				param("WORD", "l2tp-class with its settings").set(signalled).key(1)).set(signalled).key(1),
			kw("none", "None: sessions configured by hand (xconnect ... manual)").set(cls(func(k *PWClassConfig, _ []string) {
				k.Protocol, k.L2TPClass = "none", ""
			})).key(1)),
		kw("ip", "Outer IP header of L2TPv3 packets",
			kw("local", "Local end",
				kw("interface", "Interface whose address is the source",
					interfaceParam("Interface name, usually a loopback").set(cls(func(k *PWClassConfig, t []string) { k.LocalInterface = t[3] })))),
			kw("pmtu", "Set the DF bit and learn the path MTU").set(cls(func(k *PWClassConfig, _ []string) { k.PMTU = true })),
			kw("dfbit", "Don't fragment bit",
				kw("set", "Set it").set(cls(func(k *PWClassConfig, _ []string) { k.DFBit = true }))),
			kw("tos", "Type of service",
				kw("value", "A fixed value", param("<1-255>", "ToS octet").set(cls(func(k *PWClassConfig, t []string) { k.TOS = atoi(t[3]) })))),
			kw("ttl", "Time to live", param("<1-255>", "Hops").set(cls(func(k *PWClassConfig, t []string) { k.TTL = atoi(t[2]) })))),
		kw("sequencing", "Sequence numbers in L2TPv3 data packets",
			seq("transmit", "In what is sent"), seq("receive", "Require them in what is received"), seq("both", "Both ways")),
	}
}

func addL2TPGrammar(g map[string]*cliNode) {
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("l2tp-class", "Settings of L2TPv3 control connections",
			param("WORD", "Class name").enter(modeL2TPClass).set(func(b *iosB, t []string) error {
				b.l2tpClass = t[1]
				b.l2tpClassDef(t[1])
				return nil
			})))
	cls := func(f func(k *L2TPClassConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { f(b.l2tpClassDef(b.l2tpClass), t); return nil }
	}
	digest := cls(func(k *L2TPClassConfig, t []string) {
		d := L2TPDigest{}
		for i := 1; i+1 < len(t); i += 2 {
			switch t[i] {
			case "secret":
				d.Secret = t[i+1]
			case "hash":
				if t[i+1] == "sha" {
					d.Hash = "sha"
				}
			}
		}
		k.Digests = append(k.Digests, d)
	})
	hashNode := func() *cliNode {
		return kw("hash", "Hash of the digest (default md5)",
			kw("md5", "HMAC-MD5").set(digest).many(), kw("sha", "HMAC-SHA1").set(digest).many())
	}
	num := func(word, help, rng, unit string, f func(k *L2TPClassConfig, v int)) *cliNode {
		return kw(word, help, param(rng, unit).set(cls(func(k *L2TPClassConfig, t []string) { f(k, atoi(t[len(t)-1])) })))
	}
	g[modeL2TPClass] = kw("", "",
		kw("hostname", "Name of this router in the control connection (default: the host name)",
			param("WORD", "Name").set(cls(func(k *L2TPClassConfig, t []string) { k.Hostname = t[1] }))),
		kw("password", "Secret of hidden AVPs, and of digests without their own",
			param("WORD", "Password").set(cls(func(k *L2TPClassConfig, t []string) { k.Password = t[1] }))),
		kw("digest", "Authenticate every control message (RFC 3931 section 4.3); two lines to change the secret",
			kw("secret", "Shared secret", param("WORD", "Secret", hashNode()).set(digest).many()),
			hashNode()).set(digest).many(),
		kw("hidden", "Hide session IDs and cookies in control messages").set(cls(func(k *L2TPClassConfig, _ []string) { k.Hidden = true })),
		kw("cookie", "Cookie in the data packets of each session",
			kw("size", "Its length",
				kw("4", "Bytes").set(cls(func(k *L2TPClassConfig, _ []string) { k.CookieSize = 4 })).key(2),
				kw("8", "Bytes (recommended)").set(cls(func(k *L2TPClassConfig, _ []string) { k.CookieSize = 8 })).key(2))),
		num("hello", "Keepalive interval (default 60, 0 turns it off)", "<0-1000>", "Seconds", func(k *L2TPClassConfig, v int) { k.Hello, k.NoHello = v, v == 0 }),
		num("receive-window", "Control messages the peer may send ahead (default 512)", "<1-5000>", "Messages", func(k *L2TPClassConfig, v int) { k.Window = v }),
		kw("retransmit", "Repeating control messages that are not acknowledged",
			num("retries", "How often (default 15)", "<5-1000>", "Times", func(k *L2TPClassConfig, v int) { k.Retries = v }),
			kw("timeout", "Time between tries, which doubles each time",
				num("min", "The first (default 1)", "<1-8>", "Seconds", func(k *L2TPClassConfig, v int) { k.TimeoutMin = v }),
				num("max", "The longest (default 8)", "<1-8>", "Seconds", func(k *L2TPClassConfig, v int) { k.TimeoutMax = v })),
			kw("initial", "The first message of a connection",
				num("retries", "How often (default 2)", "<1-1000>", "Times", func(k *L2TPClassConfig, v int) { k.InitialRetries = v }),
				kw("timeout", "Time between tries, which doubles each time",
					num("min", "The first (default 1)", "<1-8>", "Seconds", func(k *L2TPClassConfig, v int) { k.InitialMin = v }),
					num("max", "The longest (default 8)", "<1-8>", "Seconds", func(k *L2TPClassConfig, v int) { k.InitialMax = v })))),
		kw("timeout", "Time limits",
			num("setup", "To set up a control connection (default 300)", "<60-6000>", "Seconds", func(k *L2TPClassConfig, v int) { k.SetupTimeout = v })),
	)

	// xconnect ... manual
	xc := func(f func(m *L2TPManual, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			name, _ := ifRef(b.iface)
			l := b.l2vpn()
			i := slices.IndexFunc(l.Xconnects, func(x XconnectConfig) bool { return x.Interface == name && x.Manual != nil })
			if i < 0 {
				return fmt.Errorf("no manual xconnect on this interface")
			}
			return f(l.Xconnects[i].Manual, t)
		}
	}
	cookie := func(word, help string, f func(m *L2TPManual) **L2TPCookie) *cliNode {
		set := xc(func(m *L2TPManual, t []string) error {
			*f(m) = &L2TPCookie{Size: atoi(t[3]), Value: strings.Join(t[4:], " ")}
			return nil
		})
		return kw(word, help,
			kw("4", "Bytes", param("<0-4294967295>", "Value").set(set).key(3)),
			kw("8", "Bytes", param("<0-4294967295>", "Low 4 bytes", param("<0-4294967295>", "High 4 bytes").set(set).key(3)).set(set).key(3)))
	}
	g[modeXconn] = kw("", "",
		kw("l2tp", "L2TPv3 session",
			kw("id", "Session IDs, the peer's the other way round",
				param("<1-4294967295>", "Local", param("<1-4294967295>", "Remote").set(xc(func(m *L2TPManual, t []string) (err error) {
					if m.LocalSession, err = l2vpnU32(t[2]); err == nil {
						m.RemoteSession, err = l2vpnU32(t[3])
					}
					return err
				})).key(2))),
			kw("cookie", "Cookies of the data packets",
				cookie("local", "Expected in packets received", func(m *L2TPManual) **L2TPCookie { return &m.LocalCookie }),
				cookie("remote", "Put in packets sent", func(m *L2TPManual) **L2TPCookie { return &m.RemoteCookie })),
			kw("hello", "Keep a control connection as the keepalive of the session",
				param("WORD", "l2tp-class").set(xc(func(m *L2TPManual, t []string) error { m.HelloClass = t[2]; return nil })))))
}

func renderL2TPClasses(w func(depth int, f string, a ...any), sep func(), l *L2VPNConfig) {
	for _, k := range l.L2TPClasses {
		w(0, "l2tp-class %s", k.Name)
		if k.Hostname != "" {
			w(1, "hostname %s", k.Hostname)
		}
		if k.Password != "" {
			w(1, "password %s", k.Password)
		}
		for _, d := range k.Digests {
			line := "digest"
			if d.Secret != "" {
				line += " secret " + d.Secret
			}
			if d.Hash != "" {
				line += " hash " + d.Hash
			}
			w(1, "%s", line)
		}
		if k.Hidden {
			w(1, "hidden")
		}
		if k.NoHello {
			w(1, "hello 0")
		}
		for _, x := range []struct {
			f string
			v int
		}{{"cookie size %d", k.CookieSize}, {"hello %d", k.Hello}, {"receive-window %d", k.Window},
			{"retransmit retries %d", k.Retries}, {"retransmit timeout min %d", k.TimeoutMin}, {"retransmit timeout max %d", k.TimeoutMax},
			{"retransmit initial retries %d", k.InitialRetries}, {"retransmit initial timeout min %d", k.InitialMin},
			{"retransmit initial timeout max %d", k.InitialMax}, {"timeout setup %d", k.SetupTimeout}} {
			if x.v != 0 {
				w(1, x.f, x.v)
			}
		}
		sep()
	}
}

// l2tpPWClassLines are the L2TPv3 lines of a pseudowire class.
func l2tpPWClassLines(k *PWClassConfig) (out []string) {
	if k.Protocol != "" {
		out = append(out, "protocol "+k.Protocol)
	} else if k.L2TPClass != "" {
		out = append(out, "protocol l2tpv3 "+k.L2TPClass)
	}
	if k.LocalInterface != "" {
		out = append(out, "ip local interface "+k.LocalInterface)
	}
	if k.PMTU {
		out = append(out, "ip pmtu")
	}
	if k.DFBit {
		out = append(out, "ip dfbit set")
	}
	if k.TOS != 0 {
		out = append(out, fmt.Sprintf("ip tos value %d", k.TOS))
	}
	if k.TTL != 0 {
		out = append(out, fmt.Sprintf("ip ttl %d", k.TTL))
	}
	if k.Sequencing != "" {
		out = append(out, "sequencing "+k.Sequencing)
	}
	return out
}

// l2tpManualLines are the lines under "xconnect ... manual".
func l2tpManualLines(m *L2TPManual) (out []string) {
	if m == nil {
		return nil
	}
	if m.LocalSession != 0 && m.RemoteSession != 0 {
		out = append(out, fmt.Sprintf("l2tp id %d %d", m.LocalSession, m.RemoteSession))
	}
	if k := m.LocalCookie; k != nil {
		out = append(out, fmt.Sprintf("l2tp cookie local %d %s", k.Size, k.Value))
	}
	if k := m.RemoteCookie; k != nil {
		out = append(out, fmt.Sprintf("l2tp cookie remote %d %s", k.Size, k.Value))
	}
	if m.HelloClass != "" {
		out = append(out, "l2tp hello "+m.HelloClass)
	}
	return out
}
