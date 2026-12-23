package main

// IOS grammar of the SNMP agent (snmp_config.go): "snmp-server community",
// "group", "user", "host", "enable traps", "trap-source", "location", "contact",
// "engineID local" and "vrf".

import (
	"fmt"
	"slices"
	"strings"
)

func (b *iosB) snmp() *SNMPConfig {
	if b.c.SNMP == nil {
		b.c.SNMP = &SNMPConfig{}
	}
	return b.c.SNMP
}

// snmpACLs reads "[ipv6 ACL6] [ACL]" from t.
func snmpACLs(t []string) (acl, acl6 string) {
	for i := 0; i < len(t); i++ {
		if t[i] == "ipv6" && i+1 < len(t) {
			acl6 = t[i+1]
			i++
			continue
		}
		acl = t[i]
	}
	return
}

// aclTail is "[ipv6 ACL6] [ACL]" after a keyword whose node applies f.
func aclTail(f func(b *iosB, t []string) error) []*cliNode {
	return []*cliNode{
		kw("ipv6", "IPv6 access list of permitted managers",
			param("WORD", "IPv6 access list",
				param("WORD", "Standard access list").set(f)).set(f)),
		param("WORD", "Standard access list of permitted managers").set(f),
	}
}

func snmpCommunityApply(b *iosB, t []string) error {
	// snmp-server community NAME ro [ipv6 ACL6] [ACL]
	acl, acl6 := snmpACLs(t[4:])
	s := b.snmp()
	c := SNMPCommunity{Community: t[2], ACL: acl, ACL6: acl6}
	s.Communities = append(slices.DeleteFunc(s.Communities, func(x SNMPCommunity) bool { return x.Community == c.Community }), c)
	return nil
}

func snmpGroupApply(b *iosB, t []string) error {
	// snmp-server group NAME v3 LEVEL [access [ipv6 ACL6] [ACL]]
	g := SNMPGroup{Name: t[2], Level: t[4]}
	if len(t) > 6 {
		g.ACL, g.ACL6 = snmpACLs(t[6:])
	}
	s := b.snmp()
	s.Groups = append(slices.DeleteFunc(s.Groups, func(x SNMPGroup) bool { return x.Name == g.Name }), g)
	return nil
}

// authAlg is "ALG PASS [priv aes 128 PASS]" of snmp-server user.
func authAlg(name, help string) *cliNode {
	return kw(name, help,
		param("WORD", "Authentication password (8-64 characters)",
			kw("priv", "Privacy (encryption)",
				kw("aes", "AES in CFB mode (RFC 3826)",
					kw("128", "128-bit key",
						param("WORD", "Privacy password (8-64 characters)").set(snmpUserApply))))).set(snmpUserApply))
}

func snmpUserApply(b *iosB, t []string) error {
	// snmp-server user NAME GROUP v3 [auth md5|sha PASS [priv aes 128 PASS]]
	u := SNMPUser{Name: t[2], Group: t[3]}
	if len(t) >= 8 {
		u.Auth, u.AuthPass = t[6], t[7]
	}
	if len(t) >= 12 {
		u.Priv, u.PrivPass = "aes"+t[10], t[11]
	}
	s := b.snmp()
	s.Users = append(slices.DeleteFunc(s.Users, func(x SNMPUser) bool { return x.Name == u.Name }), u)
	return nil
}

// snmpInformApply reads "snmp-server inform [retries N] [timeout N]".
func snmpInformApply(b *iosB, t []string) error {
	s := b.snmp()
	for i := 2; i+1 < len(t); i += 2 {
		switch t[i] {
		case "retries":
			s.InformRetries = atoi(t[i+1])
		case "timeout":
			s.InformTimeout = atoi(t[i+1])
		}
	}
	return nil
}

func snmpHostApply(b *iosB, t []string) error {
	// snmp-server host ADDR [vrf NAME] [traps] version 2c COMMUNITY [udp-port N]
	// snmp-server host ADDR [vrf NAME] [traps] version 3 LEVEL USER [udp-port N]
	h := SNMPHost{Address: t[2]}
	i := 3
	if i < len(t) && t[i] == "vrf" {
		h.VRF = t[i+1]
		i += 2
	}
	if i < len(t) && t[i] == "traps" {
		i++
	} else if i < len(t) && t[i] == "informs" {
		h.Informs = true
		i++
	}
	if i+2 >= len(t) || t[i] != "version" {
		return fmt.Errorf("snmp-server host: version 2c or 3 is required")
	}
	h.Version = t[i+1]
	i += 2
	if h.Version == "3" {
		h.Level = t[i]
		i++
	}
	if i >= len(t) {
		return fmt.Errorf("snmp-server host: community or user missing")
	}
	if h.Version == "3" {
		h.User = t[i]
	} else {
		h.Community = t[i]
	}
	i++
	if i+1 < len(t) && t[i] == "udp-port" {
		h.Port = atoi(t[i+1])
	}
	s := b.snmp()
	s.Hosts = append(slices.DeleteFunc(s.Hosts, func(x SNMPHost) bool { return x.Address == h.Address && x.VRF == h.VRF }), h)
	return nil
}

func snmpHostTail() []*cliNode {
	port := func() *cliNode {
		return kw("udp-port", "UDP port of the receiver (default 162)", param("<1-65535>", "Port").set(snmpHostApply))
	}
	version := kw("version", "SNMP version of the notifications",
		kw("2c", "SNMPv2c", param("WORD", "Community string", port()).set(snmpHostApply)),
		kw("3", "SNMPv3 (USM)",
			kw("noauth", "No authentication", param("WORD", "User name", port()).set(snmpHostApply)),
			kw("auth", "Authentication", param("WORD", "User name", port()).set(snmpHostApply)),
			kw("priv", "Authentication and privacy", param("WORD", "User name", port()).set(snmpHostApply))))
	traps := kw("traps", "Send traps (the default)", version)
	informs := kw("informs", "Send informs: notifications the receiver acknowledges", version)
	return []*cliNode{traps, informs, version}
}

func addSNMPGrammar(g map[string]*cliNode) {
	hostAddr := func(word string) *cliNode {
		return param(word, "Address of the notification receiver",
			append(snmpHostTail(), kw("vrf", "VRF of the receiver", param("WORD", "VRF name", snmpHostTail()...)))...)
	}
	levels := func() []*cliNode {
		var out []*cliNode
		for _, l := range []struct{ w, h string }{{"noauth", "No authentication needed"}, {"auth", "Authentication needed"}, {"priv", "Authentication and privacy needed"}} {
			out = append(out, kw(l.w, l.h, kw("access", "Restrict the group's managers by source address", aclTail(snmpGroupApply)...)).set(snmpGroupApply))
		}
		return out
	}
	user := param("WORD", "User name",
		param("WORD", "Group name",
			kw("v3", "SNMPv3 user",
				kw("auth", "Authentication",
					authAlg("md5", "HMAC-MD5-96"), authAlg("sha", "HMAC-SHA-96"),
					authAlg("sha-224", "HMAC-SHA-224-128 (RFC 7860)"), authAlg("sha-256", "HMAC-SHA-256-192 (RFC 7860)"),
					authAlg("sha-384", "HMAC-SHA-384-256 (RFC 7860)"), authAlg("sha-512", "HMAC-SHA-512-384 (RFC 7860)"),
				)).set(snmpUserApply)))

	root := kw("snmp-server", "Modify SNMP engine parameters",
		kw("community", "Enable SNMP; set community string and access privileges",
			param("WORD", "SNMP community string",
				kw("ro", "Read-only access", aclTail(snmpCommunityApply)...).set(snmpCommunityApply))),
		kw("group", "Define a User Security Model group",
			param("WORD", "Group name", kw("v3", "User security model (SNMPv3)", levels()...))),
		kw("user", "Define a user who can access the SNMP engine", user),
		kw("host", "Specify hosts to receive SNMP notifications", hostAddr("A.B.C.D"), hostAddr("X:X::X")),
		kw("enable", "Enable SNMP notifications",
			kw("traps", "Enable SNMP traps",
				kw("snmp", "Enable SNMP traps",
					param("LINE", "authentication coldstart linkdown linkup (any of them)").set(func(b *iosB, t []string) error {
						for _, w := range strings.Fields(t[4]) {
							if !slices.Contains([]string{"authentication", "coldstart", "linkdown", "linkup"}, w) {
								return fmt.Errorf("snmp-server enable traps snmp: unknown notification %q", w)
							}
							b.snmp().Traps = append(b.snmp().Traps, w)
						}
						return nil
					})).set(func(b *iosB, _ []string) error {
					b.snmp().Traps = append(b.snmp().Traps, "authentication", "coldstart", "linkdown", "linkup")
					return nil
				}),
				kw("bgp", "Enable BGP traps (BGP4-MIB established and backward transition)").set(func(b *iosB, _ []string) error {
					b.snmp().Traps = append(b.snmp().Traps, "bgp")
					return nil
				}),
				kw("vrrp", "Enable VRRP traps (VRRPv3-MIB new master)").set(func(b *iosB, _ []string) error {
					b.snmp().Traps = append(b.snmp().Traps, "vrrp")
					return nil
				}),
				kw("storm-control", "Enable storm control traps (for \"storm-control action trap\")").set(func(b *iosB, _ []string) error {
					b.snmp().Traps = append(b.snmp().Traps, "storm-control")
					return nil
				})).set(func(b *iosB, _ []string) error {
				b.snmp().Traps = append(b.snmp().Traps, snmpTrapKinds...)
				return nil
			})),
		kw("inform", "Configure SNMP informs options",
			kw("retries", "Retry count for informs", param("<0-100>", "Number of retries",
				kw("timeout", "Timeout for informs", param("<1-42949671>", "Seconds").set(snmpInformApply))).set(snmpInformApply)),
			kw("timeout", "Timeout for informs", param("<1-42949671>", "Seconds").set(snmpInformApply))),
		kw("trap-source", "Assign an interface for the source address of all traps",
			interfaceParam("Interface name").set(func(b *iosB, t []string) error { b.snmp().TrapSource = t[2]; return nil })),
		kw("location", "Text for mib object sysLocation",
			param("LINE", "The physical location of this node").set(func(b *iosB, t []string) error { b.snmp().Location = t[2]; return nil })),
		kw("contact", "Text for mib object sysContact",
			param("LINE", "Identification of the contact person for this managed node").set(func(b *iosB, t []string) error {
				b.snmp().Contact = t[2]
				return nil
			})),
		kw("engineID", "Configure a local SNMPv3 engineID",
			kw("local", "engineID of the local agent",
				param("WORD", "Engine ID in hexadecimal (10-64 digits)").set(func(b *iosB, t []string) error { b.snmp().EngineID = t[3]; return nil }))),
		svcVRFNode("Answer SNMP requests only in this VRF (repeat for more)", func(b *iosB, v string) {
			b.snmp().VRFs = appendUnique(b.snmp().VRFs, v)
		}),
	)
	// one line per community, group, user and receiver: a new line replaces the old one
	for _, w := range []string{"community", "group", "user", "host"} {
		keyTerminals(childNamed(root, w), 3)
	}
	g[modeGlobal].children = append(g[modeGlobal].children, root)
}

// keyTerminals gives every line under n the key length k.
func keyTerminals(n *cliNode, k int) {
	if n.apply != nil {
		n.keyLen = k
	}
	for _, c := range n.children {
		keyTerminals(c, k)
	}
}

func renderSNMP(w func(depth int, f string, a ...any), c *Config) {
	s := c.SNMP
	if s == nil {
		return
	}
	if s.EngineID != "" {
		w(0, "snmp-server engineID local %s", s.EngineID)
	}
	for _, v := range s.bind() {
		w(0, "snmp-server vrf %s", v)
	}
	acls := func(acl, acl6 string) string {
		out := ""
		if acl6 != "" {
			out += " ipv6 " + acl6
		}
		if acl != "" {
			out += " " + acl
		}
		return out
	}
	for _, m := range s.Communities {
		w(0, "snmp-server community %s ro%s", m.Community, acls(m.ACL, m.ACL6))
	}
	for _, g := range s.Groups {
		line := fmt.Sprintf("snmp-server group %s v3 %s", g.Name, g.Level)
		if g.ACL != "" || g.ACL6 != "" {
			line += " access" + acls(g.ACL, g.ACL6)
		}
		w(0, "%s", line)
	}
	for _, u := range s.Users {
		line := fmt.Sprintf("snmp-server user %s %s v3", u.Name, u.Group)
		if u.Auth != "" {
			line += fmt.Sprintf(" auth %s %s", u.Auth, u.AuthPass)
			if u.Priv != "" {
				line += fmt.Sprintf(" priv aes %s %s", strings.TrimPrefix(u.Priv, "aes"), u.PrivPass)
			}
		}
		w(0, "%s", line)
	}
	if s.Location != "" {
		w(0, "snmp-server location %s", s.Location)
	}
	if s.Contact != "" {
		w(0, "snmp-server contact %s", s.Contact)
	}
	var snmpTraps []string
	for _, t := range s.Traps {
		if t != "bgp" && t != "vrrp" && t != "storm-control" {
			snmpTraps = append(snmpTraps, t)
		}
	}
	if len(snmpTraps) > 0 {
		w(0, "snmp-server enable traps snmp %s", strings.Join(snmpTraps, " "))
	}
	if s.trapOn("bgp") {
		w(0, "snmp-server enable traps bgp")
	}
	if s.trapOn("vrrp") {
		w(0, "snmp-server enable traps vrrp")
	}
	if s.trapOn("storm-control") {
		w(0, "snmp-server enable traps storm-control")
	}
	if s.InformRetries != 0 || s.InformTimeout != 0 {
		line := "snmp-server inform"
		if s.InformRetries != 0 {
			line += fmt.Sprintf(" retries %d", s.InformRetries)
		}
		if s.InformTimeout != 0 {
			line += fmt.Sprintf(" timeout %d", s.InformTimeout)
		}
		w(0, "%s", line)
	}
	if s.TrapSource != "" {
		w(0, "snmp-server trap-source %s", s.TrapSource)
	}
	for _, h := range s.Hosts {
		line := "snmp-server host " + h.Address
		if h.VRF != "" {
			line += " vrf " + h.VRF
		}
		kind := " traps"
		if h.Informs {
			kind = " informs"
		}
		if h.Version == "3" {
			line += fmt.Sprintf("%s version 3 %s %s", kind, h.Level, h.User)
		} else {
			line += kind + " version 2c " + h.Community
		}
		if h.Port != 0 {
			line += fmt.Sprintf(" udp-port %d", h.Port)
		}
		w(0, "%s", line)
	}
}
