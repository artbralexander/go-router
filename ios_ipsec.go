package main

// IOS grammar and rendering of IPsec (ipsec_config.go):
//
//	crypto ikev2 proposal STRONG
//	 encryption aes-gcm-256
//	 prf sha384
//	 group 20
//	crypto ikev2 policy WAN
//	 match fvrf any
//	 proposal STRONG
//	crypto ikev2 keyring KEYS
//	 peer partner
//	  address 198.51.100.1
//	  pre-shared-key TEXT
//	crypto ikev2 profile PARTNER
//	 match identity remote address 198.51.100.1
//	 authentication local pre-share
//	 authentication remote pre-share
//	 keyring local KEYS
//	crypto ipsec transform-set GCM esp-gcm 256
//	crypto ipsec profile PARTNER
//	 set transform-set GCM
//	 set ikev2-profile PARTNER
//	interface Tunnel1
//	 tunnel mode ipsec ipv4
//	 tunnel protection ipsec profile PARTNER

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	modeIKEProposal  = "config-ikev2-proposal"
	modeIKEPolicy    = "config-ikev2-policy"
	modeIKEKeyring   = "config-ikev2-keyring"
	modeIKEPeer      = "config-ikev2-keyring-peer"
	modeIKEProfile   = "config-ikev2-profile"
	modeTransformSet = "cfg-crypto-trans"
	modeIPsecProfile = "ipsec-profile"
)

// iosIPsec is the parser's position: the block whose lines are being read, as an index.
type iosIPsec struct{ prop, pol, ring, peer, prof, ts, ip, author int }

func (b *iosB) crypto() *IPsecConfig {
	if b.c.IPsec == nil {
		b.c.IPsec = &IPsecConfig{}
	}
	return b.c.IPsec
}

// enterNamed finds or appends the entry of a list with a name.
func enterNamed[T any](list *[]T, name string, get func(T) string, make func(string) T) int {
	i := slices.IndexFunc(*list, func(t T) bool { return get(t) == name })
	if i < 0 {
		*list = append(*list, make(name))
		i = len(*list) - 1
	}
	return i
}

func tunnelProtectionNode() *cliNode {
	set := func(b *iosB, t []string) error {
		ic := b.ifConf(b.iface)
		if ic.GRE == nil {
			ic.GRE = &GREConfig{}
		}
		ic.GRE.Protection, ic.GRE.ProtectionShared = t[4], len(t) > 5
		return nil
	}
	return kw("protection", "Protect the tunnel with IPsec",
		kw("ipsec", "Use an IPsec profile",
			kw("profile", "The profile", param("WORD", "crypto ipsec profile name",
				kw("shared", "Share the SAs with other GRE tunnels of the same source and profile").set(set).key(4)).set(set).key(4))))
}

// identNodes are the identities that "match identity remote", "identity local" and a
// keyring peer's "identity" take; at is the index of the word that names the kind.
func identNodes(at int, peer bool, set func(b *iosB, id string) error) []*cliNode {
	plain := func(b *iosB, t []string) error { return set(b, strings.Join(t[at:], " ")) }
	addr := func(b *iosB, t []string) error {
		p, err := ikeAddrArg(t[at+1:])
		if err != nil {
			return err
		}
		return set(b, "address "+p)
	}
	v4, v6 := param("A.B.C.D", "IPv4 address").set(addr), param("X:X::X", "IPv6 address").set(addr)
	if peer {
		v4.with(param("A.B.C.D", "Mask").set(addr))
	}
	out := []*cliNode{kw("address", "IP address", v4, v6),
		kw("fqdn", "Fully qualified domain name", param("WORD", "Name").set(plain)),
		kw("email", "E-mail address", param("WORD", "Address").set(plain)),
		kw("key-id", "Opaque string", param("WORD", "Text").set(plain))}
	if peer {
		out[0].with(param("X:X::X/M", "IPv6 prefix").set(addr))
		out[1].with(kw("domain", "Any name below a domain", param("WORD", "Domain").set(plain)))
	}
	return out
}

// ikeAddrArg reads "A", "A MASK" or "P/M" into the form of the model.
func ikeAddrArg(t []string) (string, error) {
	if len(t) == 2 {
		bits, err := maskToBits(t[1])
		if err != nil {
			return "", err
		}
		a, err := netip.ParseAddr(t[0])
		if err != nil {
			return "", err
		}
		p := netip.PrefixFrom(a, bits).Masked()
		if bits == 32 {
			return a.String(), nil
		}
		return p.String(), nil
	}
	p, err := ikePeerPrefix(t[0])
	if err != nil {
		return "", err
	}
	if p.IsSingleIP() {
		return p.Addr().String(), nil
	}
	return p.String(), nil
}

// ikeAddrText is the reverse.
func ikeAddrText(s string) string {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p.Addr().String() + " " + maskString(p.Bits())
	}
	return s
}

func ikeIdentText(s string) string {
	if a, ok := strings.CutPrefix(s, "address "); ok {
		return "address " + ikeAddrText(a)
	}
	return s
}

func addIPsecGrammar(g map[string]*cliNode) {
	for m, p := range map[string]string{modeIKEProposal: "config-ikev2-proposal", modeIKEPolicy: "config-ikev2-policy", modeIKEKeyring: "config-ikev2-keyring",
		modeIKEPeer: "config-ikev2-keyring-peer", modeIKEProfile: "config-ikev2-profile", modeTransformSet: "cfg-crypto-trans", modeIPsecProfile: "ipsec-profile", modeIKEAuthor: modeIKEAuthor} {
		modePrompt[m] = p
	}
	crypto := childNamed(g[modeGlobal], "crypto")
	block := func(word, help, mode string, enter func(b *iosB, name string)) *cliNode {
		return kw(word, help, param("WORD", "Name").enter(mode).set(func(b *iosB, t []string) error {
			enter(b, t[3])
			return nil
		}))
	}
	crypto.children = append(crypto.children,
		kw("ikev2", "Internet Key Exchange version 2",
			block("proposal", "Algorithms of the IKE SA", modeIKEProposal, func(b *iosB, n string) {
				b.ipsec.prop = enterNamed(&b.crypto().Proposals, n, func(p IKEProposalConf) string { return p.Name }, func(n string) IKEProposalConf { return IKEProposalConf{Name: n} })
			}),
			block("policy", "Which proposals to use where", modeIKEPolicy, func(b *iosB, n string) {
				b.ipsec.pol = enterNamed(&b.crypto().Policies, n, func(p IKEPolicyConf) string { return p.Name }, func(n string) IKEPolicyConf { return IKEPolicyConf{Name: n} })
			}),
			block("keyring", "Pre-shared keys", modeIKEKeyring, func(b *iosB, n string) {
				b.ipsec.ring = enterNamed(&b.crypto().Keyrings, n, func(p IKEKeyring) string { return p.Name }, func(n string) IKEKeyring { return IKEKeyring{Name: n} })
			}),
			block("profile", "Identities and authentication of a peer", modeIKEProfile, func(b *iosB, n string) {
				b.ipsec.prof = enterNamed(&b.crypto().IKEProfiles, n, func(p IKEProfile) string { return p.Name }, func(n string) IKEProfile { return IKEProfile{Name: n} })
			}),
			ikeAuthPolicyNode(), // ipsec_access.go
			kw("nat", "NAT traversal", kw("keepalive", "Keep a NAT's mapping alive", param("<10-3600>", "Seconds between keepalives (20)").set(func(b *iosB, t []string) error {
				b.crypto().NATKeepalive = atoi(t[4])
				return nil
			}))),
			kw("fragmentation", "Fragment large IKE messages (RFC 7383; on by default)",
				kw("mtu", "Largest packet", param("<576-1500>", "Bytes, IP header included (1280)").set(func(b *iosB, t []string) error {
					n := atoi(t[4])
					b.crypto().Fragmentation = &n
					return nil
				}))).key(3).negatable().set(func(b *iosB, t []string) error {
				b.crypto().Fragmentation = nil
				if t[0] == "no" {
					b.crypto().Fragmentation = new(int)
				}
				return nil
			}),
			kw("cookie-challenge", "Ask unknown peers for a cookie", param("<0-1000>", "From this many half-open SAs on (6)").set(func(b *iosB, t []string) error {
				n := atoi(t[3])
				b.crypto().CookieAt = &n
				return nil
			}))),
		kw("ipsec", "IPsec policy",
			block("profile", "How to protect a tunnel", modeIPsecProfile, func(b *iosB, n string) {
				b.ipsec.ip = enterNamed(&b.crypto().Profiles, n, func(p IPsecProfile) string { return p.Name }, func(n string) IPsecProfile { return IPsecProfile{Name: n} })
			}),
			kw("transform-set", "Algorithms of ESP", transformSetNode())))

	g[modeIKEAuthor] = ikeAuthPolicyGrammar()

	// ---- proposal
	prop := func(f func(p *IKEProposalConf, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error {
			p := &b.crypto().Proposals[b.ipsec.prop]
			f(p, t[1:])
			if _, err := p.compile(); err != nil && strings.HasPrefix(err.Error(), "unknown") {
				return err
			}
			return nil
		}
	}
	g[modeIKEProposal] = kw("", "",
		kw("encryption", "Encryption algorithms, the preferred first", param("WORD", "aes-gcm-256, aes-gcm-128, aes-cbc-256 or aes-cbc-128").
			set(prop(func(p *IKEProposalConf, t []string) { p.Encryption = slices.Clone(t) })).key(1).repeat()),
		kw("integrity", "Integrity algorithms (for aes-cbc)", param("WORD", "sha512, sha384 or sha256").
			set(prop(func(p *IKEProposalConf, t []string) { p.Integrity = slices.Clone(t) })).key(1).repeat()),
		kw("prf", "Pseudo-random functions (default: as integrity)", param("WORD", "sha512, sha384 or sha256").
			set(prop(func(p *IKEProposalConf, t []string) { p.PRF = slices.Clone(t) })).key(1).repeat()),
		kw("group", "Diffie-Hellman groups, the preferred first", param("<14-31>", "14, 15, 16 (MODP), 19, 20, 21 (ECP) or 31 (Curve25519)").
			set(prop(func(p *IKEProposalConf, t []string) {
				p.Groups = nil
				for _, s := range t {
					p.Groups = append(p.Groups, atoi(s))
				}
			})).key(1).repeat()))

	// ---- policy
	pol := func(f func(p *IKEPolicyConf, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(&b.crypto().Policies[b.ipsec.pol], t); return nil }
	}
	local := pol(func(p *IKEPolicyConf, t []string) { p.Local = netip.MustParseAddr(t[3]).String() })
	g[modeIKEPolicy] = kw("", "",
		kw("match", "Which tunnels this policy is for",
			kw("fvrf", "Transport VRF (without this line: the global table)",
				kw("any", "Any").set(pol(func(p *IKEPolicyConf, _ []string) { p.FVRF = "any" })).key(2),
				param("WORD", "VRF name").set(pol(func(p *IKEPolicyConf, t []string) { p.FVRF = t[2] })).key(2)),
			kw("address", "Address", kw("local", "The router's own", param("A.B.C.D", "IPv4 address").set(local).key(3), param("X:X::X", "IPv6 address").set(local).key(3)))),
		kw("proposal", "Proposal to offer and accept; repeat for more", param("WORD", "crypto ikev2 proposal name").set(pol(func(p *IKEPolicyConf, t []string) {
			p.Proposals = appendUnique(p.Proposals, t[1])
		})).many()))

	// ---- keyring
	g[modeIKEKeyring] = kw("", "", kw("peer", "A peer or group of peers", param("WORD", "Name").enter(modeIKEPeer).set(func(b *iosB, t []string) error {
		b.ipsec.peer = enterNamed(&b.crypto().Keyrings[b.ipsec.ring].Peers, t[1], func(p IKEPeer) string { return p.Name }, func(n string) IKEPeer { return IKEPeer{Name: n} })
		return nil
	})))
	peer := func(b *iosB) *IKEPeer { return &b.crypto().Keyrings[b.ipsec.ring].Peers[b.ipsec.peer] }
	addr := func(b *iosB, t []string) error {
		s, err := ikeAddrArg(t[1:])
		peer(b).Address = s
		return err
	}
	key := func(help string, field func(*IKEPeer) *string, at int) []*cliNode {
		f := func(b *iosB, t []string) error {
			s := strings.Join(t[at:], " ")
			if _, err := ikeKeyBytes(s); err != nil {
				return err
			}
			*field(peer(b)) = s
			return nil
		}
		return []*cliNode{kw("hex", "Key in hexadecimal", param("WORD", "Digits").set(f).key(at)), param("WORD", help).set(f).key(at)}
	}
	psk := kw("pre-shared-key", "The key shared with the peer", key("Key, the same in both directions", func(p *IKEPeer) *string { return &p.Key }, 1)...)
	psk.children = append([]*cliNode{
		kw("local", "The key that proves the router's identity", key("Key", func(p *IKEPeer) *string { return &p.KeyLocal }, 2)...),
		kw("remote", "The key that proves the peer's identity", key("Key", func(p *IKEPeer) *string { return &p.KeyRemote }, 2)...)}, psk.children...)
	g[modeIKEPeer] = kw("", "",
		kw("address", "Address of the peer (the tunnel destination)", param("A.B.C.D", "IPv4 address", param("A.B.C.D", "Mask").set(addr).key(1)).set(addr).key(1),
			param("X:X::X", "IPv6 address").set(addr).key(1), param("X:X::X/M", "IPv6 prefix").set(addr).key(1)),
		kw("identity", "Identity of the peer, for a peer without an address line", identNodes(1, true, func(b *iosB, id string) error { peer(b).Identity = id; return nil })...),
		psk)
	for _, n := range childNamed(g[modeIKEPeer], "identity").children {
		keyAll(n, 1)
	}

	// ---- profile
	prof := func(f func(p *IKEProfile, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(&b.crypto().IKEProfiles[b.ipsec.prof], t); return nil }
	}
	match := identNodes(3, true, func(b *iosB, id string) error {
		p := &b.crypto().IKEProfiles[b.ipsec.prof]
		p.Match = appendUnique(p.Match, id)
		return nil
	})
	match = append(match, kw("any", "Any identity (the authentication still decides)").set(prof(func(p *IKEProfile, _ []string) { p.Match = appendUnique(p.Match, "any") })))
	for _, n := range match {
		manyAll(n)
	}
	own := identNodes(2, false, func(b *iosB, id string) error { b.crypto().IKEProfiles[b.ipsec.prof].Identity = id; return nil })
	own = append(own, kw("dn", "The subject of the router's certificate").set(prof(func(p *IKEProfile, _ []string) { p.Identity = "dn" })))
	for _, n := range own {
		keyAll(n, 2)
	}
	auth := func(set func(p *IKEProfile, a string)) []*cliNode {
		f := prof(func(p *IKEProfile, t []string) { set(p, t[2]) })
		return []*cliNode{kw(ikeAuthPSK, "Pre-shared key").set(f).key(2), kw(ikeAuthRSA, "Certificate with an RSA key").set(f).key(2), kw(ikeAuthEC, "Certificate with an EC key").set(f).key(2)}
	}
	remote := auth(func(p *IKEProfile, a string) { p.AuthRemote, p.QueryIdentity = a, false })
	eap := prof(func(p *IKEProfile, t []string) { p.AuthRemote, p.QueryIdentity = ikeAuthEAP, len(t) > 3 })
	remote = append(remote, kw(ikeAuthEAP, "EAP, for clients of a Virtual-Template",
		kw("query-identity", "Ask for the user name (needed by most clients)").set(eap).key(2)).set(eap).key(2))
	dpd := prof(func(p *IKEProfile, t []string) {
		p.NoDPD, p.DPD, p.DPDRetry, p.DPDOnDemand = t[0] == "no", 0, 0, false
		if !p.NoDPD {
			p.DPD, p.DPDRetry, p.DPDOnDemand = atoi(t[1]), atoi(t[2]), t[3] == "on-demand"
		}
	})
	g[modeIKEProfile] = kw("", "",
		kw("match", "Which peers this profile accepts", kw("identity", "Identity", kw("remote", "The identity the peer proves; repeat for more", match...))),
		kw("identity", "The router's identity", kw("local", "Identity to send (default: the tunnel's source address, or the certificate's subject)", own...)),
		kw("authentication", "Authentication methods",
			kw("local", "How the router proves its identity", auth(func(p *IKEProfile, a string) { p.AuthLocal = a })...),
			kw("remote", "How the peer must prove its identity", remote...)),
		kw("keyring", "Pre-shared keys", kw("local", "In the configuration", param("WORD", "crypto ikev2 keyring name").set(prof(func(p *IKEProfile, t []string) { p.Keyring = t[2] })))),
		kw("pki", "Certificates", kw("trustpoint", "The router's certificate, and the CAs a peer's must chain to", param("WORD", "crypto pki trustpoint name").set(prof(func(p *IKEProfile, t []string) { p.TrustPoint = t[2] })))),
		kw("lifetime", "Lifetime of the IKE SA", param("<120-86400>", "Seconds (86400)").set(prof(func(p *IKEProfile, t []string) { p.Lifetime = atoi(t[1]) }))),
		kw("dpd", "Dead peer detection (on by default: 30 5 periodic)", param("<10-3600>", "Seconds of silence before asking",
			param("<2-60>", "Seconds between attempts, of which there are 5",
				kw("periodic", "Ask whenever nothing arrives").set(dpd).key(1),
				kw("on-demand", "Ask only after sending without an answer").set(dpd).key(1)))).negatable().set(func(b *iosB, t []string) error {
			if t[0] != "no" {
				return fmt.Errorf("dpd: seconds, retry seconds and periodic or on-demand are needed")
			}
			return dpd(b, t)
		}).key(1),
		kw("nat", "NAT traversal", kw("force-encap", "Always put ESP in UDP, as if there were a NAT").set(prof(func(p *IKEProfile, _ []string) { p.ForceEncap = true }))))
	g[modeIKEProfile].with(ikeAccessProfileNodes(prof)...)

	// ---- transform set
	ts := func(f func(t *TransformSet)) func(*iosB, []string) error {
		return func(b *iosB, _ []string) error { f(&b.crypto().TransformSets[b.ipsec.ts]); return nil }
	}
	g[modeTransformSet] = kw("", "",
		kw("mode", "Encapsulation mode", kw("tunnel", "Whole packets (the default, and the only mode of tunnel mode ipsec)").set(ts(func(t *TransformSet) { t.Mode = "" })).key(1),
			kw("transport", "Without a second IP header, for GRE; tunnel mode is taken if the peer asks for it",
				kw("require", "Refuse tunnel mode").set(ts(func(t *TransformSet) { t.Mode = espTransportOnly })).key(1)).set(ts(func(t *TransformSet) { t.Mode = espTransport })).key(1)),
		kw("esn", "Offer 64-bit sequence numbers").set(ts(func(t *TransformSet) { t.ESN = true })))

	// ---- IPsec profile
	ipp := func(f func(p *IPsecProfile, t []string)) func(*iosB, []string) error {
		return func(b *iosB, t []string) error { f(&b.crypto().Profiles[b.ipsec.ip], t); return nil }
	}
	var groups []*cliNode
	for _, n := range ikeGroupNumbers() {
		groups = append(groups, kw(fmt.Sprintf("group%d", n), ikeGroups[uint16(n)].name).set(ipp(func(p *IPsecProfile, _ []string) { p.PFS = n })).key(2))
	}
	g[modeIPsecProfile] = kw("", "",
		kw("responder-only", "Never start a negotiation").set(ipp(func(p *IPsecProfile, _ []string) { p.ResponderOnly = true })),
		kw("set", "Set values",
			kw("transform-set", "Transform sets, the preferred first", param("WORD", "crypto ipsec transform-set name").
				set(ipp(func(p *IPsecProfile, t []string) { p.TransformSets = slices.Clone(t[2:]) })).key(2).repeat()),
			kw("ikev2-profile", "Who the peer is", param("WORD", "crypto ikev2 profile name").set(ipp(func(p *IPsecProfile, t []string) { p.IKEProfile = t[2] }))),
			kw("pfs", "A key exchange of its own for every rekeyed SA", groups...),
			kw("security-association", "Security associations",
				kw("lifetime", "When to rekey",
					kw("seconds", "By time", param("<120-2592000>", "Seconds (3600)").set(ipp(func(p *IPsecProfile, t []string) { p.Lifetime = atoi(t[4]) }))),
					kw("kilobytes", "By volume (no limit by default)", param("<2560-4294967295>", "Kilobytes").set(ipp(func(p *IPsecProfile, t []string) {
						p.Kilobytes, _ = strconv.ParseInt(t[4], 10, 64)
					})))),
				kw("replay", "Replay protection",
					kw("window-size", "How far packets may be out of order", param("<32-4096>", "Packets (1024)").set(ipp(func(p *IPsecProfile, t []string) {
						n := atoi(t[4])
						p.Replay = &n
					})).key(3)),
					kw("disable", "Accept replayed packets").set(ipp(func(p *IPsecProfile, _ []string) { p.Replay = new(int) })).key(3)))))
}

// keyAll and manyAll set how the lines below a node replace each other.
func keyAll(n *cliNode, k int) {
	if n.apply != nil {
		n.key(k)
	}
	for _, c := range n.children {
		keyAll(c, k)
	}
}

func manyAll(n *cliNode) {
	if n.apply != nil {
		n.many()
	}
	for _, c := range n.children {
		manyAll(c)
	}
}

func ikeGroupNumbers() []int {
	var out []int
	for g := range ikeGroups {
		out = append(out, int(g))
	}
	slices.Sort(out)
	return out
}

// transformSetNode is "NAME esp-gcm [128|256]" and "NAME esp-aes [128|256] esp-sha256-hmac".
func transformSetNode() *cliNode {
	set := func(b *iosB, t []string) error {
		i := enterNamed(&b.crypto().TransformSets, t[3], func(p TransformSet) string { return p.Name }, func(n string) TransformSet { return TransformSet{Name: n} })
		b.ipsec.ts = i
		ts := &b.crypto().TransformSets[i]
		bits, rest := "128", t[5:]
		if len(rest) > 0 && (rest[0] == "128" || rest[0] == "256") {
			bits, rest = rest[0], rest[1:]
		}
		ts.Encryption, ts.Integrity = t[4]+"-"+bits, ""
		if len(rest) > 0 {
			ts.Integrity = rest[0]
		}
		return nil
	}
	hmacs := func() []*cliNode {
		var out []*cliNode
		for _, h := range []string{"sha256", "sha384", "sha512"} {
			out = append(out, kw("esp-"+h+"-hmac", "HMAC-"+strings.ToUpper(h)).enter(modeTransformSet).set(set).key(4))
		}
		return out
	}
	size := func(n *cliNode) *cliNode { return n.enter(modeTransformSet).set(set).key(4) }
	return param("WORD", "Name",
		size(kw("esp-gcm", "AES in Galois/Counter Mode", size(kw("128", "128-bit key (default)")), size(kw("256", "256-bit key")))),
		kw("esp-aes", "AES in CBC mode", append([]*cliNode{kw("128", "128-bit key (default)", hmacs()...), kw("256", "256-bit key", hmacs()...)}, hmacs()...)...))
}

func renderIPsec(c *IPsecConfig, w func(int, string, ...any), sep func()) {
	if c == nil {
		return
	}
	list := func(word string, v []string) {
		if len(v) > 0 {
			w(1, "%s %s", word, strings.Join(v, " "))
		}
	}
	str := func(depth int, format, v string) {
		if v != "" {
			w(depth, format, v)
		}
	}
	n := 0
	if c.NATKeepalive != 0 {
		w(0, "crypto ikev2 nat keepalive %d", c.NATKeepalive)
		n++
	}
	if f := c.Fragmentation; f != nil {
		if n++; *f == 0 {
			w(0, "no crypto ikev2 fragmentation")
		} else {
			w(0, "crypto ikev2 fragmentation mtu %d", *f)
		}
	}
	if c.CookieAt != nil {
		w(0, "crypto ikev2 cookie-challenge %d", *c.CookieAt)
		n++
	}
	if n > 0 {
		sep()
	}
	for _, p := range c.Proposals {
		w(0, "crypto ikev2 proposal %s", p.Name)
		list("encryption", p.Encryption)
		list("integrity", p.Integrity)
		list("prf", p.PRF)
		var gs []string
		for _, g := range p.Groups {
			gs = append(gs, strconv.Itoa(g))
		}
		list("group", gs)
		sep()
	}
	for _, p := range c.Policies {
		w(0, "crypto ikev2 policy %s", p.Name)
		str(1, "match fvrf %s", p.FVRF)
		str(1, "match address local %s", p.Local)
		for _, x := range p.Proposals {
			w(1, "proposal %s", x)
		}
		sep()
	}
	for _, k := range c.Keyrings {
		w(0, "crypto ikev2 keyring %s", k.Name)
		for _, p := range k.Peers {
			w(1, "peer %s", p.Name)
			str(2, "address %s", ikeAddrText(p.Address))
			str(2, "identity %s", ikeIdentText(p.Identity))
			str(2, "pre-shared-key %s", p.Key)
			str(2, "pre-shared-key local %s", p.KeyLocal)
			str(2, "pre-shared-key remote %s", p.KeyRemote)
		}
		sep()
	}
	renderAuthPolicies(c, w, sep)
	for _, p := range c.IKEProfiles {
		w(0, "crypto ikev2 profile %s", p.Name)
		for _, m := range p.Match {
			w(1, "match identity remote %s", ikeIdentText(m))
		}
		str(1, "identity local %s", ikeIdentText(p.Identity))
		str(1, "authentication local %s", p.AuthLocal)
		if p.QueryIdentity {
			w(1, "authentication remote %s query-identity", p.AuthRemote)
		} else {
			str(1, "authentication remote %s", p.AuthRemote)
		}
		str(1, "keyring local %s", p.Keyring)
		str(1, "pki trustpoint %s", p.TrustPoint)
		for _, l := range p.accessLines() {
			w(1, "%s", l)
		}
		if p.Lifetime != 0 {
			w(1, "lifetime %d", p.Lifetime)
		}
		if p.NoDPD {
			w(1, "no dpd")
		} else if p.DPD != 0 || p.DPDRetry != 0 || p.DPDOnDemand {
			w(1, "dpd %d %d %s", orInt(p.DPD, 30), orInt(p.DPDRetry, 5), map[bool]string{true: "on-demand", false: "periodic"}[p.DPDOnDemand])
		}
		if p.ForceEncap {
			w(1, "nat force-encap")
		}
		sep()
	}
	for _, t := range c.TransformSets {
		line := t.Encryption[:strings.LastIndex(t.Encryption, "-")] + " " + t.Encryption[strings.LastIndex(t.Encryption, "-")+1:]
		if t.Integrity != "" {
			line += " " + t.Integrity
		}
		w(0, "crypto ipsec transform-set %s %s", t.Name, line)
		if t.Mode != "" {
			w(1, "mode %s", strings.Replace(t.Mode, "-", " ", 1))
		}
		if t.ESN {
			w(1, "esn")
		}
		sep()
	}
	for _, p := range c.Profiles {
		w(0, "crypto ipsec profile %s", p.Name)
		list("set transform-set", p.TransformSets)
		str(1, "set ikev2-profile %s", p.IKEProfile)
		if p.PFS != 0 {
			w(1, "set pfs group%d", p.PFS)
		}
		if p.Lifetime != 0 {
			w(1, "set security-association lifetime seconds %d", p.Lifetime)
		}
		if p.Kilobytes != 0 {
			w(1, "set security-association lifetime kilobytes %d", p.Kilobytes)
		}
		if r := p.Replay; r != nil {
			if *r == 0 {
				w(1, "set security-association replay disable")
			} else {
				w(1, "set security-association replay window-size %d", *r)
			}
		}
		if p.ResponderOnly {
			w(1, "responder-only")
		}
		sep()
	}
}
