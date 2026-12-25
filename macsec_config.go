package main

// ============================================================================
// MACsec (IEEE 802.1AE) with MACsec Key Agreement (IEEE 802.1X-2020), in the commands of
// IOS XE. See docs/macsec.md.
//
//	key chain WAN macsec
//	 key 1000
//	  cryptographic-algorithm aes-128-cmac
//	  key-string 0123456789ABCDEF0123456789ABCDEF
//	mka policy FAST
//	 key-server priority 10
//	 macsec-cipher-suite gcm-aes-256
//	interface eth1
//	 macsec
//	 mka policy FAST
//	 mka pre-shared-key key-chain WAN
//
// This file holds the model, its validation and the grammar. The protocol is in mka.go
// (codec mka_msg.go, cryptography mka_crypto.go), the classifiers that put the port's
// traffic through the kernel's MACsec device in macsec_bpf.go, the runtime in macsec.go.
// ============================================================================

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// MACsecConfig holds the "mka policy" and "key chain NAME macsec" blocks and the ports.
type MACsecConfig struct {
	Policies  []MKAPolicy      `json:"mka_policies,omitempty"`
	KeyChains []MACsecKeyChain `json:"key_chains,omitempty"`
	Ports     []MACsecPort     `json:"ports,omitempty"`
}

type MKAPolicy struct {
	Name         string `json:"name"`
	Priority     int    `json:"key_server_priority,omitempty"` // 0-255, lowest wins, 255 never
	Cipher       string `json:"cipher_suite,omitempty"`        // gcm-aes-256; "" is gcm-aes-128
	Rekey        int    `json:"sak_rekey_seconds,omitempty"`
	ICVIndicator bool   `json:"include_icv_indicator,omitempty"`
}

type MACsecKeyChain struct {
	Name string      `json:"name"`
	Keys []MACsecKey `json:"keys,omitempty"`
}

// MACsecKey is a connectivity association key with its name, both in hexadecimal.
type MACsecKey struct {
	CKN       string       `json:"ckn"`
	Algorithm string       `json:"cryptographic_algorithm,omitempty"` // aes-128-cmac, aes-256-cmac; "" follows the key
	CAK       string       `json:"cak,omitempty"`
	Lifetime  *KeyLifetime `json:"lifetime,omitempty"`
}

// MACsecPort holds an interface's "macsec" and "mka" lines.
type MACsecPort struct {
	Interface string `json:"interface"`
	Enabled   bool   `json:"macsec,omitempty"`
	Access    string `json:"access_control,omitempty"` // should-secure; "" is must-secure
	Window    int    `json:"replay_window,omitempty"`
	Policy    string `json:"mka_policy,omitempty"`
	KeyChain  string `json:"key_chain,omitempty"`
	Fallback  string `json:"fallback_key_chain,omitempty"`
}

const (
	macsecMust   = "must-secure"
	macsecShould = "should-secure"
	macsecAES128 = "gcm-aes-128"
	macsecAES256 = "gcm-aes-256"
	macsecCMAC1  = "aes-128-cmac"
	macsecCMAC2  = "aes-256-cmac"

	// macsecOverhead is what a frame grows by: the SecTAG with its SCI, and the ICV
	macsecOverhead = 32
)

func (m *MACsecConfig) port(name string) *MACsecPort {
	if m != nil {
		for i := range m.Ports {
			if m.Ports[i].Interface == name {
				return &m.Ports[i]
			}
		}
	}
	return nil
}

func (m *MACsecConfig) policy(name string) *MKAPolicy {
	for i := range m.Policies {
		if m.Policies[i].Name == name {
			return &m.Policies[i]
		}
	}
	return nil
}

func (m *MACsecConfig) chain(name string) *MACsecKeyChain {
	for i := range m.KeyChains {
		if m.KeyChains[i].Name == name {
			return &m.KeyChains[i]
		}
	}
	return nil
}

// macsecPorts are the interfaces with "macsec", sorted.
func macsecPorts(c *Config) []string {
	var out []string
	if c.MACsec != nil {
		for _, p := range c.MACsec.Ports {
			if p.Enabled {
				out = append(out, p.Interface)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (p *MKAPolicy) resolve() mkaPolicy {
	if p == nil {
		p = &MKAPolicy{}
	}
	out := mkaPolicy{Priority: byte(p.Priority), Suite: macsecGCM128, Rekey: time.Duration(p.Rekey) * time.Second, ICVIndicator: p.ICVIndicator}
	if p.Cipher == macsecAES256 {
		out.Suite = macsecGCM256
	}
	return out
}

// usable says why a key cannot be used now, "" when it can.
func (k *MACsecKey) usable(now time.Time) string {
	switch {
	case k.CAK == "":
		return "no key-string"
	case k.Algorithm == macsecCMAC1 && len(k.CAK) != 32, k.Algorithm == macsecCMAC2 && len(k.CAK) != 64:
		return "the key-string does not have the length of " + k.Algorithm
	case !k.Lifetime.holds(now):
		return "not in its lifetime"
	}
	return ""
}

// valid are the keys of a chain that may be used now, the newest first.
func (c *MACsecKeyChain) valid(now time.Time, fallback bool) (out []mkaCA) {
	if c == nil {
		return nil
	}
	for i := range c.Keys {
		k := &c.Keys[i]
		if k.usable(now) != "" {
			continue
		}
		ckn, err1 := hex.DecodeString(k.CKN)
		cak, err2 := hex.DecodeString(k.CAK)
		if err1 != nil || err2 != nil {
			continue
		}
		ca := mkaCA{CKN: ckn, CAK: cak, Fallback: fallback, Name: k.CKN}
		if k.Lifetime != nil {
			ca.Start, _, _ = k.Lifetime.bounds()
		}
		out = append(out, ca)
	}
	slices.SortStableFunc(out, func(a, b mkaCA) int { return b.Start.Compare(a.Start) })
	return out
}

func macsecHex(s string, min, max int) error {
	if _, err := hex.DecodeString(s); err != nil || len(s) < min || len(s) > max {
		return fmt.Errorf("%d to %d hexadecimal digits, an even number", min, max)
	}
	return nil
}

func validateMACsec(c *Config) error {
	defer func() {
		if c.Firewall != nil {
			c.Firewall.MACsec = macsecPorts(c)
		}
	}()
	m := c.MACsec
	if m == nil {
		return nil
	}
	// a line that states a default leaves nothing behind
	for i := range m.Ports {
		if m.Ports[i].Access == macsecMust {
			m.Ports[i].Access = ""
		}
	}
	m.Ports = slices.DeleteFunc(m.Ports, func(p MACsecPort) bool { return p == MACsecPort{Interface: p.Interface} })
	if len(m.Ports) == 0 && len(m.Policies) == 0 && len(m.KeyChains) == 0 {
		c.MACsec = nil
		return nil
	}
	seen := map[string]bool{}
	for i := range m.Policies {
		p := &m.Policies[i]
		if p.Cipher == macsecAES128 {
			p.Cipher = ""
		}
		switch err := validObjName(p.Name); {
		case err != nil:
			return fmt.Errorf("mka policy %q: %w", p.Name, err)
		case seen[p.Name]:
			return fmt.Errorf("mka policy %s: defined twice", p.Name)
		case p.Priority < 0 || p.Priority > 255:
			return fmt.Errorf("mka policy %s: key-server priority: 0-255", p.Name)
		case p.Cipher != "" && p.Cipher != macsecAES256:
			return fmt.Errorf("mka policy %s: macsec-cipher-suite: %s or %s", p.Name, macsecAES128, macsecAES256)
		case p.Rekey != 0 && (p.Rekey < 30 || p.Rekey > 65535):
			return fmt.Errorf("mka policy %s: sak-rekey interval: 30-65535", p.Name)
		}
		seen[p.Name] = true
	}
	seen = map[string]bool{}
	for _, k := range m.KeyChains {
		if err := validObjName(k.Name); err != nil {
			return fmt.Errorf("key chain %q macsec: %w", k.Name, err)
		}
		if seen[k.Name] {
			return fmt.Errorf("key chain %s macsec: defined twice", k.Name)
		}
		seen[k.Name] = true
		ckns := map[string]bool{}
		for j := range k.Keys {
			x := &k.Keys[j]
			where := fmt.Sprintf("key chain %s macsec, key %s", k.Name, x.CKN)
			x.CKN, x.CAK = strings.ToLower(x.CKN), strings.ToLower(x.CAK)
			if err := macsecHex(x.CKN, 2, 64); err != nil {
				return fmt.Errorf("%s: the name of a key is %w", where, err)
			}
			if ckns[x.CKN] {
				return fmt.Errorf("%s: there twice", where)
			}
			ckns[x.CKN] = true
			if x.CAK != "" && x.CAK != redacted && (macsecHex(x.CAK, 32, 64) != nil || len(x.CAK) != 32 && len(x.CAK) != 64) {
				return fmt.Errorf("%s: the key-string has 32 (aes-128-cmac) or 64 (aes-256-cmac) hexadecimal digits", where)
			}
			if x.Algorithm != "" && x.Algorithm != macsecCMAC1 && x.Algorithm != macsecCMAC2 {
				return fmt.Errorf("%s: cryptographic-algorithm: %s or %s", where, macsecCMAC1, macsecCMAC2)
			}
			if x.Lifetime != nil {
				if _, _, err := x.Lifetime.bounds(); err != nil {
					return fmt.Errorf("%s: lifetime: %w", where, err)
				}
			}
		}
	}
	seen = map[string]bool{}
	for i := range m.Ports {
		p := &m.Ports[i]
		name := p.Interface
		if err := validIfname(name); err != nil {
			return fmt.Errorf("macsec: %w", err)
		}
		if seen[name] {
			return fmt.Errorf("macsec: interface %s twice", name)
		}
		seen[name] = true
		if p.Access != "" && p.Access != macsecShould {
			return fmt.Errorf("interface %s: macsec access-control: %s or %s", name, macsecMust, macsecShould)
		}
		if p.Window < 0 || p.Window > 1<<30 {
			return fmt.Errorf("interface %s: macsec replay-protection window-size: 0-%d", name, 1<<30)
		}
		if p.Fallback != "" && p.KeyChain == "" {
			return fmt.Errorf("interface %s: a fallback key chain needs a key chain", name)
		}
		if p.Enabled && (spanNotEthernet(c, name) != "" || managedRE.MatchString(name) || spanIfRE.MatchString(name)) {
			return fmt.Errorf("interface %s: macsec needs a physical port, not a port-channel (configure its members), bridge, VLAN interface, tunnel, loopback or subinterface", name)
		}
	}
	return nil
}

// macsecWarnings are settings that leave a port closed.
func macsecWarnings(c *Config, now time.Time) map[string]string {
	out := map[string]string{}
	for _, name := range macsecPorts(c) {
		m := c.MACsec
		p := m.port(name)
		ch := m.chain(p.KeyChain)
		switch {
		case p.KeyChain == "" && macsecEAP(c, name):
			for i := range c.Dot1x.Ports {
				if d := &c.Dot1x.Ports[i]; d.Interface == name && macsecEAPMode(d.hostMode()) != "" {
					out[name] = macsecEAPMode(d.hostMode())
				}
			}
			if out[name] == "" && p.Policy != "" && m.policy(p.Policy) == nil {
				out[name] = "mka policy " + p.Policy + " is not defined; the defaults are used"
			}
		case p.KeyChain == "":
			out[name] = "no key: neither \"mka pre-shared-key key-chain NAME\" nor 802.1X on the port"
		case ch == nil:
			out[name] = "key chain " + p.KeyChain + " macsec is not defined"
		case len(ch.valid(now, false)) == 0 && len(m.chain(p.Fallback).valid(now, true)) == 0:
			out[name] = "key chain " + p.KeyChain + " has no usable key now"
		case p.Policy != "" && m.policy(p.Policy) == nil:
			out[name] = "mka policy " + p.Policy + " is not defined; the defaults are used"
		}
	}
	return out
}

// macsecRouted tells whether a port's packets are the router's own to size. A switch port
// and a member of a port-channel must carry frames of full size.
func macsecRouted(c *Config, name string) bool {
	p := c.L2.port(name)
	return p == nil || !p.isSwitchport() && p.BridgeGroup == 0 && p.ChannelGroup == 0
}

// macsecMTU is the MTU a port with MACsec needs in the kernel, 0 for the one it has. The
// frames of a routed port stay as large as before, because IP sends smaller packets
// (macsec_mtu.go); on the others the frames get larger.
func macsecMTU(c *Config, name string, mtu int) int {
	if macsecRouted(c, name) {
		return mtu
	}
	if p := c.L2.port(name); p.ChannelGroup != 0 { // the port-channel's packets, whatever it is
		mtu = 0
		if ic := c.ifaceByName(fmt.Sprintf("po%d", p.ChannelGroup)); ic != nil {
			mtu = ic.MTU
		}
	}
	return cmp.Or(mtu, ethMTU) + macsecOverhead
}

// ---------------------------------------------------------------- grammar

const (
	modeMKAPolicy      = "config-mka-policy"
	modeMACsecChain    = "config-keychain-macsec"
	modeMACsecChainKey = "config-keychain-macsec-key"
)

// iosMS is the parser's position in the MACsec blocks.
type iosMS struct{ policy, chain, key string }

func (b *iosB) macsec() *MACsecConfig {
	if b.c.MACsec == nil {
		b.c.MACsec = &MACsecConfig{}
	}
	return b.c.MACsec
}

func (b *iosB) macsecPort() *MACsecPort {
	m := b.macsec()
	if p := m.port(b.iface); p != nil {
		return p
	}
	m.Ports = append(m.Ports, MACsecPort{Interface: b.iface})
	return &m.Ports[len(m.Ports)-1]
}

func (b *iosB) mkaPolicy() *MKAPolicy {
	m := b.macsec()
	if p := m.policy(b.ms.policy); p != nil {
		return p
	}
	m.Policies = append(m.Policies, MKAPolicy{Name: b.ms.policy})
	return &m.Policies[len(m.Policies)-1]
}

func (b *iosB) macsecChain() *MACsecKeyChain {
	m := b.macsec()
	if c := m.chain(b.ms.chain); c != nil {
		return c
	}
	m.KeyChains = append(m.KeyChains, MACsecKeyChain{Name: b.ms.chain})
	return &m.KeyChains[len(m.KeyChains)-1]
}

func (b *iosB) macsecKey() *MACsecKey {
	c := b.macsecChain()
	for i := range c.Keys {
		if c.Keys[i].CKN == b.ms.key {
			return &c.Keys[i]
		}
	}
	c.Keys = append(c.Keys, MACsecKey{CKN: b.ms.key})
	return &c.Keys[len(c.Keys)-1]
}

// addMACsecGrammar comes after addKeyChainGrammar, whose "key chain NAME" it extends.
func addMACsecGrammar(g map[string]*cliNode) {
	modePrompt[modeMKAPolicy] = "config-mka-policy"
	modePrompt[modeMACsecChain] = "config-keychain-macsec"
	modePrompt[modeMACsecChainKey] = "config-keychain-macsec-key"
	chain := childNamed(childNamed(g[modeGlobal], "key"), "chain").children[0]
	chain.children = append(chain.children, kw("macsec", "Keys of MACsec Key Agreement").enter(modeMACsecChain).set(func(b *iosB, t []string) error {
		if err := validObjName(t[2]); err != nil {
			return err
		}
		b.ms.chain = t[2]
		b.macsecChain()
		return nil
	}))
	g[modeMACsecChain] = kw("", "",
		kw("key", "Configure a key", param("HEX", "Name of the key (CKN), 2 to 64 hexadecimal digits").enter(modeMACsecChainKey).set(func(b *iosB, t []string) error {
			if err := macsecHex(t[1], 2, 64); err != nil {
				return fmt.Errorf("the name of a key is %w", err)
			}
			b.ms.key = strings.ToLower(t[1])
			b.macsecKey()
			return nil
		})))
	alg := func(b *iosB, t []string) error { b.macsecKey().Algorithm = t[1]; return nil }
	g[modeMACsecChainKey] = kw("", "",
		kw("cryptographic-algorithm", "Algorithm the key is for",
			kw(macsecCMAC1, "128 bits: a key-string of 32 digits").set(alg), kw(macsecCMAC2, "256 bits: a key-string of 64 digits").set(alg)),
		kw("key-string", "The key (CAK)", param("HEX", "32 or 64 hexadecimal digits").set(func(b *iosB, t []string) error {
			b.macsecKey().CAK = t[1]
			return nil
		})),
		kw("lifetime", "When the key is used", param("LINE", "hh:mm:ss DAY MONTH YEAR, then infinite, hh:mm:ss DAY MONTH YEAR or duration SECONDS (UTC)").set(func(b *iosB, t []string) error {
			l, err := parseLifetime(t[1])
			if err == nil {
				b.macsecKey().Lifetime = l
			}
			return err
		})))
	g[modeGlobal].children = append(g[modeGlobal].children, kw("mka", "MACsec Key Agreement",
		kw("policy", "How keys are agreed on", param("WORD", "Policy name").enter(modeMKAPolicy).set(func(b *iosB, t []string) error {
			if err := validObjName(t[2]); err != nil {
				return err
			}
			b.ms.policy = t[2]
			b.mkaPolicy()
			return nil
		}))))
	suite := func(b *iosB, t []string) error { b.mkaPolicy().Cipher = t[1]; return nil }
	g[modeMKAPolicy] = kw("", "",
		kw("key-server", "Election of the key server", kw("priority", "Priority of this router",
			param("<0-255>", "The lowest wins (default 0); 255: never the key server").set(func(b *iosB, t []string) error {
				b.mkaPolicy().Priority = atoi(t[2])
				return nil
			}))),
		kw("macsec-cipher-suite", "Cipher this router chooses as the key server", kw(macsecAES128, "The default").set(suite), kw(macsecAES256, "256-bit keys").set(suite)),
		kw("confidentiality-offset", "Octets of each frame that stay readable", param("<0-0>", "Linux encrypts whole frames: only 0").set(func(*iosB, []string) error { return nil })),
		kw("sak-rekey", "Renewal of the traffic key", kw("interval", "Regularly", param("<30-65535>", "Seconds (default: only when needed)").set(func(b *iosB, t []string) error {
			b.mkaPolicy().Rekey = atoi(t[2])
			return nil
		}))),
		kw("include-icv-indicator", "Announce the integrity check value in the messages").set(func(b *iosB, _ []string) error {
			b.mkaPolicy().ICVIndicator = true
			return nil
		}))
	access := func(b *iosB, t []string) error { b.macsecPort().Access = t[2]; return nil }
	psk := func(b *iosB, t []string) error {
		p := b.macsecPort()
		p.KeyChain, p.Fallback = t[3], ""
		if len(t) > 5 {
			p.Fallback = t[5]
		}
		return nil
	}
	g[modeIf].children = append(g[modeIf].children,
		kw("macsec", "Encrypt the link (IEEE 802.1AE)",
			kw("access-control", "Traffic that is not encrypted",
				kw(macsecMust, "Never passes (the default)").set(access), kw(macsecShould, "Passes while the link is not secured").set(access)),
			kw("replay-protection", "Frames that arrive twice or late", kw("window-size", "How far frames may be out of order",
				param("<0-1073741824>", "Frames (default 0)").set(func(b *iosB, t []string) error { b.macsecPort().Window = atoi(t[3]); return nil }))),
		).set(func(b *iosB, _ []string) error { b.macsecPort().Enabled = true; return nil }).many(), // beside its options, which are lines of their own
		kw("mka", "MACsec Key Agreement",
			kw("policy", "Use a policy", param("WORD", "Policy name").set(func(b *iosB, t []string) error { b.macsecPort().Policy = t[2]; return nil })),
			kw("pre-shared-key", "Keys that both sides have configured", kw("key-chain", "From a \"key chain NAME macsec\"",
				param("WORD", "Key chain name", kw("fallback-key-chain", "When no key of the first one works",
					param("WORD", "Key chain name").set(psk).many().key(3))).set(psk).many().key(3)))))
}

func renderMACsec(m *MACsecConfig, w func(int, string, ...any), sep func()) {
	if m == nil {
		return
	}
	for _, c := range m.KeyChains {
		w(0, "key chain %s macsec", c.Name)
		for _, k := range c.Keys {
			w(1, "key %s", k.CKN)
			if k.Algorithm != "" {
				w(2, "cryptographic-algorithm %s", k.Algorithm)
			}
			if k.CAK != "" {
				w(2, "key-string %s", k.CAK)
			}
			if k.Lifetime != nil {
				w(2, "lifetime %s", k.Lifetime)
			}
		}
	}
	if len(m.KeyChains) > 0 {
		sep()
	}
	for _, p := range m.Policies {
		w(0, "mka policy %s", p.Name)
		if p.Priority != 0 {
			w(1, "key-server priority %d", p.Priority)
		}
		if p.Cipher != "" {
			w(1, "macsec-cipher-suite %s", p.Cipher)
		}
		if p.Rekey != 0 {
			w(1, "sak-rekey interval %d", p.Rekey)
		}
		if p.ICVIndicator {
			w(1, "include-icv-indicator")
		}
	}
	if len(m.Policies) > 0 {
		sep()
	}
}

func macsecInterfaceLines(m *MACsecConfig, add func(ref, line string)) {
	if m == nil {
		return
	}
	for _, p := range m.Ports {
		if p.Policy != "" {
			add(p.Interface, "mka policy "+p.Policy)
		}
		if p.KeyChain != "" {
			l := "mka pre-shared-key key-chain " + p.KeyChain
			if p.Fallback != "" {
				l += " fallback-key-chain " + p.Fallback
			}
			add(p.Interface, l)
		}
		if p.Access != "" {
			add(p.Interface, "macsec access-control "+p.Access)
		}
		if p.Window != 0 {
			add(p.Interface, fmt.Sprintf("macsec replay-protection window-size %d", p.Window))
		}
		if p.Enabled {
			add(p.Interface, "macsec")
		}
	}
}
