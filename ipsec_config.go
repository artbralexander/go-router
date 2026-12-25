package main

// The configuration of IPsec (docs/ipsec.md): IKEv2 proposals, policies, keyrings and
// profiles, transform sets and IPsec profiles, as in IOS, and how they come together for
// a tunnel ("tunnel mode ipsec ipv4|ipv6", "tunnel protection ipsec profile NAME").
//
// A block that no tunnel uses may be incomplete, as while it is being typed. A tunnel
// whose profile lacks something, or names something that does not exist, is an error:
// nothing about who may connect or how is guessed.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type IPsecConfig struct {
	Proposals     []IKEProposalConf `json:"ikev2_proposals,omitempty"`
	Policies      []IKEPolicyConf   `json:"ikev2_policies,omitempty"`
	Keyrings      []IKEKeyring      `json:"ikev2_keyrings,omitempty"`
	IKEProfiles   []IKEProfile      `json:"ikev2_profiles,omitempty"`
	TransformSets []TransformSet    `json:"transform_sets,omitempty"`
	Profiles      []IPsecProfile    `json:"profiles,omitempty"`
	AuthPolicies  []IKEAuthPolicy   `json:"ikev2_authorization_policies,omitempty"` // remote access (ipsec_access.go)
	NATKeepalive  int               `json:"nat_keepalive,omitempty"`                // seconds, 0: 20
	Fragmentation *int              `json:"fragmentation_mtu,omitempty"`            // nil: 1280, 0: off
	CookieAt      *int              `json:"cookie_challenge,omitempty"`             // nil: 6 half-open SAs

	// policy-based IPsec (cmap_config.go)
	CryptoMaps  []CryptoMap        `json:"crypto_maps,omitempty"`
	DynamicMaps []CryptoMap        `json:"crypto_dynamic_maps,omitempty"`
	MapBindings []CryptoMapBinding `json:"crypto_map_interfaces,omitempty"`

	GKMGroups []GKMGroup `json:"gkm_groups,omitempty"` // GETVPN (gkm_config.go)
}

type IKEProposalConf struct {
	Name       string   `json:"name"`
	Encryption []string `json:"encryption,omitempty"`
	Integrity  []string `json:"integrity,omitempty"`
	PRF        []string `json:"prf,omitempty"`
	Groups     []int    `json:"groups,omitempty"`
}

// IKEPolicyConf chooses the proposals of tunnels by their transport.
type IKEPolicyConf struct {
	Name      string   `json:"name"`
	FVRF      string   `json:"fvrf,omitempty"` // "": the global table, "any"
	Local     string   `json:"local_address,omitempty"`
	Proposals []string `json:"proposals,omitempty"`
}

type IKEKeyring struct {
	Name  string    `json:"name"`
	Peers []IKEPeer `json:"peers,omitempty"`
}

// IKEPeer holds a pre-shared key. Keys are as typed: "TEXT" or "hex DIGITS".
type IKEPeer struct {
	Name      string `json:"name"`
	Address   string `json:"address,omitempty"`  // prefix or address
	Identity  string `json:"identity,omitempty"` // as in IKEProfile.Match
	Key       string `json:"key,omitempty"`
	KeyLocal  string `json:"key_local,omitempty"`
	KeyRemote string `json:"key_remote,omitempty"`
}

// IKEProfile says who the two ends are. Identities are "address A.B.C.D", "address
// 192.0.2.0/24", "fqdn NAME", "fqdn domain NAME", "email NAME", "key-id TEXT", "dn" (the
// router's own only: its certificate's subject) and "any" (peers only).
type IKEProfile struct {
	Name        string   `json:"name"`
	Match       []string `json:"match_identity_remote,omitempty"`
	Identity    string   `json:"identity_local,omitempty"`
	AuthLocal   string   `json:"authentication_local,omitempty"` // pre-share, rsa-sig, ecdsa-sig
	AuthRemote  string   `json:"authentication_remote,omitempty"`
	Keyring     string   `json:"keyring,omitempty"`
	TrustPoint  string   `json:"trustpoint,omitempty"`
	Lifetime    int      `json:"lifetime,omitempty"` // seconds, 0: 86400
	NoDPD       bool     `json:"no_dpd,omitempty"`
	DPD         int      `json:"dpd,omitempty"`       // seconds of silence, 0: 30
	DPDRetry    int      `json:"dpd_retry,omitempty"` // 0: 5
	DPDOnDemand bool     `json:"dpd_on_demand,omitempty"`
	ForceEncap  bool     `json:"nat_force_encap,omitempty"`
	Mobike      bool     `json:"mobike,omitempty"`

	// remote access (ipsec_access.go); AuthRemote may be "eap" then
	QueryIdentity   bool   `json:"eap_query_identity,omitempty"`
	EAPList         string `json:"aaa_authentication_eap,omitempty"`
	AuthorKind      string `json:"aaa_authorization_group,omitempty"` // eap, cert, psk
	AuthorPolicy    string `json:"authorization_policy,omitempty"`
	VirtualTemplate int    `json:"virtual_template,omitempty"`
	AuthorUser      string `json:"aaa_authorization_user,omitempty"` // eap, cert, psk (vpn_user.go)
	AcctKind        string `json:"aaa_accounting_kind,omitempty"`
	AcctList        string `json:"aaa_accounting,omitempty"` // aaa accounting network list
}

type TransformSet struct {
	Name       string `json:"name"`
	Encryption string `json:"encryption"` // esp-gcm-256, esp-aes-128, ...
	Integrity  string `json:"integrity,omitempty"`
	ESN        bool   `json:"esn,omitempty"`
	Mode       string `json:"mode,omitempty"` // "" (tunnel), transport, transport-require
}

type IPsecProfile struct {
	Name string `json:"name"`
	IPsecParams
}

// IPsecParams are what an IPsec profile and a crypto map entry have in common.
type IPsecParams struct {
	TransformSets []string `json:"transform_sets,omitempty"`
	IKEProfile    string   `json:"ikev2_profile,omitempty"`
	PFS           int      `json:"pfs_group,omitempty"`
	Lifetime      int      `json:"lifetime,omitempty"` // seconds, 0: 3600
	Kilobytes     int64    `json:"lifetime_kilobytes,omitempty"`
	Replay        *int     `json:"replay_window,omitempty"` // nil: 1024, 0: off
	ResponderOnly bool     `json:"responder_only,omitempty"`
}

const (
	ipsecDefaultReplay = 1024
	ipsecFragMTU       = 1280
	ipsecMinPSK        = 20 // shorter keys are warned about
)

var ikeEncrWords = map[string]ikeEncr{"aes-gcm-128": {encrAESGCM, 128}, "aes-gcm-256": {encrAESGCM, 256},
	"aes-cbc-128": {encrAESCBC, 128}, "aes-cbc-256": {encrAESCBC, 256}}
var espEncrWords = map[string]ikeEncr{"esp-gcm-128": {encrAESGCM, 128}, "esp-gcm-256": {encrAESGCM, 256},
										"esp-aes-128": {encrAESCBC, 128}, "esp-aes-256": {encrAESCBC, 256}}
var ikeHashWords = map[string]uint16{"sha256": 0, "sha384": 1, "sha512": 2} // offset from the SHA-256 ID

// the proposals without configuration: AES-GCM first, and only elliptic groups. The MODP
// groups run on math/big, which is not constant time, so they need a proposal that names
// them.
var ikeDefaultProposals = []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}, {encrAESGCM, 128}, {encrAESCBC, 256}, {encrAESCBC, 128}},
	Integ: []uint16{integSHA512, integSHA384, integSHA256}, PRF: []uint16{prfSHA512, prfSHA384, prfSHA256},
	Groups: []uint16{groupP384, groupX25519, groupP256, groupP521}}}
var espDefaultProposals = []ikePropConf{{Encr: []ikeEncr{{encrAESGCM, 256}, {encrAESCBC, 256}}, Integ: []uint16{integSHA256}}}

func isIPsecMode(mode string) bool { return mode == "ipsec-ipv4" || mode == "ipsec-ipv6" }

func isCertAuth(a string) bool { return a == ikeAuthRSA || a == ikeAuthEC }

func (p IKEProposalConf) compile() (ikePropConf, error) {
	var c ikePropConf
	bad := func(what, v string) (ikePropConf, error) { return c, fmt.Errorf("unknown %s %q", what, v) }
	cbc := false
	for _, w := range p.Encryption {
		e, ok := ikeEncrWords[w]
		if !ok {
			return bad("encryption", w)
		}
		cbc = cbc || !e.aead()
		c.Encr = append(c.Encr, e)
	}
	for _, w := range p.Integrity {
		h, ok := ikeHashWords[w]
		if !ok {
			return bad("integrity", w)
		}
		c.Integ = append(c.Integ, integSHA256+h)
	}
	for _, w := range p.PRF {
		h, ok := ikeHashWords[w]
		if !ok {
			return bad("prf", w)
		}
		c.PRF = append(c.PRF, prfSHA256+h)
	}
	for _, g := range p.Groups {
		if _, ok := ikeGroups[uint16(g)]; !ok || g > 0xffff {
			return bad("Diffie-Hellman group", strconv.Itoa(g))
		}
		c.Groups = append(c.Groups, uint16(g))
	}
	if len(c.PRF) == 0 { // as IOS: the integrity algorithms double as PRF
		for _, i := range c.Integ {
			c.PRF = append(c.PRF, i-integSHA256+prfSHA256)
		}
	}
	switch {
	case len(c.Encr) == 0:
		return c, errors.New("no encryption")
	case len(c.Groups) == 0:
		return c, errors.New("no group")
	case cbc && len(c.Integ) == 0:
		return c, errors.New("aes-cbc needs integrity")
	case len(c.PRF) == 0:
		return c, errors.New("aes-gcm needs prf")
	}
	return c, nil
}

func (t TransformSet) compile() (ikePropConf, error) {
	e, ok := espEncrWords[t.Encryption]
	if !ok {
		return ikePropConf{}, fmt.Errorf("unknown encryption %q", t.Encryption)
	}
	c := ikePropConf{Encr: []ikeEncr{e}, ESN: t.ESN}
	if t.Mode != "" && t.Mode != espTransport && t.Mode != espTransportOnly {
		return c, fmt.Errorf("unknown mode %q", t.Mode)
	}
	h, ok := ikeHashWords[strings.TrimSuffix(strings.TrimPrefix(t.Integrity, "esp-"), "-hmac")]
	switch {
	case e.aead() && t.Integrity != "":
		return c, errors.New("esp-gcm authenticates by itself: remove the hmac")
	case !e.aead() && t.Integrity == "":
		return c, errors.New("esp-aes needs esp-sha256-hmac, esp-sha384-hmac or esp-sha512-hmac")
	case !e.aead() && !ok:
		return c, fmt.Errorf("unknown integrity %q", t.Integrity)
	case !e.aead():
		c.Integ = []uint16{integSHA256 + h}
	}
	return c, nil
}

// parseIKEIdent reads an identity; cert is the trustpoint of "dn".
func parseIKEIdent(s string, peer bool) (ikeIDMatch, error) {
	kind, v, _ := strings.Cut(s, " ")
	bad := ikeIDMatch{}
	switch {
	case s == "any" && peer:
		return ikeIDMatch{Any: true}, nil
	case s == "dn" && !peer:
		return ikeIDMatch{ID: ikeID{Type: ikeIDDN}}, nil
	case v == "" || strings.ContainsAny(v, "\n\r"):
	case kind == "address" && strings.Contains(v, "/") && peer:
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Masked() != p {
			return bad, fmt.Errorf("bad identity address %q", v)
		}
		return ikeIDMatch{Net: p}, nil
	case kind == "address":
		a, err := netip.ParseAddr(v)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return bad, fmt.Errorf("bad identity address %q", v)
		}
		return ikeIDMatch{ID: ikeAddrID(a)}, nil
	case kind == "fqdn" && strings.HasPrefix(v, "domain ") && peer:
		return ikeIDMatch{Dom: strings.TrimPrefix(v, "domain ")}, nil
	case kind == "fqdn":
		return ikeIDMatch{ID: ikeID{ikeIDFQDN, v}}, nil
	case kind == "email":
		return ikeIDMatch{ID: ikeID{ikeIDEmail, v}}, nil
	case kind == "key-id":
		return ikeIDMatch{ID: ikeID{ikeIDKeyID, v}}, nil
	}
	return bad, fmt.Errorf("bad identity %q", s)
}

// ikeKeyBytes decodes a key as typed.
func ikeKeyBytes(s string) (secretBytes, error) {
	if h, ok := strings.CutPrefix(s, "hex "); ok {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) == 0 {
			return nil, errors.New("pre-shared-key hex: an even number of hexadecimal digits is needed")
		}
		return b, nil
	}
	if s == "" {
		return nil, errors.New("empty pre-shared key")
	}
	return secretBytes(s), nil
}

func ipsecFind[T any](list []T, name string, get func(T) string) (T, bool) {
	i := slices.IndexFunc(list, func(t T) bool { return get(t) == name })
	if i < 0 {
		var zero T
		return zero, false
	}
	return list[i], true
}

func (c *IPsecConfig) profile(name string) (IPsecProfile, bool) {
	return ipsecFind(c.Profiles, name, func(p IPsecProfile) string { return p.Name })
}

// peerFor finds the key of a tunnel: the keyring's peer with the longest prefix that
// holds the destination, or else the one with an identity the profile accepts.
func (k IKEKeyring) peerFor(dst netip.Addr, match []string) (IKEPeer, bool) {
	best, bits := IKEPeer{}, -1
	for _, p := range k.Peers {
		if n, err := ikePeerPrefix(p.Address); p.Address != "" && err == nil && n.Contains(dst) && n.Bits() > bits {
			best, bits = p, n.Bits()
		}
	}
	if bits >= 0 {
		return best, true
	}
	for _, p := range k.Peers {
		if p.Address == "" && p.Identity != "" && slices.Contains(match, p.Identity) {
			return p, true
		}
	}
	return best, false
}

func ikePeerPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Masked() != p {
			err = fmt.Errorf("%s has host bits set", s)
		}
		return p, err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ipsecIfID gives every tunnel its XFRM interface ID, from the name alone except when
// two names collide.
func ipsecIfIDs(c *Config) map[string]uint32 {
	var names []string
	for _, ic := range c.Interfaces {
		if ic.GRE != nil && isIPsecMode(ic.GRE.Mode) {
			names = append(names, ic.Name)
		}
	}
	slices.Sort(names)
	out, used := map[string]uint32{}, map[uint32]bool{}
	for _, n := range names {
		h := fnv.New32a()
		_, _ = h.Write([]byte(n))
		id := h.Sum32() &^ ipsecIfIDMask
		for used[id] || id == 0 {
			id = (id + 1) &^ ipsecIfIDMask
		}
		used[id] = true
		out[n] = ipsecIfIDBase | id
	}
	return out
}

// ipsecConn resolves one tunnel.
func ipsecConn(c *Config, ic InterfaceConf, ifID uint32) (ikeConnConf, error) {
	g := ic.GRE
	out := ikeConnConf{Name: ic.Name, IfID: ifID, VRF: g.VRF, Source: g.Source, Disabled: ic.Shutdown, ClearDF: g.NoPMTUDisc}
	if c.IPsec == nil {
		return out, fmt.Errorf("no crypto ipsec profile %s", g.Protection)
	}
	p, ok := c.IPsec.profile(g.Protection)
	if !ok {
		return out, fmt.Errorf("no crypto ipsec profile %s", g.Protection)
	}
	fail := func(format string, a ...any) (ikeConnConf, error) {
		return out, fmt.Errorf("crypto ipsec profile "+p.Name+": "+format, a...)
	}
	var err error
	template := isVTemplate(ic.Name)
	if out.Remote, err = netip.ParseAddr(g.Destination); err != nil && !g.mode().multipoint && !template && (g.Mode != modeL2TPUDP || g.Destination != "") {
		return out, errors.New("an IPsec tunnel needs an address as tunnel destination, not a host name")
	}
	for _, s := range ic.Addresses {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out.V4, out.V6 = out.V4 || pfx.Addr().Is4(), out.V6 || pfx.Addr().Is6()
		}
	}
	out.V4 = out.V4 || ic.Unnumbered != ""
	if !out.V4 && !out.V6 {
		out.V4, out.V6 = true, true
	}

	if template {
		out.Dynamic, out.Outer6 = true, g.mode().outer6
	}
	if g.greProtected() {
		if err := out.greTunnel(c, ic); err != nil { // ipsec_gre.go
			return out, err
		}
	}

	if err := out.espParams(c.IPsec, p.IPsecParams); err != nil {
		return fail("%w", err)
	}
	if p.IKEProfile == "" {
		return fail("set ikev2-profile is missing")
	}
	k, ok := c.IPsec.ikeProfile(p.IKEProfile)
	if !ok {
		return fail("no crypto ikev2 profile %s", p.IKEProfile)
	}
	if template {
		if err := out.access(c, ic, k); err != nil { // ipsec_access.go
			return out, fmt.Errorf("crypto ikev2 profile %s: %w", k.Name, err)
		}
	}
	src, _ := g.resolveSource(c.Interfaces)
	return out, out.ikeParams(c, k, src, template)
}

func (c *IPsecConfig) ikeProfile(name string) (IKEProfile, bool) {
	return ipsecFind(c.IKEProfiles, name, func(k IKEProfile) string { return k.Name })
}

// espParams resolves the ESP side of a profile or a crypto map entry.
func (out *ikeConnConf) espParams(c *IPsecConfig, p IPsecParams) error {
	out.PFS, out.Passive, out.Replay = uint16(p.PFS), p.ResponderOnly, ipsecDefaultReplay
	if p.Replay != nil {
		out.Replay = *p.Replay
	}
	for _, n := range p.TransformSets {
		t, ok := ipsecFind(c.TransformSets, n, func(t TransformSet) string { return t.Name })
		if !ok {
			return fmt.Errorf("no crypto ipsec transform-set %s", n)
		}
		e, err := t.compile()
		if err != nil {
			return fmt.Errorf("transform-set %s: %w", n, err)
		}
		if e.ESN && out.Replay == 0 {
			return fmt.Errorf("transform-set %s: extended sequence numbers need replay protection", n)
		}
		// one mode for all: that of the first
		if (out.GRE || out.CMap != "") && len(out.ESP) == 0 {
			out.Transport, out.NeedTransport = t.Mode != "", t.Mode == espTransportOnly
		}
		out.ESP = append(out.ESP, e)
	}
	if out.ESP == nil {
		out.ESP = espDefaultProposals
	}
	out.Life = ikeLife{IKE: 24 * time.Hour, Child: time.Hour, DPD: 30 * time.Second, DPDTry: 5 * time.Second}
	if p.Lifetime != 0 {
		out.Life.Child = time.Duration(p.Lifetime) * time.Second
	}
	out.Life.ChildBytes = uint64(p.Kilobytes) * 1024
	return nil
}

// ikeParams resolves an IKEv2 profile for one connection; src is its local address, if
// it is known.
func (out *ikeConnConf) ikeParams(c *Config, k IKEProfile, src string, template bool) error {
	var err error
	fail := func(format string, a ...any) error {
		return fmt.Errorf("crypto ikev2 profile "+k.Name+": "+format, a...)
	}
	if k.Lifetime != 0 {
		out.Life.IKE = time.Duration(k.Lifetime) * time.Second
	}
	if k.DPD != 0 {
		out.Life.DPD = time.Duration(k.DPD) * time.Second
	}
	if k.DPDRetry != 0 {
		out.Life.DPDTry = time.Duration(k.DPDRetry) * time.Second
	}
	if k.NoDPD {
		out.Life.DPD = 0
	}
	out.Life.OnDemand, out.ForceEncap, out.Mobike = k.DPDOnDemand, k.ForceEncap, k.Mobike
	out.AuthLocal, out.AuthRemote = k.AuthLocal, k.AuthRemote
	if k.AuthLocal == "" || k.AuthRemote == "" {
		return fail("authentication local and authentication remote are both needed")
	}
	if !template && (k.VirtualTemplate != 0 || k.AuthRemote == ikeAuthEAP) {
		return fail("it is for clients of a virtual-template, not for a tunnel")
	}
	if isCertAuth(k.AuthLocal) || isCertAuth(k.AuthRemote) {
		if k.TrustPoint == "" {
			return fail("certificate authentication needs pki trustpoint")
		}
		if c.trustPoint(k.TrustPoint) == nil {
			return fail("no crypto pki trustpoint %s", k.TrustPoint)
		}
		out.TrustPoint = k.TrustPoint
	}
	if k.Identity != "" {
		m, err := parseIKEIdent(k.Identity, false)
		if err != nil {
			return fail("identity local: %w", err)
		}
		if m.ID.Type == ikeIDDN && !isCertAuth(k.AuthLocal) {
			return fail("identity local dn needs certificate authentication")
		}
		out.LocalID = m.ID // of a DN the bytes come from the certificate, at run time
	} else if isCertAuth(k.AuthLocal) {
		out.LocalID = ikeID{Type: ikeIDDN}
	}
	for _, s := range k.Match {
		m, err := parseIKEIdent(s, true)
		if err != nil {
			return fail("match identity remote: %w", err)
		}
		out.RemoteIDs = append(out.RemoteIDs, m)
	}
	if out.RemoteIDs == nil && out.Dynamic {
		return fail("peers may come from any address: match identity remote must say which are accepted")
	}
	if out.RemoteIDs == nil {
		out.RemoteIDs = []ikeIDMatch{{ID: ikeAddrID(out.Remote)}}
	}
	if k.AuthLocal == ikeAuthPSK || k.AuthRemote == ikeAuthPSK {
		if k.Keyring == "" {
			return fail("pre-shared keys need keyring local")
		}
		ring, ok := ipsecFind(c.IPsec.Keyrings, k.Keyring, func(k IKEKeyring) string { return k.Name })
		if !ok {
			return fail("no crypto ikev2 keyring %s", k.Keyring)
		}
		if out.Dynamic {
			if out.Ring, err = greRing(ring, k); err != nil {
				return fail("keyring %s: %w", ring.Name, err)
			}
		}
		peer, ok := ring.peerFor(out.Remote, k.Match)
		if !ok && !out.Dynamic {
			return fail("keyring %s has no peer for %s", ring.Name, out.Remote)
		}
		get := func(own string) (secretBytes, error) {
			if own == "" {
				own = peer.Key
			}
			b, err := ikeKeyBytes(own)
			if err != nil {
				return nil, fmt.Errorf("keyring %s peer %s: %w", ring.Name, peer.Name, err)
			}
			return b, nil
		}
		if k.AuthLocal == ikeAuthPSK && !out.Dynamic {
			if out.PSKLocal, err = get(peer.KeyLocal); err != nil {
				return fail("%w", err)
			}
		}
		if k.AuthRemote == ikeAuthPSK && !out.Dynamic {
			if out.PSKRemote, err = get(peer.KeyRemote); err != nil {
				return fail("%w", err)
			}
		}
	}
	out.IKE, err = c.IPsec.proposalsFor(out.VRF, src)
	return err
}

// proposalsFor are the proposals of the first policy that fits the transport VRF and the
// local address, one with an address going first; the built-in ones without a policy.
func (c *IPsecConfig) proposalsFor(vrf, local string) ([]ikePropConf, error) {
	var pol *IKEPolicyConf
	for _, exact := range []bool{true, false} {
		for i, p := range c.Policies {
			if pol == nil && (p.FVRF == "any" || p.FVRF == vrf) && (p.Local != "") == exact && (!exact || p.Local == local) {
				pol = &c.Policies[i]
			}
		}
	}
	if pol == nil {
		return ikeDefaultProposals, nil
	}
	if len(pol.Proposals) == 0 {
		return nil, fmt.Errorf("crypto ikev2 policy %s has no proposal", pol.Name)
	}
	var out []ikePropConf
	for _, n := range pol.Proposals {
		p, ok := ipsecFind(c.Proposals, n, func(p IKEProposalConf) string { return p.Name })
		if !ok {
			return nil, fmt.Errorf("crypto ikev2 policy %s: no crypto ikev2 proposal %s", pol.Name, n)
		}
		x, err := p.compile()
		if err != nil {
			return nil, fmt.Errorf("crypto ikev2 proposal %s: %w", n, err)
		}
		out = append(out, x)
	}
	return out, nil
}

// ipsecConns resolves every protected tunnel.
func ipsecConns(c *Config) ([]ikeConnConf, error) {
	ids := ipsecIfIDs(c)
	var out []ikeConnConf
	profile := map[string]string{}
	for _, ic := range c.protectedIfaces() {
		if !ic.GRE.protected() {
			continue
		}
		profile[ic.Name] = ic.GRE.Protection
		x, err := ipsecConn(c, ic, ids[ic.Name])
		if err != nil {
			return nil, fmt.Errorf("interface %s: tunnel protection: %w", ic.Name, err)
		}
		out = append(out, x)
	}
	if err := validateAccess(c, out); err != nil {
		return nil, err
	}
	_, maps, err := cryptoMaps(c)
	if err != nil {
		return nil, err
	}
	return append(mergeShared(out, profile), maps...), nil
}

func (g ikeGlobals) of(c *IPsecConfig) ikeGlobals {
	g = ikeGlobals{CookieAt: ikeCookieAt, Keepalive: ikeNATKeepalive, FragSize: ipsecFragMTU - 52}
	if c == nil {
		return g
	}
	if c.NATKeepalive != 0 {
		g.Keepalive = time.Duration(c.NATKeepalive) * time.Second
	}
	if c.Fragmentation != nil {
		g.FragSize = 0
		if *c.Fragmentation != 0 {
			g.FragSize = *c.Fragmentation - 52 // IPv6, UDP and the non-ESP marker
		}
	}
	if c.CookieAt != nil {
		g.CookieAt = *c.CookieAt
	}
	return g
}

func validateIPsec(c *Config) error {
	c.IPsec.sortMaps()
	type path struct{ vrf, src, dst string }
	seen := map[path]InterfaceConf{}
	for _, ic := range c.protectedIfaces() {
		g := ic.GRE
		if g == nil {
			continue
		}
		if !g.protected() {
			continue
		}
		if g.greProtected() && g.Mode != modeL2TPUDP {
			if err := validateGREProtection(c, ic); err != nil {
				return err
			}
		}
		switch {
		case g.greProtected():
		case g.ProtectionShared:
			return fmt.Errorf("interface %s: \"tunnel protection ... shared\" is for GRE tunnels", ic.Name)
		case g.Protection == "":
			return fmt.Errorf("interface %s: tunnel mode %s needs \"tunnel protection ipsec profile NAME\"", ic.Name, g.mode().words)
		case g.TTL != 0 || g.TOS != 0:
			return fmt.Errorf("interface %s: tunnel mode %s sets the outer TTL itself and copies the DSCP: remove \"tunnel ttl\" and \"tunnel tos\"", ic.Name, g.mode().words)
		case g.Source == "":
			return fmt.Errorf("interface %s: tunnel mode %s needs a tunnel source", ic.Name, g.mode().words)
		}
		if a, err := netip.ParseAddr(g.Destination); err == nil && a.IsLinkLocalUnicast() {
			return fmt.Errorf("interface %s: tunnel mode %s: the tunnel destination cannot be a link-local address", ic.Name, g.mode().words)
		}
		src := g.Source
		if a, err := g.resolveSource(c.Interfaces); err == nil {
			src = a
		}
		id := path{g.VRF, src, g.Destination}
		if o, ok := seen[id]; ok {
			if !g.greProtected() || !o.GRE.greProtected() || (g.Mode == modeL2TPUDP) != (o.GRE.Mode == modeL2TPUDP) {
				return fmt.Errorf("interfaces %s and %s are IPsec tunnels between the same addresses", o.Name, ic.Name)
			}
			if !g.ProtectionShared || !o.GRE.ProtectionShared || g.Protection != o.GRE.Protection {
				return fmt.Errorf("interfaces %s and %s are protected between the same addresses: use one profile with \"shared\" on both", o.Name, ic.Name)
			}
		}
		seen[id] = ic
	}
	if err := c.IPsec.validate(); err != nil {
		return err
	}
	conns, err := ipsecConns(c)
	if err != nil {
		return err
	}
	return validateCryptoMaps(c, conns) // cmap_config.go
}

// validate checks what is wrong whether it is used or not.
func (c *IPsecConfig) validate() error {
	if c == nil {
		return nil
	}
	names := map[string]bool{}
	name := func(kind, n string) error {
		if n == "" || strings.ContainsAny(n, " \t\r\n!") {
			return fmt.Errorf("%s: bad name %q", kind, n)
		}
		if names[kind+" "+n] {
			return fmt.Errorf("%s %s is defined twice", kind, n)
		}
		names[kind+" "+n] = true
		return nil
	}
	between := func(what string, v, lo, hi int) error {
		if v != 0 && (v < lo || v > hi) {
			return fmt.Errorf("%s must be %d-%d", what, lo, hi)
		}
		return nil
	}
	for _, p := range c.Proposals {
		if err := name("crypto ikev2 proposal", p.Name); err != nil {
			return err
		}
		if _, err := p.compile(); err != nil && strings.HasPrefix(err.Error(), "unknown") {
			return fmt.Errorf("crypto ikev2 proposal %s: %w", p.Name, err)
		}
	}
	for _, p := range c.Policies {
		if err := name("crypto ikev2 policy", p.Name); err != nil {
			return err
		}
		if _, err := netip.ParseAddr(p.Local); p.Local != "" && err != nil {
			return fmt.Errorf("crypto ikev2 policy %s: bad local address %q", p.Name, p.Local)
		}
	}
	for _, k := range c.Keyrings {
		if err := name("crypto ikev2 keyring", k.Name); err != nil {
			return err
		}
		for _, p := range k.Peers {
			who := "crypto ikev2 keyring " + k.Name + " peer"
			if err := name(who, p.Name); err != nil {
				return err
			}
			if p.Address != "" {
				if _, err := ikePeerPrefix(p.Address); err != nil {
					return fmt.Errorf("%s %s: bad address: %w", who, p.Name, err)
				}
			}
			if p.Identity != "" {
				if _, err := parseIKEIdent(p.Identity, true); err != nil {
					return fmt.Errorf("%s %s: %w", who, p.Name, err)
				}
			}
			for _, s := range []string{p.Key, p.KeyLocal, p.KeyRemote} {
				if _, err := ikeKeyBytes(s); s != "" && err != nil {
					return fmt.Errorf("%s %s: %w", who, p.Name, err)
				}
			}
		}
	}
	for _, p := range c.IKEProfiles {
		who := "crypto ikev2 profile"
		if err := name(who, p.Name); err != nil {
			return err
		}
		who += " " + p.Name
		for _, a := range []string{p.AuthLocal, p.AuthRemote} {
			if a != "" && a != ikeAuthPSK && !isCertAuth(a) && (a != ikeAuthEAP || p.AuthLocal == a) {
				return fmt.Errorf("%s: unknown authentication %q", who, a)
			}
		}
		if err := p.checkAccess(); err != nil {
			return fmt.Errorf("%s: %w", who, err)
		}
		for _, m := range p.Match {
			if _, err := parseIKEIdent(m, true); err != nil {
				return fmt.Errorf("%s: %w", who, err)
			}
		}
		if p.Identity != "" {
			if _, err := parseIKEIdent(p.Identity, false); err != nil {
				return fmt.Errorf("%s: %w", who, err)
			}
		}
		if err := errors.Join(between(who+": lifetime", p.Lifetime, 120, 86400), between(who+": dpd", p.DPD, 10, 3600), between(who+": dpd retry", p.DPDRetry, 2, 60)); err != nil {
			return err
		}
	}
	for _, p := range c.AuthPolicies {
		if err := name("crypto ikev2 authorization policy", p.Name); err != nil {
			return err
		}
		if err := p.validate(); err != nil {
			return err
		}
	}
	for _, t := range c.TransformSets {
		if err := name("crypto ipsec transform-set", t.Name); err != nil {
			return err
		}
		if _, err := t.compile(); err != nil {
			return fmt.Errorf("crypto ipsec transform-set %s: %w", t.Name, err)
		}
	}
	for _, p := range c.Profiles {
		who := "crypto ipsec profile"
		if err := name(who, p.Name); err != nil {
			return err
		}
		who += " " + p.Name
		if err := p.IPsecParams.check(who); err != nil {
			return err
		}
	}
	if err := c.checkMaps(name); err != nil { // cmap_config.go
		return err
	}
	if err := c.checkGKM(name); err != nil { // gkm_config.go
		return err
	}
	if c.Fragmentation != nil {
		if err := between("crypto ikev2 fragmentation mtu", *c.Fragmentation, 576, 1500); err != nil {
			return err
		}
	}
	if c.CookieAt != nil && (*c.CookieAt < 0 || *c.CookieAt > 1000) {
		return errors.New("crypto ikev2 cookie-challenge must be 0-1000")
	}
	return between("crypto ikev2 nat keepalive", c.NATKeepalive, 10, 3600)
}

// check checks the values whether they are used or not.
func (p IPsecParams) check(who string) error {
	if _, ok := ikeGroups[uint16(p.PFS)]; p.PFS != 0 && (!ok || p.PFS > 0xffff) {
		return fmt.Errorf("%s: Diffie-Hellman group %d is not supported", who, p.PFS)
	}
	if p.Lifetime != 0 && (p.Lifetime < 120 || p.Lifetime > 2592000) {
		return fmt.Errorf("%s: lifetime must be 120-2592000", who)
	}
	if p.Kilobytes != 0 && (p.Kilobytes < 2560 || p.Kilobytes > 1<<32-1) {
		return fmt.Errorf("%s: lifetime kilobytes must be 2560-4294967295", who)
	}
	if p.Replay != nil && *p.Replay != 0 && (*p.Replay < 32 || *p.Replay > xfrmReplayMax) {
		return fmt.Errorf("%s: replay window-size must be 32-%d", who, xfrmReplayMax)
	}
	return nil
}

// ipsecMTU is the largest inner packet that always fits an outer MTU: with every cipher
// the tunnel may negotiate, and with the UDP header that NAT traversal adds.
func ipsecMTU(outer int, outer6 bool, esp []ikePropConf) int {
	best := outer
	for _, p := range esp {
		for _, e := range p.Encr {
			room := outer - 20 - 8 - 8 // IP, UDP, SPI and sequence number
			if outer6 {
				room -= 20
			}
			block := 4
			if e.aead() {
				room -= 8 + 16
			} else {
				block = 16
				icv := 0
				for _, i := range p.Integ {
					icv = max(icv, integKeyLen(i)/2)
				}
				room -= 16 + icv
			}
			best = min(best, room/block*block-2) // pad length and next header
		}
	}
	return best
}

// ipsecWarnings are about configurations that work and are weak.
func ipsecWarnings(c *Config) []string {
	var out []string
	if c.IPsec == nil {
		return nil
	}
	for _, k := range c.IPsec.Keyrings {
		for _, p := range k.Peers {
			for _, s := range []string{p.Key, p.KeyLocal, p.KeyRemote} {
				if b, err := ikeKeyBytes(s); err == nil && len(b) < ipsecMinPSK {
					out = append(out, fmt.Sprintf("crypto ikev2 keyring %s peer %s: the pre-shared key has only %d characters; who records a negotiation with a peer it impersonates can try keys offline", k.Name, p.Name, len(b)))
					break
				}
			}
		}
	}
	return append(append(out, warnUserAccess(c)...), c.IPsec.cryptoMapWarnings()...)
}

// ipsecSourceIface says whether a tunnel source names an interface of the configuration
// or one that a client creates or addresses, whose address is found at run time.
func ipsecSourceIface(c *Config, name string) bool {
	return slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name }) ||
		slices.ContainsFunc(c.PPPoE, func(p PPPoEConfig) bool { return p.Interface == name }) ||
		c.WAN != nil && c.WAN.Interface == name
}
