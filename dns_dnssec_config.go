package main

// DNSSEC validation settings of the DNS forwarder: the model ("ip dns dnssec
// ..."), its validation, and the trust anchors compiled for the validator
// (dns_dnssec.go). See docs/dns.md#dnssec.

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// DNSSECConfig is "ip dns dnssec ...".
type DNSSECConfig struct {
	Validate        bool           `json:"validate,omitempty"`               // ip dns dnssec validate
	TrustAnchors    []DNSSECAnchor `json:"trust_anchors,omitempty"`          // ip dns dnssec trust-anchor
	NegativeAnchors []string       `json:"negative_trust_anchors,omitempty"` // ip dns dnssec negative-trust-anchor
}

// DNSSECAnchor is one trust anchor: a DS or a DNSKEY record of a zone.
type DNSSECAnchor struct {
	Zone       string `json:"zone"` // "." for the root
	Type       string `json:"type"` // ds | dnskey
	KeyTag     int    `json:"key_tag,omitempty"`
	Algorithm  int    `json:"algorithm"`
	DigestType int    `json:"digest_type,omitempty"`
	Digest     string `json:"digest,omitempty"` // hex
	Flags      int    `json:"flags,omitempty"`
	Protocol   int    `json:"protocol,omitempty"`
	PublicKey  string `json:"public_key,omitempty"` // base64
}

// dnssecRootAnchors are the IANA root zone KSKs (data.iana.org/root-anchors):
// KSK-2017 and KSK-2024. They are used unless the configuration has an anchor
// for the root.
var dnssecRootAnchors = []DNSSECAnchor{
	{Zone: ".", Type: "ds", KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{Zone: ".", Type: "ds", KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

// dnssecZoneName normalises a zone or domain: lower case, no trailing dot, and
// "." for the root.
func dnssecZoneName(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" {
		return "."
	}
	return s
}

func (a DNSSECAnchor) validate() error {
	if _, err := nameWire(a.Zone); err != nil {
		return fmt.Errorf("trust anchor %s: %v", a.Zone, err)
	}
	if a.Algorithm < 1 || a.Algorithm > 255 {
		return fmt.Errorf("trust anchor %s: algorithm %d out of range", a.Zone, a.Algorithm)
	}
	switch a.Type {
	case "ds":
		if a.KeyTag < 0 || a.KeyTag > 65535 {
			return fmt.Errorf("trust anchor %s: key tag %d out of range", a.Zone, a.KeyTag)
		}
		d, err := hex.DecodeString(a.Digest)
		if err != nil || len(d) == 0 {
			return fmt.Errorf("trust anchor %s: digest is not hexadecimal", a.Zone)
		}
		if want := map[int]int{1: 20, 2: 32, 4: 48}[a.DigestType]; want == 0 {
			return fmt.Errorf("trust anchor %s: digest type %d not supported (1, 2 or 4)", a.Zone, a.DigestType)
		} else if len(d) != want {
			return fmt.Errorf("trust anchor %s: digest type %d needs %d bytes, got %d", a.Zone, a.DigestType, want, len(d))
		}
	case "dnskey":
		if a.Flags < 0 || a.Flags > 65535 || a.Flags&dnskeyFlagZone == 0 {
			return fmt.Errorf("trust anchor %s: flags %d must have the zone key bit (256 or 257)", a.Zone, a.Flags)
		}
		if a.Protocol != 3 {
			return fmt.Errorf("trust anchor %s: protocol must be 3", a.Zone)
		}
		if k, err := base64.StdEncoding.DecodeString(a.PublicKey); err != nil || len(k) == 0 {
			return fmt.Errorf("trust anchor %s: public key is not base64", a.Zone)
		}
	default:
		return fmt.Errorf("trust anchor %s: type must be ds or dnskey", a.Zone)
	}
	return nil
}

func (c *DNSSECConfig) validate() error {
	if c == nil {
		return nil
	}
	for i := range c.TrustAnchors {
		a := &c.TrustAnchors[i]
		a.Zone, a.Digest = dnssecZoneName(a.Zone), strings.ToUpper(a.Digest)
		if err := a.validate(); err != nil {
			return err
		}
	}
	for i, n := range c.NegativeAnchors {
		if _, err := nameWire(n); err != nil {
			return fmt.Errorf("negative trust anchor %q: %v", n, err)
		}
		c.NegativeAnchors[i] = dnssecZoneName(n)
	}
	return nil
}

// dnssecPlan is the compiled validator configuration; nil when not validating.
type dnssecPlan struct {
	anchors map[string]*dnssecAnchorSet // zone key ("" for the root)
	nta     []string                    // zone keys
	builtin bool                        // the root anchors are the built-in ones
}

type dnssecAnchorSet struct {
	zone []byte
	ds   []dsRec
	keys []dnskeyRec
	src  []DNSSECAnchor
}

func compileDNSSEC(c *DNSSECConfig) *dnssecPlan {
	if c == nil || !c.Validate {
		return nil
	}
	p := &dnssecPlan{anchors: map[string]*dnssecAnchorSet{}}
	list := c.TrustAnchors
	rootSet := false
	for _, a := range list {
		if dnssecZoneName(a.Zone) == "." {
			rootSet = true
		}
	}
	if !rootSet {
		p.builtin = true
		list = append(append([]DNSSECAnchor(nil), dnssecRootAnchors...), list...)
	}
	for _, a := range list {
		w, err := nameWire(dnssecZoneName(a.Zone))
		if err != nil {
			continue
		}
		k := nameKey(w)
		s := p.anchors[k]
		if s == nil {
			s = &dnssecAnchorSet{zone: lowerWire(w)}
			p.anchors[k] = s
		}
		s.src = append(s.src, a)
		switch a.Type {
		case "ds":
			d, _ := hex.DecodeString(a.Digest)
			s.ds = append(s.ds, dsRec{Tag: uint16(a.KeyTag), Alg: uint8(a.Algorithm), DigestType: uint8(a.DigestType), Digest: d})
		case "dnskey":
			key, _ := base64.StdEncoding.DecodeString(a.PublicKey)
			rd := binary.BigEndian.AppendUint16(nil, uint16(a.Flags))
			rd = append(rd, uint8(a.Protocol), uint8(a.Algorithm))
			rd = append(rd, key...)
			if k, err := parseDNSKEY(rd); err == nil {
				s.keys = append(s.keys, k)
			}
		}
	}
	for _, n := range c.NegativeAnchors {
		if w, err := nameWire(dnssecZoneName(n)); err == nil {
			p.nta = append(p.nta, nameKey(w))
		}
	}
	sort.Strings(p.nta)
	return p
}

// anchorFor is the deepest trust anchor above or at a name.
func (p *dnssecPlan) anchorFor(name string) *dnssecAnchorSet {
	var best *dnssecAnchorSet
	bestLen := -1
	for k, s := range p.anchors {
		if nameUnder(name, k) && len(k) > bestLen {
			best, bestLen = s, len(k)
		}
	}
	return best
}

// ntaFor is the negative trust anchor that covers a name, or "".
func (p *dnssecPlan) ntaFor(name string) (string, bool) {
	for _, n := range p.nta {
		if nameUnder(name, n) {
			if n == "" {
				return ".", true
			}
			return n, true
		}
	}
	return "", false
}

// dnssecSig is the DNSSEC configuration as text, to see whether it changed.
func dnssecSig(c *DNSConfig) string {
	if c.DNSSEC == nil {
		return ""
	}
	return fmt.Sprint(*c.DNSSEC)
}
