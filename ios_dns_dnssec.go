package main

// IOS grammar and rendering of DNSSEC validation: "ip dns dnssec validate",
// "ip dns dnssec trust-anchor ZONE ds|dnskey ...", "ip dns dnssec
// negative-trust-anchor DOMAIN" (dns_dnssec_config.go has the model).

import (
	"slices"
	"strings"
)

func dnssecNode(set func(what string, f func(d *DNSConfig, t []string)) func(b *iosB, t []string) error) *cliNode {
	sec := func(d *DNSConfig) *DNSSECConfig {
		if d.DNSSEC == nil {
			d.DNSSEC = &DNSSECConfig{}
		}
		return d.DNSSEC
	}
	anchor := func(d *DNSConfig, t []string) {
		// ip dns dnssec trust-anchor ZONE ds TAG ALG DTYPE DIGEST
		// ip dns dnssec trust-anchor ZONE dnskey FLAGS PROTO ALG KEY
		a := DNSSECAnchor{Zone: dnssecZoneName(t[4]), Type: t[5]}
		if a.Type == "ds" {
			a.KeyTag, a.Algorithm, a.DigestType, a.Digest = atoi(t[6]), atoi(t[7]), atoi(t[8]), strings.ToUpper(t[9])
		} else {
			a.Flags, a.Protocol, a.Algorithm, a.PublicKey = atoi(t[6]), atoi(t[7]), atoi(t[8]), t[9]
		}
		s := sec(d)
		if !slices.Contains(s.TrustAnchors, a) {
			s.TrustAnchors = append(s.TrustAnchors, a)
		}
	}
	return kw("dnssec", "DNSSEC validation (RFC 4033-4035)",
		kw("validate", "Validate answers: AD when secure, SERVFAIL when bogus").
			set(set("ip dns dnssec validate", func(d *DNSConfig, _ []string) { sec(d).Validate = true })),
		kw("trust-anchor", "Trusted key of a zone (an anchor for the root replaces the built-in IANA root keys)",
			param("WORD", "Zone (. for the root)",
				kw("ds", "Delegation signer record",
					param("<0-65535>", "Key tag", param("<1-255>", "Algorithm", param("<1-255>", "Digest type (2 SHA-256, 4 SHA-384)",
						param("WORD", "Digest (hexadecimal)").set(set("ip dns dnssec trust-anchor", anchor)).many())))),
				kw("dnskey", "Public key record",
					param("<0-65535>", "Flags (257 for a key-signing key)", param("<0-255>", "Protocol (3)", param("<1-255>", "Algorithm",
						param("WORD", "Public key (base64, no spaces)").set(set("ip dns dnssec trust-anchor", anchor)).many())))))),
		kw("negative-trust-anchor", "Do not validate a domain and the names below it (RFC 7646)",
			param("WORD", "Domain").set(set("ip dns dnssec negative-trust-anchor", func(d *DNSConfig, t []string) {
				s := sec(d)
				s.NegativeAnchors = appendUnique(s.NegativeAnchors, dnssecZoneName(t[4]))
			})).many()))
}

func renderDNSSEC(w func(int, string, ...any), s *DNSSECConfig) {
	if s == nil {
		return
	}
	if s.Validate {
		w(0, "ip dns dnssec validate")
	}
	for _, a := range s.TrustAnchors {
		if a.Type == "ds" {
			w(0, "ip dns dnssec trust-anchor %s ds %d %d %d %s", a.Zone, a.KeyTag, a.Algorithm, a.DigestType, a.Digest)
		} else {
			w(0, "ip dns dnssec trust-anchor %s dnskey %d %d %d %s", a.Zone, a.Flags, a.Protocol, a.Algorithm, a.PublicKey)
		}
	}
	for _, n := range s.NegativeAnchors {
		w(0, "ip dns dnssec negative-trust-anchor %s", n)
	}
}
