package main

// IOS grammar and rendering of the PKI (pki.go):
//
//	crypto pki trustpoint NAME
//	 enrollment selfsigned | terminal | trustpoint ISSUER
//	 subject-name CN=router.example.net,O=Example
//	 subject-alt-name router.example.net
//	 subject-alt-name 192.0.2.1
//	 validity 730
//	 revocation-check crl ocsp none     (the first that answers counts)
//	 ocsp url http://...   crl query http://...
//	 enrollment protocol acme url URL | authentication ... (as on ASA; acme_run.go)
//	 auto-enroll [PERCENT]
//	 vrf NAME
//	 source interface IF
//	 rsakeypair LABEL [2048|3072|4096]   or   eckeypair LABEL [256|384]
//	crypto pki certificate chain NAME
//	 certificate self-signed 01 | certificate SERIAL | certificate ca SERIAL
//	  30820122 300D0609 ...      (DER in hex, as IOS prints it)
//	  quit
//	ip http secure-trustpoint NAME
//
// "validity" and "enrollment trustpoint" are not IOS commands: IOS has no lifetime for
// a self-signed trustpoint and issues local certificates through a CA server.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const (
	modePKITrustPoint = "config-ca-trustpoint"
	modePKIChain      = "config-cert-chain"
	modePKICert       = "config-pubkey"
)

// iosPKI is the parser's position in the PKI blocks.
type iosPKI struct {
	tp  string // current trustpoint or certificate chain
	ca  int    // -1: the router's certificate, else the index in CACertificates
	hex string // hex of the current certificate so far
}

func (b *iosB) pkiTP(name string) *TrustPoint {
	if b.c.PKI == nil {
		b.c.PKI = &PKIConfig{}
	}
	if tp := b.c.trustPoint(name); tp != nil {
		return tp
	}
	b.c.PKI.TrustPoints = append(b.c.PKI.TrustPoints, TrustPoint{Name: name})
	return &b.c.PKI.TrustPoints[len(b.c.PKI.TrustPoints)-1]
}

func addPKIGrammar(g map[string]*cliNode) {
	modePrompt[modePKITrustPoint] = "ca-trustpoint"
	modePrompt[modePKIChain] = "config-cert-chain"
	modePrompt[modePKICert] = "config-pubkey"
	crypto := childNamed(g[modeGlobal], "crypto")
	if crypto == nil {
		crypto = kw("crypto", "Encryption module")
		g[modeGlobal].children = append(g[modeGlobal].children, crypto)
	}
	crypto.children = append(crypto.children, kw("pki", "Public Key components",
		kw("trustpoint", "Define a CA trustpoint",
			param("WORD", "Trustpoint name").enter(modePKITrustPoint).set(func(b *iosB, t []string) error {
				b.pki.tp = t[3]
				b.pkiTP(t[3])
				return nil
			})),
		kw("certificate", "Actions on certificates",
			kw("chain", "Certificate chain of a trustpoint",
				param("WORD", "Trustpoint name").enter(modePKIChain).set(func(b *iosB, t []string) error {
					if b.c.trustPoint(t[4]) == nil {
						return fmt.Errorf("define crypto pki trustpoint %s first", t[4])
					}
					b.pki.tp = t[4]
					return nil
				})))))

	set := func(f func(tp *TrustPoint, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(b.pkiTP(b.pki.tp), t) }
	}
	keyPair := func(tp *TrustPoint, kind string, t []string) {
		tp.KeyType, tp.KeyPair, tp.KeySize = kind, t[1], 0
		if kind == keyKindRSA {
			tp.KeyType = ""
		}
		if tp.KeyPair == tp.Name {
			tp.KeyPair = ""
		}
		if len(t) > 2 {
			tp.KeySize = atoi(t[2])
		}
	}
	g[modePKITrustPoint] = kw("", "",
		kw("enrollment", "Enrollment parameters",
			kw("selfsigned", "Sign the certificate with the trustpoint's own key").set(set(func(tp *TrustPoint, _ []string) error {
				tp.Enrollment, tp.Issuer, tp.ACME = "selfsigned", "", nil
				return nil
			})),
			kw("terminal", "Print a request; import the signed certificate").set(set(func(tp *TrustPoint, _ []string) error {
				tp.Enrollment, tp.Issuer, tp.ACME = "", "", nil
				return nil
			})),
			kw("trustpoint", "Issue the certificate with another trustpoint's key (a local CA)",
				param("WORD", "Issuing trustpoint").set(set(func(tp *TrustPoint, t []string) error {
					tp.Enrollment, tp.Issuer, tp.ACME = "trustpoint", t[2], nil
					return nil
				}))),
			kw("protocol", "Enrollment protocol", kw("acme", "ACME (RFC 8555), such as Let's Encrypt", acmeNodes(set)...))),
		kw("auto-enroll", "Enroll and renew without being asked",
			param("<10-95>", "Percent of the certificate's lifetime after which it is renewed (default 66)").set(set(func(tp *TrustPoint, t []string) error {
				tp.AutoEnroll = atoi(t[1])
				return nil
			}))).set(set(func(tp *TrustPoint, _ []string) error {
			tp.AutoEnroll = autoEnrollDefault
			return nil
		})),
		pkiVRFNode(set),
		kw("source", "Source of the connections to the ACME server and for CRLs and OCSP", kw("interface", "Interface whose address is used",
			interfaceParam("Interface name").set(set(func(tp *TrustPoint, t []string) error {
				tp.SourceIface = t[2]
				return nil
			})))),
		kw("subject-name", "Subject name",
			param("LINE", "CN=name,O=org,OU=unit,L=city,ST=state,C=country").set(set(func(tp *TrustPoint, t []string) error {
				tp.SubjectName = t[1]
				return nil
			}))),
		kw("subject-alt-name", "Subject alternative name",
			param("WORD", "DNS name or IP address").set(set(func(tp *TrustPoint, t []string) error {
				if !slices.Contains(tp.SubjectAltNames, t[1]) {
					tp.SubjectAltNames = append(tp.SubjectAltNames, t[1])
				}
				return nil
			})).many()),
		kw("validity", "Days a certificate this router signs is valid (default 365)",
			param("<1-36500>", "Days").set(set(func(tp *TrustPoint, t []string) error {
				tp.ValidityDays = atoi(t[1])
				return nil
			}))),
		kw("revocation-check", "Whether a peer's certificate has been revoked (default: not checked)",
			param("WORD", "crl, ocsp or none (accept), in the order they are tried").set(set(func(tp *TrustPoint, t []string) error {
				tp.Revocation = slices.Clone(t[1:])
				return tp.validateRevocation()
			})).key(1).repeat()),
		kw("ocsp", "Online certificate status protocol",
			kw("url", "Responder, instead of the one in the certificates", param("WORD", "http://...").set(set(func(tp *TrustPoint, t []string) error {
				tp.OCSPURL = t[2]
				return tp.validateRevocation()
			})))),
		kw("crl", "Certificate revocation list",
			kw("query", "Where to get it, instead of what the certificates say", param("WORD", "http://...").set(set(func(tp *TrustPoint, t []string) error {
				tp.CRLURL = t[2]
				return tp.validateRevocation()
			})))),
		kw("rsakeypair", "RSA key pair of this trustpoint",
			param("WORD", "Key label",
				param("<2048-4096>", "Modulus: 2048, 3072 or 4096").set(set(func(tp *TrustPoint, t []string) error {
					keyPair(tp, keyKindRSA, t)
					return nil
				}))).set(set(func(tp *TrustPoint, t []string) error {
				keyPair(tp, keyKindRSA, t)
				return nil
			})).key(1)),
		kw("eckeypair", "EC key pair of this trustpoint",
			param("WORD", "Key label",
				param("<256-384>", "Key size: 256 or 384").set(set(func(tp *TrustPoint, t []string) error {
					keyPair(tp, keyKindEC, t)
					return nil
				}))).set(set(func(tp *TrustPoint, t []string) error {
				keyPair(tp, keyKindEC, t)
				return nil
			})).key(1)))

	cert := func(ca bool) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			tp := b.pkiTP(b.pki.tp)
			b.pki.hex, b.pki.ca = "", -1
			if ca {
				b.pki.ca = len(tp.CACertificates)
				tp.CACertificates = append(tp.CACertificates, "")
			} else if tp.Certificate != "" {
				return fmt.Errorf("certificate chain %s: a second router certificate", tp.Name)
			}
			return nil
		}
	}
	g[modePKIChain] = kw("", "",
		kw("certificate", "Certificate in hex",
			kw("ca", "CA certificate", param("WORD", "Serial number").enter(modePKICert).set(cert(true))),
			kw("self-signed", "Self-signed router certificate", param("WORD", "Serial number").enter(modePKICert).set(cert(false))),
			param("WORD", "Serial number of the router certificate").enter(modePKICert).set(cert(false))))
	g[modePKICert] = kw("", "",
		kw("quit", "End of the certificate").set(func(*iosB, []string) error { return nil }),
		param("LINE", "Certificate data in hex").set(func(b *iosB, t []string) error {
			h := strings.ReplaceAll(t[0], " ", "")
			if _, err := hex.DecodeString(h); err != nil {
				return fmt.Errorf("certificate data must be hex")
			}
			b.pki.hex += h
			der, _ := hex.DecodeString(b.pki.hex)
			tp := b.pkiTP(b.pki.tp)
			if b.pki.ca < 0 {
				tp.Certificate = base64.StdEncoding.EncodeToString(der)
			} else {
				tp.CACertificates[b.pki.ca] = base64.StdEncoding.EncodeToString(der)
			}
			return nil
		}).many())

	// ip http secure-trustpoint NAME
	for _, n := range g[modeGlobal].children {
		if n.word == "ip" && !n.param {
			if h := childNamed(n, "http"); h != nil {
				h.children = append(h.children, kw("secure-trustpoint", "Trustpoint of the HTTPS server's certificate",
					param("WORD", "Trustpoint name").set(func(b *iosB, t []string) error {
						if b.c.Web == nil {
							b.c.Web = &WebConfig{}
						}
						b.c.Web.TrustPoint = t[3]
						return nil
					})))
			}
			break
		}
	}
}

type pkiSet = func(func(tp *TrustPoint, t []string) error) func(b *iosB, t []string) error

func pkiVRFNode(set pkiSet) *cliNode {
	n := param("WORD", "VRF name").set(set(func(tp *TrustPoint, t []string) error {
		tp.VRF = t[1]
		return nil
	}))
	n.vrfArg = true
	return kw("vrf", "VRF of the connections to the ACME server, of its http01 requests, and of the ones for CRLs and OCSP", n)
}

// acmeNodes are the parameters after "enrollment protocol acme".
func acmeNodes(set pkiSet) []*cliNode {
	f := func(f func(a *ACMEConfig, t []string)) func(b *iosB, t []string) error {
		return set(func(tp *TrustPoint, t []string) error {
			tp.Enrollment, tp.Issuer = "acme", ""
			if tp.ACME == nil {
				tp.ACME = &ACMEConfig{}
			}
			f(tp.ACME, t[3:])
			return nil
		})
	}
	dns := func(a *ACMEConfig, t []string) {
		a.Auth, a.DDNSMethod, a.DNSDelay = "dns01", t[2], 0
		if len(t) > 4 {
			a.DNSDelay = atoi(t[4])
		}
	}
	return []*cliNode{
		kw("url", "The CA's ACME directory",
			kw("letsencrypt", "Let's Encrypt, production").set(f(func(a *ACMEConfig, _ []string) { a.URL = acmeLetsEncrypt })),
			param("URL", "https://HOST/PATH").set(f(func(a *ACMEConfig, t []string) { a.URL = t[1] }))),
		kw("authentication", "How the CA validates the names",
			kw("http01", "The CA connects to TCP port 80 of the router (default)").set(f(func(a *ACMEConfig, _ []string) {
				a.Auth, a.DDNSMethod, a.DNSDelay = "", "", 0
			})),
			kw("dns01", "The router writes a TXT record with RFC 2136 updates",
				param("WORD", "ip ddns update method with DDNS parameters",
					kw("delay", "Time for the zone's secondaries to follow", param("<1-3600>", "Seconds (default 15)").set(f(dns)))).set(f(dns)))),
		kw("contact", "Mail address of the account", param("EMAIL", "Mail address").set(f(func(a *ACMEConfig, t []string) { a.Contact = t[1] }))),
		kw("eab", "External account binding, for CAs that ask for one",
			param("KEY-ID", "Key identifier", param("KEY", "MAC key in base64url").set(f(func(a *ACMEConfig, t []string) {
				a.EABKeyID, a.EABKey = t[1], t[2]
			})))),
		kw("terms-of-service", "The CA's terms of service",
			kw("agreed", "I have read and accept them").set(f(func(a *ACMEConfig, _ []string) { a.AgreeTerms = true }))),
		kw("ca-trustpoint", "CA certificates that verify the ACME server (default: the system's)",
			param("WORD", "Trustpoint name").set(f(func(a *ACMEConfig, t []string) { a.CATrustPoint = t[1] }))),
	}
}

func renderACME(tp TrustPoint, w func(int, string, ...any)) {
	if a := tp.ACME; a != nil {
		p := func(format string, args ...any) { w(1, "enrollment protocol acme "+format, args...) }
		if a.URL != "" {
			p("url %s", a.URL)
		}
		if a.Auth == "dns01" {
			l := "dns01 " + a.DDNSMethod
			if a.DNSDelay != 0 {
				l += fmt.Sprintf(" delay %d", a.DNSDelay)
			}
			p("authentication %s", l)
		}
		if a.Contact != "" {
			p("contact %s", a.Contact)
		}
		if a.EABKeyID != "" {
			p("eab %s %s", a.EABKeyID, a.EABKey)
		}
		if a.AgreeTerms {
			p("terms-of-service agreed")
		}
		if a.CATrustPoint != "" {
			p("ca-trustpoint %s", a.CATrustPoint)
		}
	}
	switch tp.AutoEnroll {
	case 0:
	case autoEnrollDefault:
		w(1, "auto-enroll")
	default:
		w(1, "auto-enroll %d", tp.AutoEnroll)
	}
	if tp.VRF != "" {
		w(1, "vrf %s", tp.VRF)
	}
	if tp.SourceIface != "" {
		w(1, "source interface %s", tp.SourceIface)
	}
}

// hexLines prints DER as IOS does: groups of 4 bytes, 32 bytes a line.
func hexLines(der []byte) []string {
	var out []string
	for i := 0; i < len(der); i += 32 {
		end := min(i+32, len(der))
		var groups []string
		for j := i; j < end; j += 4 {
			groups = append(groups, strings.ToUpper(hex.EncodeToString(der[j:min(j+4, end)])))
		}
		out = append(out, strings.Join(groups, " "))
	}
	return out
}

// certSerial is a certificate's serial number for the chain's "certificate" line.
func pkiChainSerial(b64der string) string {
	c, err := derCert(b64der)
	if err != nil {
		return "00"
	}
	s := strings.ToUpper(hex.EncodeToString(c.SerialNumber.Bytes()))
	switch {
	case s == "":
		s = "00"
	case s == "CA": // would read as the keyword
		s = "00CA"
	}
	return s
}

func renderPKI(c *Config, w func(int, string, ...any), sep func()) {
	if c.PKI == nil {
		return
	}
	for _, tp := range c.PKI.TrustPoints {
		w(0, "crypto pki trustpoint %s", tp.Name)
		switch tp.Enrollment {
		case "selfsigned":
			w(1, "enrollment selfsigned")
		case "trustpoint":
			w(1, "enrollment trustpoint %s", tp.Issuer)
		}
		renderACME(tp, w)
		if tp.SubjectName != "" {
			w(1, "subject-name %s", tp.SubjectName)
		}
		for _, s := range tp.SubjectAltNames {
			w(1, "subject-alt-name %s", s)
		}
		if tp.ValidityDays != 0 {
			w(1, "validity %d", tp.ValidityDays)
		}
		if tp.KeyPair != "" || tp.KeyType != "" || tp.KeySize != 0 {
			word := "rsakeypair"
			if tp.KeyType == keyKindEC {
				word = "eckeypair"
			}
			line := word + " " + tp.keyLabel()
			if tp.KeySize != 0 {
				line += fmt.Sprintf(" %d", tp.KeySize)
			}
			w(1, "%s", line)
		}
		if len(tp.Revocation) > 0 {
			w(1, "revocation-check %s", strings.Join(tp.Revocation, " "))
		}
		if tp.OCSPURL != "" {
			w(1, "ocsp url %s", tp.OCSPURL)
		}
		if tp.CRLURL != "" {
			w(1, "crl query %s", tp.CRLURL)
		}
		sep()
	}
	for _, tp := range c.PKI.TrustPoints {
		if tp.Certificate == "" && len(tp.CACertificates) == 0 {
			continue
		}
		w(0, "crypto pki certificate chain %s", tp.Name)
		block := func(head, b64der string) {
			der, _ := base64.StdEncoding.DecodeString(b64der)
			w(1, "%s %s", head, pkiChainSerial(b64der))
			for _, l := range hexLines(der) {
				w(2, "%s", l)
			}
			w(2, "quit")
		}
		if tp.Certificate != "" {
			head := "certificate"
			if c, err := derCert(tp.Certificate); err == nil && bytes.Equal(c.RawIssuer, c.RawSubject) {
				head = "certificate self-signed"
			}
			block(head, tp.Certificate)
		}
		for _, ca := range tp.CACertificates {
			block("certificate ca", ca)
		}
		sep()
	}
}
