package main

// Exec and show commands of the PKI (pki.go) and of the PPPoE server's sessions
// (pppoe_server.go).

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// readPEMInput reads PEM text from the terminal until a line "quit" (or the end of
// the input), as IOS does after "crypto pki authenticate".
func (c *cliCtx) readPEMInput() (string, error) {
	if c.readLine == nil {
		return "", errors.New("% No terminal input: use url PATH")
	}
	fmt.Fprintln(c.out, "Enter the PEM text. End with a line saying \"quit\".")
	var b strings.Builder
	for {
		l, err := c.readLine("")
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(l) == "quit" {
			break
		}
		b.WriteString(strings.TrimSpace(l) + "\n")
	}
	return b.String(), nil
}

// pemSource is "terminal" or "url PATH" (a file on the router).
func pemSource(f func(c *cliCtx, a []string, pem string) error, prefix ...*cliNode) []*cliNode {
	return append(prefix,
		kw("terminal", "Paste the PEM text").do(func(c *cliCtx, a []string) error {
			text, err := c.readPEMInput()
			if err != nil {
				return err
			}
			return f(c, a, text)
		}),
		kw("url", "Read the PEM text from a file",
			param("PATH", "File on the router").do(func(c *cliCtx, a []string) error {
				if c.hosted != nil { // the daemon would read any file for the user
					return errors.New("files are not read in a restricted session: use terminal")
				}
				b, err := os.ReadFile(a[len(a)-1])
				if err != nil {
					return fmt.Errorf("%% %v", err)
				}
				return f(c, a, string(b))
			})))
}

func pkiQuery(path string, kv ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	return path + "?" + q.Encode()
}

func (c *cliCtx) pkiImport(tp, kind, text string) error {
	var st []PKITrustPointStatus
	if err := c.postJSON(pkiQuery("/api/pki/import", "trustpoint", tp, "kind", kind), text, &st); err != nil {
		return fmt.Errorf("%% %v", err)
	}
	for _, t := range st {
		if t.Name == tp {
			for _, cs := range t.Certs {
				fmt.Fprintf(c.out, "%s certificate accepted: %s, valid until %s\n", strings.ToUpper(cs.Usage[:1])+cs.Usage[1:], cs.Subject, cs.NotAfter)
			}
		}
	}
	fmt.Fprintln(c.out, "Use \"write memory\" to keep the certificates.")
	return nil
}

func (c *cliCtx) pkiEnroll(tp string) error {
	var res PKIEnrollResult
	var acme []ACMEStatus
	if c.get("/api/pki/acme", &acme) == nil && slices.ContainsFunc(acme, func(s ACMEStatus) bool { return s.TrustPoint == tp }) {
		fmt.Fprintln(c.out, "% Asking the CA for a certificate. This can take some minutes; show crypto pki acme tells the state.")
	}
	if err := c.postJSONWithin(acmeAttemptTimeout+time.Minute, pkiQuery("/api/pki/enroll", "trustpoint", tp), "", &res); err != nil {
		return fmt.Errorf("%% %v", err)
	}
	if res.KeyGenerated {
		fmt.Fprintf(c.out, "%% Generated a new key pair for trustpoint %s.\n", tp)
	}
	if res.CSR != "" {
		fmt.Fprintf(c.out, "%% Certificate request for trustpoint %s. Have a CA sign it, then\n%% crypto pki import %s pem terminal\n\n%s", tp, tp, res.CSR)
		return nil
	}
	if cs := res.Certificate; cs != nil {
		fmt.Fprintf(c.out, "%% Certificate installed: %s, issued by %s, valid until %s\n", orStr(cs.Subject, strings.Join(cs.SANs, ", ")), cs.Issuer, cs.NotAfter)
		if !res.Kept {
			fmt.Fprintln(c.out, "% Use \"write memory\" to keep it.")
		}
	}
	return nil
}

func (c *cliCtx) pkiKeyAdd(name, kind, bits, text string) error {
	var k storedKey
	if err := c.postJSON(pkiQuery("/api/pki/keys", "name", name, "kind", kind, "bits", bits), text, &k); err != nil {
		return fmt.Errorf("%% %v", err)
	}
	fmt.Fprintf(c.out, "Key %s stored (%s). SHA-256 fingerprint of the public key: %s\n", name, k.Kind, k.Fingerprint)
	return nil
}

func (c *cliCtx) pkiKeyDelete(name string) error {
	cl, base := c.client(5 * time.Second)
	req, err := http.NewRequest(http.MethodDelete, base+pkiQuery("/api/pki/keys", "name", name), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return errors.New("% " + strings.TrimSpace(string(b)))
	}
	fmt.Fprintf(c.out, "Key %s removed.\n", name)
	return nil
}

// pkiExecNodes are "crypto pki ..." in exec mode.
func pkiExecNodes() *cliNode {
	tp := func(help string, children ...*cliNode) *cliNode { return param("WORD", help, children...) }
	return kw("pki", "Public Key components",
		kw("enroll", "Sign a certificate (selfsigned, trustpoint) or print a request (terminal)",
			tp("Trustpoint name").do(func(c *cliCtx, a []string) error { return c.pkiEnroll(a[0]) })),
		kw("authenticate", "Import the CA certificates of a trustpoint from the terminal",
			tp("Trustpoint name").do(func(c *cliCtx, a []string) error {
				text, err := c.readPEMInput()
				if err != nil {
					return err
				}
				return c.pkiImport(a[0], "ca", text)
			})),
		kw("import", "Import certificates (and a private key) into a trustpoint",
			tp("Trustpoint name",
				kw("pem", "A PEM bundle: the certificate matching the key pair, CA certificates, optionally the key",
					pemSource(func(c *cliCtx, a []string, text string) error { return c.pkiImport(a[0], "pem", text) })...),
				kw("ca", "CA certificates only",
					pemSource(func(c *cliCtx, a []string, text string) error { return c.pkiImport(a[0], "ca", text) })...))),
		kw("export", "Print a trustpoint's certificates",
			tp("Trustpoint name", kw("pem", "PEM format", kw("terminal", "To the terminal").do(func(c *cliCtx, a []string) error {
				text, err := c.getText(pkiQuery("/api/pki/export", "trustpoint", a[0]))
				if err != nil {
					return fmt.Errorf("%% %v", err)
				}
				fmt.Fprint(c.out, text)
				return nil
			})))))
}

// pkiKeyExecNodes extend "crypto key generate|import|zeroize".
func pkiKeyGenerateNodes() []*cliNode {
	return []*cliNode{
		kw("rsa", "RSA key pair for a trustpoint",
			kw("label", "Key label", param("WORD", "Key label",
				kw("modulus", "Key size", param("<2048-4096>", "2048, 3072 or 4096").do(func(c *cliCtx, a []string) error {
					return c.pkiKeyAdd(a[0], keyKindRSA, a[1], "")
				}))).do(func(c *cliCtx, a []string) error { return c.pkiKeyAdd(a[0], keyKindRSA, "2048", "") }))),
		kw("ec", "EC key pair for a trustpoint",
			kw("keysize", "Key size", param("<256-384>", "256 or 384",
				kw("label", "Key label", param("WORD", "Key label").do(func(c *cliCtx, a []string) error {
					return c.pkiKeyAdd(a[1], keyKindEC, a[0], "")
				}))))),
	}
}

func pkiKeyImportNode() *cliNode {
	return kw("pem", "RSA or EC private key in PEM (PKCS#8, PKCS#1 or SEC 1; not encrypted)",
		param("WORD", "Key label", pemSource(func(c *cliCtx, a []string, text string) error { return c.pkiKeyAdd(a[0], "", "", text) })...))
}

func pkiKeyZeroizeNodes() []*cliNode {
	del := param("WORD", "Key label").do(func(c *cliCtx, a []string) error { return c.pkiKeyDelete(a[0]) })
	return []*cliNode{kw("rsa", "RSA key pair", del), kw("ec", "EC key pair", del)}
}

// pkiShowNodes are "show crypto pki ..." and "show crypto key mypubkey".
func pkiShowNodes() *cliNode {
	return kw("pki", "Public Key Infrastructure",
		kw("certificates", "Certificates and their expiry",
			param("WORD", "Trustpoint name").do(func(c *cliCtx, a []string) error { return c.showPKICerts(a[0]) })).
			do(func(c *cliCtx, _ []string) error { return c.showPKICerts("") }),
		kw("crls", "Certificate revocation lists and OCSP answers").do(func(c *cliCtx, _ []string) error { return c.showPKICRLs() }),
		kw("acme", "ACME enrollment: schedule, last attempt, errors",
			param("WORD", "Trustpoint name").do(func(c *cliCtx, a []string) error { return c.showACME(a[0]) })).
			do(func(c *cliCtx, _ []string) error { return c.showACME("") }),
		kw("trustpoints", "Trustpoints, key pairs and users").do(func(c *cliCtx, _ []string) error { return c.showPKITrustPoints() }))
}

func (c *cliCtx) showPKICRLs() error {
	var list []PKIRevocation
	if err := c.get("/api/pki/crls", &list); err != nil {
		return err
	}
	when := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("15:04:05 UTC Jan 2 2006")
	}
	for _, i := range list {
		if i.Method == revokeCRL {
			fmt.Fprintf(c.out, "CRL Issuer Name:\n    %s\n", i.Name)
		} else {
			fmt.Fprintf(c.out, "OCSP answer for:\n    %s\n", i.Name)
		}
		if !i.ThisUpdate.IsZero() {
			fmt.Fprintf(c.out, "    LastUpdate: %s\n    NextUpdate: %s\n    Fetched: %s\n", when(i.ThisUpdate), when(i.NextUpdate), when(i.Fetched))
			if i.Method == revokeCRL {
				fmt.Fprintf(c.out, "    Revoked certificates: %d\n", i.Revoked)
			} else {
				fmt.Fprintf(c.out, "    Status: %s\n", map[bool]string{true: "revoked", false: "good"}[i.Revoked > 0])
			}
		}
		if i.Fetching {
			fmt.Fprintln(c.out, "    Being fetched")
		}
		if i.Error != "" {
			fmt.Fprintf(c.out, "    Last error: %s\n", i.Error)
		}
		fmt.Fprintf(c.out, "    From: %s\n    Trustpoint: %s\n\n", i.URL, i.TrustPoint)
	}
	if len(list) == 0 {
		fmt.Fprintln(c.out, "No CRLs or OCSP answers in the cache")
	}
	return nil
}

func pkiMyPubKeyNode() *cliNode {
	f := func(kind string) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error { return c.showPKIKeys(kind) }
	}
	return kw("mypubkey", "Public keys of the RSA and EC key pairs",
		kw("rsa", "RSA keys").do(f(keyKindRSA)), kw("ec", "EC keys").do(f(keyKindEC))).do(f(""))
}

func (c *cliCtx) showPKICerts(name string) error {
	var st []PKITrustPointStatus
	if err := c.get("/api/pki/trustpoints", &st); err != nil {
		return err
	}
	found := false
	for _, t := range st {
		if name != "" && t.Name != name {
			continue
		}
		found = true
		for _, cs := range t.Certs {
			head := "Certificate"
			if cs.Usage == "ca" {
				head = "CA Certificate"
			}
			fmt.Fprintf(c.out, "%s\n  Status: %s\n  Certificate Serial Number (hex): %s\n", head, cs.Status, cs.Serial)
			fmt.Fprintf(c.out, "  Issuer:\n    %s\n  Subject:\n    %s\n", cs.Issuer, cs.Subject)
			if len(cs.SANs) > 0 {
				fmt.Fprintf(c.out, "  Subject alternative names: %s\n", strings.Join(cs.SANs, ", "))
			}
			fmt.Fprintf(c.out, "  Validity Date:\n    start date: %s\n    end   date: %s\n    days left:  %d\n", cs.NotBefore, cs.NotAfter, cs.DaysLeft)
			fmt.Fprintf(c.out, "  Key: %s\n  SHA-256 fingerprint: %s\n  Associated Trustpoints: %s\n\n", cs.Key, cs.Fingerprint, cs.TrustPoint)
		}
		if t.Error != "" {
			fmt.Fprintf(c.out, "%% Trustpoint %s: %s\n", t.Name, t.Error)
		}
	}
	if name != "" && !found {
		return fmt.Errorf("%% No trustpoint %s", name)
	}
	return nil
}

func (c *cliCtx) showPKITrustPoints() error {
	var st []PKITrustPointStatus
	if err := c.get("/api/pki/trustpoints", &st); err != nil {
		return err
	}
	for _, t := range st {
		leaf, ca := 0, 0
		for _, cs := range t.Certs {
			if cs.Usage == "ca" {
				ca++
			} else {
				leaf++
			}
		}
		fmt.Fprintf(c.out, "Trustpoint %s:\n  Enrollment: %s\n  Key pair: %s (%s)\n  Certificates: %d router, %d CA\n", t.Name, t.Enrollment, t.KeyPair, t.KeyStatus, leaf, ca)
		if len(t.UsedBy) > 0 {
			fmt.Fprintf(c.out, "  Used by: %s\n", strings.Join(t.UsedBy, ", "))
		}
		if t.Error != "" {
			fmt.Fprintf(c.out, "  Error: %s\n", t.Error)
		}
	}
	return nil
}

func (c *cliCtx) showACME(name string) error {
	var st []ACMEStatus
	if err := c.get("/api/pki/acme", &st); err != nil {
		return err
	}
	found := false
	for _, s := range st {
		if name != "" && s.TrustPoint != name {
			continue
		}
		found = true
		line := func(k, v string) {
			if v != "" {
				fmt.Fprintf(c.out, "  %-16s %s\n", k+":", v)
			}
		}
		fmt.Fprintf(c.out, "Trustpoint %s:\n", s.TrustPoint)
		line("Server", s.URL)
		line("Names", strings.Join(s.Names, ", "))
		line("Authentication", s.Authentication)
		line("Account key", s.AccountKey)
		state := s.State
		if s.Detail != "" {
			state += " (" + s.Detail + ")"
		}
		line("Certificate", state)
		line("Issued", s.Issued)
		line("Expires", s.NotAfter)
		if s.AutoEnroll == 0 {
			line("Renewal", "manual (no auto-enroll)")
		} else {
			line("Renewal", fmt.Sprintf("after %d%% of the lifetime", s.AutoEnroll))
		}
		line("In progress", s.Step)
		if s.NextAttempt != "" {
			line("Next attempt", s.NextAttempt+" ("+s.Reason+")")
		}
		line("CA asks to wait", s.WaitUntil)
		line("Last attempt", s.LastTry)
		if s.Failures > 0 {
			line("Failures", fmt.Sprintf("%d in a row", s.Failures))
			line("Last error", s.LastError)
		}
	}
	if name != "" && !found {
		return fmt.Errorf("%% No trustpoint %s with enrollment protocol acme", name)
	}
	if !found {
		fmt.Fprintln(c.out, "No trustpoint uses enrollment protocol acme")
	}
	return nil
}

func (c *cliCtx) showPKIKeys(kind string) error {
	var keys []PKIKeyStatus
	if err := c.get("/api/pki/keys", &keys); err != nil {
		return err
	}
	for _, k := range keys {
		if kind != "" && k.Kind != kind {
			continue
		}
		fmt.Fprintf(c.out, "%% Key pair: %s\n  Type: %s\n  SHA-256 fingerprint: %s\n", k.Name, k.Type, k.Fingerprint)
		if k.UsedBy != "" {
			fmt.Fprintf(c.out, "  Trustpoint: %s\n", k.UsedBy)
		}
		if k.Error != "" {
			fmt.Fprintf(c.out, "  Error: %s\n", k.Error)
		}
		fmt.Fprint(c.out, k.PublicPEM)
	}
	return nil
}

// ---- PPPoE server sessions

func (c *cliCtx) showPPPSessions() error {
	var ss []PPPSession
	if err := c.get("/api/pppoe/sessions", &ss); err != nil {
		return err
	}
	if len(ss) == 0 {
		fmt.Fprintln(c.out, "No PPPoE server sessions")
		return nil
	}
	tw := c.tab()
	fmt.Fprintln(tw, "Device\tPort\tUser\tAddress\tMAC\tUptime")
	for _, s := range ss {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Device, s.Interface, s.User, s.Address, orStr(s.MAC, "-"),
			(time.Duration(s.Uptime) * time.Second).String())
	}
	return tw.Flush()
}

func (c *cliCtx) clearPPPSessions(kv ...string) error {
	var res struct{ Cleared int }
	if err := c.postJSON(pkiQuery("/api/pppoe/sessions/clear", kv...), "", &res); err != nil {
		return fmt.Errorf("%% %v", err)
	}
	fmt.Fprintf(c.out, "Cleared %d PPPoE session(s)\n", res.Cleared)
	return nil
}

func pppoeClearNode() *cliNode {
	return kw("pppoe", "PPPoE server",
		kw("session", "Hang up subscriber sessions",
			kw("all", "Every session").do(func(c *cliCtx, _ []string) error { return c.clearPPPSessions("all", "1") }),
			kw("device", "One session by its PPP device", param("WORD", "pppN").do(func(c *cliCtx, a []string) error {
				return c.clearPPPSessions("device", a[0])
			})),
			kw("username", "Every session of a user", param("WORD", "User name").do(func(c *cliCtx, a []string) error {
				return c.clearPPPSessions("user", a[0])
			}))))
}
