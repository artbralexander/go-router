package main

// Join tokens and the offline tools of issuers and revocation lists (docs/wg-mesh.md, "Add a
// site with a token"). The machine with the root key makes a token; the new site makes its own
// keys, signs them with the token and asks an anchor that has an issuer for its certificate.
// No private key of the site leaves it, and the token itself is never sent.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	tokenPrefix = "bgpmesh1."

	tokSeed   = 1
	tokGrant  = 2
	tokRoot   = 3
	tokAnchor = 4
	tokFlags  = 5
	tokSum    = 6 // last

	tokFlagDirect = 1 // the anchors are discovery-only: the site needs direct-peering

	tokenMaxAnchors = 8
	tokenMaxText    = 4096

	// toolClockSlack: what the offline tools make is good a little earlier than their clock
	// says, for routers whose clock is behind.
	toolClockSlack = 5 * time.Minute
)

var errToken = errors.New("this is no join token, or not all of it")

// wgToken is a secret: whoever has it can join as the site that it names.
type wgToken struct {
	seed    secretKey
	grant   []byte
	Grant   *wgGrant
	Root    ed25519.PublicKey
	Anchors []WGAnchorConf
	Direct  bool
}

func (t *wgToken) key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(t.seed[:]) }

func (t *wgToken) String() string { return "[redacted]" }

func (t *wgToken) text() string {
	b := appendInner(nil, tokSeed, t.seed[:])
	b = appendInner(b, tokGrant, t.grant)
	b = appendInner(b, tokRoot, t.Root)
	for _, a := range t.Anchors {
		addr, _ := netip.ParseAddr(a.Address)
		key, _ := base64.StdEncoding.DecodeString(a.Key)
		v := binary.BigEndian.AppendUint16(nil, uint16(a.Port))
		v = binary.BigEndian.AppendUint16(v, uint16(a.enrollPort()))
		b = appendInner(b, tokAnchor, append(append(v, key...), addrBytes(addr)...))
	}
	flags := byte(0)
	if t.Direct {
		flags = tokFlagDirect
	}
	b = appendInner(b, tokFlags, []byte{flags})
	sum := sha256.Sum256(b)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(appendInner(b, tokSum, sum[:4]))
}

// parseToken reads a token and checks what can be checked without a network.
func parseToken(s string) (_ *wgToken, err error) {
	defer recoverInput("wg-mesh join token", &err)
	s, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	if !ok || len(s) > tokenMaxText {
		return nil, errToken
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errToken
	}
	t, all, seen := &wgToken{}, b, map[uint8]bool{}
	for len(b) >= 3 {
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+l || seen[typ] && typ != tokAnchor {
			return nil, errToken
		}
		seen[typ] = true
		x, before := b[3:3+l], all[:len(all)-len(b)]
		b = b[3+l:]
		switch typ {
		case tokSeed:
			if l != 32 {
				return nil, errToken
			}
			t.seed = secretKey(x)
		case tokGrant:
			t.grant = bytes.Clone(x)
		case tokRoot:
			if l != ed25519.PublicKeySize {
				return nil, errToken
			}
			t.Root = bytes.Clone(x)
		case tokAnchor:
			if l != 36+4 && l != 36+16 || len(t.Anchors) >= tokenMaxAnchors {
				return nil, errToken
			}
			addr, _ := netip.AddrFromSlice(x[36:])
			a := WGAnchorConf{Address: addr.String(), Port: int(binary.BigEndian.Uint16(x)), Key: base64.StdEncoding.EncodeToString(x[4:36])}
			if p := int(binary.BigEndian.Uint16(x[2:])); p != defaultWGEnrollPort {
				a.EnrollPort = p
			}
			if a.Port == 0 || !addr.IsGlobalUnicast() {
				return nil, errToken
			}
			t.Anchors = append(t.Anchors, a)
		case tokFlags:
			if l != 1 {
				return nil, errToken
			}
			t.Direct = x[0]&tokFlagDirect != 0
		case tokSum:
			sum := sha256.Sum256(before)
			if !bytes.Equal(x, sum[:4]) || len(b) != 0 {
				return nil, errToken
			}
			return t, t.check()
		default:
			if typ >= 128 {
				return nil, errors.New("the token is from a later version: upgrade this router")
			}
		}
	}
	return nil, errToken
}

func (t *wgToken) check() error {
	g, tbs, sig, err := parseGrant(t.grant)
	if err != nil {
		return err
	}
	switch {
	case t.Root == nil || t.seed == secretKey{} || len(t.Anchors) == 0:
		return errToken
	case g.RootID != rootKeyID(t.Root) || !ed25519.Verify(t.Root, signedWith(grantContext, tbs), sig):
		return errors.New("the token is not signed by its root")
	case g.Token != [32]byte(t.key().Public().(ed25519.PublicKey)):
		return errToken
	}
	t.Grant = g
	return nil
}

// ---------------------------------------------------------------- tools

func parseSerials(s string) (out []uint64, err error) {
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		n, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("serial %q is not a number", x)
		}
		out = append(out, n)
	}
	return out, nil
}

// issuedSize is how long a certificate gets when an issuer prolongs it.
func issuedSize(rootPart int, joins bool) int {
	n := rootPart + 3 + len(signIssuerCert(wgIssuerCert{}, ed25519.NewKeyFromSeed(make([]byte, 32)))) + 2*(3+8) + 3 + ed25519.SignatureSize
	if joins {
		n += 3 + 8
	}
	return n
}

// readBase64 reads what a tool printed.
func readBase64(in io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(in, 1<<17))
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("expected base64 on standard input: %w", err)
	}
	return b, nil
}

// meshCertTool runs the commands of "bgprouter mesh" that are about issuers, tokens and
// revocation lists. ok is false for all others.
func meshCertTool(args []string, in io.Reader, out io.Writer, now time.Time) (ok bool, err error) {
	if len(args) > 0 && args[0] == "join" {
		return true, meshJoin(args[1:], in, out, now, meshJoinExchange, joinUplink)
	}
	if len(args) < 2 {
		return false, nil
	}
	op := args[0] + " " + args[1]
	f := flag.NewFlagSet("mesh "+op, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("dir", "/etc/bgprouter/keys", "")
	ks := func() *keyStore { return &keyStore{dir: *dir} }
	parse := func(names int, usage string) error {
		if err := f.Parse(args[2:]); err != nil {
			return fmt.Errorf("%v\nusage: bgprouter mesh %s %s", err, op, usage)
		}
		if f.NArg() != names {
			return fmt.Errorf("usage: bgprouter mesh %s %s", op, usage)
		}
		return nil
	}
	b64 := func(b []byte) error {
		_, err := fmt.Fprintln(out, base64.StdEncoding.EncodeToString(b))
		return err
	}
	switch op {
	case "issuer issue":
		root, key := f.String("root", "", ""), f.String("key", "", "")
		serial := f.Uint64("serial", 0, "")
		valid, life := f.Duration("valid", 365*24*time.Hour, ""), f.Duration("lifetime", defaultIssuerLifetime, "")
		if err := parse(0, "-root NAME -serial N -key PUBLIC-KEY [-valid 8760h] [-lifetime 720h] [-dir DIR]"); err != nil {
			return true, err
		}
		if *serial == 0 || !validB64Key(*key) {
			return true, errors.New("give a serial that no certificate has, and the issuer's public key")
		}
		if *life < issuerMinLifetime || *life > issuerMaxLifetime || *valid < *life {
			return true, errors.New("-lifetime is how long a renewed certificate lasts: 1m to 8760h, and at most -valid")
		}
		r, err := ks().signingKey(*root)
		if err != nil {
			return true, err
		}
		pub, _ := base64.StdEncoding.DecodeString(*key)
		if bytes.Equal(pub, r.Public().(ed25519.PublicKey)) {
			return true, errors.New("the issuer needs a key of its own: the root key must never be on an anchor")
		}
		return true, b64(signIssuerCert(wgIssuerCert{Serial: *serial, Key: [32]byte(pub), NotBefore: now.Add(-toolClockSlack), NotAfter: now.Add(*valid), Lifetime: *life}, r))
	case "issuer import":
		if err := parse(1, "[-dir DIR] NAME < CERTIFICATE"); err != nil {
			return true, err
		}
		raw, err := readBase64(in)
		if err != nil {
			return true, err
		}
		c, _, _, err := parseIssuerCert(raw)
		if err != nil {
			return true, err
		}
		if _, err := ks().importKey(f.Arg(0), keyKindIssuer, base64.StdEncoding.EncodeToString(raw)); err != nil {
			return true, err
		}
		// No token for this issuer can be older than its certificate. Without the record the
		// anchor would begin one now, and refuse tokens from a machine whose clock is behind.
		book := filepath.Join(filepath.Dir(ks().dir), tokenBookFile)
		if _, err := readTokenBook(book); errors.Is(err, fs.ErrNotExist) {
			return true, (&wgTokenBook{Began: c.NotBefore.Unix()}).write(book)
		}
		return true, nil
	case "token create":
		t, err := meshTokenCreate(f, ks, func() error {
			return parse(0, "-root NAME -issuer PUBLIC-KEY -site ID -asn N -anchor ADDRESS,KEY[,PORT[,ENROLLMENT-PORT]] [-anchor ...] [-role spoke|anchor] [-rt RT,...] [-serial N] [-valid 24h] [-renew-for 8760h] [-uses 1] [-direct-peering] [-dir DIR]")
		}, now)
		if err == nil {
			_, err = fmt.Fprintln(out, t.text())
		}
		return true, err
	case "token show":
		if err := parse(0, "< TOKEN"); err != nil {
			return true, err
		}
		line, _ := bufio.NewReader(io.LimitReader(in, tokenMaxText+64)).ReadString('\n')
		t, err := parseToken(line)
		if err != nil {
			return true, err
		}
		g := t.Grant
		fmt.Fprintf(out, "Site %s (%s), AS %d, serial %d\nRoute targets %s\nTo be used by %s, at most %d time(s)\nCertificates are renewed until %s\n",
			g.SiteID, certRoleName(g.Role), g.ASN, g.Serial, orStr(strings.Join(rtStrings(g.RTs), " "), "none"), g.NotAfter.Format(time.RFC3339), g.Uses, g.RenewUntil.Format(time.RFC3339))
		for _, a := range t.Anchors {
			fmt.Fprintf(out, "Anchor %s port %d, enrollment port %d, key %s\n", a.Address, a.Port, a.enrollPort(), a.Key)
		}
		return true, nil
	case "crl issue":
		root := f.String("root", "", "")
		revoke, remove := f.String("revoke", "", ""), f.String("remove", "", "")
		number := f.Uint64("number", 0, "")
		if err := parse(0, "-root NAME [-revoke SERIAL,...] [-remove SERIAL,...] [-number N] [-dir DIR]"); err != nil {
			return true, err
		}
		l, err := meshNewCRL(ks(), *root, *revoke, *remove, *number, now)
		if err != nil {
			return true, err
		}
		return true, b64(l)
	case "crl import":
		if err := parse(0, "[-dir DIR] < LIST"); err != nil {
			return true, err
		}
		raw, err := readBase64(in)
		if err != nil {
			return true, err
		}
		l, _, _, err := parseMeshCRL(raw)
		if err != nil {
			return true, err
		}
		// whether the root has signed it is for the router to say, which knows its roots
		if _, old, err := ks().read(crlName(l.RootID)); err == nil {
			if o, _, _, err := parseMeshCRL(old); err == nil && !l.newer(o) {
				return true, fmt.Errorf("list %d is not newer than list %d, which is here already", l.Number, o.Number)
			}
		}
		if err := ks().replace(crlName(l.RootID), keyKindCRL, raw); err != nil {
			return true, err
		}
		_, err = fmt.Fprintf(out, "list %d with %d serials: \"show wireguard mesh\" says when it is in force\n", l.Number, len(l.Serials))
		return true, err
	case "crl show":
		if err := parse(0, "< LIST"); err != nil {
			return true, err
		}
		raw, err := readBase64(in)
		if err != nil {
			return true, err
		}
		l, _, _, err := parseMeshCRL(raw)
		if err != nil {
			return true, err
		}
		_, err = fmt.Fprintf(out, "List %d of root %x, %s\nRevoked: %s\n", l.Number, l.RootID[:], l.Issued.Format(time.RFC3339), strings.Trim(fmt.Sprint(l.Serials), "[]"))
		return true, err
	}
	return false, nil
}

// meshNewCRL makes the next list of a root and keeps it beside the root key, where the one after
// it begins.
func meshNewCRL(ks *keyStore, rootName, revoke, remove string, number uint64, now time.Time) ([]byte, error) {
	root, err := ks.signingKey(rootName)
	if err != nil {
		return nil, err
	}
	add, err := parseSerials(revoke)
	if err != nil {
		return nil, err
	}
	gone, err := parseSerials(remove)
	if err != nil {
		return nil, err
	}
	pub := root.Public().(ed25519.PublicKey)
	t := meshTrust{Roots: []ed25519.PublicKey{pub}}
	old, err := ks.crl(rootKeyID(pub), &t)
	if err != nil {
		return nil, err
	}
	l := wgCRL{Number: 1, Issued: now}
	if old != nil {
		l.Number, l.Serials = old.Number+1, slices.Clone(old.Serials)
	}
	if number != 0 {
		if old != nil && number <= old.Number {
			return nil, fmt.Errorf("the last list has the number %d: give a higher one", old.Number)
		}
		l.Number = number
	}
	for _, s := range gone {
		if !slices.Contains(l.Serials, s) {
			return nil, fmt.Errorf("serial %d is not on the last list", s)
		}
	}
	l.Serials = slices.DeleteFunc(append(l.Serials, add...), func(s uint64) bool { return slices.Contains(gone, s) })
	raw, err := signMeshCRL(l, root)
	if err != nil {
		return nil, err
	}
	return raw, ks.replace(crlName(rootKeyID(pub)), keyKindCRL, raw)
}

func meshTokenCreate(f *flag.FlagSet, ks func() *keyStore, parse func() error, now time.Time) (*wgToken, error) {
	root, issuer := f.String("root", "", ""), f.String("issuer", "", "")
	site, role, rts := f.String("site", "", ""), f.String("role", wgRoleSpoke, ""), f.String("rt", "", "")
	asn := f.Uint64("asn", 0, "")
	serial := f.Uint64("serial", uint64(now.UnixMilli()), "")
	valid, renew := f.Duration("valid", 24*time.Hour, ""), f.Duration("renew-for", 365*24*time.Hour, "")
	uses := f.Uint("uses", 1, "")
	direct := f.Bool("direct-peering", false, "")
	var anchors []WGAnchorConf
	f.Func("anchor", "", func(s string) error {
		x := strings.Split(s, ",")
		if len(x) < 2 || len(x) > 4 || !validB64Key(x[1]) {
			return errors.New("expected ADDRESS,KEY[,PORT[,ENROLLMENT-PORT]]")
		}
		a := WGAnchorConf{Address: x[0], Key: x[1], Port: defaultWGListenPort}
		if addr, err := netip.ParseAddr(x[0]); err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() {
			return errors.New("the anchor's address is not a unicast address")
		}
		for i, to := range []*int{&a.Port, &a.EnrollPort} {
			if len(x) > 2+i {
				n, err := strconv.ParseUint(x[2+i], 10, 16)
				if err != nil || n == 0 {
					return fmt.Errorf("port %q is out of range", x[2+i])
				}
				*to = int(n)
			}
		}
		anchors = append(anchors, a)
		return nil
	})
	if err := parse(); err != nil {
		return nil, err
	}
	id, err := netip.ParseAddr(*site)
	switch {
	case err != nil || !id.IsGlobalUnicast() || id.Zone() != "" || id.Is4In6():
		return nil, errors.New("-site is not a unicast address")
	case *asn == 0 || *asn > 0xffffffff || *serial == 0:
		return nil, errors.New("give the AS of the site, and a serial that is not 0")
	case !validB64Key(*issuer):
		return nil, errors.New("-issuer is the public key of the issuer that will take the token")
	case len(anchors) == 0 || len(anchors) > tokenMaxAnchors:
		return nil, fmt.Errorf("give 1 to %d anchors", tokenMaxAnchors)
	case *valid < time.Minute || *valid > tokenMaxValid:
		return nil, fmt.Errorf("-valid is 1m to %s", tokenMaxValid)
	case *uses == 0 || *uses > tokenMaxUses:
		return nil, fmt.Errorf("-uses is 1 to %d", tokenMaxUses)
	case *renew < *valid:
		return nil, errors.New("-renew-for, the time that the root approves the site for, is shorter than -valid")
	}
	g := wgGrant{Uses: uint32(*uses)}
	g.Serial, g.SiteID, g.ASN, g.Role = *serial, id, uint32(*asn), certRoleSpoke
	g.NotBefore, g.NotAfter, g.RenewUntil = now.Add(-toolClockSlack), now.Add(*valid), now.Add(*renew)
	switch *role {
	case wgRoleAnchor:
		g.Role = certRoleAnchor
	case wgRoleSpoke:
	default:
		return nil, errors.New("expected -role spoke or anchor")
	}
	if *rts != "" {
		if g.RTs, err = parseRTs(strings.Split(*rts, ",")); err != nil {
			return nil, err
		}
	}
	rootKey, err := ks().signingKey(*root)
	if err != nil {
		return nil, err
	}
	pub, _ := base64.StdEncoding.DecodeString(*issuer)
	g.Issuer = rootKeyID(pub)
	t := &wgToken{Root: rootKey.Public().(ed25519.PublicKey), Anchors: anchors, Direct: *direct}
	if _, err := rand.Read(t.seed[:]); err != nil {
		return nil, err
	}
	g.Token = [32]byte(t.key().Public().(ed25519.PublicKey))
	t.grant = signGrant(g, rootKey)
	if n := issuedSize(len(joinRequestBytes(t.grant, wgBinding{Sig: make([]byte, ed25519.SignatureSize)})), true); n > enrollMaxCert {
		return nil, fmt.Errorf("the certificate would have %d octets, more than the %d that fit an enrollment: use fewer route targets", n, enrollMaxCert)
	}
	return t, t.check()
}

// ---------------------------------------------------------------- join

// joinExchange asks one anchor for the certificate. The engine gives the datagrams.
type joinExchange func(vrf string, to netip.AddrPort, ask func() ([]byte, error), answer func([]byte) bool) error

// joinVia is how this router reaches an anchor: an interface, and the address on it.
type joinVia func(vrf string, to netip.Addr) (iface string, addr netip.Addr, err error)

const meshJoinUsage = "usage: bgprouter mesh join [-dir DIR] [-keys PREFIX] [-source-interface IF] [-vrf VRF] [-nat | -address A] [-apply] < TOKEN"

func meshJoin(args []string, in io.Reader, out io.Writer, now time.Time, exchange joinExchange, uplink joinVia) error {
	f := flag.NewFlagSet("mesh join", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("dir", "/etc/bgprouter/keys", "")
	prefix := f.String("keys", "", "")
	source, vrf := f.String("source-interface", "", ""), f.String("vrf", "", "")
	address, nat := f.String("address", "", ""), f.Bool("nat", false, "")
	apply, api := f.Bool("apply", false, ""), f.String("api", apiAddress(), "")
	if err := f.Parse(args); err != nil {
		return fmt.Errorf("%v\n%s", err, meshJoinUsage)
	}
	if f.NArg() != 0 || *nat && *address != "" {
		// a token on the command line would be in the list of processes and in the shell's history
		return fmt.Errorf("the token is read from standard input\n%s", meshJoinUsage)
	}
	line, err := bufio.NewReader(io.LimitReader(in, tokenMaxText+64)).ReadString('\n')
	if err != nil && line == "" {
		return errors.New(meshJoinUsage)
	}
	t, err := parseToken(line)
	if err != nil {
		return err
	}
	g := t.Grant
	wgName, signName, certName := *prefix+"WG", *prefix+"SIGN", *prefix+"SITE"
	ks := &keyStore{dir: *dir}
	if k := ks.info(certName); k.Error == "" {
		return fmt.Errorf("the key store has a certificate %s already: choose other names with -keys PREFIX", certName)
	}
	key := func(name, kind string) error {
		if k := ks.info(name); k.Kind == kind && k.Error == "" {
			return nil // of an attempt before, whose answer may have been lost
		}
		_, err := ks.generate(name, kind)
		return err
	}
	if err := errors.Join(key(wgName, keyKindWireGuard), key(signName, keyKindEd25519)); err != nil {
		return err
	}
	priv, err := ks.wireguardKey(wgName)
	if err != nil {
		return err
	}
	sign, err := ks.signingKey(signName)
	if err != nil {
		return err
	}
	pub, err := wgPublicKey(priv)
	if err != nil {
		return err
	}
	// the uplink first: a token is not used up for a site that cannot be configured
	lines, err := t.configuration(wgName, signName, certName, *source, *vrf, *address, *nat, uplink)
	if err != nil {
		return err
	}
	w := bindGrant(t.grant, pub, [32]byte(sign.Public().(ed25519.PublicKey)), t.key())
	request := joinRequestBytes(t.grant, w)
	trust := meshTrust{Roots: []ed25519.PublicKey{t.Root}}
	var cert []byte
	var failed []error
	for _, a := range t.Anchors {
		addr, _ := netip.ParseAddr(a.Address)
		raw, _ := base64.StdEncoding.DecodeString(a.Key)
		var pending []*enrollPending
		refused := error(nil)
		err := exchange(*vrf, netip.AddrPortFrom(addr, uint16(a.enrollPort())), func() ([]byte, error) {
			msg, p, err := sealEnroll(wgCertRequest, priv, [32]byte(raw), enrollInfo{Time: uint64(now.UnixMilli()), ASN: g.ASN, Join: true, Cert: request}, nil)
			pending = append(pending, p)
			return msg, err
		}, func(msg []byte) bool {
			for _, p := range pending {
				info, err := p.open(msg)
				if err != nil {
					continue
				}
				c, err := trust.verifyCert(info.Cert, now)
				if err != nil {
					refused = fmt.Errorf("the anchor's answer is refused: %w (is the clock of this router right?)", err)
				} else if !bytes.Equal(certRootPart(info.Cert, c), request) {
					refused = errors.New("the anchor's answer is for another site")
				} else {
					cert, refused = info.Cert, nil
				}
				return true
			}
			return false
		})
		if err == nil {
			err = refused
		}
		if cert != nil {
			break
		}
		failed = append(failed, fmt.Errorf("anchor %s: %w", a.Address, err))
	}
	if cert == nil {
		return errors.Join(failed...)
	}
	if _, err := ks.importKey(certName, keyKindCert, base64.StdEncoding.EncodeToString(cert)); err != nil {
		return err
	}
	c, err := trust.verifyCert(cert, now)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Joined as site %s (%s), AS %d, with certificate %d.\nIt ends %s and is renewed by itself until %s.\nThe token is not needed any more. Keys and certificate are in %s: %s, %s, %s.\n",
		g.SiteID, certRoleName(g.Role), g.ASN, g.Serial, c.NotAfter.Format(time.RFC3339), c.RenewUntil.Format(time.RFC3339), ks.dir, wgName, signName, certName)
	if len(g.RTs) > 0 {
		fmt.Fprintf(out, "Its VRFs may use the route targets %s.\n", strings.Join(rtStrings(g.RTs), " "))
	}
	if !*apply {
		fmt.Fprintf(out, "\nConfigure this router (\"configure terminal\", or run the command with -apply next time):\n\n%s\n", lines)
		return nil
	}
	if err := joinApply(*api, lines); err != nil {
		return fmt.Errorf("the configuration was not changed: %w\n\nEnter it by hand:\n\n%s", err, lines)
	}
	fmt.Fprintln(out, "The configuration was changed and saved. \"show wireguard mesh\" says how the site gets on.")
	return nil
}

// configuration is what the new site has to be told.
func (t *wgToken) configuration(wgName, signName, certName, source, vrf, address string, nat bool, uplink joinVia) (string, error) {
	g := t.Grant
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("wireguard mesh\n local-identity key %s\n signing key %s\n certificate %s\n trust root-key %s\n site-id %s", wgName, signName, certName, base64.StdEncoding.EncodeToString(t.Root), g.SiteID)
	if g.Role == certRoleAnchor {
		w(" role anchor")
	}
	if vrf != "" {
		w(" vrf %s", vrf)
	}
	named, seen := source, map[bool]bool{}
	var why error
	endpoint := func(v4 bool, rest string) {
		if fam := map[bool]string{true: "ipv4", false: "ipv6"}[v4]; !seen[v4] {
			w(" endpoint advertise %s %s", fam, rest)
			seen[v4] = true
		}
	}
	for _, s := range strings.FieldsFunc(address, func(r rune) bool { return r == ',' }) {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" {
			return "", fmt.Errorf("-address %q is not a unicast address", s)
		}
		endpoint(a.Is4(), "static "+a.String())
	}
	for _, x := range t.Anchors {
		to, _ := netip.ParseAddr(x.Address)
		if address != "" || seen[to.Is4()] {
			continue
		}
		iface, own, err := uplink(vrf, to)
		switch {
		case err != nil && source == "" && !nat:
			why = err
			continue
		case nat || err == nil && source == "" && !publicAddr(own):
			if g.Role == certRoleAnchor {
				return "", errors.New("an anchor cannot be behind NAT: give its public address with -address")
			}
			endpoint(to.Is4(), "nat")
		default:
			if named == "" {
				named = iface
			}
			endpoint(to.Is4(), "dynamic")
		}
	}
	if len(seen) == 0 {
		return "", fmt.Errorf("no way to an anchor was found (%v): give -source-interface, -address or -nat", why)
	}
	if named != "" {
		w(" source-interface %s", named)
	}
	for _, a := range t.Anchors {
		line := fmt.Sprintf(" anchor %s port %d key %s", a.Address, a.Port, a.Key)
		if a.EnrollPort != 0 {
			line += fmt.Sprintf(" enrollment-port %d", a.EnrollPort)
		}
		w("%s", line)
	}
	if t.Direct {
		w(" direct-peering")
	}
	w("router bgp %d", g.ASN)
	return b.String(), nil
}

// publicAddr: others can call this address. 100.64.0.0/10 is a provider's NAT.
func publicAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// joinUplink asks the kernel for the way to an address. Nothing is sent.
func joinUplink(vrf string, to netip.Addr) (string, netip.Addr, error) {
	d := net.Dialer{}
	if vrf != "" {
		d.Control = bindToDevice(vrf)
	}
	c, err := d.Dial("udp", netip.AddrPortFrom(to, defaultWGEnrollPort).String())
	if err != nil {
		return "", netip.Addr{}, err
	}
	defer c.Close()
	own := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
	ifs, err := net.Interfaces()
	if err != nil {
		return "", own, err
	}
	for _, i := range ifs {
		if slices.Contains(meshInterfaceAddresses(i.Name), own) {
			return i.Name, own, nil
		}
	}
	return "", own, fmt.Errorf("no interface has the address %s", own)
}

const joinPatience = 20 * time.Second // for one anchor

func meshJoinExchange(vrf string, to netip.AddrPort, ask func() ([]byte, error), answer func([]byte) bool) error {
	lc := net.ListenConfig{}
	if vrf != "" {
		lc.Control = bindToDevice(vrf)
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
	if err != nil {
		return err
	}
	c := pc.(*net.UDPConn)
	defer c.Close()
	end, wait := time.Now().Add(joinPatience), time.Second
	buf := make([]byte, 2048)
	for time.Now().Before(end) {
		msg, err := ask()
		if err != nil {
			return err
		}
		if _, err := c.WriteToUDPAddrPort(msg, to); err != nil {
			return err
		}
		until := time.Now().Add(wait)
		wait = min(2*wait, 5*time.Second)
		_ = c.SetReadDeadline(until)
		for time.Now().Before(until) {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				time.Sleep(100 * time.Millisecond) // an ICMP error
				continue
			}
			if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) == to && answer(buf[:n]) {
				return nil
			}
		}
	}
	return fmt.Errorf("no answer on UDP port %d. An anchor does not say why it refuses a token: it may be used, expired or revoked, or for another issuer. On the anchor, \"test wireguard mesh\" (\"bgprouter anchor test\") names the reason and what to do", to.Port())
}

// joinApply adds lines to the running configuration and saves it.
func joinApply(api, lines string) error {
	cl, base := apiClient(api, time.Minute)
	req, err := http.NewRequest(http.MethodPost, base+"/api/config/merge?save=1", strings.NewReader(lines))
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	req.Header.Set("Content-Type", "text/plain")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(api, err)
	}
	defer resp.Body.Close()
	var a struct {
		Error string      `json:"error"`
		Lines []lineError `json:"lines"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	if json.Unmarshal(body, &a) != nil || a.Error == "" {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	for _, l := range a.Lines {
		a.Error += fmt.Sprintf("\n  %s: %s", strings.TrimSpace(l.Line), l.Error)
	}
	return errors.New(a.Error)
}
