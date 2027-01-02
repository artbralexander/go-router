package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

// Provisioning runs locally. The offline issuer only receives public keys,
// and there is no daemon API to retrieve the root or the site's private keys.
func runMeshTool(args []string, in io.Reader, out io.Writer, now time.Time) error {
	if ok, err := meshCertTool(args, in, out, now); ok { // wgmesh_join.go
		return err
	}
	if len(args) < 2 {
		return fmt.Errorf("expected mesh key generate|show|import, cert issue|import, issuer issue|import, token create|show, crl issue|import|show or join")
	}
	op := args[0] + " " + args[1]
	flags := flag.NewFlagSet("mesh "+op, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "/etc/bgprouter/keys", "local key directory")
	var cert wgCert
	var root, role, site, wg, sign, rts string
	var asn uint64
	var validity, renew time.Duration
	if op == "cert issue" {
		flags.StringVar(&root, "root", "", "offline key name")
		flags.StringVar(&role, "role", "", "spoke or anchor")
		flags.StringVar(&site, "site", "", "site address")
		flags.StringVar(&wg, "wg", "", "public WireGuard key")
		flags.StringVar(&sign, "sign", "", "public signing key")
		flags.StringVar(&rts, "rt", "", "comma-separated route targets")
		flags.Uint64Var(&asn, "asn", 0, "site ASN")
		flags.Uint64Var(&cert.Serial, "serial", 0, "unique serial")
		flags.DurationVar(&validity, "valid", 30*24*time.Hour, "certificate lifetime")
		flags.DurationVar(&renew, "renew-for", 0, "how long an issuer may prolong it, from now")
	}
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	ks := &keyStore{dir: *dir}
	switch op {
	case "key generate", "key show":
		var info storedKey
		if op == "key generate" {
			if flags.NArg() != 2 {
				return fmt.Errorf("expected wireguard|ed25519 NAME")
			}
			var err error
			info, err = ks.generate(flags.Arg(1), flags.Arg(0))
			if err != nil {
				return err
			}
		} else {
			if flags.NArg() != 1 {
				return fmt.Errorf("expected NAME")
			}
			info = ks.info(flags.Arg(0))
		}
		if info.Error != "" {
			return fmt.Errorf("read key: %s", info.Error)
		}
		_, err := fmt.Fprintln(out, info.PublicKey)
		return err
	case "key import":
		// A private key (the shared secret, or a key made elsewhere) arrives on stdin, never on
		// the command line, and is not echoed.
		if flags.NArg() != 2 {
			return fmt.Errorf("expected wireguard|ed25519 NAME and the base64 private key on stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(in, 1<<10))
		if err != nil {
			return err
		}
		info, err := ks.importKey(flags.Arg(1), flags.Arg(0), string(raw))
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, info.PublicKey)
		return err
	case "cert import":
		if flags.NArg() != 1 {
			return fmt.Errorf("expected certificate NAME and base64 certificate on stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(in, 1<<17))
		if err != nil {
			return err
		}
		_, err = ks.importKey(flags.Arg(0), keyKindCert, string(raw))
		return err
	case "cert issue":
		if flags.NArg() != 0 || cert.Serial == 0 || asn == 0 || asn > 0xffffffff || validity < time.Second {
			return fmt.Errorf("provide a positive serial, ASN and lifetime")
		}
		cert.ASN = uint32(asn)
		cert.NotBefore, cert.NotAfter = now, now.Add(validity)
		if renew != 0 {
			if renew < validity {
				return fmt.Errorf("-renew-for counts from now, as -valid does, and must not be shorter")
			}
			cert.RenewUntil = now.Add(renew)
		}
		id, err := netip.ParseAddr(site)
		if err != nil || !id.IsGlobalUnicast() || id.Zone() != "" || id.Is4In6() {
			return fmt.Errorf("invalid site ID")
		}
		cert.SiteID = id
		switch role {
		case wgRoleAnchor:
			cert.Role = certRoleAnchor
		case wgRoleSpoke:
			cert.Role = certRoleSpoke
		default:
			return fmt.Errorf("expected -role spoke or anchor")
		}
		if !validB64Key(wg) || !validB64Key(sign) {
			return fmt.Errorf("expected two base64 public keys")
		}
		w, _ := base64.StdEncoding.DecodeString(wg)
		s, _ := base64.StdEncoding.DecodeString(sign)
		cert.WGKey, cert.SignKey = [32]byte(w), [32]byte(s)
		if cert.WGKey == [32]byte{} || cert.SignKey == [32]byte{} || cert.WGKey == cert.SignKey {
			return fmt.Errorf("provide distinct nonzero public keys")
		}
		if rts != "" {
			cert.RTs, err = parseRTs(strings.Split(rts, ","))
			if err != nil {
				return err
			}
		}
		issuer, err := ks.signingKey(root)
		if err != nil {
			return err
		}
		raw := issueCert(cert, issuer)
		size := len(raw)
		if renew != 0 {
			size = issuedSize(3+size, false) // renewed, it must fit, too
		}
		if size > enrollMaxCert {
			return fmt.Errorf("the certificate would have %d octets, more than the %d that fit an enrollment: use fewer route targets", size, enrollMaxCert)
		}
		_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(raw))
		return err
	default:
		return fmt.Errorf("unknown mesh command %q", op)
	}
}
