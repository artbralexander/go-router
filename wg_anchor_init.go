package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// "bgprouter anchor init": the keys and the configuration of a new anchor in one step, and
// what is left to do, ready to copy (docs/wg-anchor.md). It never replaces a file or a key.

func anchorInit(fs *flag.FlagSet, parse func() error, in io.Reader, out io.Writer, now time.Time) error {
	path := fs.String("config", defaultConfigPath, "")
	address := fs.String("address", "", "")
	site := fs.String("site-id", "", "")
	routerID := fs.String("router-id", "", "")
	asn := fs.Uint64("asn", 0, "")
	root := fs.String("root-key", "", "")
	shared := fs.Bool("shared-secret", false, "")
	relay := fs.Bool("relay-vpn-routes", false, "")
	issuer := fs.Bool("issuer", false, "")
	if err := parse(); err != nil {
		return err
	}
	id, err := netip.ParseAddr(*site)
	switch {
	case *address == "" || *site == "" || *asn == 0:
		return fmt.Errorf("-address, -site-id and -asn are needed\n%s", anchorUsage)
	case (*root == "") == !*shared:
		return errors.New("give the public root key with -root-key, or -shared-secret with the secret on standard input")
	case err != nil || !id.IsGlobalUnicast() || id.Zone() != "" || id.Is4In6():
		return fmt.Errorf("-site-id %q is not a unicast address", *site)
	case *issuer && *shared:
		return errors.New("-issuer is for a mesh with a root key: with a shared secret every site makes its own certificate")
	case *asn > 0xffffffff:
		return errors.New("-asn is at most 4294967295")
	}
	if *routerID == "" {
		if !id.Is4() {
			return errors.New("-router-id: an IPv4 address is needed when the site ID is an IPv6 address")
		}
		*routerID = id.String()
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("router-id %s", *routerID)
	w("wireguard mesh")
	w(" local-identity key WG")
	if *shared {
		w(" shared-secret key SECRET")
	} else {
		w(" signing key SIGN")
		w(" certificate SITE")
		w(" trust root-key %s", *root)
	}
	w(" site-id %s", id)
	w(" role anchor")
	if !*relay {
		w(" discovery-only")
	}
	if *issuer {
		w(" issuer key ISSUER certificate ISSUER-CERT")
	}
	addrs := strings.Split(*address, ",")
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsGlobalUnicast() || a.Zone() != "" || a.Is4In6() {
			return fmt.Errorf("-address %q is not a unicast address: give the one that the sites reach", s)
		}
		fam := "ipv6"
		if a.Is4() {
			fam = "ipv4"
		}
		w(" endpoint advertise %s static %s", fam, a)
	}
	w("router bgp %d", *asn)
	c, err := parseIOS(b.String())
	if err != nil {
		return err
	}
	if _, err := os.Lstat(*path); err == nil {
		return fmt.Errorf("%s exists already: nothing was changed", *path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ks := keyStoreFor(*path)
	if err := os.MkdirAll(filepath.Dir(*path), 0o755); err != nil {
		return err
	}
	var secret []byte
	if *shared {
		if secret, err = io.ReadAll(io.LimitReader(in, 1<<10)); err != nil {
			return err
		}
		// not generated: a secret that only this anchor has makes no mesh
		if _, err := ks.importKey("SECRET", keyKindEd25519, string(secret)); err != nil {
			return fmt.Errorf("the shared secret (32 octets in base64) on standard input: %w", err)
		}
	}
	key := func(name, kind string) (string, error) {
		k := ks.info(name)
		if _, err := os.Lstat(filepath.Join(ks.dir, name)); errors.Is(err, os.ErrNotExist) {
			if k, err = ks.generate(name, kind); err != nil {
				return "", err
			}
		}
		if k.Error == "" && k.Kind != kind {
			k.Error = "it is a " + k.Kind + " key"
		}
		if k.Error != "" {
			return "", fmt.Errorf("key %s: %s", name, k.Error)
		}
		return k.PublicKey, nil
	}
	wg, err := key("WG", keyKindWireGuard)
	if err != nil {
		return err
	}
	sign := ""
	if !*shared {
		if sign, err = key("SIGN", keyKindEd25519); err != nil {
			return err
		}
		// an answer with quotes and spaces would break the command below
		if _, err := base64.StdEncoding.DecodeString(sign); err != nil {
			return err
		}
	}
	issuerPub := ""
	if *issuer {
		if issuerPub, err = key("ISSUER", keyKindEd25519); err != nil {
			return err
		}
	}
	if err := atomicWriteFile(*path, []byte(renderIOS(c)), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "Configuration: %s\n\n", *path)
	if !*shared {
		renew, valid := "", "8760h"
		if *issuer {
			// shorter than the issuer's certificate, which limits what it can prolong
			renew, valid = " -renew-for 43800h", "720h"
			fmt.Fprintf(out, "0. The issuer, which renews certificates and takes join tokens. On the machine that has the root key:\n\n"+
				"   bgprouter mesh issuer issue -dir ./issuer -root ROOT -serial %d -key %s > issuer.b64\n\n   and here:\n\n"+
				"   bgprouter mesh issuer import -dir %s ISSUER-CERT < issuer.b64\n\n", now.Unix()+1, issuerPub, ks.dir)
		}
		fmt.Fprintf(out, "1. On the machine that has the root key, make the anchor's certificate:\n\n"+
			"   bgprouter mesh cert issue -dir ./issuer -root ROOT -serial %d -site %s -role anchor -asn %d -wg %s -sign %s -valid %s%s > anchor.b64\n\n"+
			"2. Import it here, then start the anchor:\n\n   bgprouter mesh cert import -dir %s SITE < anchor.b64\n\n", now.Unix(), id, *asn, wg, sign, valid, renew, ks.dir)
	}
	fmt.Fprintf(out, "Open the UDP ports %d (WireGuard) and %d (enrollment), and, when this host has a packet filter,\nTCP port 179 on the interface wg-ctl. Each site needs:\n\n   wireguard mesh\n", defaultWGListenPort, defaultWGEnrollPort)
	for _, a := range addrs {
		fmt.Fprintf(out, "    anchor %s port %d key %s\n", a, defaultWGListenPort, wg)
	}
	if !*relay {
		fmt.Fprint(out, "    direct-peering\n\nThis anchor is \"discovery-only\": without \"direct-peering\" a site gets no routes.\n")
	}
	fmt.Fprintf(out, "\nTwo sites that are both behind NAT reach each other only with this anchor's relay, which is off.\n"+
		"To turn it on, add the line \"relay\" under \"wireguard mesh\" in %s,\nand open the UDP ports %d to %d as well.\n", *path, defaultRelayPort, defaultRelayPort+defaultRelayPorts-1)
	return nil
}
