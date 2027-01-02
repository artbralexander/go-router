package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Shared-secret mode ("shared-secret key NAME") is the less secure alternative to an offline
// root: every site and anchor holds the same secret, derives the same root key from it, and
// issues its own certificate. Nothing is distributed, but anyone holding the secret can mint
// a certificate for any site, role or ASN, and a single leaked site breaks the whole mesh.
// The secret is the seed of an ed25519 key in the key store, so it is imported like any key.

const (
	sharedSignName     = "mesh-auto-sign"      // this site's own signing key, generated on first use
	sharedCertName     = "mesh-auto-cert"      // certificate for the identity key
	sharedNextCertName = "mesh-auto-next-cert" // certificate for the next identity key
	sharedCertLife     = 30 * 24 * time.Hour
	sharedCertRefresh  = 10 * 24 * time.Hour // reissue when less than this is left
)

// signKeyName is the key store name of the signing key, whichever mode is in use.
func (m *WGMeshConfig) signKeyName() string {
	if m.SharedSecretKey != "" {
		return sharedSignName
	}
	return m.SigningKey
}

// sharedRoot derives the mesh root key from the shared secret.
func sharedRoot(keys *keyStore, name string) (ed25519.PrivateKey, error) {
	secret, err := keys.signingKey(name)
	if err != nil {
		return nil, fmt.Errorf("the shared secret is unavailable: %w", err)
	}
	h := sha256.Sum256(append([]byte("bgprouter-wgmesh-shared-secret-v1\x00"), secret.Seed()...))
	return ed25519.NewKeyFromSeed(h[:]), nil
}

// sharedSerial is the certificate serial of a site: stable, so that "trust revoke serial"
// can name it, and the same for its next certificate.
func sharedSerial(id netip.Addr) uint64 {
	h := sha256.Sum256([]byte("bgprouter-wgmesh-shared-serial-v1\x00" + id.String()))
	return binary.BigEndian.Uint64(h[:8])>>16 | 1
}

// trustFor is trust() plus the derived root in shared-secret mode.
func (m *WGMeshConfig) trustFor(keys *keyStore) meshTrust {
	t := m.trust()
	if m.SharedSecretKey != "" && keys != nil {
		if root, err := sharedRoot(keys, m.SharedSecretKey); err == nil {
			t.Roots = append(t.Roots, root.Public().(ed25519.PublicKey))
		}
	} else if keys != nil {
		t.loadLists(keys)
	}
	return t
}

// sharedMesh returns c unchanged unless shared-secret mode is on. Then it makes sure the key
// store holds this site's signing key and fresh certificates for the identity key (and the
// next one), and returns a copy of the configuration that points at them and trusts the
// derived root. Calling it is cheap when nothing has to be issued.
func sharedMesh(c *Config, keys *keyStore, now time.Time) (*Config, error) {
	m := c.WGMesh
	if m == nil || m.SharedSecretKey == "" || m.IdentityKey == "" {
		return c, nil
	}
	id, err := netip.ParseAddr(m.SiteID)
	if err != nil {
		return c, nil // the site-id problem is reported with the other reasons
	}
	root, err := sharedRoot(keys, m.SharedSecretKey)
	if err != nil {
		return nil, err
	}
	if _, err := keys.signingKey(sharedSignName); err != nil {
		if _, err := keys.generate(sharedSignName, keyKindEd25519); err != nil {
			return nil, fmt.Errorf("cannot create the signing key: %w", err)
		}
	}
	sign, err := keys.signingKey(sharedSignName)
	if err != nil {
		return nil, err
	}
	var rts []uint64
	for _, v := range c.VRFs {
		if v.WG == nil {
			continue
		}
		r, err := parseRTs(v.RouteTargets, v.ExportRT)
		if err != nil {
			return nil, fmt.Errorf("vrf %s: %w", v.Name, err)
		}
		rts = append(rts, r...)
	}
	slices.Sort(rts)
	rts = slices.Compact(rts)
	role := uint8(certRoleSpoke)
	if m.role() == wgRoleAnchor {
		role = certRoleAnchor
	}
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	rootPub := root.Public().(ed25519.PublicKey)
	want := wgCert{Serial: sharedSerial(id), SiteID: id, SignKey: [32]byte(sign.Public().(ed25519.PublicKey)), Role: role, RTs: rts, ASN: asn, RootID: rootKeyID(rootPub)}
	issue := func(keyName, certName string) error {
		priv, err := keys.wireguardKey(keyName)
		if err != nil {
			return fmt.Errorf("WireGuard key %s: %w", keyName, err)
		}
		pub, err := wgPublicKey(priv)
		if err != nil {
			return err
		}
		cert := want
		cert.WGKey = pub
		usable := false
		if old, err := keys.certificate(certName); err == nil {
			if o, _, _, err := parseCert(old); err == nil && o.WGKey == cert.WGKey && o.SignKey == cert.SignKey && o.SiteID == cert.SiteID &&
				o.Role == cert.Role && o.ASN == cert.ASN && o.Serial == cert.Serial && o.RootID == cert.RootID &&
				slices.Equal(o.RTs, cert.RTs) && now.Before(o.NotAfter) && !now.Before(o.NotBefore) {
				if o.NotAfter.Sub(now) > sharedCertRefresh {
					return nil
				}
				usable = true
			}
		}
		cert.NotBefore, cert.NotAfter = now.Add(-time.Hour), now.Add(sharedCertLife)
		err = keys.replace(certName, keyKindCert, issueCert(cert, root))
		if usable {
			return nil // a full disk, say: there are days left to write the new one
		}
		return err
	}
	if err := issue(m.IdentityKey, sharedCertName); err != nil {
		return nil, err
	}
	if m.NextIdentityKey != "" {
		if err := issue(m.NextIdentityKey, sharedNextCertName); err != nil {
			return nil, err
		}
	}
	cp := *c
	mm := *m
	cp.WGMesh = &mm
	mm.TrustRoots = []string{base64.StdEncoding.EncodeToString(rootPub)}
	mm.SigningKey, mm.Certificate = sharedSignName, sharedCertName
	if mm.NextIdentityKey != "" {
		mm.NextCertificate = sharedNextCertName
	}
	return &cp, nil
}
