package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func localSiteRig(t *testing.T) (*e2eRig, *keyStore, time.Time) {
	t.Helper()
	root, sign := testKey(11), testKey(12)
	rootText := base64.StdEncoding.EncodeToString(root.Public().(ed25519.PublicKey))
	txt := strings.Replace(siteBConfig, testRootKey, rootText, 1)
	txt = strings.Replace(txt, "endpoint advertise ipv6 static", "endpoint advertise ipv6 static 2001:db8::b", 1)
	e := newE2ERig(t, txt)
	keys := keyStoreFor(e.path)
	var secret secretKey
	copy(secret[:], testKey(13).Seed())
	pub, err := wgPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert("10.255.0.2", pub, sign, certRoleSpoke, "203873:100", "203873:999", "203873:200")
	cert.ASN = 4200000002
	now := time.Now().UTC().Truncate(time.Second)
	cert.NotBefore, cert.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
	for _, f := range []struct {
		name, kind string
		data       []byte
	}{
		{"MESH-B", keyKindWireGuard, secret[:]},
		{"SIGN-B", keyKindEd25519, sign.Seed()},
		{"CERT-B", keyKindCert, issueCert(cert, root)},
		{"wrong-sign", keyKindEd25519, testKey(17).Seed()},
		{"wrong-wg", keyKindWireGuard, testKey(18).Seed()},
	} {
		if err := keys.write(f.name, f.kind, f.data); err != nil {
			t.Fatal(err)
		}
	}
	return e, keys, now
}

// Pass a signed site through an anchor's real export policy and the BGP UPDATE
// codec. The receiving site must still be able to verify the original signature.
func TestWGSiteViaRouteServer(t *testing.T) {
	e, keys, now := localSiteRig(t)
	cfg := e.r.config()
	m := cfg.WGMesh
	site, err := m.localAdvert(keys, cfg.BGP.ASN, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := site.attr(m.tunnelType(), m.containerCode())
	if err != nil {
		t.Fatal(err)
	}
	anchor, src, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	src.peer.cfg.RemoteAS = cfg.BGP.ASN
	prefix := netip.PrefixFrom(site.SiteID, site.SiteID.BitLen())
	n := prefixNLRI(prefix)
	anchor.addPath(src, n, &pathAttrs{
		Origin: originIGP, NextHop: site.SiteID, TunnelEncap: raw,
		ASPath: []asSegment{{asSequence, []uint32{cfg.BGP.ASN}}},
	}, nil)
	if anchor.dests[n] == nil || anchor.dests[n].best == nil {
		t.Fatal("anchor lost the site route")
	}
	dst := &session{peer: &Peer{addr: ip("10.255.0.3"), cfg: NeighborConfig{RemoteAS: 4200000003, RouteServerClient: true}},
		local4: ip("10.255.0.1"), families: src.families, adjOut: map[nlri]struct{}{}}
	a := anchor.exportAttrs(dst, anchor.dests[n].best)
	if a == nil {
		t.Fatal("anchor suppressed the site route")
	}
	wire := encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: []netip.Prefix{prefix}}, true)
	u, err := decodeUpdate(wire[bgpHeaderLen:], true)
	if err != nil || len(u.NLRI) != 1 || u.NLRI[0] != prefix || u.Attrs.NextHop != site.SiteID ||
		u.Attrs.firstAS() != cfg.BGP.ASN || !bytes.Equal(u.Attrs.TunnelEncap, raw) {
		t.Fatalf("site route changed during export: %v", err)
	}
	tlvs, err := decodeTunnelEncap(u.Attrs.TunnelEncap)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseWGSite(tlvs, m.tunnelType(), m.containerCode())
	if err != nil || got == nil || got.SiteID != u.NLRI[0].Addr() {
		t.Fatalf("missing or mismatched site: %v", err)
	}
	cert, err := trustOf(testKey(11)).acceptSite(got, m.tunnelType(), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.checkASN(u.Attrs.firstAS()); err != nil {
		t.Fatal(err)
	}
}

func TestWGLocalEndpointSelection(t *testing.T) {
	e, keys, now := localSiteRig(t)
	cfg := e.r.config()
	for _, tc := range []struct {
		name, family, addresses, want string
	}{
		{"ipv4 stable order", "ipv4", "192.0.2.10 192.0.2.2", "192.0.2.2"},
		{"ipv4 reordered", "ipv4", "192.0.2.2 192.0.2.10", "192.0.2.2"},
		{"ipv6 dual stack", "ipv6", "192.0.2.1 fe80::1 2001:db8::5", "2001:db8::5"},
		{"ipv4 unavailable", "ipv4", "2001:db8::1", ""},
		{"link local", "ipv4", "169.254.1.1", ""},
		{"loopback", "ipv4", "127.0.0.1", ""},
		{"multicast", "ipv6", "ff02::1", ""},
		{"unspecified", "ipv6", "::", ""},
		{"mapped", "ipv6", "::ffff:192.0.2.1", ""},
		{"zoned", "ipv6", "2001:db8::1%eth0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := *cfg.WGMesh
			m.Endpoints = []WGEndpointConf{{Family: tc.family, Mode: wgEndpointModeDynamic}}
			m.ListenPort = 60000
			var addrs []netip.Addr
			for _, a := range strings.Fields(tc.addresses) {
				addrs = append(addrs, netip.MustParseAddr(a))
			}
			s, err := m.localAdvert(keys, cfg.BGP.ASN, nil, addrs, now)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "no usable endpoint") {
					t.Fatalf("expected no usable endpoint, got %v", err)
				}
				return
			}
			if err != nil || len(s.Endpoints) != 1 || s.Endpoints[0].Addr.String() != tc.want ||
				s.Endpoints[0].Port != 60000 || s.Endpoints[0].LocalPort != 60000 {
				t.Fatalf("expected %s port 60000, error %v", tc.want, err)
			}
		})
	}
}

func TestWGLocalAdvertisement(t *testing.T) {
	e, keys, now := localSiteRig(t)
	c := e.r.config()
	m := c.WGMesh
	addrs := []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.3")}
	lookup := func(name string) []netip.Addr {
		if name == "Loopback0" {
			return []netip.Addr{ip(m.SiteID)}
		}
		if name != m.SourceInterface {
			t.Fatal(name)
		}
		return addrs
	}
	st := localMeshStatus(c, keys, now, lookup)
	if st.State != "prepared" || len(st.Overlays) != 2 || st.Fingerprint == "" || strings.Join(st.Endpoints, ",") != "192.0.2.3:51820,[2001:db8::b]:51820" {
		t.Fatalf("%+v", st)
	}
	for _, row := range st.Overlays {
		if len(row.Reasons) > 0 {
			t.Fatal(row)
		}
	}
	entries := []wgVRFEntry{{RT: mustRT("203873:100"), Port: 51901}}
	s, err := m.localAdvert(keys, c.BGP.ASN, entries, addrs, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.attr(m.tunnelType(), m.containerCode())
	if err != nil {
		t.Fatal(err)
	}
	tlvs, err := decodeTunnelEncap(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseWGSite(tlvs, m.tunnelType(), m.containerCode())
	if err != nil || got == nil {
		t.Fatalf("decode: %v", err)
	}
	if _, err := trustOf(testKey(11)).acceptSite(got, m.tunnelType(), now); err != nil {
		t.Fatal(err)
	}
	if got.Endpoints[0].Seq != uint64(now.UnixMilli()) || got.Endpoints[0].Flags != wgEPDynamic || got.Endpoints[1].Flags != wgEPStatic || !reflect.DeepEqual(got.VRFs, entries) {
		t.Fatalf("%+v", got)
	}
	out := cliRun(t, e.c, e.out, "show wireguard mesh")
	for _, part := range []string{"advertisement: prepared", "Site 10.255.0.2 (spoke)", st.Fingerprint, "VRF RED, port 51901", "VRF BLUE, port 51902", "[2001:db8::b]:51820"} {
		if !strings.Contains(out, part) {
			t.Fatalf("missing %s in %s", part, out)
		}
	}
	b, _ := json.Marshal(st)
	for _, v := range [][]byte{testKey(13).Seed(), testKey(12).Seed(), s.PublicKey[:], s.Cert, s.Signature} {
		if strings.Contains(string(b)+out, base64.StdEncoding.EncodeToString(v)) {
			t.Fatal("key or certificate exposed")
		}
	}
}

func TestWGLocalChecks(t *testing.T) {
	e, keys, now := localSiteRig(t)
	for _, tc := range []struct {
		name, want string
		change     func(*Config)
	}{
		{"missing BGP", "no BGP", func(c *Config) { c.BGP = nil }},
		{"missing roots", "no trust", func(c *Config) { c.WGMesh.TrustRoots = nil }},
		{"missing endpoints", "no advertised", func(c *Config) { c.WGMesh.Endpoints = nil }},
		{"interface down", "no usable", func(c *Config) { c.WGMesh.Endpoints = c.WGMesh.Endpoints[:1] }},
		{"wrong site", "certificate is for", func(c *Config) { c.WGMesh.SiteID = "10.255.0.5" }},
		{"wrong role", "certificate role", func(c *Config) { c.WGMesh.Role = wgRoleAnchor }},
		{"wrong ASN", "certificate says AS", func(c *Config) { c.BGP.ASN++ }},
		{"revoked", "revoked", func(c *Config) { c.WGMesh.Revoked = []uint64{42} }},
		{"wrong root", "unknown root", func(c *Config) { c.WGMesh.TrustRoots = []string{testRootKey} }},
		{"identity missing", "cannot load WireGuard", func(c *Config) { c.WGMesh.IdentityKey = "absent" }},
		{"identity mismatch", "does not match", func(c *Config) { c.WGMesh.IdentityKey = "wrong-wg" }},
		{"signing kind", "cannot load signing", func(c *Config) { c.WGMesh.SigningKey = "MESH-B" }},
		{"signing mismatch", "bad or missing signature", func(c *Config) { c.WGMesh.SigningKey = "wrong-sign" }},
		{"certificate missing", "cannot load site certificate", func(c *Config) { c.WGMesh.Certificate = "absent" }},
		{"unauthorized export", "not allowed", func(c *Config) { c.VRFs[0].ExportRT = []string{"203873:111"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := parseIOS(renderIOS(e.r.config()))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(c)
			st := localMeshStatus(c, keys, now, func(string) []netip.Addr { return nil })
			if st.State != "idle" || !strings.Contains(strings.Join(st.Reasons, " "), tc.want) || st.Fingerprint != "" {
				t.Fatalf("%+v", st)
			}
		})
	}
	for _, d := range []time.Duration{-2 * time.Hour, time.Hour} {
		st := localMeshStatus(e.r.config(), keys, now.Add(d), func(string) []netip.Addr { return nil })
		if st.State != "idle" || len(st.Reasons) == 0 {
			t.Fatal(st)
		}
	}
}

func TestWGLocalOverlayIsolation(t *testing.T) {
	e, keys, now := localSiteRig(t)
	c, err := parseIOS(renderIOS(e.r.config()))
	if err != nil {
		t.Fatal(err)
	}
	c.VRFs[0].ImportRT = []string{"203873:123"}
	c.VRFs[1].WG.ListenPort = 0
	st := localMeshStatus(c, keys, now, func(string) []netip.Addr { return nil })
	if st.State != "prepared" || len(st.Overlays[0].Reasons) != 0 || len(st.Overlays[1].Reasons) == 0 || len(st.Endpoints) != 1 {
		t.Fatal(st)
	}
	c.WGMesh = nil
	st = localMeshStatus(c, keys, now, nil)
	if st.State != "disabled" || len(st.Overlays[0].Reasons) == 0 {
		t.Fatal(st)
	}
}

func TestCLIWireGuardMeshIdle(t *testing.T) {
	for _, tc := range []struct{ config, want string }{
		{"", "advertisement: disabled"},
		{"wireguard mesh\n", "no local-identity key"},
		{"vrf definition RED\n wireguard-overlay\n", "no listen-port"},
	} {
		e := newE2ERig(t, "router-id 10.0.0.1\n"+tc.config)
		if out := cliRun(t, e.c, e.out, "show wireguard mesh"); !strings.Contains(out, tc.want) {
			t.Fatal(out)
		}
	}
}
