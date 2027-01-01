package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Only the disposable lab asks for files. Nothing writes to the operator's store.
// The mesh needs no BGP neighbors: every router has "router bgp" and the mesh makes the sessions.
func TestWGMeshLabConfigs(t *testing.T) {
	on := func(name string) bool { return os.Getenv("BGPROUTER_WG_LAB_"+name) == "1" }
	// BGPROUTER_WG_LAB_V6=1 gives the sites IPv6 site IDs (still across the IPv4 underlay).
	v6 := on("V6")
	dir := t.TempDir()
	if os.Getenv("BGPROUTER_WG_LAB") == "1" {
		dir = "/lab"
	}
	root, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var anchorKey string
	// BGPROUTER_WG_LAB_DIRECT=1 adds a third spoke and turns direct peering on in every spoke.
	direct := on("DIRECT")
	// BGPROUTER_WG_LAB_DUAL=1 gives every site an IPv6 endpoint besides the IPv4 one, and a
	// short probe interval, for the scenario in which the preferred path is blocked.
	dual := on("DUAL")
	// BGPROUTER_WG_LAB_HOLD=N is the hold time of every session, in seconds.
	hold := 9
	if n := atoi(os.Getenv("BGPROUTER_WG_LAB_HOLD")); n > 0 {
		hold = n
	}
	// BGPROUTER_WG_LAB_NAT=1 puts site 3 behind a NAT router, in the network 172.29.232.0/24.
	nat := on("NAT")
	// BGPROUTER_WG_LAB_CERTS=1: the sites' certificates end within minutes, the anchor is an
	// issuer that prolongs them by two minutes, and site 5 exists without keys.
	certs := on("CERTS")
	// What nobody may read on the underlay (TestWGLabTool with "capture").
	secrets := map[string]string{"route target as text": hex.EncodeToString([]byte("65000:"))}
	for _, rt := range []string{"65000:100", "65000:200", "65000:300"} {
		secrets["route target "+rt] = hex.EncodeToString(binary.BigEndian.AppendUint64(nil, mustRT(rt)))
	}
	sites := 3
	if direct {
		sites = 4
	}
	for i := 1; i <= sites; i++ {
		rid := fmt.Sprintf("10.255.9.%d", i)
		id := rid
		if v6 {
			id = fmt.Sprintf("fd00:255::%d", i)
		}
		endpoint := fmt.Sprintf("172.29.231.%d", 10+i)
		endpoint6 := fmt.Sprintf("2001:db8:231::%d", 10+i)
		if nat && i == 3 {
			endpoint = "172.29.232.13"
		}
		path := filepath.Join(dir, fmt.Sprint(i), "router.json")
		ks := keyStoreFor(path)
		if _, err := ks.generate("wg", keyKindWireGuard); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.generate("sign", keyKindEd25519); err != nil {
			t.Fatal(err)
		}
		priv, err := ks.wireguardKey("wg")
		if err != nil {
			t.Fatal(err)
		}
		pub, err := wgPublicKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		sign, err := ks.signingKey("sign")
		if err != nil {
			t.Fatal(err)
		}
		m := &WGMeshConfig{IdentityKey: "wg", SigningKey: "sign", Certificate: "site", SiteID: id, TrustRoots: []string{base64.StdEncoding.EncodeToString(root)}, SourceInterface: "eth0", Endpoints: []WGEndpointConf{{Family: "ipv4", Mode: "dynamic"}}, Keepalive: 2}
		bg := &BGPConfig{ASN: 4200000100 + uint32(i), ConnectRetry: 1, HoldTime: hold}
		c := Config{RouterID: rid, BGP: bg, WGMesh: m}
		cert := testCert(id, pub, sign, certRoleSpoke, "65000:100", "65000:200", "65000:300") // the last one for a VRF that the lab adds later
		cert.Serial = uint64(i)
		addr := netip.MustParseAddr(id)
		secrets["site ID "+id] = hex.EncodeToString(addr.AsSlice())
		secrets["site ID "+id+" as text"] = hex.EncodeToString([]byte(id))
		secrets["WireGuard key of site "+id] = hex.EncodeToString(pub[:])
		secrets["signing key of site "+id] = hex.EncodeToString(cert.SignKey[:])
		cert.NotBefore, cert.NotAfter, cert.ASN = time.Now().Add(-time.Hour), time.Now().Add(2*time.Hour), bg.ASN
		if certs {
			cert.NotAfter, cert.RenewUntil = time.Now().Add(5*time.Minute), time.Now().Add(2*time.Hour)
		}
		// BGPROUTER_WG_LAB_SHORT=N makes site 3's certificate expire N seconds from now, for the
		// site-cache scenario (lab/wgmesh/verify.sh with CACHE=1).
		if short, _ := strconv.Atoi(os.Getenv("BGPROUTER_WG_LAB_SHORT")); short > 0 && i == 3 {
			cert.NotAfter = time.Now().Add(time.Duration(short) * time.Second)
		}
		if i == 1 {
			m.Role = wgRoleAnchor
			cert.Role = certRoleAnchor
			m.Endpoints = []WGEndpointConf{{Family: "ipv4", Mode: "static", Address: endpoint}}
			if dual {
				m.Endpoints = append(m.Endpoints, WGEndpointConf{Family: "ipv6", Mode: "static", Address: endpoint6})
			}
			anchorKey = base64.StdEncoding.EncodeToString(pub[:])
			// BGPROUTER_WG_LAB_ONLY=1: the anchor passes on sites, no VPN routes
			m.DiscoveryOnly = on("ONLY")
			if certs {
				m.Issuer = &WGIssuerConf{Key: "issuer", Certificate: "issuer-cert"}
				labIssuer(t, dir, ks, issuer)
				secrets["site ID of the new site"] = hex.EncodeToString(netip.MustParseAddr(strings.TrimSuffix(id, "1") + "5").AsSlice())
			}
		} else {
			if dual {
				m.Endpoints = append(m.Endpoints, WGEndpointConf{Family: "ipv6", Mode: "dynamic"})
			}
			if nat && i == 3 {
				m.Endpoints = []WGEndpointConf{{Family: "ipv4", Mode: "nat"}}
				c.StaticRoutes = []StaticRoute{{Prefix: "172.29.231.0/24", NextHop: "172.29.232.30", Interface: "eth0", Distance: 1}}
			}
			if direct {
				m.DirectPeering = &WGDirectConf{}
				m.MetricsListen = "127.0.0.1:9179"
				if on("DROP") {
					m.DirectPeering.StaleGrace = 5
				}
			}
			m.Anchors = []WGAnchorConf{{Address: "172.29.231.11", Port: 51820, Key: anchorKey}}
			for j, name := range []string{"red", "blue"} {
				overlay := &VRFWGConf{ListenPort: 51901 + j, TunnelAddress: fmt.Sprintf("100.64.%d.%d/24", j+1, i)}
				if name == "blue" {
					overlay.TunnelAddress = fmt.Sprintf("100.64.2.%d/32", i)
				}
				c.VRFs = append(c.VRFs, VRFConfig{Name: name, RD: fmt.Sprintf("%s:%d", rid, j+1), RouteTargets: []string{fmt.Sprintf("65000:%d", (j+1)*100)}, WG: overlay, BGP: &VRFBGPConfig{Networks: []string{fmt.Sprintf("10.44.%d.1/32", i), fmt.Sprintf("2001:db8:44:%d::1/128", i)}}})
			}
		}
		if dual {
			m.ProbeInterval, m.ProbeMax = 10, 20
		}
		// BGPROUTER_WG_LAB_UNDERLAY=1 moves the underlay (eth0) into VRF internet: the
		// mesh sends its tunnels and enrollments there ("vrf internet", wg_underlay.go), and the
		// global table has no route to the anchor or any site.
		if on("UNDERLAY") {
			m.VRF = "internet"
			c.VRFs = append([]VRFConfig{{Name: "internet", Table: 900}}, c.VRFs...)
			eth0 := InterfaceConf{Name: "eth0", VRF: "internet", Addresses: []string{endpoint + "/24"}}
			if dual {
				eth0.Addresses = append(eth0.Addresses, endpoint6+"/64")
			}
			c.Interfaces = append(c.Interfaces, eth0)
			if nat && i == 3 {
				c.VRFs[0].StaticRoutes, c.StaticRoutes = c.StaticRoutes, nil
			}
		}
		if on("SHARED") {
			// Shared-secret mode: every site and the anchor hold the same secret and issue their own
			// certificates; no root, signing key or certificate is configured.
			m.TrustRoots, m.SigningKey, m.Certificate = nil, "", ""
			m.SharedSecretKey = "secret"
			if err := ks.write("secret", keyKindEd25519, bytes.Repeat([]byte{0x5a}, 32)); err != nil {
				t.Fatal(err)
			}
		} else if err := ks.write("site", keyKindCert, issueCert(cert, issuer)); err != nil {
			t.Fatal(err)
		}
		if on("ROTATE") {
			// a second key and certificate, for the key rotation scenarios
			if _, err := ks.generate("wg2", keyKindWireGuard); err != nil {
				t.Fatal(err)
			}
			priv2, err := ks.wireguardKey("wg2")
			if err != nil {
				t.Fatal(err)
			}
			pub2, err := wgPublicKey(priv2)
			if err != nil {
				t.Fatal(err)
			}
			next := cert
			next.WGKey, next.Serial = pub2, uint64(100+i)
			if err := ks.write("site2", keyKindCert, issueCert(next, issuer)); err != nil {
				t.Fatal(err)
			}
		}
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseIOS(renderIOS(parsed))
		if err != nil {
			t.Fatalf("%v\n%s", err, renderIOS(parsed))
		}
		before, _ := json.Marshal(parsed)
		after, _ := json.Marshal(again)
		if string(before) != string(after) {
			t.Fatalf("round trip %d: %s\n%s", i, before, after)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("BGPROUTER_WG_LAB") != "1" {
		return
	}
	writeJSON := func(name string, v any) {
		data, err := json.Marshal(v)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), data, 0644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	writeJSON("secrets.json", secrets)
	writeJSON("hostile.json", labHostiles(t, v6, anchorKey, issuer))
}

// labIssuer makes the anchor's issuer, the offline key store with the root key, and a router
// that has nothing but its router ID.
func labIssuer(t *testing.T, dir string, ks *keyStore, root ed25519.PrivateKey) {
	if _, err := ks.generate("issuer", keyKindEd25519); err != nil {
		t.Fatal(err)
	}
	key, err := ks.signingKey("issuer")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := signIssuerCert(wgIssuerCert{Serial: 50, Key: [32]byte(key.Public().(ed25519.PublicKey)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour), Lifetime: 2 * time.Minute}, root)
	if err := errors.Join(ks.write("issuer-cert", keyKindIssuer, raw), (&wgTokenBook{Began: now.Add(-time.Hour).Unix()}).write(filepath.Join(filepath.Dir(ks.dir), tokenBookFile)),
		(&keyStore{dir: filepath.Join(dir, "offline")}).write("ROOT", keyKindEd25519, root.Seed()),
		os.MkdirAll(filepath.Join(dir, "5"), 0o700), os.WriteFile(filepath.Join(dir, "5", "router.json"), []byte("router-id 10.255.9.5\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// labHostile is who the tool pretends to be.
type labHostile struct {
	Anchor string // its public key
	Key    []byte
	ASN    uint32
	Cert   []byte
}

// labHostiles are the certificates that the anchor has to refuse, and a good one ("valid"),
// which shows that the tool's requests are what the anchor expects.
func labHostiles(t *testing.T, v6 bool, anchor string, issuer ed25519.PrivateKey) map[string]labHostile {
	out := map[string]labHostile{}
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i, kind := range []string{"stranger", "revoked", "expired", "valid"} {
		id := fmt.Sprintf("10.255.9.%d", 66+i)
		if v6 {
			id = fmt.Sprintf("fd00:255::%d", 66+i)
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := testCert(id, [32]byte(key.PublicKey().Bytes()), stranger, certRoleSpoke, "65000:100")
		c.Serial, c.ASN = uint64(66+i), 4200000166+uint32(i)
		c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(2*time.Hour)
		root := issuer
		switch kind {
		case "stranger":
			root = stranger
		case "expired":
			c.NotAfter = time.Now().Add(-time.Minute)
		}
		out[kind] = labHostile{anchor, key.Bytes(), c.ASN, issueCert(c, root)}
	}
	return out
}
