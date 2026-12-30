package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// frrRelay is the underlay address of the FRR neighbor in the interop lab
// (lab/wgmesh/verify-frr.sh), and frrASN its AS.
const (
	frrRelay = "172.29.231.20"
	frrASN   = 4200000900
)

// Only the disposable lab asks for files. Nothing writes to the operator's store.
// With BGPROUTER_WG_LAB_FRR=1 the anchor also has FRR as an ordinary discovery neighbor: FRR
// must accept the site routes (and their Tunnel Encapsulation attribute) without resetting
// the session or withdrawing them. The mesh itself does not depend on FRR.
func TestWGMeshLabConfigs(t *testing.T) {
	viaFRR := os.Getenv("BGPROUTER_WG_LAB_FRR") == "1"
	// BGPROUTER_WG_LAB_V6=1 gives the sites IPv6 site IDs and discovers them over IPv6 unicast
	// (still across the IPv4 underlay), the form FRR's Tunnel Encapsulation parser handles.
	v6 := os.Getenv("BGPROUTER_WG_LAB_V6") == "1"
	fam, siteRange, anchorID := "ipv4", "10.255.9.0/24", "10.255.9.1"
	if v6 {
		fam, siteRange, anchorID = "ipv6", "fd00:255::/64", "fd00:255::1"
	}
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
	direct := os.Getenv("BGPROUTER_WG_LAB_DIRECT") == "1"
	// BGPROUTER_WG_LAB_DUAL=1 gives every site an IPv6 endpoint besides the IPv4 one, and a
	// short probe interval, for the scenario in which the preferred path is blocked.
	dual := os.Getenv("BGPROUTER_WG_LAB_DUAL") == "1"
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
		bg := &BGPConfig{ASN: 4200000100 + uint32(i), ConnectRetry: 1, HoldTime: 9}
		c := Config{RouterID: rid, BGP: bg, WGMesh: m}
		disc := NeighborConfig{RemoteASType: "external", Families: []string{fam}, WGDiscovery: []string{fam}}
		vpn := NeighborConfig{RemoteASType: "external", Families: []string{"ipv4-vpn", "ipv6-vpn"}, WGOverlay: true, WGVPN: []string{"ipv4-vpn", "ipv6-vpn"}, LocalAddress: "Loopback0", EBGPMultihop: 2}
		cert := testCert(id, pub, sign, certRoleSpoke, "65000:100", "65000:200", "65000:300") // the last one for a VRF that the lab adds later
		cert.Serial = uint64(i)
		cert.NotBefore, cert.NotAfter, cert.ASN = time.Now().Add(-time.Hour), time.Now().Add(2*time.Hour), bg.ASN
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
			disc.RouteServerClient, vpn.RouteServerClient = true, true
			bg.PeerGroups = map[string]NeighborConfig{"DISC": disc, "VPN": vpn}
			bg.ListenRanges = []ListenRange{{Prefix: "0.0.0.0/0", PeerGroup: "DISC"}, {Prefix: siteRange, PeerGroup: "VPN"}}
			if viaFRR {
				bg.Neighbors = []NeighborConfig{{Address: frrRelay, RemoteAS: frrASN, Families: []string{fam}, WGDiscovery: []string{fam}}}
			}
		} else {
			if dual {
				m.Endpoints = append(m.Endpoints, WGEndpointConf{Family: "ipv6", Mode: "dynamic"})
			}
			if direct {
				m.DirectPeering = &WGDirectConf{}
				m.MetricsListen = "127.0.0.1:9179"
				if os.Getenv("BGPROUTER_WG_LAB_DROP") == "1" {
					m.DirectPeering.StaleGrace = 5
				}
			}
			m.Anchors = []WGAnchorConf{{Address: "172.29.231.11", Port: 51820, Key: anchorKey}}
			disc.RouteServer, vpn.RouteServer = true, true
			disc.Address, vpn.Address = "172.29.231.11", anchorID
			bg.Neighbors = []NeighborConfig{disc, vpn}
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
		// mesh sends its tunnels there ("vrf internet", wg_underlay.go), and the global
		// table only reaches the anchor (the sites) for the discovery sessions, through a
		// nexthop-vrf host route. Site-to-site tunnels have no global route at all.
		if os.Getenv("BGPROUTER_WG_LAB_UNDERLAY") == "1" {
			m.VRF = "internet"
			c.VRFs = append([]VRFConfig{{Name: "internet", Table: 900}}, c.VRFs...)
			eth0 := InterfaceConf{Name: "eth0", VRF: "internet", Addresses: []string{endpoint + "/24"}}
			if dual {
				eth0.Addresses = append(eth0.Addresses, endpoint6+"/64")
			}
			c.Interfaces = append(c.Interfaces, eth0)
			reach := "172.29.231.11/32"
			if i == 1 {
				reach = "172.29.231.0/24"
			}
			c.StaticRoutes = append(c.StaticRoutes, StaticRoute{Prefix: reach, Interface: "eth0", NextHopVRF: "internet", Distance: 1})
		}
		if os.Getenv("BGPROUTER_WG_LAB_SHARED") == "1" {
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
		if os.Getenv("BGPROUTER_WG_LAB_ROTATE") == "1" {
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
}
