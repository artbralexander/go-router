package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Only the disposable lab asks for files. Nothing writes to the operator's store.
func TestWGMeshLabConfigs(t *testing.T) {
	dir := t.TempDir()
	if os.Getenv("BGPROUTER_WG_LAB") == "1" {
		dir = "/lab"
	}
	root, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var anchorKey string
	for i := 1; i <= 3; i++ {
		id := fmt.Sprintf("10.255.9.%d", i)
		endpoint := fmt.Sprintf("172.29.231.%d", 10+i)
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
		c := Config{RouterID: id, BGP: bg, WGMesh: m}
		disc := NeighborConfig{RemoteASType: "external", Families: []string{"ipv4"}, WGDiscovery: []string{"ipv4"}}
		vpn := NeighborConfig{RemoteASType: "external", Families: []string{"ipv4-vpn", "ipv6-vpn"}, WGOverlay: true, WGVPN: []string{"ipv4-vpn", "ipv6-vpn"}, LocalAddress: "Loopback0", EBGPMultihop: 2}
		cert := testCert(id, pub, sign, certRoleSpoke, "65000:100", "65000:200")
		cert.Serial = uint64(i)
		cert.NotBefore, cert.NotAfter, cert.ASN = time.Now().Add(-time.Hour), time.Now().Add(2*time.Hour), bg.ASN
		if i == 1 {
			m.Role = wgRoleAnchor
			cert.Role = certRoleAnchor
			m.Endpoints = []WGEndpointConf{{Family: "ipv4", Mode: "static", Address: endpoint}}
			anchorKey = base64.StdEncoding.EncodeToString(pub[:])
			disc.RouteServerClient, vpn.RouteServerClient = true, true
			bg.PeerGroups = map[string]NeighborConfig{"DISC": disc, "VPN": vpn}
			bg.ListenRanges = []ListenRange{{Prefix: "0.0.0.0/0", PeerGroup: "DISC"}, {Prefix: "10.255.9.0/24", PeerGroup: "VPN"}}
		} else {
			m.Anchors = []WGAnchorConf{{Address: "172.29.231.11", Port: 51820, Key: anchorKey}}
			disc.RouteServer, vpn.RouteServer = true, true
			disc.Address, vpn.Address = "172.29.231.11", "10.255.9.1"
			bg.Neighbors = []NeighborConfig{disc, vpn}
			for j, name := range []string{"red", "blue"} {
				overlay := &VRFWGConf{ListenPort: 51901 + j, TunnelAddress: fmt.Sprintf("100.64.%d.%d/24", j+1, i)}
				if name == "blue" {
					overlay.TunnelAddress = fmt.Sprintf("100.64.2.%d/32", i)
				}
				c.VRFs = append(c.VRFs, VRFConfig{Name: name, RD: fmt.Sprintf("%s:%d", id, j+1), RouteTargets: []string{fmt.Sprintf("65000:%d", (j+1)*100)}, WG: overlay, BGP: &VRFBGPConfig{Networks: []string{fmt.Sprintf("10.44.%d.1/32", i), fmt.Sprintf("2001:db8:44:%d::1/128", i)}}})
			}
		}
		if err := ks.write("site", keyKindCert, issueCert(cert, issuer)); err != nil {
			t.Fatal(err)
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
