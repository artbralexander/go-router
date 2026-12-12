package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var (
	testAnchorKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	testRootKey   = base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
)

// Site B from the design review (docs/wg-mesh-design.md, section 17), minus the parts
// later milestones add (per-family RTs, interfaces, BGP neighbors).
var siteBConfig = `hostname site-b
router-id 10.255.0.2
router bgp 4200000002
!
vrf definition RED
 rd 10.255.0.2:100
 route-target import 203873:100
 route-target export 203873:100
 route-target export 203873:999
 wireguard-overlay
  listen-port 51901
  tunnel-address unnumbered Loopback0
  mtu auto
  tcp adjust-mss auto
  keepalive 25
!
vrf definition BLUE
 rd 10.255.0.2:200
 route-target both 203873:200
 wireguard-overlay
  listen-port 51902
  tunnel-address 100.64.2.2/24
  mtu 1400
  no tcp adjust-mss
  no bfd
!
wireguard mesh
 local-identity key MESH-B
 signing key SIGN-B
 certificate CERT-B
 site-id 10.255.0.2
 role spoke
 tunnel-type 65000
 source-interface Dialer0
 endpoint advertise ipv4 dynamic
 endpoint advertise ipv6 static
 path-preference ipv6-direct ipv4-direct
 path probe-interval 60 max 3600
 anchor 95.179.224.115 port 51820 key ` + testAnchorKey + `
 anchor 2a06:a005:128f::1 port 51820 key ` + testAnchorKey + `
 trust root-key ` + testRootKey + `
 trust revoke serial 17
!
`

func TestWGMeshConfigParse(t *testing.T) {
	c, err := parseIOS(siteBConfig)
	if err != nil {
		t.Fatal(err)
	}
	m := c.WGMesh
	if m == nil || m.IdentityKey != "MESH-B" || m.SigningKey != "SIGN-B" || m.Certificate != "CERT-B" ||
		m.SiteID != "10.255.0.2" || m.role() != wgRoleSpoke || m.tunnelType() != 65000 || m.SourceInterface != "Dialer0" {
		t.Fatalf("mesh %+v", m)
	}
	if len(m.Endpoints) != 2 || m.Endpoints[0] != (WGEndpointConf{Family: "ipv4", Mode: "dynamic"}) ||
		m.Endpoints[1] != (WGEndpointConf{Family: "ipv6", Mode: "static"}) {
		t.Fatalf("endpoints %+v", m.Endpoints)
	}
	if base, max, fixed := m.probe(); base != 60 || max != 3600 || fixed {
		t.Fatalf("probe %d %d %v", base, max, fixed)
	}
	if len(m.Anchors) != 2 || m.Anchors[1].Address != "2a06:a005:128f::1" || m.Anchors[1].Port != 51820 {
		t.Fatalf("anchors %+v", m.Anchors)
	}
	if len(m.TrustRoots) != 1 || len(m.Revoked) != 1 || m.Revoked[0] != 17 {
		t.Fatalf("trust %+v %+v", m.TrustRoots, m.Revoked)
	}
	red, blue := c.VRFs[0].WG, c.VRFs[1].WG
	if red == nil || red.ListenPort != 51901 || red.Unnumbered != "Loopback0" || red.MTU != 0 || red.MSS != 0 || red.Keepalive != 25 || red.NoBFD {
		t.Fatalf("RED %+v", red)
	}
	if blue == nil || blue.TunnelAddress != "100.64.2.2/24" || blue.MTU != 1400 || !blue.NoMSSClamp || !blue.NoBFD {
		t.Fatalf("BLUE %+v", blue)
	}
}

func TestWGMeshConfigRoundTrip(t *testing.T) {
	for name, text := range map[string]string{
		"site B": siteBConfig,
		"anchor": "router-id 10.255.255.1\nwireguard mesh\n local-identity key A\n site-id 10.255.255.1\n role anchor\n listen-port 51820\n" +
			" endpoint advertise ipv4 static 95.179.224.115\n path probe-interval 30 fixed\n container-subtlv 254\n keepalive 10\n site-cache hold 6\n metrics listen 127.0.0.1:9179\n next-identity key K2\n next-certificate C2\n rotation-delay 120\n direct-peering\n direct-peering max-sessions 3\n direct-peering family ipv4-vpn\n direct-peering capability-code 200\n direct-peering stale-sites drop-after 600\n",
		"cache off": "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 2001:db8::1\n site-cache disable\n anchor 192.0.2.1 port 1 key " + testAnchorKey + "\n",
		"minimal":   "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 2001:db8::1\n anchor 192.0.2.1 port 1 key " + testAnchorKey + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := parseIOS(text)
			if err != nil {
				t.Fatal(err)
			}
			again, err := parseIOS(renderIOS(c))
			if err != nil {
				t.Fatalf("%v\n%s", err, renderIOS(c))
			}
			a, _ := json.Marshal(c)
			b, _ := json.Marshal(again)
			if string(a) != string(b) {
				t.Fatalf("round trip differs\n%s\n%s\nrendered:\n%s", a, b, renderIOS(c))
			}
			// JSON is the other way in.
			fromJSON, err := parseConfig(a)
			if err != nil {
				t.Fatal(err)
			}
			if j, _ := json.Marshal(fromJSON); string(j) != string(a) {
				t.Fatalf("JSON round trip differs")
			}
		})
	}
	// Later lines for the same family or anchor replace earlier ones.
	c, err := parseIOS("router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n source-interface eth0\n" +
		" endpoint advertise ipv4 static\n endpoint advertise ipv4 dynamic\n" +
		" anchor 192.0.2.1 port 1 key " + testAnchorKey + "\n anchor 192.0.2.1 port 2 key " + testAnchorKey + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.WGMesh.Endpoints) != 1 || c.WGMesh.Endpoints[0].Mode != "dynamic" || len(c.WGMesh.Anchors) != 1 || c.WGMesh.Anchors[0].Port != 2 {
		t.Fatalf("replacement: %+v %+v", c.WGMesh.Endpoints, c.WGMesh.Anchors)
	}
}

func TestWGMeshConfigDefaults(t *testing.T) {
	m := &WGMeshConfig{}
	if m.tunnelType() != 0xFF57 || m.containerCode() != 253 || m.listenPort() != 51820 || m.keepalive() != 25 ||
		m.role() != wgRoleSpoke || strings.Join(m.pathPreference(), " ") != "ipv6-direct ipv4-direct" {
		t.Fatalf("defaults wrong: %+v", m)
	}
	if b, mx, f := m.probe(); b != 60 || mx != 3600 || f {
		t.Fatalf("probe defaults %d %d %v", b, mx, f)
	}
	m.ProbeInterval = 7200
	if _, mx, _ := m.probe(); mx != 7200 {
		t.Fatalf("max below a long interval: %d", mx)
	}
}

func TestWGMeshConfigValidation(t *testing.T) {
	base := "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n anchor 192.0.2.1 port 51820 key " + testAnchorKey + "\n"
	vrf := func(lines string) string {
		return "router-id 1.1.1.1\nrouter bgp 65000\n!\nvrf definition RED\n rd 1:1\n wireguard-overlay\n" + lines + "!\n" +
			"wireguard mesh\n local-identity key K\n site-id 10.0.0.1\n anchor 192.0.2.1 port 51820 key " + testAnchorKey + "\n"
	}
	cases := []struct{ name, text, want string }{
		{"bad site-id", base + " site-id nope\n", "not an address"},
		{"bad key name", base + " signing key ../x\n", "invalid key name"},
		{"bad anchor key", base + " anchor 192.0.2.2 port 51820 key abc\n", "base64 WireGuard public key"},
		{"nat traversal", base + " nat-traversal\n", "not supported yet"},
		{"hole punch", base + " path-preference ipv4-direct hole-punch\n", "not supported yet"},
		{"unknown path", base + " path-preference ipv4-direct teleport\n", "unknown path"},
		{"path twice", base + " path-preference ipv4-direct ipv4-direct\n", "listed twice"},
		{"dynamic address", base + " endpoint advertise ipv4 dynamic 192.0.2.9\n", "Invalid input"},
		{"family mismatch", base + " endpoint advertise ipv6 static 192.0.2.9\n", "is not an ipv6 address"},
		{"direct family", base + " direct-peering family ipv4-unicast\n", "direct-peering family"},
		{"direct code", base + " direct-peering capability-code 100\n", "capability-code"},
		{"next key alone", base + " next-identity key K2\n", "go together"},
		{"next is current", base + " next-identity key K\n next-certificate C2\n", "current key"},
		{"metrics address", base + " metrics listen nonsense\n", "ADDRESS:PORT"},
		{"cache hold too big", base + " site-cache hold 9000\n", "site-cache hold"},
		{"probe max < base", base + " path probe-interval 600 max 60\n", "below the interval"},
		{"assigned tunnel type", base + " tunnel-type 8\n", "Invalid input"},
		{"port clash", vrf("  listen-port 51820\n"), "already used by wireguard mesh"},
		{"bad tunnel address", vrf("  listen-port 51901\n  tunnel-address nope\n"), "not a prefix"},
		{"small mtu", vrf("  listen-port 51901\n  mtu 1000\n"), "Invalid input"},
		{"two VRFs, one port", "router-id 1.1.1.1\nrouter bgp 65000\n!\nvrf definition RED\n rd 1:1\n wireguard-overlay\n  listen-port 51901\n!\n" +
			"vrf definition BLUE\n rd 1:2\n wireguard-overlay\n  listen-port 51901\n!\n" + base, "already used by vrf RED"},
	}
	for _, tc := range cases {
		_, err := parseIOS(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
	}
	// The JSON-only cases the grammar cannot produce.
	js := []struct{ name, js, want string }{
		{"tunnel type 8", `{"router_id":"1.1.1.1","wireguard_mesh":{"identity_key":"K","site_id":"10.0.0.1","role":"anchor","tunnel_type":8}}`, "assigned by IANA"},
		{"container 126", `{"router_id":"1.1.1.1","wireguard_mesh":{"identity_key":"K","site_id":"10.0.0.1","role":"anchor","container_subtlv":126}}`, "253 or 254"},
		{"max, no interval", `{"router_id":"1.1.1.1","wireguard_mesh":{"identity_key":"K","site_id":"10.0.0.1","role":"anchor","probe_max":60}}`, "need an interval"},
		{"anchor port 0", `{"router_id":"1.1.1.1","wireguard_mesh":{"identity_key":"K","site_id":"10.0.0.1","anchors":[{"address":"192.0.2.1","key":"` + testAnchorKey + `"}]}}`, "port out of range"},
		{"bad role", `{"router_id":"1.1.1.1","wireguard_mesh":{"identity_key":"K","site_id":"10.0.0.1","role":"hub"}}`, "spoke or anchor"},
	}
	for _, tc := range js {
		_, err := parseConfig([]byte(tc.js))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
	}
}

// An incomplete block is accepted (it can be typed line by line) and says why it is
// idle.
func TestWGMeshInactive(t *testing.T) {
	cases := []struct {
		name, text string
		mesh, vrf  []string
	}{
		{"complete", siteBConfig, nil, nil},
		{"empty mesh", "router-id 1.1.1.1\nwireguard mesh\n", []string{"no local-identity key", "no site-id", "a spoke needs at least one anchor"}, nil},
		{"anchor needs none", "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n role anchor\n", nil, nil},
		{"endpoint, no source", "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n role anchor\n endpoint advertise ipv4 dynamic\n",
			[]string{"endpoint advertise ipv4 dynamic needs source-interface"}, nil},
		{"root without cert", "router-id 1.1.1.1\nwireguard mesh\n local-identity key K\n site-id 10.0.0.1\n role anchor\n trust root-key " + testRootKey + "\n",
			[]string{"trust root-key is set: this site needs a signing key and a certificate"}, nil},
		{"overlay alone", "router-id 1.1.1.1\nvrf definition RED\n wireguard-overlay\n", nil, []string{"no \"wireguard mesh\"", "no listen-port", "the VRF has no rd"}},
	}
	for _, tc := range cases {
		c, err := parseIOS(tc.text)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		mesh, vrfs := c.wgMeshInactive()
		if strings.Join(mesh, "|") != strings.Join(tc.mesh, "|") || strings.Join(vrfs["RED"], "|") != strings.Join(tc.vrf, "|") {
			t.Errorf("%s: mesh %q vrf %q", tc.name, mesh, vrfs["RED"])
		}
	}
}

// configure terminal: the blocks can be entered, left and shown like any other.
func TestCLIE2EWGMesh(t *testing.T) {
	e := newE2ERig(t, "router-id 10.255.0.2\nrouter bgp 4200000002\n")
	e.mustApply(t, "vrf definition RED", "rd 10.255.0.2:100", "route-target both 203873:100",
		"wireguard-overlay", "listen-port 51901", "tunnel-address unnumbered Loopback0", "exit", "exit",
		"wireguard mesh", "local-identity key MESH-B", "site-id 10.255.0.2",
		"anchor 95.179.224.115 port 51820 key "+testAnchorKey, "end")
	c := e.r.config()
	if c.WGMesh == nil || c.WGMesh.SiteID != "10.255.0.2" || len(c.VRFs) != 1 || c.VRFs[0].WG == nil || c.VRFs[0].WG.ListenPort != 51901 {
		t.Fatalf("config %+v %+v", c.WGMesh, c.VRFs)
	}
	e.out.Reset()
	if err := e.c.showRunning(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"wireguard mesh\n local-identity key MESH-B\n", " wireguard-overlay\n  listen-port 51901\n  tunnel-address unnumbered Loopback0\n"} {
		if !strings.Contains(e.out.String(), want) {
			t.Fatalf("running-config lacks %q:\n%s", want, e.out.String())
		}
	}
	// A refused line names the reason.
	out := e.session(t, "wireguard mesh", "nat-traversal", "end")
	if !strings.Contains(out, "not supported yet") {
		t.Fatalf("nat-traversal: %s", out)
	}
}

func TestWGSiteCacheHold(t *testing.T) {
	for _, tc := range []struct {
		m    WGMeshConfig
		want time.Duration
	}{
		{WGMeshConfig{}, 24 * time.Hour},
		{WGMeshConfig{SiteCacheHold: 6}, 6 * time.Hour},
		{WGMeshConfig{SiteCacheOff: true}, 0},
	} {
		if got := tc.m.siteCacheHold(); got != tc.want {
			t.Errorf("%+v: hold %v, want %v", tc.m, got, tc.want)
		}
	}
}
