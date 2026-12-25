package main

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// A public key that the interface name mapping would rewrite ("/Po3+" looks like a
// port-channel) if it were not left alone.
const (
	wgTestKey1 = "AAAA/Po3+Gi0/0/1+vlan7+BBBBBBBBBBBBBBBBBBBA="
	wgTestKey2 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
)

const wgTestConfig = `router-id 192.0.2.1
interface wg0
 ip address 10.9.0.1 255.255.255.0
 ipv6 address 2001:db8:9::1/64
 wireguard private-key HOME
 wireguard listen-port 51821
 wireguard mtu 1380
 wireguard peer laptop
  public-key ` + wgTestKey1 + `
  preshared-key LAPTOP
  allowed-ips 10.9.0.2/32
  allowed-ips 2001:db8:9::2/128
  persistent-keepalive 25
 wireguard peer office
  public-key ` + wgTestKey2 + `
  allowed-ips 192.168.5.0/24
  endpoint 203.0.113.5 port 51820
`

func TestWireGuardIOS(t *testing.T) {
	c, err := parseIOS(wgTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Interfaces[0].WireGuard
	want := &WireGuardConfig{PrivateKey: "HOME", ListenPort: 51821, MTU: 1380, Peers: []WGPeerConf{
		{Name: "laptop", PublicKey: wgTestKey1, PresharedKey: "LAPTOP", AllowedIPs: []string{"10.9.0.2/32", "2001:db8:9::2/128"}, Keepalive: 25},
		{Name: "office", PublicKey: wgTestKey2, AllowedIPs: []string{"192.168.5.0/24"}, Endpoint: "203.0.113.5:51820"},
	}}
	if !reflect.DeepEqual(w, want) {
		t.Fatalf("%+v", w)
	}
	for _, text := range []string{renderIOS(c), ifaceTextToCisco(renderIOS(c))} {
		d, err := parseIOS(text)
		if err != nil || !reflect.DeepEqual(c.Interfaces, d.Interfaces) {
			t.Fatalf("%v\n%s", err, text)
		}
	}
	if got := (&cliCtx{cisco: true}).nameLine("public-key " + wgTestKey1); got != "public-key "+wgTestKey1 {
		t.Errorf("key rewritten: %s", got)
	}
	rules := strings.Join(controlPlaneRules(c), "\n")
	if !strings.Contains(rules, "udp dport 51821") {
		t.Errorf("firewall does not open the listen port:\n%s", rules)
	}
}

func TestWireGuardValidation(t *testing.T) {
	const base = "router-id 192.0.2.1\ninterface wg0\n wireguard private-key K\n"
	peer := func(name, key string, lines ...string) string {
		s := " wireguard peer " + name + "\n  public-key " + key + "\n"
		for _, l := range lines {
			s += "  " + l + "\n"
		}
		return s
	}
	if _, err := parseIOS(base + peer("a", wgTestKey1)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"router-id 192.0.2.1\ninterface wg0\n wireguard listen-port 1000\n", // no private key
		"router-id 192.0.2.1\ninterface eth1\n wireguard private-key K\n",   // wrong name
		base + " wireguard peer a\n",                                        // no public key
		base + peer("a", "nonsense"),                                        // bad key
		base + peer("a", base64.StdEncoding.EncodeToString([]byte("x"))),    // short key
		base + peer("a", wgTestKey1) + peer("b", wgTestKey1),                // same key
		base + peer("a", wgTestKey1, "allowed-ips 10.0.0.1/24") + peer("b", wgTestKey2, "allowed-ips 10.0.0.2/24"),
		base + " wireguard mtu 1000\n ipv6 address 2001:db8::1/64\n",
		base + " wireguard listen-port 7\n!\ninterface wg1\n wireguard private-key K\n wireguard listen-port 7\n",
		base + peer("a", wgTestKey1, "endpoint 0.0.0.0 port 5"),
	} {
		if _, err := parseIOS(s); err == nil {
			t.Errorf("accepted:\n%s", s)
		}
	}
}

var errFakeWG = errors.New("fake kernel refusal")

type fakeWG struct {
	calls   []string
	changes []*wgDeviceChange
	fail    string
	dev     *wgDeviceState
}

func (f *fakeWG) note(op, name string) error {
	f.calls = append(f.calls, op+" "+name)
	if f.fail == op {
		return errFakeWG
	}
	return nil
}
func (f *fakeWG) CreateDevice(n string) error      { return f.note("create", n) }
func (f *fakeWG) DeleteDevice(n string) error      { return f.note("delete", n) }
func (f *fakeWG) SetLink(n string, _, _ int) error { return f.note("up", n) }
func (f *fakeWG) Configure(c *wgDeviceChange) error {
	f.changes = append(f.changes, c)
	return f.note("set", c.Name)
}
func (f *fakeWG) Device(n string) (*wgDeviceState, error) { return f.dev, f.note("get", n) }
func (f *fakeWG) Owned() ([]string, error)                { return nil, nil }
func (f *fakeWG) Close() error                            { return nil }

func wgTestKeys(t *testing.T) *keyStore {
	t.Helper()
	ks := &keyStore{dir: t.TempDir()}
	if _, err := ks.generate("HOME", keyKindWireGuard); err != nil {
		t.Fatal(err)
	}
	psk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	if _, err := addWireGuardKey(ks, "LAPTOP", keyKindPreshared, psk); err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestWireGuardLifecycle(t *testing.T) {
	c, err := parseIOS(wgTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	ks := wgTestKeys(t)
	var cmds []string
	run := func(args ...string) ([]byte, error) {
		if args[1] == "-j" && args[2] != "addr" {
			return []byte(`[{"ifname":"old","ifalias":"bgprouter:wireguard","linkinfo":{"info_kind":"wireguard"}},{"ifname":"wg-ctl","ifalias":"bgprouter:wg-mesh","linkinfo":{"info_kind":"wireguard"}},{"ifname":"manual","linkinfo":{"info_kind":"wireguard"}}]`), nil
		}
		cmds = append(cmds, strings.Join(args, " "))
		return nil, nil
	}
	f := &fakeWG{dev: &wgDeviceState{}}
	open := func() (wgDataplane, error) { return f, nil }
	reload := false
	reloading := func() bool { return reload }
	stop, err := startWireGuard(c.Interfaces, ks, run, open, reloading, noWGTable)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"create wg0", "get wg0", "set wg0", "up wg0"}; !slices.Equal(f.calls, want) {
		t.Fatal(f.calls)
	}
	d := f.changes[0]
	if d.PrivateKey == nil || *d.ListenPort != 51821 || d.ReplacePeers || len(d.Peers) != 2 ||
		*d.Peers[0].PresharedKey == (secretKey{}) || *d.Peers[1].PresharedKey != (secretKey{}) || d.Peers[1].Endpoint.Port() != 51820 {
		t.Fatalf("%+v", d)
	}
	// the preshared key reaches the netlink message
	bodies, err := wgSetDeviceBodies(d)
	if err != nil || !strings.Contains(string(bodies[0]), strings.Repeat("p", 32)) {
		t.Fatal("preshared key not encoded", err)
	}
	stop()
	// only our own leftovers are removed: never the mesh's or a hand-made device
	if want := []string{"ip link delete dev old", "ip -j addr show dev wg0", "ip link delete dev old"}; !slices.Equal(cmds, want) {
		t.Fatal(cmds)
	}

	// a reload leaves the device up, and the next start only removes the peers that went
	gone := [32]byte{9}
	f = &fakeWG{dev: &wgDeviceState{Peers: []wgPeerState{{PublicKey: gone}}}}
	cmds, reload = nil, true
	if stop, err = startWireGuard(c.Interfaces, ks, run, open, reloading, noWGTable); err != nil {
		t.Fatal(err)
	}
	stop()
	if d = f.changes[0]; len(d.Peers) != 3 || !d.Peers[0].Remove || d.Peers[0].PublicKey != gone || d.ReplacePeers {
		t.Fatalf("%+v", d.Peers)
	}
	if want := []string{"ip link delete dev old", "ip -j addr show dev wg0"}; !slices.Equal(cmds, want) {
		t.Fatal(cmds)
	}
	reload = false

	f = &fakeWG{fail: "set", dev: &wgDeviceState{}}
	if _, err := startWireGuard(c.Interfaces, ks, run, open, reloading, noWGTable); err == nil {
		t.Fatal("a kernel refusal must fail the start")
	}

	// a missing key leaves the interface out and lets the router start
	f = &fakeWG{}
	if _, err := startWireGuard(c.Interfaces, &keyStore{dir: t.TempDir()}, run, open, reloading, noWGTable); err != nil || len(f.calls) != 0 {
		t.Fatal(err, f.calls)
	}
	if err := checkWireGuardKeys(c, &keyStore{dir: t.TempDir()}); err == nil {
		t.Fatal("missing key accepted")
	}
}

// TestWireGuardEndpointRemoved: the kernel keeps an endpoint that the configuration has no
// more, so a peer that never answered there is made anew; one with a session is left alone.
func TestWireGuardEndpointRemoved(t *testing.T) {
	c, err := parseIOS(wgTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.WireGuard != nil })].WireGuard
	ks := wgTestKeys(t)
	for i := range w.Peers {
		w.Peers[i].Endpoint = ""
	}
	fixed := *w
	fixed.Peers = slices.Clone(w.Peers)
	fixed.Peers[0].Endpoint = "192.0.2.9:51820"
	ep := netip.MustParseAddrPort("192.0.2.9:51820")
	for _, tc := range []struct {
		name string
		conf *WireGuardConfig
		seen time.Time
		anew bool
	}{
		{"never answered", w, time.Time{}, true},
		{"has a session", w, time.Unix(1, 0), false},
		{"still configured", &fixed, time.Time{}, false},
	} {
		change, err := tc.conf.deviceChange("wg0", ks)
		if err != nil {
			t.Fatal(err)
		}
		key, n := change.Peers[0].PublicKey, len(change.Peers)
		f := &fakeWG{dev: &wgDeviceState{Peers: []wgPeerState{{PublicKey: key, Endpoint: ep, LastHandshake: tc.seen}}}}
		if err := tc.conf.apply("wg0", nil, change, f, func(...string) ([]byte, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
		got := f.changes[0].Peers
		if anew := len(got) == n+1 && got[0].Remove && got[0].PublicKey == key && got[1].PublicKey == key; anew != tc.anew || !anew && len(got) != n {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// wgPorts is a kernel with several devices that refuses a port in use.
type wgPorts struct {
	fakeWG
	ports map[string]int
}

func (f *wgPorts) Device(n string) (*wgDeviceState, error) {
	return &wgDeviceState{Name: n, ListenPort: f.ports[n]}, nil
}

func (f *wgPorts) Configure(c *wgDeviceChange) error {
	if c.ListenPort == nil {
		return nil
	}
	for n, p := range f.ports {
		if p != 0 && p == *c.ListenPort && n != c.Name {
			return errFakeWG
		}
	}
	f.ports[c.Name] = *c.ListenPort
	return nil
}

func TestWireGuardPortsMove(t *testing.T) {
	ks := wgTestKeys(t)
	conf := func(a, b int) []InterfaceConf {
		return []InterfaceConf{
			{Name: "wg0", WireGuard: &WireGuardConfig{PrivateKey: "HOME", ListenPort: a}},
			{Name: "wg1", WireGuard: &WireGuardConfig{PrivateKey: "HOME", ListenPort: b}},
		}
	}
	f := &wgPorts{ports: map[string]int{}}
	for _, p := range [][2]int{{51820, 51821}, {51821, 51820}, {0, 51821}, {51821, 0}} {
		_, err := startWireGuard(conf(p[0], p[1]), ks, func(...string) ([]byte, error) { return []byte("[]"), nil },
			func() (wgDataplane, error) { return f, nil }, func() bool { return true }, noWGTable)
		if err != nil {
			t.Fatalf("%v: %v", p, err)
		}
		if p[0] != 0 && f.ports["wg0"] != p[0] || p[1] != 0 && f.ports["wg1"] != p[1] {
			t.Fatalf("%v: %v", p, f.ports)
		}
	}
}

func TestWireGuardStatusAndShow(t *testing.T) {
	c, err := parseIOS(wgTestConfig)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := parseWGPublicKey(wgTestKey1)
	f := &fakeWG{dev: &wgDeviceState{ListenPort: 51821, Peers: []wgPeerState{{PublicKey: k1, RxBytes: 7}}}}
	st := wireGuardStatus(c, func() (wgDataplane, error) { return f, nil })
	if len(st) != 1 || st[0].Peers[0].Name != "laptop" || st[0].Peers[0].RxBytes != 7 {
		t.Fatalf("%+v", st)
	}
	st = wireGuardStatus(c, func() (wgDataplane, error) { return nil, errFakeWG })
	if len(st) != 1 || st[0].Problem == "" {
		t.Fatalf("%+v", st)
	}
}

func TestWireGuardCLIE2E(t *testing.T) {
	e := newE2ERig(t, "router-id 1.1.1.1\n")
	exec := func(line string) string {
		e.out.Reset()
		if err := e.c.exec(cliTree(), line); err != nil {
			return err.Error()
		}
		return e.out.String()
	}
	got := exec("crypto key generate wireguard HOME")
	if !strings.Contains(got, "Public key: ") {
		t.Fatal(got)
	}
	exec("crypto key import wireguard-preshared PSK " + wgTestKey2)
	got = exec("show crypto key wireguard")
	wantLines(t, got, "HOME", "PSK", "preshared")

	// a key that does not exist is refused when typed
	got = e.session(t, "interface wg0", "wireguard private-key TYPO", "end")
	if !strings.Contains(got, "no key TYPO") || e.r.config().Interfaces != nil {
		t.Fatal(got, e.r.config().Interfaces)
	}
	// lines in any order: nothing is applied until the key and the peers' keys are in
	e.mustApply(t, "interface wg0", "ip address 10.9.0.1 255.255.255.0", "wireguard listen-port 51821",
		"wireguard private-key HOME", "wireguard peer laptop", "allowed-ips 10.9.0.2/32", "public-key "+wgTestKey1,
		"preshared-key PSK", "endpoint 203.0.113.5 port 1000", "endpoint 203.0.113.6 port 1001", "exit",
		"wireguard peer office", "public-key "+wgTestKey2, "end")
	w := e.r.config().Interfaces[0].WireGuard
	if w == nil || len(w.Peers) != 2 || w.Peers[0].PublicKey != wgTestKey1 || w.Peers[0].Endpoint != "203.0.113.6:1001" {
		t.Fatalf("%+v", w)
	}
	if got = exec("show running-config"); !strings.Contains(got, " wireguard peer laptop\n  public-key "+wgTestKey1) {
		t.Fatal(got)
	}
	if got = exec("crypto key zeroize wireguard HOME"); !strings.Contains(got, "used by interface wg0") {
		t.Fatal(got)
	}
	e.mustApply(t, "interface wg0", "no wireguard peer office", "end")
	if w = e.r.config().Interfaces[0].WireGuard; len(w.Peers) != 1 {
		t.Fatalf("%+v", w)
	}
	e.mustApply(t, "no interface wg0", "end")
	if got = exec("crypto key zeroize wireguard HOME"); strings.Contains(got, "%") {
		t.Fatal(got)
	}
	// a physical port takes no WireGuard commands
	if got = e.session(t, "interface eth0", "wireguard listen-port 5", "end"); !strings.Contains(got, "does not apply") {
		t.Fatal(got)
	}
}
