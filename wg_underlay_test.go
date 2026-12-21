package main

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// noWGTable is the table lookup of tests without underlay VRFs.
func noWGTable(string) uint32 { return 0 }

const wgUnderlayIOS = `router-id 192.0.2.1
vrf definition internet
!
interface eth1
 vrf forwarding internet
 ip address 198.51.100.2 255.255.255.0
!
interface wg0
 ip address 10.9.0.1 255.255.255.0
 wireguard private-key HOME
 wireguard listen-port 51821
 wireguard vrf internet
 wireguard peer office
  public-key ` + wgTestKey2 + `
  allowed-ips 192.168.5.0/24
  endpoint 203.0.113.5 port 51820
!
`

func TestWGUnderlayIOS(t *testing.T) {
	c, err := parseIOS(wgUnderlayIOS)
	if err != nil {
		t.Fatal(err)
	}
	if w := c.ifaceByName("wg0").WireGuard; w.VRF != "internet" {
		t.Fatalf("vrf %q", w.VRF)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "\n wireguard vrf internet\n") {
		t.Fatalf("not rendered:\n%s", out)
	}
	c2, err := parseIOS(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v", err)
	}
	if got := wgUnderlayVRFs(c); !slices.Equal(got, []string{"internet"}) {
		t.Fatal(got)
	}

	// "no" takes it back to the global table
	text := strings.Replace(wgUnderlayIOS, " wireguard vrf internet\n", "", 1)
	if c, err := parseIOS(text); err != nil || c.ifaceByName("wg0").WireGuard.VRF != "" || wgUnderlayVRFs(c) != nil {
		t.Fatal("without the line", err)
	}

	for _, tc := range []struct{ change, want string }{
		{" wireguard vrf internet\n=> wireguard vrf nowhere\n", "vrf nowhere is not configured"},
		{"vrf definition internet\n=>vrf definition internet\n table 70000\n", "at most 65535"},
	} {
		from, to, _ := strings.Cut(tc.change, "=>")
		if _, err := parseIOS(strings.Replace(wgUnderlayIOS, from, to, 1)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.change, err, tc.want)
		}
	}
}

func TestWGUnderlayMesh(t *testing.T) {
	base := strings.Replace(siteBConfig, "vrf definition RED\n", "vrf definition internet\n!\ninterface Dialer0\n vrf forwarding internet\n source interface eth0\n ppp chap hostname x\n!\nvrf definition RED\n", 1)
	// the source interface is in a VRF the mesh does not name
	if _, err := parseIOS(base); err == nil || !strings.Contains(err.Error(), `add "vrf internet"`) {
		t.Fatalf("missing vrf: %v", err)
	}
	text := strings.Replace(base, " source-interface Dialer0\n", " source-interface Dialer0\n vrf internet\n", 1)
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.WGMesh.VRF != "internet" || !slices.Equal(wgUnderlayVRFs(c), []string{"internet"}) {
		t.Fatalf("mesh %+v", c.WGMesh)
	}
	out := renderIOS(c)
	if !strings.Contains(out, "\n vrf internet\n") {
		t.Fatal(out)
	}
	if c2, err := parseIOS(out); err != nil || renderIOS(c2) != out {
		t.Fatal("round trip", err)
	}
	// naming a VRF the source interface is not in
	other := strings.Replace(text, "vrf definition internet\n", "vrf definition internet\n!\nvrf definition other\n", 1)
	other = strings.Replace(other, " vrf internet\n", " vrf other\n", 1)
	if _, err := parseIOS(other); err == nil || !strings.Contains(err.Error(), "is in vrf internet") {
		t.Fatalf("wrong vrf: %v", err)
	}
	// the mesh's devices take the mark: a device without it is changed, one with it is not
	plan := &wgPlan{name: "wg-ctl", port: 51820, fwmark: wgUnderlayMark(1001), peers: map[netip.Addr]*wgPeerChange{}}
	priv := secretKey{5}
	pub, _ := wgPublicKey(priv)
	d := &wgDeviceState{PublicKey: pub, HasKey: true, ListenPort: 51820}
	ch, err := plan.diff(d, &priv, pub)
	if err != nil || ch == nil || ch.FwMark == nil || *ch.FwMark != 0x100003e9 {
		t.Fatalf("mark not set: %+v %v", ch, err)
	}
	d.FwMark = 0x100003e9
	if ch, err := plan.diff(d, &priv, pub); ch != nil || err != nil {
		t.Fatalf("unnecessary change %+v", ch)
	}
}

func TestWGUnderlayMark(t *testing.T) {
	if wgUnderlayMark(0) != 0 || wgUnderlayMark(1001) != 0x100003e9 {
		t.Fatal(wgUnderlayMark(1001))
	}
	// the NAT VRF rules (bit 27 + table under 0x0800ffff) never match the mark, and the
	// mark's mask tells it from theirs
	m := wgUnderlayMark(1001)
	if m&natVRFMask == natVRFMark|1001 || (natVRFMark|1001)&wgUnderlayMask == m {
		t.Fatal("marks overlap with NAT's")
	}
	// nor do PBR (bits 16-23) or multi-WAN (24-26)
	if m&0x07ff0000 != 0 {
		t.Fatal("overlaps PBR or multi-WAN bits")
	}
	if got := strings.Join(wgUnderlayRuleArgs("-6", "add", 1001), " "); got != "-6 rule add pref 970 fwmark 0x100003e9/0xf800ffff lookup 1001" {
		t.Fatal(got)
	}

	// the netlink message carries the mark, and zero to clear it
	for _, v := range []uint32{0x100003e9, 0} {
		mark := v
		bodies, err := wgSetDeviceBodies(&wgDeviceChange{Name: "wg0", FwMark: &mark})
		if err != nil {
			t.Fatal(err)
		}
		attrs := rtattrsAt(t, bodies[0], 4) // after the genetlink header
		if a := attrs[wgDeviceAFwmark]; len(a) != 4 || binary.NativeEndian.Uint32(a) != v {
			t.Fatalf("fwmark attribute %x", a)
		}
	}
	bodies, _ := wgSetDeviceBodies(&wgDeviceChange{Name: "wg0"})
	if _, ok := rtattrsAt(t, bodies[0], 4)[wgDeviceAFwmark]; ok {
		t.Fatal("mark sent without being asked for")
	}
}

func rtattrsAt(t *testing.T, b []byte, off int) map[uint16][]byte {
	t.Helper()
	out := map[uint16][]byte{}
	for b = b[off:]; len(b) >= 4; {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			t.Fatalf("bad attribute length %d", l)
		}
		out[binary.NativeEndian.Uint16(b[2:])&^nlaFNested] = b[4:l]
		b = b[min((l+3)&^3, len(b)):]
	}
	return out
}

func TestWGUnderlayRules(t *testing.T) {
	// a test of the shared state: not parallel
	st := &wgUnderlayState
	st.Lock()
	st.synced, st.tables = false, nil
	st.Unlock()
	t.Cleanup(func() { st.Lock(); st.synced, st.tables = false, nil; st.Unlock() })

	var cmds []string
	existing := map[string]int{"-4": 1, "-6": 0} // a leftover IPv4 rule
	run := func(args ...string) error {
		cmds = append(cmds, strings.Join(args, " "))
		if args[2] == "del" {
			if existing[args[0]] == 0 {
				return errFakeWG
			}
			existing[args[0]]--
		}
		return nil
	}
	if err := syncWGUnderlay([]uint32{1002, 1001, 1002}, run); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-4 rule del pref 970", "-4 rule del pref 970", "-6 rule del pref 970",
		"-4 rule add pref 970 fwmark 0x100003e9/0xf800ffff lookup 1001",
		"-6 rule add pref 970 fwmark 0x100003e9/0xf800ffff lookup 1001",
		"-4 rule add pref 970 fwmark 0x100003ea/0xf800ffff lookup 1002",
		"-6 rule add pref 970 fwmark 0x100003ea/0xf800ffff lookup 1002",
	}
	if !slices.Equal(cmds, want) {
		t.Fatalf("got\n%s", strings.Join(cmds, "\n"))
	}
	// the same set again: nothing touched, so a reload does not interrupt the tunnels
	cmds = nil
	if err := syncWGUnderlay([]uint32{1001, 1002}, run); err != nil || cmds != nil {
		t.Fatal(cmds, err)
	}
	// a failure is reported and tried again next time
	cmds = nil
	fail := func(args ...string) error {
		if args[2] == "add" {
			return errFakeWG
		}
		return run(args...)
	}
	if err := syncWGUnderlay([]uint32{1001}, fail); err == nil {
		t.Fatal("refusal not reported")
	}
	cmds = nil
	if err := syncWGUnderlay([]uint32{1001}, run); err != nil || len(cmds) == 0 {
		t.Fatal("not retried", cmds, err)
	}
	// none left: the rules go
	cmds, existing = nil, map[string]int{"-4": 1, "-6": 1}
	if err := syncWGUnderlay(nil, run); err != nil || !slices.Equal(cmds, []string{"-4 rule del pref 970", "-4 rule del pref 970", "-6 rule del pref 970", "-6 rule del pref 970"}) {
		t.Fatal(cmds, err)
	}
}

func TestWGUnderlayDevice(t *testing.T) {
	c, err := parseIOS(wgUnderlayIOS)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		if args[1] == "-j" {
			return []byte("[]"), nil
		}
		return nil, nil
	}
	f := &fakeWG{dev: &wgDeviceState{}}
	open := func() (wgDataplane, error) { return f, nil }
	table := func(vrf string) uint32 {
		if vrf == "internet" {
			return 1001
		}
		return 0
	}
	if _, err := startWireGuard(c.Interfaces, wgTestKeys(t), run, open, func() bool { return true }, table); err != nil {
		t.Fatal(err)
	}
	if d := f.changes[0]; d.FwMark == nil || *d.FwMark != 0x100003e9 {
		t.Fatalf("mark %+v", d.FwMark)
	}
	// back in the global table, the mark is cleared rather than left alone
	f = &fakeWG{dev: &wgDeviceState{}}
	c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == "wg0" })].WireGuard.VRF = ""
	if _, err := startWireGuard(c.Interfaces, wgTestKeys(t), run, open, func() bool { return true }, table); err != nil {
		t.Fatal(err)
	}
	if d := f.changes[0]; d.FwMark == nil || *d.FwMark != 0 {
		t.Fatalf("mark %+v", d.FwMark)
	}
}

// VPP carries a WireGuard interface over a VRF when one of its ports in that VRF has an
// address: the source is that port's, and the peers are reached in the VRF's table.
func TestVPPWGUnderlay(t *testing.T) {
	text := strings.Replace(vppTunnelIOS, "interface eth1\n", "vrf definition internet\n!\ninterface eth1\n vrf forwarding internet\n", 1)
	text = strings.Replace(text, " wireguard private-key HOME\n wireguard peer far\n", " wireguard private-key HOME\n wireguard vrf internet\n wireguard peer far\n", 1)
	c := vppCfg(t, text)
	modes := vppTunnelModes(c)
	if modes["wg0"] != "" {
		t.Fatalf("wg0 not in VPP: %q", modes["wg0"])
	}
	// wg1 stays in the global table, where VPP has no port with an address now
	if modes["wg1"] != "no VPP port in the global table has an address to send from" {
		t.Fatalf("wg1 %q", modes["wg1"])
	}
	ic := c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == "wg0" })]
	wt, err := vppWGTunnel(c, ic, wgTestKeys(t), func(vrf string) uint32 {
		if vrf == "internet" {
			return 1001
		}
		return 0
	})
	if err != nil {
		t.Fatal(err)
	}
	if wt.Src.String() != "10.1.0.1" || wt.OuterTable != 1001 || len(wt.Peers) != 1 || wt.Peers[0].Table != 1001 {
		t.Fatalf("tunnel %+v", wt)
	}
	// the peer message names the table, and a change of table changes the peer in place
	msg := vppWGPeerMsg(1, 2, 3, 7, &wt.Peers[0])
	off := 10 + 4 + 32 + 1 + 32 + 2 + 2 // header, peer index, psk, flag, key, port, keepalive
	if binary.BigEndian.Uint32(msg[off:]) != 1001 {
		t.Fatalf("table not encoded: %x", msg[off:off+4])
	}
	q := wt.Peers[0]
	q.Table = 0
	if q.equal(wt.Peers[0]) {
		t.Fatal("a table change is not a peer change")
	}
	// a VRF without a VPP port with an address leaves the tunnel to the kernel, saying why
	text2 := strings.Replace(text, " wireguard vrf internet\n", " wireguard vrf spare\n", 1)
	text2 = strings.Replace(text2, "vrf definition internet\n", "vrf definition internet\n!\nvrf definition spare\n", 1)
	if got := vppTunnelModes(vppCfg(t, text2))["wg0"]; got != "no VPP port in vrf spare has an address to send from" {
		t.Fatalf("reason %q", got)
	}
}
