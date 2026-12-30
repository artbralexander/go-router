package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestWGKernelFence: the mark of the nftables table follows what others do to it, and a
// reload never leaves the chains out. Needs nft.
func TestWGKernelFence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	nft := func(script string) {
		t.Helper()
		if err := meshCommand(script, "nft", "-f", "-"); err != nil {
			t.Fatal(err)
		}
	}
	mark := func() string {
		t.Helper()
		m, err := wgFenceMark()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	_ = meshCommand("", "nft", "delete", "table", "inet", wgFenceTable)
	if m := mark(); m != "" {
		t.Fatalf("mark %q without a table", m)
	}
	vrfs := []VRFConfig{{Name: "RED", RD: "1:1", WG: &VRFWGConf{ListenPort: 51901, MSS: 1300}}}
	fence := wgFence(netip.MustParseAddr("10.255.0.2"), vrfs)
	nft(fence)
	defer meshCommand("", "nft", "delete", "table", "inet", wgFenceTable)
	first := mark()
	if first == "" || mark() != first {
		t.Fatal("no steady mark")
	}
	// what happens to other tables does not matter
	nft("add table inet wgtest_other\nadd chain inet wgtest_other c\nadd rule inet wgtest_other c drop\n")
	defer meshCommand("", "nft", "delete", "table", "inet", "wgtest_other")
	if mark() != first {
		t.Fatal("another table changed the mark")
	}
	for what, cmd := range map[string]string{
		"a rule more":       "insert rule inet bgprouter_wg forward accept\n",
		"a chain flushed":   "flush chain inet bgprouter_wg forward\n",
		"the table flushed": "flush table inet bgprouter_wg\n",
		"the table deleted": "delete table inet bgprouter_wg\n",
		"the ruleset gone":  "flush ruleset\nadd table inet wgtest_other\n",
		"another MSS": wgFence(netip.MustParseAddr("10.255.0.2"),
			[]VRFConfig{{Name: "RED", RD: "1:1", WG: &VRFWGConf{ListenPort: 51901, MSS: 1200}}}),
	} {
		nft(cmd)
		if mark() == first {
			t.Errorf("%s: not seen", what)
		}
		nft(fence)
		if mark() == "" {
			t.Errorf("%s: no rules after the reload", what)
		}
		first = mark()
	}
}

// TestWGKernel drives a real WireGuard device. It needs root and a kernel with
// WireGuard, so it skips elsewhere; run it in a privileged container:
//
//	docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -count=1 -run WGKernel -v .
func TestWGKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	k, err := newWGKernel()
	if err != nil {
		t.Skipf("no WireGuard: %v", err)
	}
	defer k.Close()
	const name = "wgtest0"
	_ = k.DeleteDevice(name)
	if err := k.CreateDevice(name); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skipf("cannot create links: %v", err)
		}
		t.Fatal(err)
	}
	defer k.DeleteDevice(name)
	if err := k.CreateDevice(name); err != nil {
		t.Fatalf("second create: %v", err)
	}
	// A same-named interface that is not ours is never adopted.
	if err := k.(*wgKernel).rt.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, wgLinkCreateBody("wgforeign0")); err != nil {
		t.Fatal(err)
	}
	foreign, err := net.InterfaceByName("wgforeign0")
	if err != nil {
		t.Fatal(err)
	}
	defer k.(*wgKernel).rt.request(syscall.RTM_DELLINK, 0, ifInfoMsg(foreign.Index, 0, 0))
	if err := k.CreateDevice("wgforeign0"); err == nil {
		t.Fatal("adopted a foreign device")
	}
	if err := k.SetLink(foreign.Name, 0, 1300); err == nil {
		t.Fatal("changed foreign link")
	}
	if err := k.Configure(&wgDeviceChange{Name: foreign.Name, ReplacePeers: true}); err == nil {
		t.Fatal("configured foreign peers")
	}
	if err := k.DeleteDevice(foreign.Name); err == nil {
		t.Fatal("deleted foreign device")
	}
	if got, err := net.InterfaceByName(foreign.Name); err != nil || got.Index != foreign.Index || got.MTU != foreign.MTU {
		t.Fatalf("foreign link changed: %+v, %v", got, err)
	}
	owned, err := k.Owned()
	if err != nil || !slices.Contains(owned, name) {
		t.Fatalf("owned %v, %v", owned, err)
	}
	if err := k.SetLink(name, 0, 1420); err != nil {
		t.Fatal(err)
	}
	if i, _ := net.InterfaceByName(name); i == nil || i.MTU != 1420 || i.Flags&net.FlagUp == 0 {
		t.Fatalf("link %+v", i)
	}

	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := secretKey(priv.Bytes())
	port, ka := 51999, 25
	peerA, peerB := [32]byte{}, [32]byte{}
	pa, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pb, _ := ecdh.X25519().GenerateKey(rand.Reader)
	copy(peerA[:], pa.PublicKey().Bytes())
	copy(peerB[:], pb.PublicKey().Bytes())
	var many []netip.Prefix
	for i := 0; i < 600; i++ { // forces several SET_DEVICE messages
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}), 32))
	}
	many = append(many, netip.MustParsePrefix("2001:db8:a::/48"))
	err = k.Configure(&wgDeviceChange{Name: name, PrivateKey: &key, ListenPort: &port, ReplacePeers: true, Peers: []wgPeerChange{
		{PublicKey: peerA, Endpoint: netip.MustParseAddrPort("192.0.2.10:51820"), Keepalive: &ka, ReplaceIPs: true, AllowedIPs: many},
		{PublicKey: peerB, Endpoint: netip.MustParseAddrPort("[2001:db8::b]:51820"), ReplaceIPs: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/16")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := k.Device(name)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := wgPublicKey(key)
	if d.Name != name || !d.HasKey || d.PublicKey != pub || d.ListenPort != port || len(d.Peers) != 2 {
		t.Fatalf("device %+v (%d peers)", d.Name, len(d.Peers))
	}
	byKey := map[[32]byte]wgPeerState{}
	for _, p := range d.Peers {
		byKey[p.PublicKey] = p
	}
	a := byKey[peerA]
	if a.Endpoint.String() != "192.0.2.10:51820" || a.Keepalive != 25 || !wgSameSet(a.AllowedIPs, many) {
		t.Fatalf("peer A: %v keepalive %d, %d allowed IPs", a.Endpoint, a.Keepalive, len(a.AllowedIPs))
	}
	if b := byKey[peerB]; b.Endpoint.String() != "[2001:db8::b]:51820" || len(b.AllowedIPs) != 1 {
		t.Fatalf("peer B %+v", b)
	}

	// Remove A, replace B's allowed IPs.
	err = k.Configure(&wgDeviceChange{Name: name, Peers: []wgPeerChange{
		{PublicKey: peerA, Remove: true},
		{PublicKey: peerB, UpdateOnly: true, ReplaceIPs: true, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.0/16"), netip.MustParsePrefix("fd00::/8")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d, _ = k.Device(name)
	if len(d.Peers) != 1 || d.Peers[0].PublicKey != peerB || !wgSameSet(d.Peers[0].AllowedIPs, []netip.Prefix{netip.MustParsePrefix("10.7.0.0/16"), netip.MustParsePrefix("fd00::/8")}) {
		t.Fatalf("after change: %+v", d.Peers)
	}

	// Into a VRF and out again.
	vd, err := newVRFDataplane()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := vd.EnsureVRF("vrftest0", 4242)
	if err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	defer vd.DeleteVRF("vrftest0")
	if err := k.SetLink(name, idx, 0); err != nil {
		t.Fatal(err)
	}
	if m, _ := os.Readlink(filepath.Join("/sys/class/net", name, "master")); filepath.Base(m) != "vrftest0" {
		t.Fatalf("master %q", m)
	}
	if err := k.SetLink(name, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Readlink(filepath.Join("/sys/class/net", name, "master")); err == nil {
		t.Fatal("still enslaved")
	}
	if err := k.DeleteDevice(name); err != nil {
		t.Fatal(err)
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("device still there")
	}
	t.Logf("WireGuard device %s: create, configure (%d allowed IPs), update, VRF, delete: ok", name, len(many))
}

func wgSameSet(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, p := range a {
		m[p.String()] = true
	}
	for _, p := range b {
		if !m[p.Masked().String()] {
			fmt.Println("missing", p)
			return false
		}
	}
	return true
}
