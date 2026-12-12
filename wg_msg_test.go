package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func littleEndian() bool { return binary.NativeEndian.Uint16([]byte{1, 0}) == 1 }

func TestWGMsgFamilyLookup(t *testing.T) {
	if !littleEndian() {
		t.Skip("golden bytes are little-endian")
	}
	got := hex.EncodeToString(genlGetFamilyBody("wireguard"))
	want := "03010000" + "0e000200" + hex.EncodeToString([]byte("wireguard\x00")) + "0000"
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	reply := rtattr(rtattr(genlHeader(1, 2), ctrlAttrFamilyName, []byte("wireguard\x00")), ctrlAttrFamilyID, nlU16(0x1b))
	if id, err := genlFamilyID(reply); err != nil || id != 0x1b {
		t.Fatalf("id %#x, %v", id, err)
	}
	if _, err := genlFamilyID(genlHeader(1, 2)); err == nil {
		t.Fatal("reply without id accepted")
	}
}

func TestWGMsgSockaddr(t *testing.T) {
	for _, s := range []string{"198.51.100.10:51820", "[2001:db8::1]:51901", "[::ffff:192.0.2.1]:1"} {
		ap := netip.MustParseAddrPort(s)
		b := sockaddr(ap)
		got, err := parseSockaddr(b)
		want := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if err != nil || got != want {
			t.Fatalf("%s: %v %v", s, got, err)
		}
		if ap.Addr().Unmap().Is4() && len(b) != 16 || !ap.Addr().Unmap().Is4() && len(b) != 28 {
			t.Fatalf("%s: sockaddr length %d", s, len(b))
		}
	}
	if littleEndian() {
		// family host order, port network order
		if h := hex.EncodeToString(sockaddr(netip.MustParseAddrPort("192.0.2.1:51820"))); h != "0200ca6cc0000201"+"0000000000000000" {
			t.Fatalf("sockaddr_in %s", h)
		}
	}
	if _, err := parseSockaddr([]byte{2, 0, 1}); err == nil {
		t.Fatal("short sockaddr accepted")
	}
}

func wgFlags(t *testing.T, body []byte) (dev uint32, peers []uint32) {
	t.Helper()
	attrs, err := nlAttrList(body[4:])
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range attrs {
		switch a.Type {
		case wgDeviceAFlags:
			dev = binary.NativeEndian.Uint32(a.Data)
		case wgDeviceAPeers:
			ps, _ := nlAttrList(a.Data)
			for _, p := range ps {
				pa, _ := nlAttrList(p.Data)
				var f uint32
				for _, x := range pa {
					if x.Type == wgPeerAFlags {
						f = binary.NativeEndian.Uint32(x.Data)
					}
				}
				peers = append(peers, f)
			}
		}
	}
	return dev, peers
}

func TestWGMsgSetDevice(t *testing.T) {
	key := secretKey{1, 2, 3}
	port, ka, off := 51901, 25, 0
	c := &wgDeviceChange{
		Name: "wg-RED", PrivateKey: &key, ListenPort: &port, ReplacePeers: true,
		Peers: []wgPeerChange{
			{PublicKey: [32]byte{0xa}, Endpoint: netip.MustParseAddrPort("198.51.100.10:51901"), Keepalive: &ka, ReplaceIPs: true,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("10.2.3.4/16")}},
			{PublicKey: [32]byte{0xb}, Endpoint: netip.MustParseAddrPort("[2001:db8::2]:51901"), Keepalive: &off},
			{PublicKey: [32]byte{0xc}, Remove: true},
		},
	}
	bodies, err := wgSetDeviceBodies(c)
	if err != nil || len(bodies) != 1 {
		t.Fatalf("%d bodies, %v", len(bodies), err)
	}
	if bodies[0][0] != wgCmdSetDevice || bodies[0][1] != wgGenlVersion {
		t.Fatalf("genl header %x", bodies[0][:4])
	}
	d, err := wgParseDevice(bodies)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "wg-RED" || !d.HasKey || d.ListenPort != 51901 || len(d.Peers) != 3 {
		t.Fatalf("device %+v", d)
	}
	p := d.Peers[0]
	want := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("10.2.0.0/16")}
	if p.Endpoint.String() != "198.51.100.10:51901" || p.Keepalive != 25 || !reflect.DeepEqual(p.AllowedIPs, want) {
		t.Fatalf("peer 0 %+v (allowed IPs are sent masked)", p)
	}
	if d.Peers[1].Endpoint.String() != "[2001:db8::2]:51901" || d.Peers[1].Keepalive != 0 || len(d.Peers[1].AllowedIPs) != 0 {
		t.Fatalf("peer 1 %+v", d.Peers[1])
	}
	dev, flags := wgFlags(t, bodies[0])
	if dev != wgDeviceFReplace || !reflect.DeepEqual(flags, []uint32{wgPeerFReplaceIPs, 0, wgPeerFRemoveMe}) {
		t.Fatalf("flags dev %d peers %v", dev, flags)
	}
	// Nothing to change but the key: one body, no peer list.
	bodies, _ = wgSetDeviceBodies(&wgDeviceChange{Name: "wg-ctl", PrivateKey: &key})
	if len(bodies) != 1 {
		t.Fatalf("%d bodies", len(bodies))
	}
	if d, _ := wgParseDevice(bodies); !d.HasKey || len(d.Peers) != 0 || d.ListenPort != 0 {
		t.Fatalf("key-only change %+v", d)
	}
}

// A large change is split into bodies of at most wgMsgBudget bytes. Only the first
// carries the device settings and REPLACE_PEERS; a peer split across bodies keeps
// REPLACE_IPS only in its first part, and continues as UPDATE_ONLY.
func TestWGMsgSetDeviceSplit(t *testing.T) {
	key := secretKey{9}
	port := 51820
	c := &wgDeviceChange{Name: "wg-RED", PrivateKey: &key, ListenPort: &port, ReplacePeers: true}
	for i := 0; i < 3; i++ {
		p := wgPeerChange{PublicKey: [32]byte{byte(i + 1)}, ReplaceIPs: true, Endpoint: netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:51820", i+1))}
		for j := 0; j < 300; j++ {
			p.AllowedIPs = append(p.AllowedIPs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), byte(j >> 8), byte(j)}), 32))
		}
		p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix(fmt.Sprintf("2001:db8:%d::/48", i)))
		c.Peers = append(c.Peers, p)
	}
	bodies, err := wgSetDeviceBodies(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(bodies) < 3 {
		t.Fatalf("only %d bodies for ~25 KB", len(bodies))
	}
	indexed, err := wgSetDeviceBodiesAt(c, 77)
	if err != nil || len(indexed) < 3 {
		t.Fatalf("indexed update: %d bodies, %v", len(indexed), err)
	}
	for i, body := range indexed {
		d, err := wgParseDevice([][]byte{body})
		if err != nil || d.Index != 77 || d.Name != "" || len(body) > wgMsgBudget {
			t.Fatalf("fragment %d did not target only interface 77: %v", i, err)
		}
	}
	for i, b := range bodies {
		if len(b) > wgMsgBudget {
			t.Fatalf("body %d is %d bytes", i, len(b))
		}
		d, _ := wgParseDevice([][]byte{b})
		if i > 0 && (d.HasKey || d.ListenPort != 0) {
			t.Fatalf("body %d repeats the device settings", i)
		}
		dev, flags := wgFlags(t, b)
		if i > 0 && dev != 0 {
			t.Fatalf("body %d repeats REPLACE_PEERS", i)
		}
		for j, f := range flags {
			if j == 0 && i > 0 && f&wgPeerFReplaceIPs != 0 && f&wgPeerFUpdateOnly != 0 {
				t.Fatalf("continuation with REPLACE_IPS in body %d", i)
			}
		}
	}
	d, err := wgParseDevice(bodies)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Peers) != 3 {
		t.Fatalf("%d peers after merge", len(d.Peers))
	}
	for i, p := range d.Peers {
		if p.PublicKey != c.Peers[i].PublicKey || !reflect.DeepEqual(p.AllowedIPs, c.Peers[i].AllowedIPs) {
			t.Fatalf("peer %d: %d allowed IPs, want %d", i, len(p.AllowedIPs), len(c.Peers[i].AllowedIPs))
		}
	}
	// Every part of a split peer after the first is UPDATE_ONLY, and the first has
	// REPLACE_IPS.
	seen := map[byte]int{}
	for _, b := range bodies {
		attrs, _ := nlAttrList(b[4:])
		for _, a := range attrs {
			if a.Type != wgDeviceAPeers {
				continue
			}
			ps, _ := nlAttrList(a.Data)
			for _, pn := range ps {
				pa, _ := nlAttrList(pn.Data)
				var k byte
				var f uint32
				for _, x := range pa {
					switch x.Type {
					case wgPeerAPublicKey:
						k = x.Data[0]
					case wgPeerAFlags:
						f = binary.NativeEndian.Uint32(x.Data)
					}
				}
				if seen[k] == 0 && f != wgPeerFReplaceIPs || seen[k] > 0 && f != wgPeerFUpdateOnly {
					t.Fatalf("peer %d part %d flags %d", k, seen[k], f)
				}
				seen[k]++
			}
		}
	}
}

func TestWGMsgParseDevice(t *testing.T) {
	ts := time.Date(2026, 12, 11, 12, 0, 0, 500, time.UTC)
	peer := func(key byte, ips ...string) []byte {
		var b []byte
		b = rtattr(b, wgPeerAPublicKey, append([]byte{key}, make([]byte, 31)...))
		b = rtattr(b, wgPeerAEndpoint, sockaddr(netip.MustParseAddrPort("203.0.113.5:40001")))
		hs := binary.NativeEndian.AppendUint64(nil, uint64(ts.Unix()))
		hs = binary.NativeEndian.AppendUint64(hs, uint64(ts.Nanosecond()))
		b = rtattr(b, wgPeerAHandshake, hs)
		b = rtattr(b, wgPeerARxBytes, binary.NativeEndian.AppendUint64(nil, 1000))
		b = rtattr(b, wgPeerATxBytes, binary.NativeEndian.AppendUint64(nil, 2000))
		var list []byte
		for i, s := range ips {
			list = append(list, allowedIPAttr(i, netip.MustParsePrefix(s))...)
		}
		return rtattr(b, wgPeerAAllowedIPs|nlaFNested, list)
	}
	msg := func(peers ...[]byte) []byte {
		b := genlHeader(wgCmdGetDevice, wgGenlVersion)
		b = rtattr(b, wgDeviceAIfindex, nlU32(7))
		b = rtattr(b, wgDeviceAIfname, []byte("wg-RED\x00"))
		b = rtattr(b, wgDeviceAPublicKey, make([]byte, 32))
		b = rtattr(b, wgDeviceAListenPort, nlU16(51901))
		var list []byte
		for i, p := range peers {
			list = rtattr(list, uint16(i)|nlaFNested, p)
		}
		return rtattr(b, wgDeviceAPeers|nlaFNested, list)
	}
	// Peer 1's allowed IPs continue in the second message.
	d, err := wgParseDevice([][]byte{msg(peer(1, "10.1.0.0/16")), msg(peer(1, "10.2.0.0/16"), peer(2))})
	if err != nil {
		t.Fatal(err)
	}
	if d.Index != 7 || d.Name != "wg-RED" || d.ListenPort != 51901 || d.HasKey || len(d.Peers) != 2 {
		t.Fatalf("device %+v", d)
	}
	p := d.Peers[0]
	if len(p.AllowedIPs) != 2 || !p.LastHandshake.Equal(ts) || p.RxBytes != 1000 || p.TxBytes != 2000 || p.Endpoint.Port() != 40001 {
		t.Fatalf("peer %+v", p)
	}
	never := rtattr(rtattr(nil, wgPeerAPublicKey, make([]byte, 32)), wgPeerAHandshake, make([]byte, 16))
	if d, _ := wgParseDevice([][]byte{msg(never)}); !d.Peers[0].LastHandshake.IsZero() {
		t.Fatal("zero handshake time is not 'never'")
	}
	for name, b := range map[string][]byte{
		"short":     {1, 2},
		"bad attr":  append(genlHeader(0, 1), 9, 0, 1, 0),
		"short key": msg(rtattr(nil, wgPeerAPublicKey, []byte{1})),
		"bad ip":    msg(rtattr(nil, wgPeerAAllowedIPs|nlaFNested, rtattr(nil, nlaFNested, rtattr(nil, wgAllowedIPACidr, []byte{40})))),
	} {
		if _, err := wgParseDevice([][]byte{b}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzWGParseDevice(f *testing.F) {
	key := secretKey{1}
	port := 1
	bodies, _ := wgSetDeviceBodies(&wgDeviceChange{Name: "wg0", PrivateKey: &key, ListenPort: &port,
		Peers: []wgPeerChange{{PublicKey: [32]byte{2}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1"), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}})
	f.Add(bodies[0])
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = wgParseDevice([][]byte{b})
	})
}

func TestWGMsgLinkBodies(t *testing.T) {
	create := wgLinkCreateBody("wg-RED")
	if len(create) < 16 {
		t.Fatal("short")
	}
	attrs, err := nlAttrList(create[16:])
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint16]string{}
	for _, a := range attrs {
		got[a.Type] = string(a.Data)
	}
	if got[iflaIfname] != "wg-RED\x00" {
		t.Fatalf("create attrs %q", got)
	}
	info, _ := nlAttrList([]byte(got[iflaLinkinfo]))
	if len(info) != 1 || info[0].Type != iflaInfoKindAttr || string(info[0].Data) != "wireguard" {
		t.Fatalf("link info %+v", info)
	}

	if al, _ := nlAttrList(linkAliasBody(7, wgOwnerAlias)[16:]); len(al) != 1 || al[0].Type != iflaIfalias || string(al[0].Data) != wgOwnerAlias {
		t.Fatalf("alias body %+v", al)
	}

	set := linkSetBody(7, 12, 1420)
	if binary.NativeEndian.Uint32(set[4:]) != 7 || binary.NativeEndian.Uint32(set[8:]) != iffUp || binary.NativeEndian.Uint32(set[12:]) != iffUp {
		t.Fatalf("ifinfomsg %x", set[:16])
	}
	attrs, _ = nlAttrList(set[16:])
	vals := map[uint16]uint32{}
	for _, a := range attrs {
		vals[a.Type] = binary.NativeEndian.Uint32(a.Data)
	}
	if vals[iflaMaster] != 12 || vals[iflaMTU] != 1420 || len(vals) != 2 {
		t.Fatalf("set attrs %v", vals)
	}
	// master -1 and mtu 0 leave those alone; master 0 detaches.
	if attrs, _ := nlAttrList(linkSetBody(7, -1, 0)[16:]); len(attrs) != 0 {
		t.Fatalf("leave-alone body has %d attrs", len(attrs))
	}
	if attrs, _ := nlAttrList(linkSetBody(7, 0, 0)[16:]); len(attrs) != 1 || attrs[0].Type != iflaMaster {
		t.Fatalf("detach body %+v", attrs)
	}
}
