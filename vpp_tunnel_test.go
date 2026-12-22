package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const vppTunnelIOS = `router-id 1.1.1.1
interface eth1
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
!
interface Loopback0
 ip address 10.255.0.1/32
!
interface Tunnel1
 tunnel source eth1
 tunnel destination 10.1.0.2
 tunnel key 42
 ip address 10.110.0.1/30
!
interface Tunnel2
 tunnel source Loopback0
 tunnel destination 10.9.9.9
 ip address 10.111.0.1/30
!
interface wg0
 ip address 10.100.0.1/24
 wireguard private-key HOME
 wireguard peer far
  public-key ` + wgTestKey1 + `
  preshared-key LAPTOP
  allowed-ips 10.100.0.2/32
  allowed-ips 10.201.0.0/24
  endpoint 10.1.0.9 port 51820
  persistent-keepalive 25
!
interface wg1
 ip address 10.101.0.1/24
 wireguard private-key HOME
 wireguard listen-port 51999
 wireguard peer v6
  public-key ` + wgTestKey2 + `
  allowed-ips 10.101.0.2/32
  endpoint 2001:db8:77::1 port 51820
!
dataplane vpp
 port eth1 af-packet veth1
!
`

func TestVPPTunnelModes(t *testing.T) {
	c := vppCfg(t, vppTunnelIOS)
	want := map[string]string{
		"Tunnel1": "", "wg0": "", "wg1": "",
		"Tunnel2": "tunnel source 10.255.0.1 is not an address of a VPP port",
	}
	if got := vppTunnelModes(c); !reflect.DeepEqual(got, want) {
		t.Errorf("modes %v, want %v", got, want)
	}
	// wg1's endpoint is IPv6: it sends from eth1's IPv6 address
	if a, why := vppWGSource(c, c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == "wg1" })].WireGuard); a.String() != "2001:db8:1::1" || why != "" {
		t.Errorf("wg1 source %v %q", a, why)
	}
	if got := vppPlugins(c); !reflect.DeepEqual(got, []string{"gre", "wireguard"}) {
		t.Errorf("plugins %v", got)
	}
	vc := *c.VPP
	isis := &Config{ISIS: c.ISIS}
	if isis.ISIS == nil {
		isis.ISIS = &ISISConfig{}
	}
	isis.VPP = c.VPP
	if got := vppPlugins(isis); !reflect.DeepEqual(got, []string{"osi", "ppp"}) {
		t.Fatalf("IS-IS plugins: %v, want osi with ppp", got)
	}
	vc.plugins = vppPlugins(c)
	conf := vppStartupConf(&vc, vppPaths{})
	for _, p := range []string{"gre_plugin.so", "wireguard_plugin.so"} {
		if !strings.Contains(conf, "plugin "+p+" { enable }") {
			t.Errorf("startup.conf lacks %s:\n%s", p, conf)
		}
	}
	if strings.Contains(vppStartupConf(c.VPP, vppPaths{}), "gre_plugin") {
		t.Error("gre plugin loaded with no tunnel for it")
	}

	// the tunnels VPP carries are ports: Tunnel1 with a key has 4 bytes less
	w := vppIfWants(c, func(string) uint32 { return 0 })
	if w["Tunnel1"].MTU != vppGREMTU-4 || w["wg0"].MTU != vppWGMTU || len(w["Tunnel1"].Addrs) != 1 {
		t.Errorf("wants %+v", w)
	}
	if _, ok := w["Tunnel2"]; ok {
		t.Error("the kernel's tunnel is in VPP's wants")
	}
	g := vppGRETunnel(c, c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == "Tunnel1" })], func(string) uint32 { return 0 })
	if g.Src.String() != "10.1.0.1" || g.Dst.String() != "10.1.0.2" || g.Key != 42 {
		t.Errorf("gre %+v", g)
	}
	wt, err := vppWGTunnel(c, c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == "wg0" })], wgTestKeys(t), noWGTable)
	if err != nil {
		t.Fatal(err)
	}
	if wt.Src.String() != "10.1.0.1" || wt.Port != 51820 || len(wt.Peers) != 1 || !wt.Peers[0].HasPSK ||
		wt.Peers[0].Keepalive != 25 || wt.Peers[0].Endpoint.String() != "10.1.0.9:51820" || len(wt.Peers[0].AllowedIPs) != 2 {
		t.Errorf("wireguard %+v", wt)
	}

	// VPP cannot set a GRE tunnel's TTL
	if _, err := parseIOS(strings.Replace(vppTunnelIOS, " tunnel key 42\n", " tunnel key 42\n tunnel ttl 64\n", 1)); err == nil || !strings.Contains(err.Error(), "tunnel ttl") {
		t.Errorf("ttl: %v", err)
	}
	// the kernel's tunnel may
	if _, err := parseIOS(strings.Replace(vppTunnelIOS, " tunnel destination 10.9.9.9\n", " tunnel destination 10.9.9.9\n tunnel ttl 64\n", 1)); err != nil {
		t.Errorf("kernel ttl: %v", err)
	}
}

func TestVPPTunnelLifecycle(t *testing.T) {
	d, f, _ := vppRig(t)
	ifs := map[int]string{5: "eth1", 6: "eth2", 9: "eth9", 20: "Tunnel1", 21: "wg0"}
	d.ifName = func(i int) (string, error) {
		if n, ok := ifs[i]; ok {
			return n, nil
		}
		return "", fmt.Errorf("no device %d", i)
	}
	var ups []string
	d.mirrorUp = func(n string, mtu int) { ups = append(ups, fmt.Sprintf("%s %d", n, mtu)) }
	if err := d.connect(f); err != nil {
		t.Fatal(err)
	}
	gre := &vppTunnel{Kind: "gre", Src: netip.MustParseAddr("10.1.0.1"), Dst: netip.MustParseAddr("10.1.0.2"), Key: 42, MTU: 1472}
	if err := d.setTunnel("Tunnel1", gre); err != nil {
		t.Fatal(err)
	}
	sw := d.swIf["Tunnel1"]
	if f.tunnels[sw] != "gre 10.1.0.1>10.1.0.2 key 42 table 0" || f.mirrors[sw] != "Tunnel1" || d.tapIf["Tunnel1"] != sw+1000 {
		t.Fatalf("tunnel %d: %v %v", sw, f.tunnels, f.mirrors)
	}
	if !slices.Equal(ups, []string{"Tunnel1 1472"}) {
		t.Errorf("mirror up %v", ups)
	}
	// a port from then on: its table, addresses and MTU, and the routes through it
	d.setIfaces(map[string]vppIfWant{"eth1": {}, "eth2": {}, "Tunnel1": {Table: 1001, MTU: 1472, Addrs: []netip.Prefix{netip.MustParsePrefix("10.110.0.1/30")}}})
	if f.tables[sw] != 1001 || len(f.addrs[sw]) != 1 || f.mtu[sw] != 1472 || !f.up[sw] {
		t.Errorf("tunnel interface: table %d addrs %v mtu %d up %v", f.tables[sw], f.addrs[sw], f.mtu[sw], f.up[sw])
	}
	tee := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d, table: 1001}
	_ = tee.Replace(rt("10.202.0.0/24", "10.110.0.2", 20))
	d.sync()
	if r := f.route(1001, "10.202.0.0/24"); r == nil || r.Paths[0].SwIfIndex != sw {
		t.Errorf("route through the tunnel %+v", r)
	}

	// a new key is a new tunnel; the route follows it
	gre2 := *gre
	gre2.Key = 43
	if err := d.setTunnel("Tunnel1", &gre2); err != nil {
		t.Fatal(err)
	}
	sw2 := d.swIf["Tunnel1"]
	if sw2 == sw || f.tunnels[sw] != "" || f.tunnels[sw2] != "gre 10.1.0.1>10.1.0.2 key 43 table 0" || f.mirrors[sw] != "" {
		t.Errorf("recreate: %d -> %d, %v %v", sw, sw2, f.tunnels, f.mirrors)
	}
	d.sync()
	if r := f.route(1001, "10.202.0.0/24"); r == nil || r.Paths[0].SwIfIndex != sw2 {
		t.Errorf("route after the tunnel changed %+v", r)
	}

	// WireGuard: peers change in place, the others keep their sessions
	peer := func(b byte, allowed ...string) vppWGPeer {
		p := vppWGPeer{Keepalive: 25, Endpoint: netip.MustParseAddrPort("10.1.0.9:51820")}
		p.PublicKey[0] = b
		for _, a := range allowed {
			p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix(a))
		}
		return p
	}
	wg := &vppTunnel{Kind: "wireguard", Src: netip.MustParseAddr("10.1.0.1"), Port: 51820, MTU: 1420,
		Peers: []vppWGPeer{peer(1, "10.100.0.2/32", "10.201.0.0/24"), peer(2, "10.100.0.3/32")}}
	wg.PrivateKey[0] = 9
	if err := d.setTunnel("wg0", wg); err != nil {
		t.Fatal(err)
	}
	wsw := d.swIf["wg0"]
	if f.tunnels[wsw] != "wireguard 10.1.0.1 port 51820" || len(f.peers) != 2 {
		t.Fatalf("wireguard %v peers %v", f.tunnels, f.peers)
	}
	idx := func(b byte) uint32 {
		for i, p := range f.peers {
			if p.PublicKey[0] == b {
				return i
			}
		}
		return 0
	}
	keep := idx(2)
	wg2 := *wg
	wg2.Peers = []vppWGPeer{peer(1, "10.100.0.2/32"), peer(2, "10.100.0.3/32")}
	if err := d.setTunnel("wg0", &wg2); err != nil {
		t.Fatal(err)
	}
	if d.swIf["wg0"] != wsw || len(f.peers) != 2 || idx(2) != keep || len(f.peers[idx(1)].AllowedIPs) != 1 {
		t.Errorf("peers changed in place: sw %d->%d %v", wsw, d.swIf["wg0"], f.peers)
	}
	// VPP picks the peer by the next hop: a route with none gets its own address
	main := &vppTeeFIB{inner: orderFIB{&[]string{}}, dp: d, table: 0}
	_ = main.Replace(rt("10.201.0.0/24", "", 21))
	d.sync()
	if r := f.route(0, "10.201.0.0/24"); r == nil || r.Paths[0].SwIfIndex != wsw || r.Paths[0].NextHop.String() != "10.201.0.0" {
		t.Errorf("route through wireguard %+v", r)
	}
	st := d.Status()
	if !strings.HasPrefix(st.Tunnels["wg0"], "sw_if_index") || !strings.HasPrefix(st.Tunnels["Tunnel1"], "sw_if_index") {
		t.Errorf("status %v", st.Tunnels)
	}
	ws := d.wgStatus(InterfaceConf{Name: "wg0", WireGuard: &WireGuardConfig{}})
	if ws.Dataplane != "vpp" || ws.ListenPort != 51820 || len(ws.Peers) != 2 || ws.PublicKey == "" || ws.Peers[0].Established == nil {
		t.Errorf("wireguard status %+v", ws)
	}

	// VPP restarted: the tunnels come back with it
	f2 := newFakeVPP(f.pairs...)
	d.disconnect()
	if err := d.connect(f2); err != nil {
		t.Fatal(err)
	}
	d.waitTunnels()
	if len(f2.tunnels) != 2 || len(f2.mirrors) != 2 || len(f2.peers) != 2 {
		t.Errorf("after a restart: %v %v %v", f2.tunnels, f2.mirrors, f2.peers)
	}
	d.sync()
	if r := f2.route(0, "10.201.0.0/24"); r == nil || r.Paths[0].SwIfIndex != d.swIf["wg0"] {
		t.Errorf("route after a restart %+v", r)
	}

	// removed: the tunnel, its mirror and its port go
	if err := d.setTunnel("Tunnel1", nil); err != nil {
		t.Fatal(err)
	}
	if len(f2.tunnels) != 1 || len(f2.mirrors) != 1 || d.ports["Tunnel1"] || d.swIf["Tunnel1"] != 0 {
		t.Errorf("removed: %v %v ports %v", f2.tunnels, f2.mirrors, d.ports)
	}

	// a tunnel VPP refuses is reported, not waited for
	// the writer goroutine reads the failures under the fake's lock
	f2.mu.Lock()
	f2.fail["tunnel add Tunnel9"] = vppErrno(-2)
	f2.mu.Unlock()
	err := d.setTunnel("Tunnel9", gre)
	if err == nil || !strings.Contains(err.Error(), "create") || !strings.HasPrefix(d.Status().Tunnels["Tunnel9"], "failed") {
		t.Errorf("failure: %v %v", err, d.Status().Tunnels)
	}
}

func TestVPPAPITunnelMessages(t *testing.T) {
	g := &vppTunnel{Src: netip.MustParseAddr("10.1.0.1"), Dst: netip.MustParseAddr("10.1.0.2"), Key: 7, OuterTable: 1001}
	// gre_tunnel_add_del_v2: header 10, is_add 1, type mode flags 3, session 2,
	// instance 4, outer table 4, sw_if_index 4, two addresses 17 each, key 4
	m := vppGREMsg(1, 2, 3, true, g)
	if len(m) != 10+1+3+2+4+4+4+17+17+4 || m[10] != 1 {
		t.Errorf("gre % x", m)
	}
	// no encap flags, with a key and without: copying the inner TTL (64) makes VPP
	// drop packets by their IP ID (with a key), or sends OSPF's with outer TTL 1
	for _, key := range []uint32{0, 7} {
		g.Key = key
		if m := vppGREMsg(1, 2, 3, true, g); m[13] != 0 {
			t.Errorf("key %d: encap flags %d", key, m[13])
		}
	}
	// lcp_itf_pair_add_del_v2: is_add, sw_if_index, name 16, type, netns 32
	if l := vppLCPPairMsg(1, 2, 3, true, 5, "Tunnel1", vppHostTun); len(l) != 10+1+4+16+1+32 || l[31] != vppHostTun || string(l[15:22]) != "Tunnel1" {
		t.Errorf("pair % x", l)
	}
	// wireguard_interface_create: instance, sw, keys 64, port, address 17, generate
	w := &vppTunnel{Src: netip.MustParseAddr("10.1.0.1"), Port: 51820}
	if c := vppWGCreateMsg(1, 2, 3, w); len(c) != 10+4+4+64+2+17+1 {
		t.Errorf("wireguard create %d", len(c))
	}
	p := &vppWGPeer{Endpoint: netip.MustParseAddrPort("[2001:db8::9]:51820"), Keepalive: 25,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}}
	p.PublicKey[31] = 7
	add := vppWGPeerMsg(1, 2, 3, 9, p)
	// what VPP sends back has the same layout after the context
	back, err := vppParseWGPeer(add[10:])
	if err != nil || back.PublicKey != p.PublicKey || back.Endpoint != p.Endpoint || back.SwIfIndex != 9 ||
		back.Keepalive != 25 || !slices.Equal(back.AllowedIPs, p.AllowedIPs) {
		t.Errorf("peer %+v %v", back, err)
	}
	if _, err := vppParseWGPeer(add[10:40]); err == nil {
		t.Error("short peer accepted")
	}
	// an operation whose plugin is not loaded fails alone
	cli, err := dialVPPAPI(fakeVPPServer(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	delete(cli.ids, vppMsgGREAddDel) // as when the gre plugin is not loaded
	errs := cli.Batch([]vppOp{
		{Desc: "gre", Msg: vppMsgGREAddDel, Reply: vppMsgGREAddDelReply, Build: func(id uint16, c, ctx uint32) []byte { return vppGREMsg(id, c, ctx, true, g) }},
		{Desc: "route", Msg: vppMsgIPRouteAddDel, Reply: vppMsgIPRouteAddDelReply, Build: func(id uint16, c, ctx uint32) []byte {
			return vppIPRouteMsg(id, c, ctx, true, &vppRoute{Prefix: netip.MustParsePrefix("10.0.0.0/8")})
		}},
	})
	if errs[0] == nil || errs[1] != nil {
		t.Errorf("errors %v", errs)
	}
}
