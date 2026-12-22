package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVPPAPIFraming(t *testing.T) {
	var b bytes.Buffer
	msg := []byte{0, 42, 1, 2, 3}
	if err := vppWriteFrame(&b, msg); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	if len(raw) != 16+5 || binary.BigEndian.Uint32(raw[8:12]) != 5 || !bytes.Equal(raw[:8], make([]byte, 8)) {
		t.Fatalf("frame % x", raw)
	}
	got, err := vppReadFrame(&b)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("read %v %v", got, err)
	}
	bad := make([]byte, 16)
	binary.BigEndian.PutUint32(bad[8:12], vppMaxFrame+1)
	if _, err := vppReadFrame(bytes.NewReader(bad)); err == nil {
		t.Error("accepted an oversized frame")
	}
	if _, err := vppReadFrame(bytes.NewReader(raw[:10])); err == nil {
		t.Error("accepted a truncated header")
	}
}

// The byte layout of ip_route_add_del (VPP 26.10): checked at fixed offsets so
// the encoder cannot drift with the decoder.
func TestVPPAPIRouteLayout(t *testing.T) {
	r := &vppRoute{Table: 1001, Prefix: netip.MustParsePrefix("10.9.0.0/16"), Paths: []vppPath{
		{SwIfIndex: 3, Proto: vppNHIP4, NextHop: netip.MustParseAddr("10.1.0.2"), Labels: []uint32{300, 1000}},
	}}
	b := vppIPRouteMsg(77, 5, 9, true, r)
	be32 := func(o int) uint32 { return binary.BigEndian.Uint32(b[o:]) }
	switch {
	case binary.BigEndian.Uint16(b) != 77 || be32(2) != 5 || be32(6) != 9:
		t.Errorf("header % x", b[:10])
	case b[10] != 1 || b[11] != 0:
		t.Errorf("is_add/is_multipath % x", b[10:12])
	case be32(12) != 1001:
		t.Errorf("table %d", be32(12))
	case b[20] != 0 || !bytes.Equal(b[21:25], []byte{10, 9, 0, 0}) || b[37] != 16:
		t.Errorf("prefix % x", b[20:38])
	case b[38] != 1:
		t.Errorf("n_paths %d", b[38])
	}
	p := b[39:]
	if len(p) != vppPathLen {
		t.Fatalf("path is %d bytes", len(p))
	}
	pbe := func(o int) uint32 { return binary.BigEndian.Uint32(p[o:]) }
	switch {
	case pbe(0) != 3 || pbe(4) != 0 || p[12] != 1:
		t.Errorf("sw_if_index/table/weight % x", p[:14])
	case pbe(14) != vppPathNormal || pbe(22) != vppNHIP4:
		t.Errorf("type/proto % x", p[14:26])
	case !bytes.Equal(p[26:30], []byte{10, 1, 0, 2}):
		t.Errorf("next hop % x", p[26:42])
	case p[54] != 2 || binary.BigEndian.Uint32(p[56:]) != 300 || binary.BigEndian.Uint32(p[63:]) != 1000:
		t.Errorf("labels % x", p[54:70])
	}
	// and the decoder reads what the encoder wrote
	back, err := vppParseIPRouteDetails(b[12:])
	if err != nil {
		t.Fatal(err)
	}
	if back.Table != 1001 || back.Prefix != r.Prefix || back.Paths[0].SwIfIndex != 3 || back.Paths[0].NextHop != r.Paths[0].NextHop || !reflect.DeepEqual(back.Paths[0].Labels, r.Paths[0].Labels) {
		t.Errorf("decoded %+v", back)
	}
	v6 := &vppRoute{Prefix: netip.MustParsePrefix("2001:db8::/32"), Paths: []vppPath{{SwIfIndex: vppNoIf, Proto: vppNHIP6, NextHop: netip.MustParseAddr("2001:db8:ff::1")}}}
	back, err = vppParseIPRouteDetails(vppIPRouteMsg(1, 0, 0, true, v6)[12:])
	if err != nil || back.Prefix != v6.Prefix || back.Paths[0].NextHop != v6.Paths[0].NextHop || back.Paths[0].SwIfIndex != vppNoIf {
		t.Errorf("IPv6 %+v %v", back, err)
	}
	if _, err := vppParseIPRouteDetails(b[12:50]); err == nil {
		t.Error("parsed a truncated route")
	}
}

func TestVPPAPIMessages(t *testing.T) {
	m := vppMPLSRouteMsg(1, 2, 3, true, &vppMPLSRoute{Label: 100, EOS: true, EOSProto: vppNHIP4,
		Paths: []vppPath{{SwIfIndex: 1, NextHop: netip.MustParseAddr("10.1.0.2"), Labels: []uint32{200}}}})
	back, err := vppParseMPLSRouteDetails(m[12:])
	if err != nil || back.Label != 100 || !back.EOS || len(back.Paths) != 1 || back.Paths[0].Labels[0] != 200 {
		t.Errorf("mpls %+v %v", back, err)
	}
	a := vppAddressMsg(1, 2, 3, 4, true, false, netip.MustParsePrefix("2001:db8::1/64"))
	if len(a) != 10+4+2+18 || a[16] != 1 || a[33] != 64 {
		t.Errorf("address % x", a)
	}
	if mtu := vppSetMTUMsg(1, 2, 3, 4, 9000); len(mtu) != 10+4+16 || binary.BigEndian.Uint32(mtu[26:]) != 9000 {
		t.Errorf("mtu % x", mtu)
	}
	tbl := vppIPTableMsg(1, 2, 3, true, true, 1001)
	if len(tbl) != 10+1+4+1+64 || binary.BigEndian.Uint32(tbl[11:]) != 1001 || tbl[15] != 1 || !strings.HasPrefix(string(tbl[16:]), "bgprouter-1001") {
		t.Errorf("table % x", tbl[:20])
	}
	// ip_mroute_add_del: header, is_add, is_multipath, table, entry flags,
	// rpf_id, mprefix (af, u16 length, group, source), n_paths, itf_flags, path
	mr := vppMrouteMsg(1, 2, 3, true, 1001, netip.MustParsePrefix("ff02::/16"), vppMfibAccept, vppPath{SwIfIndex: 4, TableID: 1001, Proto: vppNHIP6})
	if len(mr) != 10+2+12+1+2+32+1+4+vppPathLen || mr[10] != 1 || mr[11] != 1 || binary.BigEndian.Uint32(mr[12:]) != 1001 ||
		mr[24] != 1 || binary.BigEndian.Uint16(mr[25:]) != 16 || mr[27] != 0xff || mr[28] != 2 || mr[59] != 1 ||
		binary.BigEndian.Uint32(mr[60:]) != vppMfibAccept || binary.BigEndian.Uint32(mr[64:]) != 4 {
		t.Errorf("mroute % x", mr)
	}
	// the socket client's registration reply carries the message table
	e := &vppEnc{}
	e.u16(16)
	e.u32(0) // client_index of the header: not the client's
	e.u32(1)
	e.u32(0)       // response
	e.u32(0x10009) // index: the client's
	e.u16(2)
	e.u16(300)
	e.str(vppMsgIPRouteAddDel, 64)
	e.u16(301)
	e.str(vppMsgControlPing, 64)
	client, table, err := vppParseSockclntCreateReply(e.b)
	if err != nil || client != 0x10009 || table[vppMsgIPRouteAddDel] != 300 || table[vppMsgControlPing] != 301 {
		t.Errorf("registration %d %v %v", client, table, err)
	}
	if err := vppRetval([]byte{0xff, 0xff, 0xff, 0xc4}); err == nil || !strings.Contains(err.Error(), "-60 (no such entry)") {
		t.Errorf("retval %v", err)
	}
	p, err := vppParseLCPPairDetails(append(append([]byte{0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 0}, []byte("eth1")...), make([]byte, 12+4+32)...))
	if err != nil || p.Phy != 1 || p.Host != 7 || p.HostName != "eth1" {
		t.Errorf("lcp pair %+v %v", p, err)
	}
}

// fakeVPPServer answers the socket transport like VPP: registration, then
// pipelined requests (retval 0) and a route dump.
func fakeVPPServer(t *testing.T, missing string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	ids := map[string]uint16{}
	names := map[uint16]string{}
	for i, m := range append(slices.Clone(vppMessages), vppOptionalMessages...) {
		if m != missing {
			ids[m], names[uint16(200+i)] = uint16(200+i), m
		}
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		reg, err := vppReadFrame(c)
		if err != nil || binary.BigEndian.Uint16(reg) != vppSockclntCreateID {
			return
		}
		e := &vppEnc{}
		const index = 0x20005
		e.u16(16)
		e.u32(0)
		e.u32(binary.BigEndian.Uint32(reg[6:]))
		e.u32(0)
		e.u32(index)
		e.u16(uint16(len(ids)))
		for m, id := range ids {
			e.u16(id)
			e.str(m, 64)
		}
		_ = vppWriteFrame(c, e.b)
		reply := func(name string, ctx uint32, body ...byte) {
			r := &vppEnc{}
			r.u16(ids[name])
			r.u32(ctx)
			r.b = append(r.b, body...)
			_ = vppWriteFrame(c, r.b)
		}
		for {
			m, err := vppReadFrame(c)
			if err != nil {
				return
			}
			// like VPP, ignore a request from an unknown client
			if binary.BigEndian.Uint32(m[2:]) != index {
				continue
			}
			name := names[binary.BigEndian.Uint16(m)]
			ctx := binary.BigEndian.Uint32(m[6:])
			switch name {
			case vppMsgIPRouteAddDel:
				reply(vppMsgIPRouteAddDelReply, ctx, 0, 0, 0, 0, 0, 0, 0, 0)
			case vppMsgIPRouteDump:
				r := vppIPRouteMsg(0, 0, 0, true, &vppRoute{Prefix: netip.MustParsePrefix("10.9.0.0/16"),
					Paths: []vppPath{{SwIfIndex: 1, NextHop: netip.MustParseAddr("10.1.0.2")}}})
				reply(vppMsgIPRouteDetails, ctx, r[12:]...)
			case vppMsgLCPPairGet:
				// three pairs, one per page, as a busy VPP sends them
				cur := binary.BigEndian.Uint32(m[10:])
				d := &vppEnc{}
				d.u32(cur + 1) // phy
				d.u32(cur + 7) // host
				d.u32(0)
				d.str(fmt.Sprintf("eth%d", cur+1), 16)
				d.b = append(d.b, make([]byte, 4+32)...)
				reply(vppMsgLCPPairDetails, ctx, d.b...)
				if cur < 2 {
					reply(vppMsgLCPPairGetReply, ctx, 0xff, 0xff, 0xff, 0x5b, 0, 0, 0, byte(cur+1)) // EAGAIN
				} else {
					reply(vppMsgLCPPairGetReply, ctx, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
				}
			case vppMsgControlPing:
				reply(vppMsgControlPingReply, ctx, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1)
			case vppMsgVXLANAddDel:
				reply(vppMsgVXLANAddDelRply, ctx, 0, 0, 0, 0, 0, 0, 0, 42) // retval, sw_if_index 42
			case vppMsgL2FIBDump:
				// bd_id, MAC, sw_if_index, static, filter, bvi: one learned, one BVI
				bd := m[10:14]
				reply(vppMsgL2FIBDetails, ctx, append(slices.Clone(bd), 2, 0, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0)...)
				reply(vppMsgL2FIBDetails, ctx, append(slices.Clone(bd), 2, 0, 0, 0, 0, 8, 0, 0, 0, 9, 1, 0, 1)...)
			}
		}
	}()
	return sock
}

func TestVPPAPIClient(t *testing.T) {
	a, err := dialVPPAPI(fakeVPPServer(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.client != 0x20005 {
		t.Errorf("client index %d", a.client)
	}
	// more than one window, pipelined
	var ops []vppOp
	for i := 0; i < vppWindow*2+3; i++ {
		r := &vppRoute{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)}
		ops = append(ops, vppOp{Desc: "route", Msg: vppMsgIPRouteAddDel, Reply: vppMsgIPRouteAddDelReply,
			Build: func(id uint16, c, ctx uint32) []byte { return vppIPRouteMsg(id, c, ctx, true, r) }})
	}
	start := time.Now()
	for i, err := range a.Batch(ops) {
		if err != nil {
			t.Fatalf("op %d: %v", i, err)
		}
	}
	t.Logf("%d routes in %v", len(ops), time.Since(start))
	rs, err := a.DumpRoutes(0, false)
	if err != nil || len(rs) != 1 || rs[0].Prefix != netip.MustParsePrefix("10.9.0.0/16") {
		t.Errorf("dump %+v %v", rs, err)
	}
	// a listing VPP interrupts (EAGAIN) goes on from its cursor
	ps, err := a.LCPPairs()
	if err != nil || len(ps) != 3 || ps[0].HostName != "eth1" || ps[2].HostName != "eth3" || ps[2].Phy != 3 || ps[2].Host != 9 {
		t.Errorf("paged pairs %+v %v", ps, err)
	}
	// a VPP without a message the router needs is refused, by name
	if _, err := dialVPPAPI(fakeVPPServer(t, vppMsgLCPPairGet)); err == nil || !strings.Contains(err.Error(), "lcp_itf_pair_get") {
		t.Errorf("missing message: %v", err)
	}
}

// The EVPN messages, laid out as VPP 26.10's l2.api.json, ip.api.json and
// vxlan.api.json describe them.
func TestVPPAPIEVPNMessages(t *testing.T) {
	const hdr = 10 // message ID, client index, context
	// bridge_domain_add_del_v2: bd_id 4, flood uu_flood forward learn arp_term
	// arp_ufwd 6, mac_age 1, bd_tag 64, is_add 1
	l2 := vppBDMsg(1, 2, 3, true, 10100, true)
	if len(l2) != hdr+4+6+1+64+1 || binary.BigEndian.Uint32(l2[hdr:]) != 10100 ||
		!bytes.Equal(l2[hdr+4:hdr+10], []byte{1, 1, 1, 1, 0, 0}) || l2[hdr+10] != vppMACAge || l2[len(l2)-1] != 1 ||
		!strings.HasPrefix(string(l2[hdr+11:]), "bgprouter-vni-10100\x00") {
		t.Errorf("l2 bridge domain % x", l2)
	}
	l3 := vppBDMsg(1, 2, 3, false, 5000, false)
	if !bytes.Equal(l3[hdr+4:hdr+11], []byte{0, 0, 1, 0, 0, 0, 0}) || l3[len(l3)-1] != 0 {
		t.Errorf("l3 bridge domain % x", l3)
	}
	// sw_interface_set_l2_bridge: rx_sw_if_index, bd_id, port_type 4, shg 1, enable 1
	if b := vppL2BridgeMsg(1, 2, 3, 7, 5000, vppL2PortBVI, 1, true); len(b) != hdr+4+4+4+1+1 ||
		binary.BigEndian.Uint32(b[hdr+8:]) != vppL2PortBVI || b[hdr+12] != 1 || b[hdr+13] != 1 {
		t.Errorf("l2 bridge % x", b)
	}
	// l2fib_add_del: mac 6, bd_id, sw_if_index, is_add, static, filter, bvi
	mac := [6]byte{2, 0, 0, 0, 0, 9}
	if f := vppL2FIBMsg(1, 2, 3, true, mac, 10100, 7); len(f) != hdr+6+4+4+4 || !bytes.Equal(f[hdr:hdr+6], mac[:]) ||
		!bytes.Equal(f[hdr+14:], []byte{1, 1, 0, 0}) {
		t.Errorf("l2fib % x", f)
	}
	// l2_interface_feat_flags_set: sw_if_index, is_set, flags u32
	if f := vppL2FeatMsg(1, 2, 3, 7, false, vppL2FeatLearn); len(f) != hdr+4+1+4 || f[hdr+4] != 0 || binary.BigEndian.Uint32(f[hdr+5:]) != 1 {
		t.Errorf("feature flags % x", f)
	}
	// bvi_create: mac 6, user_instance
	if b := vppBVICreateMsg(1, 2, 3, mac); len(b) != hdr+6+4 || binary.BigEndian.Uint32(b[hdr+6:]) != 0xffffffff {
		t.Errorf("bvi % x", b)
	}
	// vxlan_add_del_tunnel_v3: is_add, instance, src 17, dst 17, src_port,
	// dst_port, mcast_sw_if_index, encap_vrf_id, decap_next_index, vni, is_l3
	v := vppVXLANMsg(1, 2, 3, true, netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 10100)
	if len(v) != hdr+1+4+17+17+2+2+4+4+4+4+1 {
		t.Fatalf("vxlan length %d", len(v))
	}
	o := hdr + 1 + 4 + 34
	if binary.BigEndian.Uint16(v[o:]) != 4789 || binary.BigEndian.Uint16(v[o+2:]) != 4789 ||
		binary.BigEndian.Uint32(v[o+4:]) != vppNoIf || binary.BigEndian.Uint32(v[o+8:]) != 0 ||
		binary.BigEndian.Uint32(v[o+12:]) != 0xffffffff || binary.BigEndian.Uint32(v[o+16:]) != 10100 || v[o+20] != 0 {
		t.Errorf("vxlan % x", v[o:])
	}
	// the details of a dump, over the socket transport
	cli, err := dialVPPAPI(fakeVPPServer(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	es, err := cli.L2FIB(10100)
	if err != nil || len(es) != 2 {
		t.Fatalf("l2fib %v %v", es, err)
	}
	if es[0].BD != 10100 || es[0].MAC != [6]byte{2, 0, 0, 0, 0, 7} || es[0].SwIf != 3 || es[0].Static || es[0].BVI ||
		es[1].SwIf != 9 || !es[1].Static || !es[1].BVI {
		t.Errorf("l2fib entries %+v", es)
	}
	if _, err := vppParseL2FIBDetails(make([]byte, 10)); err == nil {
		t.Error("short l2fib details accepted")
	}
	// a created tunnel's sw_if_index reaches Done
	var sw uint32
	errs := cli.Batch([]vppOp{{Desc: "vxlan", Msg: vppMsgVXLANAddDel, Reply: vppMsgVXLANAddDelRply,
		Build: func(id uint16, c, ctx uint32) []byte {
			return vppVXLANMsg(id, c, ctx, true, netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 1)
		},
		Done: func(b []byte) { sw = (&vppDec{b: b}).u32() }}})
	if errs[0] != nil || sw != 42 {
		t.Errorf("vxlan add: %v, sw_if_index %d", errs[0], sw)
	}
}
