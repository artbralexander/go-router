package main

import (
	"net/netip"
	"testing"
	"time"
)

// A router that joins a LAN learns who the DR is before it takes part in an election: with
// the highest router ID, it must neither become the DR nor say so while it is Waiting. The
// hellos come in the order that hurts most: first a router that is neither DR nor backup,
// then the DR before it has heard this router.
func TestOSPFJoinKeepsDR(t *testing.T) {
	t.Run("ospfv2", func(t *testing.T) {
		o, err := newOSPF(&OSPFConfig{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40}, ip("9.9.9.9"), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		o.log = discardLogger()
		i := &ospfIface{ifc: &ifaceInfo{Name: "eth0", Addr: ip("10.0.0.9"), Prefix: pfx("10.0.0.0/24"), Bits: 24, MTU: 1500},
			prio: 1, state: "Waiting", waitEnd: time.Now().Add(time.Hour), nbrs: map[netip.Addr]*ospfNbr{}}
		o.attach(i, 0)
		dr, bdr := ip("10.0.0.1"), ip("10.0.0.2")
		hello := func(n uint32, seesUs bool) {
			mask := o.helloPkt(i)
			hp := *mask
			hp.Priority, hp.DR, hp.BDR, hp.Neighbors = 1, dr, bdr, nil
			if seesUs {
				hp.Neighbors = []uint32{o.rid}
			}
			o.recvHello(i, ospfHeader{RouterID: n * 0x01010101}, encodeHello(&hp), netip.AddrFrom4([4]byte{10, 0, 0, byte(n)}))
		}
		waiting := func(what string) {
			t.Helper()
			if i.state != "Waiting" || i.dr.IsValid() && !i.dr.IsUnspecified() {
				t.Fatalf("%s: state %s, dr %v", what, i.state, i.dr)
			}
		}
		hello(3, true)
		waiting("a neighbor that is neither")
		hello(1, false)
		hello(2, false)
		waiting("DR and backup have not heard us")
		hello(1, true)
		waiting("the DR, which names a backup")
		hello(2, true)
		if i.state != "DROther" || i.dr != dr || i.bdr != bdr {
			t.Fatalf("after the backup's hello: state %s, dr %v, bdr %v", i.state, i.dr, i.bdr)
		}
	})
	t.Run("ospfv3", func(t *testing.T) {
		o, err := newOSPF6(&OSPF6Config{Area: "0.0.0.0", HelloInterval: 10, DeadInterval: 40}, ip("9.9.9.9"), newMainRIB(nil))
		if err != nil {
			t.Fatal(err)
		}
		o.log = discardLogger()
		i := &ospf6Iface{ifc: &ifaceInfo{Name: "eth0", LL: ip("fe80::9"), MTU: 1500}, prio: 1, state: "Waiting",
			waitEnd: time.Now().Add(time.Hour), nbrs: map[uint32]*ospf6Nbr{}}
		dr, bdr := uint32(0x01010101), uint32(0x02020202)
		hello := func(n uint32, seesUs bool) {
			hp := ospf6Hello{IfaceID: n, Priority: 1, Options: o.ifOptions(i), HelloInt: 10, DeadInt: 40, DR: dr, BDR: bdr}
			if seesUs {
				hp.Neighbors = []uint32{o.rid}
			}
			o.recvHello(i, ospf6Header{RouterID: n * 0x01010101}, encodeHello6(&hp), netip.MustParseAddr("fe80::"+string(rune('0'+n))))
		}
		waiting := func(what string) {
			t.Helper()
			if i.state != "Waiting" || i.dr != 0 {
				t.Fatalf("%s: state %s, dr %s", what, i.state, u32ToAddr(i.dr))
			}
		}
		hello(3, true)
		waiting("a neighbor that is neither")
		hello(1, false)
		hello(2, false)
		waiting("DR and backup have not heard us")
		hello(1, true)
		waiting("the DR, which names a backup")
		hello(2, true)
		if i.state != "DROther" || i.dr != dr || i.bdr != bdr {
			t.Fatalf("after the backup's hello: state %s, dr %s, bdr %s", i.state, u32ToAddr(i.dr), u32ToAddr(i.bdr))
		}
	})
}
