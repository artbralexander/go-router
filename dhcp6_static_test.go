package main

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDHCP6ReservationIOS(t *testing.T) {
	text := "router-id 192.0.2.1\nipv6 dhcp pool lan0\n address range 2001:db8:1::100 2001:db8:1::1ff\n address 2001:db8:1::50 client-id 0003.0001.0200.0000.0002\n!\ninterface lan0\n ipv6 address 2001:db8:1::1/64\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if s := c.DHCP6.Interfaces[0].Static; len(s) != 1 || s[0].DUID != "00030001020000000002" {
		t.Fatalf("%+v", s)
	}
	out := renderIOS(c)
	wantLines(t, out, " address 2001:db8:1::50 client-id 00030001020000000002")
	if d, err := parseIOS(out); err != nil || renderIOS(d) != out {
		t.Fatalf("round trip %v", err)
	}
	for bad, want := range map[string]string{
		"2001:db8:2::50 client-id 0003000102": "not in the pool",
		"2001:db8:1::50 client-id zz":         "DUID",
		"2001:db8:1::50 client-id 01":         "DUID",
	} {
		_, err := parseIOS(strings.Replace(text, "2001:db8:1::50 client-id 0003.0001.0200.0000.0002", bad, 1))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	twice := strings.Replace(text, "\n!\n", "\n address 2001:db8:1::51 client-id 0003.0001.0200.0000.0002\n!\n", 1)
	if _, err := parseIOS(twice); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("DUID reserved twice: %v", err)
	}
}

// A reserved client gets its address, another client never does, and in a delegated
// pool the reservation follows the prefix.
func TestDHCP6ReservationServed(t *testing.T) {
	p := dh6TestPool()
	client := hex.EncodeToString(duidLL(mustMAC("02:00:00:00:00:02")))
	p.cfg.Static = []DHCP6StaticConf{{Address: "2001:db8::1", DUID: client}}
	now := time.Now()
	other := p.assign(dh6Request, "00030001020000000009", dh6NA{id: 1}, now)
	if a := netip.AddrFrom16([16]byte(other[16:32])); a == netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("reserved address given to another client")
	}
	mine := p.assign(dh6Request, client, dh6NA{id: 7, hint: netip.MustParseAddr("2001:db8::3")}, now)
	if a := netip.AddrFrom16([16]byte(mine[16:32])); a != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("reserved client got %s", a)
	}

	d := newDH6Pool(DHCP6IfaceConf{Name: "lan0", Delegated: true, RangeStart: "::100", RangeEnd: "::1ff",
		Static: []DHCP6StaticConf{{Address: "::50", DUID: client}}}, duidLL(mustMAC("02:00:00:00:00:01")))
	if d.reservedFor(client).IsValid() {
		t.Fatal("reservation placed without a prefix")
	}
	d.setPrefix(netip.MustParsePrefix("2001:db8:7:1::/64"), time.Hour, time.Hour, now)
	if a := d.reservedFor(client); a != netip.MustParseAddr("2001:db8:7:1::50") {
		t.Fatalf("delegated reservation %s", a)
	}
}

func TestDHCP6Clear(t *testing.T) {
	p := dh6TestPool()
	now := time.Now()
	p.assign(dh6Request, "0003000102000000000a", dh6NA{id: 1}, now)
	p.assign(dh6Request, "0003000102000000000b", dh6NA{id: 1}, now)
	d := &dh6Server{pools: map[string]*dh6Pool{"lan0": p}}
	if n, err := d.clear("2001:db8::1"); err != nil || n != 1 || len(p.leases) != 1 {
		t.Fatalf("clear one: %d %v %v", n, err, p.leases)
	}
	if n, err := d.clear("*"); err != nil || n != 1 || len(p.leases) != 0 {
		t.Fatalf("clear all: %d %v", n, err)
	}
	if _, err := d.clear("bogus"); err == nil {
		t.Fatal("bad address accepted")
	}
}
