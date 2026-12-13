package main

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDHCP6IOS(t *testing.T) {
	text := `router-id 192.0.2.1
ipv6 dhcp database /tmp/dhcp6.json
ipv6 dhcp pool lan0
 address range 2001:db8:1::100 2001:db8:1::1ff
 dns-server 2001:db8::53 2001:db8::54
 domain-name home.example
 lease 600
!
interface lan0
 ipv6 address 2001:db8:1::1/64
 ipv6 nd ra
`
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.WAN != nil || len(c.PPPoE) != 0 || len(c.DHCP6.Interfaces[0].DNS) != 2 {
		t.Fatal(c.DHCP6)
	}
	back, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(back.DHCP6, c.DHCP6) {
		t.Fatalf("%v: %s", err, renderIOS(c))
	}
	for _, bad := range []string{"range 2001:db8:1::ff 2001:db8:1::1", "range 2001:db8:1::1 2001:db8:2::2", "range fe80::1 fe80::2", "delegated ::100 ::1ff", "range ::1 ::2"} {
		if _, err := parseIOS(strings.Replace(text, "range 2001:db8:1::100 2001:db8:1::1ff", bad, 1)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func dh6TestPool() *dh6Pool {
	return newDH6Pool(DHCP6IfaceConf{Name: "lan0", RangeStart: "2001:db8::1", RangeEnd: "2001:db8::3", DNS: []string{"2001:db8::53"}, Domain: "lab.example", LeaseTime: 600}, duidLL(mustMAC("02:00:00:00:00:01")))
}

func dh6TestMsg(typ uint8, p *dh6Pool, id uint32, a netip.Addr) *dh6Msg {
	m := &dh6Msg{Type: typ, XID: 0xabcdef}
	m.add(o6ClientID, duidLL(mustMAC("02:00:00:00:00:02")))
	switch typ {
	case dh6Request, dh6Renew, dh6Release, dh6Decline:
		m.add(o6ServerID, p.duid)
	}
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b, id)
	if a.IsValid() {
		b = appendDH6Opts(b, []dh6Opt{{o6IAAddr, append(a.AsSlice(), make([]byte, 8)...)}})
	}
	m.add(o6IANA, b)
	return m
}

func TestDHCP6Lifecycle(t *testing.T) {
	now := time.Now()
	p := dh6TestPool()
	p.local[p.start] = true
	ip := p.start.Next()
	send := func(typ uint8, id uint32, a netip.Addr) *dh6Msg {
		t.Helper()
		m, err := parseDH6(dh6TestMsg(typ, p, id, a).encode())
		if err != nil {
			t.Fatal(err)
		}
		r := p.handle(m, now)
		if r == nil || r.XID != m.XID {
			t.Fatal(r)
		}
		return r
	}
	r := send(dh6Solicit, 1, netip.Addr{})
	na, ok := parseDH6NA(r.get(o6IANA))
	if !ok || r.Type != dh6Advertise || na.hint != ip || p.leases[ip].State != "offered" {
		t.Fatal(na, p.leases)
	}
	r = send(dh6Request, 1, ip)
	if r.Type != dh6Reply || p.leases[ip].State != "bound" || p.leases[ip].Expires != now.Add(600*time.Second) {
		t.Fatal(p.leases)
	}
	if !bytesEqual(r.get(o6Domain), appendName(nil, "lab.example")) || dnsFromDH6(r)[0].String() != "2001:db8::53" {
		t.Fatal(r)
	}
	for _, typ := range []uint8{dh6Renew, dh6Rebind} {
		now = now.Add(time.Minute)
		send(typ, 1, ip)
		if p.leases[ip].Expires != now.Add(600*time.Second) {
			t.Fatal("renew failed")
		}
	}
	if !bytesEqual(send(dh6Confirm, 1, ip).get(o6Status), dh6Status(0)) || !bytesEqual(send(dh6Confirm, 1, netip.MustParseAddr("2001:db8:1::1")).get(o6Status), dh6Status(4)) {
		t.Fatal("confirm")
	}
	send(dh6Decline, 1, ip)
	if p.leases[ip].State != "declined" {
		t.Fatal("no quarantine")
	}
	send(dh6Request, 2, ip)
	if p.leases[p.end].IAID != 2 {
		t.Fatal("reused declined address")
	}
	opts, _ := parseDH6Opts(send(dh6Solicit, 3, ip).get(o6IANA)[12:])
	if len(opts) != 1 || opts[0].Code != o6Status || !bytesEqual(opts[0].Data, dh6Status(2)) {
		t.Fatal(opts)
	}
	send(dh6Release, 2, p.end)
	if len(p.leases) != 1 {
		t.Fatal(p.leases)
	}
	now = now.Add(11 * time.Minute)
	send(dh6Solicit, 3, ip)
	if p.leases[ip].IAID != 3 {
		t.Fatal("decline never expired")
	}
}

func TestDHCP6RapidAndMalformed(t *testing.T) {
	p := dh6TestPool()
	now := time.Now()
	m := dh6TestMsg(dh6Request, p, 1, p.start)
	m.Opts[1].Data = []byte{1, 2}
	if p.handle(m, now) != nil {
		t.Fatal("accepted other server")
	}
	m = dh6TestMsg(dh6Solicit, p, 1, p.start)
	m.add(o6IANA, []byte{1})
	if p.handle(m, now) != nil || len(p.leases) > 0 {
		t.Fatal("partial offer")
	}
	m = dh6TestMsg(dh6Solicit, p, 1, p.start)
	m.add(o6Rapid, []byte{})
	r := p.handle(m, now)
	if r.Type != dh6Reply || r.get(o6Rapid) == nil || p.leases[p.start].State != "bound" {
		t.Fatal(r)
	}
	r = p.handle(&dh6Msg{Type: dh6InfoRequest}, now)
	if r == nil || r.get(o6DNS) == nil || r.get(o6IANA) != nil {
		t.Fatal("information request")
	}
}

func TestDHCP6Delegated(t *testing.T) {
	p := newDH6Pool(DHCP6IfaceConf{Name: "lan0", Delegated: true, RangeStart: "::100", RangeEnd: "::1ff"}, []byte{0, 3, 0, 1, 2, 3})
	now := time.Now()
	sub := netip.MustParsePrefix("2001:db8:1::/64")
	m := dh6TestMsg(dh6Request, p, 1, netip.Addr{})
	p.handle(m, now)
	if len(p.leases) != 0 {
		t.Fatal("issued before delegation")
	}
	p.setPrefix(sub, time.Minute, 30*time.Second, now)
	r := p.handle(m, now)
	na, _ := parseDH6NA(r.get(o6IANA))
	if na.hint.String() != "2001:db8:1::100" || p.leases[na.hint].Expires != now.Add(time.Minute) {
		t.Fatal(p.leases)
	}
	p.setPrefix(sub, 0, 0, now)
	if p.start.IsValid() || len(p.leases) > 0 {
		t.Fatal("prefix still active")
	}
	p.setPrefix(netip.MustParsePrefix("2001:db8:2::/64"), time.Hour, time.Minute, now)
	if p.start.String() != "2001:db8:2::100" {
		t.Fatal(p.start)
	}
}

func TestDHCP6Persistence(t *testing.T) {
	now := time.Now()
	p := dh6TestPool()
	p.handle(dh6TestMsg(dh6Request, p, 10, p.start), now)
	p.handle(dh6TestMsg(dh6Solicit, p, 11, p.end), now)
	d := dh6Server{path: filepath.Join(t.TempDir(), "leases.json"), pools: map[string]*dh6Pool{"lan0": p}}
	if err := d.writeDB(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(d.path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &d.pending); err != nil {
		t.Fatal(err)
	}
	clear(p.leases)
	d.restore("lan0", now)
	if len(p.leases) != 1 || p.leases[p.start].IAID != 10 {
		t.Fatal(p.leases)
	}
}

func TestDHCP6Firewall(t *testing.T) {
	c := &FirewallConfig{InputPolicy: "drop"}
	script, err := compileFirewallWithDHCP6(c, &DHCP6Config{Interfaces: []DHCP6IfaceConf{{Name: "lan0"}}})
	if err != nil || !strings.Contains(script, `iifname "lan0" ip6 saddr fe80::/10 udp sport 546 udp dport 547 counter accept`) {
		t.Fatal(script, err)
	}
	if plain, _ := compileFirewall(c); strings.Contains(plain, "547") {
		t.Fatal("unexpected DHCPv6 allowance")
	}
}
