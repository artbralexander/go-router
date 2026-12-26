package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const greIOS = `router-id 192.0.2.1
interface Tunnel1
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
`

func TestGREIOS(t *testing.T) {
	c, err := parseIOS(greIOS + ` tunnel mode gre ip
 tunnel ttl 64
 tunnel key 4294967295
 tunnel mtu 1400
 ip address 10.0.0.1/30
 ipv6 address 2001:db8::1/64
!
firewall
 rule input accept src 192.0.2.2/32 proto gre
`)
	if err != nil {
		t.Fatal(err)
	}
	g := c.Interfaces[0].GRE
	if g == nil || g.Key == nil || *g.Key != 4294967295 || g.TTL != 64 || g.MTU != 1400 {
		t.Fatalf("%+v", g)
	}
	out := renderIOS(c)
	d, err := parseIOS(out)
	if err != nil || !reflect.DeepEqual(c.Interfaces, d.Interfaces) || !reflect.DeepEqual(c.Firewall, d.Firewall) {
		t.Fatalf("%v\n%s", err, out)
	}
	rule, err := compileRule(c.Firewall.Rules[0])
	if err != nil || !strings.Contains(rule, "meta l4proto 47 counter accept") {
		t.Fatalf("%s %v", rule, err)
	}
}

func TestGREValidation(t *testing.T) {
	for _, s := range []string{
		strings.Replace(greIOS, "192.0.2.2", "192.0.2.1", 1),
		strings.Replace(greIOS, "192.0.2.2", "239.1.1.1", 1),
		strings.Replace(greIOS, "Tunnel1", "eth1.2", 1),
		strings.Split(greIOS, " tunnel destination")[0],
		greIOS + " tunnel ttl 256",
		greIOS + " tunnel key 4294967296",
		greIOS + " tunnel mtu 1200\n ipv6 address 2001:db8::1/64",
		greIOS + "!\ninterface Tunnel2\n tunnel source 192.0.2.1\n tunnel destination 192.0.2.2",
	} {
		if _, err := parseIOS(s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestGRELifecycle(t *testing.T) {
	c, err := parseIOS(greIOS + " tunnel key 0\n tunnel mtu 1400\n tunnel ttl 64")
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	run := func(args ...string) ([]byte, error) {
		if args[1] == "-j" {
			return []byte(`[{"ifname":"old","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"gre"}},{"ifname":"other","linkinfo":{"info_kind":"gre"}},{"ifname":"dummy","ifalias":"bgprouter:gre","linkinfo":{"info_kind":"dummy"}}]`), nil
		}
		cmds = append(cmds, strings.Join(args, " "))
		return nil, nil
	}
	stop, err := startGRE(c.Interfaces, run)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	want := []string{"ip link delete dev dummy", "ip link delete dev old", "ip link add name Tunnel1 type gre local 192.0.2.1 remote 192.0.2.2 key 0 ttl 64", "ip link set dev Tunnel1 alias bgprouter:gre up mtu 1400", "ip link delete dev dummy", "ip link delete dev old"}
	if !reflect.DeepEqual(cmds, want) {
		t.Fatal(cmds)
	}
}

func TestGRECreateFailure(t *testing.T) {
	c, err := parseIOS(greIOS)
	if err != nil {
		t.Fatal(err)
	}
	for _, fail := range []string{"add", "set"} {
		var cmds []string
		err := c.Interfaces[0].GRE.create("Tunnel1", func(args ...string) ([]byte, error) {
			cmds = append(cmds, args[2])
			if args[2] == fail {
				return nil, errors.New("failed")
			}
			return nil, nil
		})
		want := "add"
		if fail == "set" {
			want = "add set delete"
		}
		if err == nil || strings.Join(cmds, " ") != want {
			t.Fatalf("%v %v", cmds, err)
		}
	}
}

func TestGRETransportVRF(t *testing.T) {
	if _, err := parseIOS(greIOS + " tunnel vrf missing\n"); err == nil {
		t.Fatal("undefined transport")
	}
	c, err := parseIOS(greIOS + ` tunnel vrf transit
 vrf forwarding blue
!
vrf definition blue
!
vrf definition transit
`)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseIOS(renderIOS(c))
	if err != nil || !reflect.DeepEqual(c.Interfaces, d.Interfaces) {
		t.Fatal(err, renderIOS(c))
	}
	var cmds []string
	err = d.Interfaces[0].GRE.create("Tunnel1", func(args ...string) ([]byte, error) { cmds = append(cmds, strings.Join(args, " ")); return nil, nil })
	if err != nil || !strings.Contains(cmds[0], "dev transit") || d.Interfaces[0].VRF != "blue" {
		t.Fatal(err, cmds)
	}
}
