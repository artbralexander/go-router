package main

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
)

const udpFwdCfg = `router-id 192.0.2.1
ip forward-protocol udp 9
ip forward-protocol udp netbios-ns
vrf definition red
interface eth1
 ip address 10.1.0.1/24
 ip helper-address 10.2.0.255
 ip helper-address global 192.0.2.10
interface eth2
 ip address 10.2.0.1/24
interface eth3
 vrf forwarding red
 ip address 10.3.0.1/24
 ip helper-address 10.30.0.5
`

func TestUDPForwardConfig(t *testing.T) {
	c, err := parseIOS(udpFwdCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.UDPForwardPorts, []int{9, 137}) {
		t.Fatalf("ports %v", c.UDPForwardPorts)
	}
	text := renderIOS(c)
	wantLines(t, text, "ip forward-protocol udp 9", "ip forward-protocol udp 137")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(d.UDPForwardPorts, c.UDPForwardPorts) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	p := planUDPForward(c)
	if p == nil || !reflect.DeepEqual(p.Ifaces["eth1"], []udpFwdTarget{{"10.2.0.255", ""}, {"192.0.2.10", ""}}) ||
		!reflect.DeepEqual(p.Ifaces["eth3"], []udpFwdTarget{{"10.30.0.5", "red"}}) || p.VRFs["eth3"] != "red" {
		t.Fatalf("plan %+v", p)
	}
	st := newUDPForwarder(p).Status()
	if len(st.Interfaces) != 2 || st.Interfaces[0].Name != "eth1" || st.Interfaces[1].VRF != "red" {
		t.Errorf("status %+v", st)
	}
	// nothing is forwarded without ports, or without helpers
	c.UDPForwardPorts = nil
	if planUDPForward(c) != nil {
		t.Error("plan without ports")
	}
	for _, bad := range []string{"ip forward-protocol udp 67", "ip forward-protocol udp 68", "ip forward-protocol udp 0", "ip forward-protocol udp 70000"} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestUDPForwardFirewallAllows(t *testing.T) {
	c, err := parseIOS(udpFwdCfg + "firewall\n input-policy drop\n")
	if err != nil {
		t.Fatal(err)
	}
	s, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "udp dport { 9, 137 }") || !strings.Contains(s, "udp broadcast forwarding") {
		t.Errorf("no input rule for the forwarded ports:\n%s", s)
	}
}

func TestUDPForwardPacket(t *testing.T) {
	payload := []byte("wake up, neo")
	b := udpHeaderPacket([4]byte{10, 1, 0, 7}, [4]byte{10, 2, 0, 255}, 40000, 9, 63, payload)
	if len(b) != 20+8+len(payload) || b[0] != 0x45 || b[8] != 63 || b[9] != 17 {
		t.Fatalf("header % x", b[:20])
	}
	if onesSum(b[:20], 0) != 0xffff {
		t.Error("bad IP header checksum")
	}
	ph := make([]byte, 12)
	copy(ph, b[12:20])
	ph[9] = 17
	binary.BigEndian.PutUint16(ph[10:], uint16(8+len(payload)))
	if onesSum(b[20:], uint32(onesSum(ph, 0))) != 0xffff {
		t.Error("bad UDP checksum")
	}
	if binary.BigEndian.Uint16(b[20:]) != 40000 || binary.BigEndian.Uint16(b[22:]) != 9 || string(b[28:]) != string(payload) {
		t.Errorf("udp % x", b[20:])
	}
}

func TestUDPForwardLoopSuppression(t *testing.T) {
	f := newUDPForwarder(&udpFwdPlan{})
	k := udpFwdKey("10.1.0.7", "10.2.0.255", 40000, 9, []byte("x"))
	if f.sentRecently(k, false) {
		t.Fatal("unknown datagram reported as ours")
	}
	f.sentRecently(k, true)
	if !f.sentRecently(k, false) {
		t.Fatal("own datagram not recognised")
	}
	if f.sentRecently(udpFwdKey("10.1.0.7", "10.2.0.255", 40000, 9, []byte("y")), false) {
		t.Fatal("another payload reported as ours")
	}
}
