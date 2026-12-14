package main

import (
	"errors"
	"strings"
	"testing"
)

func TestCLIShowFirewallAcceleration(t *testing.T) {
	g := newAccelRig(t)
	g.nftErr = func(s string) error {
		if strings.Contains(s, "flags offload") {
			return errors.New("Operation not supported")
		}
		return nil
	}
	text := strings.Replace(accelBase, " permit ip any any", " deny udp any any log\n permit ip any any", 1)
	if err := syncFirewall(aclConfig(t, text+"interface eth1\n ip access-group MISSING in\n")); err != nil {
		t.Fatal(err)
	}
	st := fwAccel.status(true)
	st.Programs[0].Disassembly = []string{"    0: r6 = r1"}
	flows := []FlowEntry{{Proto: "tcp", Original: "10.1.0.2:40000 -> 198.51.100.7:443", Reply: "198.51.100.7:443 -> 192.0.2.1:40000", Packets: 15, Bytes: 1500}}
	c, out := newStatusCLI(t, map[string]any{"/api/firewall/acceleration": st, "/api/firewall/acceleration/flows": flows})
	run := func(cmd string, want ...string) {
		t.Helper()
		out.Reset()
		cliRun(t, c, out, cmd)
		t.Logf("%s:\n%s", cmd, out)
		wantLines(t, out.String(), want...)
	}
	run("show firewall acceleration",
		"Active backends: nftables, flowtable (software), xdp (1 interface(s))",
		"Flowtable: enabled, hardware offload requested; devices eth1",
		"  hardware offload refused by the devices; software flowtable in use",
		"XDP: enabled",
		"Entries XDP leaves to nftables:",
		"  ip IN #2 deny udp any any log: logs every packet it denies",
		"eth1 ipv4 in MISSING: list missing or empty: everything is permitted, as on IOS")
	run("show firewall acceleration interfaces",
		"Interface  Flowtable  XDP     In IPv4  In IPv6  Reason")
	if !strings.Contains(out.String(), "eth0       excluded   native  IN") || !strings.Contains(out.String(), "logs packets") {
		t.Error("eth0's list logs: it must be excluded from the flowtable")
	}
	run("show firewall acceleration statistics", "eth0 (native XDP)",
		"  Dropped:  4 packets, 0 bytes (4 by an entry, 0 by the implicit deny)",
		"Flowtable: 1 offloaded connection(s) (0 in hardware), 15 packets, 1500 bytes")
	run("show firewall acceleration flows", "Proto  Original                            Reply                                Offload   Packets  Bytes")
	run("show firewall acceleration programs", "eth0: native XDP, program id 7, 0 instructions, 0-word bitmaps (0 entries per family)")
	run("show firewall acceleration programs detail", "      0: r6 = r1")
	run("show firewall acceleration errors")
	if !strings.Contains(out.String(), "flowtable: kernel refused the flowtable hardware offload") {
		t.Error("errors not listed")
	}
}
