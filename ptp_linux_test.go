//go:build linux

package main

import (
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The kernel's time stamp of every sent event message is found, whatever was sent before it, over
// each transport. Needs root and iproute2:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 sh -c \
//	  'apt-get -qq update && apt-get -qq install -y iproute2 >/dev/null && go test -count=1 -v -run TestPTPSocketStamps .'
func TestPTPSocketStamps(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil || os.Getuid() != 0 {
		t.Skip("needs root and iproute2")
	}
	if out, err := exec.Command("ip", "link", "add", "ptpt0", "type", "veth", "peer", "name", "ptpt1").CombinedOutput(); err != nil {
		t.Skipf("no veth pair: %s", out)
	}
	defer exec.Command("ip", "link", "del", "ptpt0").Run()
	for _, a := range [][]string{{"link", "set", "ptpt0", "up"}, {"link", "set", "ptpt1", "up"}, {"addr", "add", "192.0.2.1/24", "dev", "ptpt0"},
		{"-6", "addr", "add", "2001:db8::1/64", "dev", "ptpt0", "nodad"}} {
		if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
			t.Logf("ip %v: %s", a, out)
		}
	}
	for _, tr := range []string{"ethernet", "ipv4", "ipv6"} {
		t.Run(tr, func(t *testing.T) {
			c, err := openPTPSocks(ptpPortPlan{Iface: "ptpt0", Transport: tr}, false, false)
			if err != nil {
				if tr == "ipv6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer c.Close()
			b := make([]byte, 44)
			for i, typ := range []uint8{ptpSync, ptpFollowUp, ptpAnnounce, ptpSync, ptpSync, ptpAnnounce, ptpDelayReq, ptpPdelayReq, ptpPdelayRespFU, ptpPdelayResp} {
				before := time.Now().UnixNano()
				at, stamped, err := c.send(b, typ, netip.Addr{})
				after := time.Now().UnixNano()
				if err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				if stamped != ptpIsEvent(typ) {
					t.Errorf("message %d of type %d: stamped is %v", i, typ, stamped)
				}
				if stamped && (at < before || at > after) {
					t.Errorf("message %d: the time stamp is %d ns after the call began, which took %d ns", i, at-before, after-before)
				}
			}
		})
	}
}
