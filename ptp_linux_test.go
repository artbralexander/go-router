//go:build linux

package main

import (
	"math"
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

// The clock of a real network card and its time stamps of sent messages: PTP_CARD=eth1. It sets
// that clock. lab/ptp/vm.sh runs it on QEMU's igb.
func TestPTPCard(t *testing.T) {
	ifc := os.Getenv("PTP_CARD")
	if ifc == "" {
		t.Skip("PTP_CARD is not set")
	}
	dev, why := ptpHWInfo(ifc)
	if dev == "" {
		t.Fatal(why)
	}
	x, err := openPHC(dev)
	if err != nil {
		t.Fatal(err)
	}
	c := x.(*phcClock)
	defer c.Close()
	ahead := func() float64 { // of the system clock
		t.Helper()
		phc, sys, err := c.Compare()
		if err != nil {
			t.Fatal(err)
		}
		return float64(phc - sys)
	}
	if err := c.Step(-ahead()); err != nil {
		t.Fatal(err)
	}
	if d := ahead(); math.Abs(d) > 20e6 {
		t.Errorf("set to the system's time, it is %s away", ptpDuration(d))
	}
	for _, d := range []float64{3.7e9, -0.4e9, -3.3e9} {
		was := ahead()
		if err := c.Step(d); err != nil {
			t.Fatal(err)
		}
		if got := ahead() - was; math.Abs(got-d) > 20e6 {
			t.Errorf("a step of %.0f ns moved it by %.0f", d, got)
		}
	}
	c.ext = false // the older question must give the same answer
	if d := ahead(); math.Abs(d) > 20e6 {
		t.Errorf("PTP_SYS_OFFSET: %s away", ptpDuration(d))
	}
	c.ext = true

	restore, err := ptpHWOn(ifc, true)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	s, err := openPTPSocks(ptpPortPlan{Iface: ifc, Transport: "ethernet"}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := make([]byte, 44)
	b[1] = 2
	n := 0
	for i, typ := range []uint8{ptpSync, ptpFollowUp, ptpSync, ptpAnnounce, ptpDelayReq, ptpSync} {
		b[0] = typ
		before, _, _ := c.Compare()
		at, stamped, err := s.send(b, typ, netip.Addr{})
		after, _, _ := c.Compare()
		if err != nil {
			t.Fatal(err)
		}
		if stamped {
			n++
			if at < before-1e6 || at > after+1e6 {
				t.Errorf("message %d: stamped at %d, sent between %d and %d by the card's clock", i, at, before, after)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n < 3 {
		t.Errorf("%d of 4 event messages have a time stamp", n)
	}

	if err := c.Freq(50_000); err != nil {
		t.Fatal(err)
	}
	if r := c.Rate(); math.Abs(r-50_000) > 1 {
		t.Errorf("the frequency is %v ppb, 50000 was set", r)
	}
	if err := c.Freq(0); err != nil {
		t.Fatal(err)
	}
}
