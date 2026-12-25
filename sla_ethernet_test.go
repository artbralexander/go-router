package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func ethOp(t *testing.T, line string, more ...string) IPSLAConfig {
	t.Helper()
	text := cfmTestA + "ip sla 1\n " + line + "\n"
	for _, m := range more {
		text += "  " + m + "\n"
	}
	return idIOS(t, text+"ip sla schedule 1 life forever start-time now\n").IPSLA[0]
}

// measureEth sends n frames of an operation of a, one every interval.
func measureEth(net *oamNet, a *oamBridge, op IPSLAConfig, frames int) slaResult {
	u := newEthRun(a.rt, op)
	for range frames {
		at := net.now
		u.send()
		net.run()
		net.now = at.Add(op.interval())
	}
	return u.finish(context.Background())
}

func TestEthernetDelay(t *testing.T) {
	n, a, _, c := cfmChain(t)
	n.advance(3 * time.Second)
	c.skew = 70 * time.Millisecond
	i := 0
	// the way there takes 5 ms, every second frame 1 ms more; the way back 3 ms
	n.wire = func(from *oamBridge, f tcFrame) (time.Duration, bool) {
		switch {
		case from == a:
			i++
			return time.Duration(5+i%2) * time.Millisecond, false
		case from == c:
			return 3 * time.Millisecond, false
		}
		return 0, false
	}
	op := ethOp(t, "ethernet y1731 delay DMM domain CUST vlan 10 mpid 2 cos 3 source mpid 1", "frame interval 100", "frame size 128", "aggregate interval 60")
	res := measureEth(n, a, op, 10)
	j := res.jitter
	if res.code != slaOK || j.Sent != 10 || j.Received != 10 || j.RTT.Min != 8000 || j.RTT.Max != 9000 || j.OneWaySD.N != 0 {
		t.Fatalf("%+v %+v", res, j)
	}
	if j.PosSD.N+j.NegSD.N != 9 || j.PosSD.Max != 1000 || j.PosDS.N+j.NegDS.N != 9 || j.PosDS.Max+j.NegDS.Max != 0 {
		t.Errorf("delay variation: %+v", j)
	}
	if len(a.rt.eng.wait) != 0 {
		t.Errorf("%d questions are left", len(a.rt.eng.wait))
	}
	// one-way delay, once with a clock that is right and once with one that is not
	op.Ethernet.ClockSync = true
	if j := measureEth(n, a, op, 4).jitter; j.OneWaySD.N != 0 {
		t.Errorf("a clock 70 ms ahead gives a one-way delay: %+v", j)
	}
	c.skew = 0
	if j := measureEth(n, a, op, 4).jitter; j.OneWaySD.Min != 5000 || j.OneWaySD.Max != 6000 || j.OneWayDS.avg() != 3000 {
		t.Errorf("one-way delay: %+v", j)
	}
	// an answer above max-delay is lost, and one that never came
	op.Ethernet.MaxDelay = 8
	if j := measureEth(n, a, op, 4).jitter; j.Late != 2 || j.Received != 2 {
		t.Errorf("late: %+v", j)
	}
	n.wire = func(*oamBridge, tcFrame) (time.Duration, bool) { return 0, true }
	if res := measureEth(n, a, op, 3); res.code != slaTimeout || res.jitter.MIA != 3 {
		t.Errorf("%+v %+v", res, res.jitter)
	}
}

func TestEthernetLoss(t *testing.T) {
	n, a, _, c := cfmChain(t)
	n.advance(3 * time.Second)
	there, back := 0, 0
	n.wire = func(from *oamBridge, f tcFrame) (time.Duration, bool) {
		switch {
		case from == a:
			there++
			return time.Millisecond, there%5 == 0 // 5 10 15 20
		case from == c:
			back++
			return time.Millisecond, back%8 == 0 // the 8th and the 16th answer
		}
		return 0, false
	}
	op := ethOp(t, "ethernet y1731 loss SLM domain CUST service S10 mac-address "+mac6Text(cfmUpMAC(c.mac("eth2"))), "frame interval 100", "aggregate interval 10")
	res := measureEth(n, a, op, 21)
	if j := res.jitter; res.code != slaOK || j.Sent != 21 || j.Received != 15 || j.LossSD != 4 || j.LossDS != 2 || j.MIA != 0 || j.PosSD.N != 0 {
		t.Fatalf("%+v %+v", res, j)
	}
	// the second test starts from one again at the far end
	there, back = 0, 0
	if j := measureEth(n, a, op, 6).jitter; j.LossSD != 1 || j.LossDS != 0 || j.Received != 5 {
		t.Errorf("%+v", j)
	}
	// nobody known under the ID, and no MEP here
	op.Ethernet.MPID, op.Ethernet.MAC = 77, ""
	if res := measureEth(n, a, op, 2); res.code != slaNoConnection || !strings.Contains(res.err, "77") {
		t.Errorf("%+v", res)
	}
	op.Ethernet.Domain = "NONE"
	if res := measureEth(n, a, op, 2); res.code != slaNoConnection || !strings.Contains(res.err, "NONE") {
		t.Errorf("%+v", res)
	}
}

func TestEthernetCounts(t *testing.T) {
	// a responder that goes on counting from an earlier test: 501 502 (504 lost here) 505
	ss := []slaSample{{got: true, respSeq: 501}, {got: true, respSeq: 502}, {}, {got: true, respSeq: 503}, {}, {got: true, respSeq: 505}}
	ethCounts(ss)
	if j := slaStream(ss, true, false); j.LossSD != 1 || j.LossDS != 1 {
		t.Errorf("%+v", j)
	}
	// the first frame lost on the way there: the count shows it
	ss = []slaSample{{}, {got: true, respSeq: 1}, {got: true, respSeq: 2}}
	ethCounts(ss)
	if j := slaStream(ss, true, false); j.LossSD != 1 || j.LossDS != 0 {
		t.Errorf("%+v", j)
	}
}

func TestEthernetSLAConfig(t *testing.T) {
	text := `ip sla 5
 ethernet y1731 delay DMM domain D vlan 10 mpid 3 cos 5 source mpid 1
  frame interval 100
  frame size 256
  aggregate interval 60
  max-delay 1000
  clock sync
  tag T
ip sla 6
 ethernet y1731 loss SLM domain D service icc ABC 12 mac-address 02:00:00:00:00:01
ip sla 7
 ethernet y1731 loss SLM domain D port mpid 4
ip sla schedule 5 life forever start-time now
ip sla reaction-configuration 5 react latencySDAvg threshold-value 10 5 threshold-type immediate action-type trapOnly
ip sla reaction-configuration 6 react packetLossSD threshold-value 2 1 threshold-type immediate action-type trapOnly
`
	c := idIOS(t, text)
	out := renderIOS(c)
	for l := range strings.Lines(text) {
		if !strings.Contains(out, strings.TrimSpace(l)) {
			t.Errorf("missing: %s", l)
		}
	}
	if d := idIOS(t, out); !jsonEqual(c, d) {
		t.Errorf("does not come back:\n%s", out)
	}
	if f := c.IPSLA[0].packets(); f != 590 {
		t.Errorf("%d frames in 60 s less 1 s, one every 100 ms", f)
	}
	if o := c.IPSLA[1]; o.packets() != 895 || o.frequency() != 900*time.Second || o.target() != "mac-address 02:00:00:00:00:01 domain D service icc ABC 12" {
		t.Errorf("defaults: %d %v %q", o.packets(), o.frequency(), o.target())
	}
	for _, x := range []struct{ text, want string }{
		{"ethernet y1731 loss SLM domain D vlan 10 mpid 3\n  clock sync", "clock"},
		{"ethernet y1731 delay DMM domain D vlan 10 mpid 3\n  aggregate interval 5\n  max-delay 5000", "max-delay"},
		{"ethernet y1731 delay DMM domain D vlan 10 mpid 3\n  aggregate interval 65535\n  frame interval 10", "must hold"},
		{"ethernet y1731 delay DMM domain D vlan 10 mpid 3\n  frequency 10", "frequency"},
		{"ethernet y1731 delay DMM domain D vlan 10 mac-address 0100.5e00.0001", "group address"},
	} {
		if _, err := parseIOS("router-id 1.1.1.1\nip sla 1\n " + x.text + "\n"); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q: %v", x.text, err)
		}
	}
}

// idIOS is mustIOS for text without a router ID.
func idIOS(t testing.TB, text string) *Config {
	t.Helper()
	return mustIOS(t, "router-id 1.1.1.1\n"+text)
}
