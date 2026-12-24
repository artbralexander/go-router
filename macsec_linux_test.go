//go:build linux

package main

// MACsec in a kernel: two ports joined by a cable, each with its own runtime, one of them
// a port of a bridge. Needs root, iproute2 and a kernel with MACsec; see dot1x_linux_test.go
// for how to run it.

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Two runtimes share the kernel here, a router has one: the second must not take what the
// first made for the remains of an earlier run.
type msSecondBackend struct{ macsecBackend }

func (msSecondBackend) Clean() {}

type msSecondTC struct{ tcBackend }

func (msSecondTC) Sweep(int, map[string]bool) {}

// msKernelState is what the devices counted, for a failure's message.
func msKernelState() string {
	out, _ := exec.Command("sh", "-c", `for d in msa mo-msa mi-msa ms-msa msb mo-msb mi-msb ms-msb msbr msc msd; do
		ip -s -d link show dev $d; command -v tc >/dev/null && { tc filter show dev $d ingress; tc filter show dev $d egress; }; done; ip macsec show 2>&1; ip -s macsec show 2>&1 | grep -v key`).CombinedOutput()
	return string(out)
}

func TestMACsecKernel(t *testing.T) {
	pwKernelRoot(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	sh := func(s string) {
		t.Helper()
		if out, err := exec.Command("sh", "-c", s).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", s, err, out)
		}
	}
	clean := func() { _ = exec.Command("sh", "-c", "ip link del msa; ip link del msc; ip link del msbr").Run() }
	clean()
	defer clean()
	// msa ~ msb is the cable; msb and msc are ports of a bridge, msd is a host behind it
	sh("ip link add msa type veth peer name msb && ip link add msc type veth peer name msd && ip link add msbr type bridge")
	for _, d := range []string{"msa", "msb", "msc", "msd", "msbr"} {
		sh("ip link set " + d + " addrgenmode none")
		if d != "msa" && d != "msd" && d != "msbr" {
			sh("ip link set " + d + " master msbr")
		}
		sh("ip link set " + d + " mtu 1600 up")
	}
	if be, err := openMACsecBackend(); err != nil {
		if strings.Contains(err.Error(), "no MACsec") {
			t.Skip(err)
		}
		t.Fatal(err)
	} else {
		be.Close()
	}
	text := func(port, more string) string {
		return msKeys + "interface " + port + "\n mka policy FAST\n mka pre-shared-key key-chain WAN\n macsec\n" + more
	}
	var rs []*macsecRuntime
	for _, p := range []string{"msa", "msb"} {
		m := newMACsecRuntime(openMACsecBackend, openTCBackend)
		if len(rs) > 0 {
			m.open = func() (macsecBackend, error) {
				be, err := openMACsecBackend()
				return msSecondBackend{be}, err
			}
			m.tcs = func() (tcBackend, error) {
				tc, err := openTCBackend()
				return msSecondTC{tc}, err
			}
		}
		m.raise = func(string) error { return nil }
		if err := m.configure(msConfig(t, text(p, ""))); err != nil {
			t.Fatalf("%s: the kernel refuses it: %v", p, err)
		}
		m.start()
		defer m.shutdown(false)
		rs = append(rs, m)
	}
	secured := func(when string) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			a, b := rs[0].status(), rs[1].status()
			if a.Ports[0].Secured && b.Ports[0].Secured {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: not secured:\n%+v\n%+v", when, a, b)
			}
		}
	}
	secured("start")
	a, d := newKernelWire(t, "msa"), newKernelWire(t, "msd")
	src := [6]byte{2, 0, 0, 0, 9, 1}
	try := func(when string) {
		t.Helper()
		ok := false
		for range 10 { // the bridge port may be learning still
			a.send(markedFrame(src, 80, "from-a-"+when))
			if ok = d.heard("from-a-"+when, 500*time.Millisecond); ok {
				break
			}
		}
		if !ok {
			t.Fatalf("%s: nothing arrives behind the bridge\n%+v\n%+v\n%s", when, rs[0].status(), rs[1].status(), msKernelState())
		}
		d.send(markedFrame([6]byte{2, 0, 0, 0, 9, 2}, 80, "from-d-"+when))
		if !a.heard("from-d-"+when, 2*time.Second) {
			t.Fatalf("%s: nothing arrives the other way\n%+v\n%+v\n%s", when, rs[0].status(), rs[1].status(), msKernelState())
		}
	}
	try("start")
	st := rs[1].status().Ports[0]
	if st.Counters.InOK == 0 || st.Counters.OutEncrypted == 0 || st.NextPN < 2 || st.Counters.InNotValid != 0 {
		t.Errorf("counters %+v", st)
	}
	// somebody deletes the devices beside the port: they are made again, with new keys
	since := rs[0].status().Ports[0].Since
	sh("ip link del mo-msa")
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if p := rs[0].status().Ports[0]; p.Secured && p.Since != since && rs[1].status().Ports[0].Secured {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not secured again after its devices were deleted\n%+v\n%+v\n%s", rs[0].status(), rs[1].status(), msKernelState())
		}
	}
	try("devices-again")
	// without MACsec on one side, what it sends does not get through
	if err := rs[0].configure(msConfig(t, "hostname r\n")); err != nil {
		t.Fatal(err)
	}
	before := rs[1].status().Ports[0].Counters.RefusedPlainIn
	a.send(markedFrame(src, 80, "intruder"))
	if d.heard("intruder", 500*time.Millisecond) {
		t.Error("an unencrypted frame passes")
	}
	if n := rs[1].status().Ports[0].Counters.RefusedPlainIn; n == before {
		t.Error("the refused frame is not counted")
	}
	if sysfsIfindex("ms-msa") != 0 || sysfsIfindex("mo-msa") != 0 {
		t.Error("devices left")
	}
	// back, with 128-bit keys chosen by the other side and a replay window
	if err := rs[0].configure(msConfig(t, text("msa", " macsec replay-protection window-size 100\n"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	secured("again")
	try("again")
	// a new traffic key, with frames all the time
	key := rs[1].status().Ports[0].KeyID
	for _, m := range rs {
		if err := m.configure(msConfig(t, strings.Replace(text([]string{"msa", "msb"}[b2i(m == rs[1])], ""), "gcm-aes-256", "gcm-aes-256\n sak-rekey interval 30", 1))); err != nil {
			t.Fatal(err)
		}
	}
	lost, n := 0, 0
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); n++ {
		a.send(markedFrame(src, 80, "steady"))
		if !d.heard("steady", time.Second) {
			lost++
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lost != 0 {
		t.Errorf("%d of %d frames lost during a change of keys", lost, n)
	}
	if rs[1].status().Ports[0].KeyID == key {
		t.Error("the key did not change")
	}
}
