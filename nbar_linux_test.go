//go:build linux

package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestNBARKernel loads the real tables and checks that the kernel, nftables and the router
// mean the same bits by a label. It needs root and nftables:
//
//	docker run --rm --privileged -v "$PWD:/src" -w /src golang:1.24 sh -c \
//	  'apt-get -qq update; apt-get -qqy install nftables >/dev/null; NBAR_KERNEL=1 go test -count=1 -v -run NBARKernel .'
func TestNBARKernel(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	if os.Getenv("NBAR_KERNEL") == "" {
		t.Skip("changes this network namespace: set NBAR_KERNEL=1 in a container of its own")
	}
	nft := func(script string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("%s", out[:min(len(out), 3000)])
		}
		return err
	}
	c, err := nbarParse(nbarText)
	if err != nil {
		t.Fatal(err)
	}
	if err := nft(nbarScript(c)); err != nil {
		t.Fatal("recognition's table is refused")
	}
	if err := nft(nbarScript(c)); err != nil {
		t.Error("a second load is refused")
	}
	if q, err := qosNftScript(c); err != nil || nft(q) != nil {
		t.Error("the QoS table is refused", err)
	}
	tb := newNBARTable(c.NBAR)
	netflix, unknown := tb.ids["netflix"], nbarUnknown
	rules := "table inet t {\n"
	for _, n := range []string{"netflix", "unknown", "notunknown", "expected", "logged", nbarCounter("m", 0, netflix), nbarCounter("m", 0, unknown)} {
		rules += "counter " + n + " { }\n"
	}
	rules += "chain o {\n type filter hook output priority 0\n oifname != \"lo\" return\n ct direction reply return\n meta l4proto != udp return\n" +
		nbarExpr([]int{netflix, tb.ids["backup"]}, false, false) + " counter name netflix\n" +
		nbarExpr([]int{unknown}, false, false) + " counter name unknown\n" +
		nbarExpr([]int{unknown}, true, false) + " counter name notunknown\n" +
		nbarExpr([]int{netflix}, false, true) + " counter name expected\n" +
		"counter name ct label & (" + nbarNft(255, 0) + ") map { " + nbarNft(netflix, 0) + " : \"" + nbarCounter("m", 0, netflix) + "\", " + nbarNone + " : \"" + nbarCounter("m", 0, unknown) + "\" }\n" +
		"log group 187 snaplen 4096 queue-threshold 1 counter name logged\n}\n}\n"
	if err := nft(rules); err != nil {
		t.Fatal("matches are refused")
	}
	counters := func() map[string]uint64 {
		b, err := exec.Command("nft", "-j", "list", "counters", "table", "inet", "t").Output()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]uint64{}
		for k, v := range parseNBARCounters(b) {
			out[k] = v[0]
		}
		return out
	}
	// the maps take what the engine writes
	k := &nbarKern{}
	defer k.close()
	host, srv := ip("127.0.0.1"), ip("127.0.0.2")
	seen := nbarLearnKey{host, srv, 17, 9102}
	if err := k.learn(true, nil, map[nbarLearnKey]int{seen: netflix, {Src: host, Dst: srv}: netflix, {Src: ip("2001:db8::1"), Dst: ip("2001:db8::2")}: netflix, {ip("2001:db8::1"), ip("2001:db8::2"), 6, 443}: netflix}); err != nil {
		t.Error("writing the maps: ", err)
	}

	// the copied packets, with their connection
	got := make(chan nbarConn, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runNBARLog(ctx, func(p []byte, e *CTEntry) {
			if x, err := parseNbarPacket(p); err == nil && string(x.Payload) == "hello" {
				got <- nbarConnOf(e)
			}
		}, func() {})
	}()
	time.Sleep(500 * time.Millisecond) // until it has joined the group
	defer func() { cancel(); <-done }()

	l, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(srv, 9102)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 0)), l.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	want := nbarConnOf(nbarCT(u.LocalAddr().(*net.UDPAddr).AddrPort(), netip.AddrPortFrom(srv, 9102), 17))
	select {
	case x := <-got:
		if x != want {
			t.Errorf("connection %+v, want %+v", x, want)
		}
	case err := <-done:
		done <- err
		t.Fatal("log: ", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no copy of the packet arrived")
	}
	if n := counters(); n["unknown"] != 1 || n["notunknown"] != 0 || n["netflix"] != 0 || n[nbarCounter("m", 0, unknown)] != 1 {
		t.Errorf("before the application is known: %v", n)
	}
	if gone, err := k.setApp(want, netflix); err != nil || gone {
		t.Fatal(gone, err)
	}
	if gone, _ := k.setApp(nbarConn{Src: host, Dst: srv, SPort: 1, DPort: 2, Proto: 17}, netflix); !gone {
		t.Error("a connection that does not exist was labelled")
	}
	_, _ = u.Write([]byte("again"))
	if n := counters(); n["unknown"] != 1 || n["notunknown"] != 1 || n["netflix"] != 1 || n[nbarCounter("m", 0, netflix)] != 1 {
		t.Errorf("after it: %v", n)
	}
	// "expect" runs where packets arrive: the lab checks that; here its label is written
	if err := k.forget(func(id int) bool { return id == netflix }); err != nil {
		t.Error(err)
	}
	_, _ = u.Write([]byte("again"))
	if n := counters(); n["unknown"] != 2 || n["netflix"] != 1 {
		t.Errorf("after its number has changed: %v", n)
	}
	if err := k.learn(false, []nbarLearnKey{seen}, nil); err != nil {
		t.Error("deleting from a map: ", err)
	}
	if err := nft(nbarNftClear + "table inet t {}\ndelete table inet t\n"); err != nil {
		t.Error("removing the tables")
	}
}
