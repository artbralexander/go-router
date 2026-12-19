package main

import (
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

// srcConn records sends; sendFrom fails with EINVAL (tentative source) notReady times.
type srcConn struct {
	mu       sync.Mutex
	notReady int
	from     []netip.Addr // source of each successful sendFrom
	plain    int          // sends with the kernel's choice
}

func (c *srcConn) recv([]byte) (int, netip.AddrPort, netip.Addr, int, error) {
	select {}
}
func (c *srcConn) Close() error { return nil }
func (c *srcConn) send([]byte, netip.AddrPort, int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.plain++
	return nil
}
func (c *srcConn) sendFrom(_ []byte, _ netip.AddrPort, _ int, src netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.notReady > 0 {
		c.notReady--
		return syscall.EINVAL
	}
	c.from = append(c.from, src)
	return nil
}

func TestDHCP6RelaySourcePinned(t *testing.T) {
	up := netip.MustParseAddr("2001:db8:9::2")
	server := netip.AddrPortFrom(netip.MustParseAddr("2001:db8:9::1"), 547)
	r := newDHCPRelay(&DHCPRelayConfig{}, "", nil)
	var gotVRF, gotOIF string
	r.upSrc6 = func(dst netip.Addr, vrf, oif string) netip.Addr {
		gotVRF, gotOIF = vrf, oif
		return up
	}
	// ready address: sent at once from it, never with the kernel's choice
	c := &srcConn{}
	if err := r.sendUp6(c, []byte{12}, server, 0, "red", "upl"); err != nil {
		t.Fatal(err)
	}
	if len(c.from) != 1 || c.from[0] != up || c.plain != 0 || gotVRF != "red" || gotOIF != "upl" {
		t.Fatalf("from %v plain %d vrf %q oif %q", c.from, c.plain, gotVRF, gotOIF)
	}
	// tentative address: waits until DAD finishes instead of leaving from another
	// interface's address (the first Relay-forward used to be lost)
	c = &srcConn{notReady: 3}
	if err := r.sendUp6(c, []byte{12}, server, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		n, plain := len(c.from), c.plain
		c.mu.Unlock()
		if n == 1 && plain == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("from %d plain %d", n, plain)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r.counters["source-wait6"] != 1 {
		t.Fatalf("counters %v", r.counters)
	}
	// no upstream address known: the kernel chooses
	r.upSrc6 = func(netip.Addr, string, string) netip.Addr { return netip.Addr{} }
	c = &srcConn{}
	if err := r.sendUp6(c, []byte{12}, server, 0, "", ""); err != nil || c.plain != 1 || len(c.from) != 0 {
		t.Fatalf("err %v plain %d from %v", err, c.plain, c.from)
	}
}

func TestDHCP6RelaySourceWaitGivesUp(t *testing.T) {
	old := dh6SourceWait
	dh6SourceWait = 300 * time.Millisecond
	defer func() { dh6SourceWait = old }()
	r := newDHCPRelay(&DHCPRelayConfig{}, "", nil)
	r.upSrc6 = func(netip.Addr, string, string) netip.Addr { return netip.MustParseAddr("2001:db8:9::2") }
	c := &srcConn{notReady: 1000}
	_ = r.sendUp6(c, []byte{12}, netip.MustParseAddrPort("[2001:db8:9::1]:547"), 0, "", "")
	deadline := time.Now().Add(3 * time.Second)
	for {
		c.mu.Lock()
		plain := c.plain
		c.mu.Unlock()
		if plain == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("never fell back to the kernel's choice")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPickSource6(t *testing.T) {
	ps := []netip.Prefix{netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("2001:db8:5::1/64"), netip.MustParsePrefix("2001:db8:9::2/64")}
	if a := pickSource6(ps, netip.MustParseAddr("2001:db8:9::1")); a.String() != "2001:db8:9::2" {
		t.Fatal(a)
	}
	if a := pickSource6(ps, netip.MustParseAddr("2001:db8:77::1")); a.String() != "2001:db8:5::1" {
		t.Fatal(a)
	}
	if a := pickSource6(ps[:1], netip.MustParseAddr("2001:db8:77::1")); a.IsValid() {
		t.Fatal(a)
	}
}
