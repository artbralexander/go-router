package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// vppEventServer speaks as much of VPP's API as a subscriber to interface events needs.
// What is sent on events goes to every subscriber.
func vppEventServer(t *testing.T, events chan []byte) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { ln.Close() })
	names := append(slices.Clone(vppMessages), vppMsgWantEvents+"476f5a08", vppMsgWantEvents+"reply_e8d4e804", vppMsgIfEvent+"2d3d95a7")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				r, w := bufio.NewReader(c), bufio.NewWriter(c)
				if _, err := vppReadFrame(r); err != nil {
					return
				}
				e := &vppEnc{}
				e.u16(1)
				e.u32(0)
				e.u32(1)
				e.u32(0) // success
				e.u32(77)
				e.u16(uint16(len(names)))
				for i, n := range names {
					e.u16(uint16(100 + i))
					e.str(n, 64)
				}
				vppWriteFrame(w, e.b)
				w.Flush()
				req, err := vppReadFrame(r)
				if err != nil || binary.BigEndian.Uint16(req) != uint16(100+len(names)-3) || binary.BigEndian.Uint32(req[10:]) != 1 {
					t.Errorf("subscription % x %v", req, err)
					return
				}
				reply := &vppEnc{}
				reply.u16(uint16(100 + len(names) - 2))
				reply.u32(1)
				reply.u32(0)
				vppWriteFrame(w, reply.b)
				w.Flush()
				for b := range events {
					if b == nil {
						return // the connection breaks
					}
					vppWriteFrame(w, b)
					w.Flush()
				}
			}()
		}
	}()
	return sock
}

func vppEvent(sw, flags uint32, gone bool) []byte {
	e := &vppEnc{}
	e.u16(uint16(100 + len(vppMessages) + 2))
	e.u32(77)
	e.u32(1)
	e.u32(sw)
	e.u32(flags)
	e.bool(gone)
	return e.b
}

func TestVPPLinkEvents(t *testing.T) {
	events := make(chan []byte)
	sock := vppEventServer(t, events)
	l := newVPPLinks()
	l.index = func(dev string) int { return map[string]int{"vpp1": 11, "vpp2": 12, "veth2": 32}[dev] }
	l.alive = func(int) bool { return true }
	l.learn([]VPPPort{{Name: "vpp1", PCI: "0000:00:08.0"}, {Name: "vpp2", AFPacket: "veth2"}})
	got := make(chan string, 10)
	l.watch(sock, func(sw uint32) string { return map[uint32]string{1: "vpp1", 2: "vpp2"}[sw] },
		func(i int, up bool) { got <- fmt.Sprint(i, " ", up) })
	defer l.close()
	want := func(w string) {
		t.Helper()
		select {
		case g := <-got:
			if g != w {
				t.Fatalf("got %q, want %q", g, w)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("no report, want %q", w)
		}
	}
	events <- vppEvent(1, 3, false) // up as it was: nothing new
	events <- vppEvent(9, 0, false) // no port of ours
	events <- vppEvent(1, 1, false) // the cable
	want("11 false")
	if i, up := l.translate(11, true); i != 11 || up {
		t.Error("the mirror's own state hides the port's lost link")
	}
	events <- nil // connects again
	events <- vppEvent(1, 3, false)
	want("11 true")
	events <- vppEvent(2, 3, true)
	want("12 false")
	if i, up := l.translate(11, true); i != 11 || !up {
		t.Error("up again")
	}
	// the kernel device behind an AF_PACKET port speaks for the mirror
	if i, up := l.translate(32, true); i != 12 || !up {
		t.Error("veth2 up:", i, up)
	}
	if i, up := l.translate(32, false); i != 12 || up {
		t.Error("veth2 down:", i, up)
	}
	if _, up := l.translate(12, true); up {
		t.Error("vpp2 up without its device")
	}
	if i, up := l.translate(5, true); i != 5 || !up {
		t.Error("another interface:", i, up)
	}
}

func TestVPPIfEventMalformed(t *testing.T) {
	id := uint16(100 + len(vppMessages) + 2)
	b := vppEvent(1, 3, false)
	for n := 0; n < len(b); n++ {
		if _, _, ok, err := vppParseIfEvent(b[:n], id); ok || err == nil {
			t.Errorf("%d bytes accepted", n)
		}
	}
	if _, _, ok, err := vppParseIfEvent(b, id+1); ok || err != nil {
		t.Error("another message:", ok, err)
	}
}
