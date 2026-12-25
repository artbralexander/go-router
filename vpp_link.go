package main

// The link state of VPP's ports. The mirror of a port (linux-cp's TAP) keeps its carrier
// whatever happens to the NIC, so the kernel's link events do not tell of a cable pulled
// from a port VPP drives. Two sources do: VPP's own interface events, which a connection of
// its own subscribes to, and for an AF_PACKET port the kernel device behind it. Both end in
// linkChanged for the mirror, as a kernel port's carrier does: backup paths and
// fast-reroute (rib_pic.go), and bgp fast-external-fallover.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vppMsgWantEvents = "want_interface_events_"
	vppMsgIfEvent    = "sw_interface_event_"
	vppIfFlagLink    = 2 // IF_STATUS_API_FLAG_LINK_UP
)

// vppLinks knows which ports have lost their link.
type vppLinks struct {
	index func(dev string) int // of a kernel device, 0: none
	lower func(index int) int  // what a VLAN subinterface runs over, 0: no subinterface
	alive func(index int) bool // a kernel device's own state

	mu      sync.Mutex
	down    map[int]bool // mirrors, by ifindex
	devices map[int]int  // AF_PACKET device -> mirror
	stop    chan struct{}
}

func newVPPLinks() *vppLinks {
	return &vppLinks{index: func(dev string) int {
		if i, err := net.InterfaceByName(dev); err == nil {
			return i.Index
		}
		return 0
	}, lower: vlanLower, alive: deviceUp, down: map[int]bool{}, devices: map[int]int{}}
}

// learn notes the ports' devices. VPP makes new mirrors when it starts.
func (l *vppLinks) learn(ports []VPPPort) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down, l.devices = map[int]bool{}, map[int]int{}
	for _, p := range ports {
		if p.AFPacket == "" {
			continue
		}
		if d, m := l.index(p.AFPacket), l.index(p.Name); d != 0 && m != 0 {
			l.devices[d] = m
			l.set(m, l.alive(d)) // it may never have had a link, and then no event tells
		}
	}
}

// translate turns a report of the kernel about a device into the one that counts: the
// device behind a port speaks for the port's mirror, and the mirror is not up while its
// port has no link.
func (l *vppLinks) translate(index int, up bool) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := l.devices[index]; m != 0 {
		l.set(m, up)
		return m, up
	}
	return index, up && !l.noLink(index)
}

// isDown reports whether the port behind a mirror, or behind the mirror a subinterface is
// on, has lost its link.
func (l *vppLinks) isDown(index int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.noLink(index)
}

// noLink is isDown with l.mu held.
func (l *vppLinks) noLink(index int) bool {
	if len(l.down) == 0 {
		return false
	}
	for n := 0; index != 0 && n < 4; n++ { // QinQ: a subinterface of a subinterface
		if l.down[index] {
			return true
		}
		index = l.lower(index)
	}
	return false
}

// over lists the subinterfaces on a mirror. VPP reports the port only, and the mirror keeps
// its carrier, so neither says anything about them.
func (l *vppLinks) over(index int, all []int) []int {
	var out []int
	for _, i := range all {
		for n, x := 0, l.lower(i); x != 0 && n < 4; n, x = n+1, l.lower(x) {
			if x == index {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// resetSubnet sets the address of a port again after the deletion of a route to the port's
// own subnet: while the link was down, a protocol had found the subnet through another port.
// When such a route goes and the subnet is the port's again, VPP (26.10) sends ARP requests
// from the network address instead of the port's own. It drops the answers, and so all traffic
// to the neighbors there, until a neighbor happens to ask first. Caller holds d.mu.
func (d *vppDP) resetSubnet(k vppKey, ops []vppOp, after []func(error)) ([]vppOp, []func(error)) {
	for name, h := range d.ifsHave {
		sw, ok := d.swIf[name]
		if !ok || h.Table != k.Table || h.Kernel != "" {
			continue
		}
		for _, a := range h.Addrs {
			if a.Masked() != k.Prefix || a.IsSingleIP() {
				continue
			}
			for _, add := range []bool{false, true} {
				desc := fmt.Sprintf("address reset %s %s add=%v", name, a, add)
				ops = append(ops, vppOp{Desc: desc, Msg: vppMsgAddDelAddress, Reply: vppMsgAddDelAddressReply,
					Build: func(id uint16, c, ctx uint32) []byte { return vppAddressMsg(id, c, ctx, sw, add, false, a) }})
				after = append(after, func(err error) {
					if err != nil {
						d.lastErr = desc + ": " + err.Error()
						slog.Warn("vpp address", "proto", "vpp", "port", name, "address", a, "err", err)
					}
				})
			}
		}
	}
	return ops, after
}

// deviceUp reports whether a kernel device is up and has carrier.
func deviceUp(index int) bool {
	i, err := net.InterfaceByIndex(index)
	return err == nil && i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0
}

// vlanLower is the ifindex of the device a VLAN device is on, 0 for any other device.
func vlanLower(index int) int {
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return 0
	}
	dir := "/sys/class/net/" + i.Name
	if b, err := os.ReadFile(dir + "/uevent"); err != nil || !strings.Contains(string(b), "DEVTYPE=vlan") {
		return 0
	}
	b, _ := os.ReadFile(dir + "/iflink")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (l *vppLinks) set(mirror int, up bool) {
	if up {
		delete(l.down, mirror)
	} else {
		l.down[mirror] = true
	}
}

// watch follows VPP's events until close. nameOf gives a VPP interface's mirror.
func (l *vppLinks) watch(sock string, nameOf func(sw uint32) string, changed func(index int, up bool)) {
	l.close()
	stop := make(chan struct{})
	l.mu.Lock()
	l.stop = stop
	l.mu.Unlock()
	go func() {
		for {
			err := vppLinkEvents(sock, stop, func(sw uint32, up bool) {
				i := l.index(nameOf(sw))
				if i == 0 {
					return
				}
				l.mu.Lock()
				same := l.down[i] == !up
				l.set(i, up)
				l.mu.Unlock()
				if !same {
					changed(i, up)
				}
			})
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Second):
				slog.Debug("vpp: link events: connecting again", "proto", "vpp", "err", err)
			}
		}
	}()
}

func (l *vppLinks) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop != nil {
		close(l.stop)
		l.stop = nil
	}
}

// vppLinkEvents subscribes to VPP's interface events and hands on each link state.
func vppLinkEvents(sock string, stop chan struct{}, got func(sw uint32, up bool)) error {
	a, err := dialVPPAPI(sock)
	if err != nil {
		return err
	}
	defer a.Close() // it reads the answer of VPP, so not while the loop below still reads
	gone := make(chan struct{})
	defer close(gone)
	go func() {
		select {
		case <-stop:
			_ = a.conn.SetReadDeadline(time.Now()) // ends the loop
		case <-gone:
		}
	}()
	id := func(prefix string) uint16 {
		for n, i := range a.ids {
			if crc, ok := strings.CutPrefix(n, prefix); ok && len(crc) == 8 {
				return i
			}
		}
		return 0
	}
	want, event := id(vppMsgWantEvents), id(vppMsgIfEvent)
	if want == 0 || event == 0 {
		return errors.New("VPP has no interface events")
	}
	e := vppRequest(want, a.client, 1)
	e.u32(1) // enable
	e.u32(1) // the subscriber's "pid", echoed in the events
	if err := vppWriteFrame(a.w, e.b); err != nil {
		return err
	}
	if err := a.w.Flush(); err != nil {
		return err
	}
	for {
		msg, err := vppReadFrame(a.r)
		if err != nil {
			return err
		}
		sw, up, ok, err := vppParseIfEvent(msg, event)
		if err != nil {
			return err
		}
		if ok {
			got(sw, up)
		}
	}
}

// vppParseIfEvent decodes sw_interface_event: client_index, pid, sw_if_index, flags,
// deleted. ok is false for any other message.
func vppParseIfEvent(msg []byte, event uint16) (sw uint32, up, ok bool, err error) {
	d := &vppDec{b: msg}
	if d.u16() != event || d.err != nil {
		return 0, false, false, d.err
	}
	d.u32()
	d.u32()
	sw = d.u32()
	flags := d.u32()
	gone := d.u8() != 0
	if d.err != nil {
		return 0, false, false, fmt.Errorf("vpp api: interface event: %w", d.err)
	}
	return sw, flags&vppIfFlagLink != 0 && !gone, true, nil
}

// mirrorOf names the mirror of a VPP interface.
func (d *vppDP) mirrorOf(sw uint32) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	for n, i := range d.swIf {
		if i == sw {
			return n
		}
	}
	return ""
}
