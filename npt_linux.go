package main

// The NPTv6 runtime (npt.go): one program per direction and header offset,
// attached to the clsact ingress and egress of every "nat66 outside" interface
// at priority nptTCPrio, for IPv6 only. A keeper attaches it again when an
// interface appears or is recreated (PPPoE, a VLAN added later).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

type nptRuntime struct {
	mu       sync.Mutex
	spec     nptSpec
	stats    int               // array map: two counters per rule
	progs    map[[2]int16]int  // {egress, l3} -> program
	attached map[string][2]int // device -> {ifindex, l3}
	stop     chan struct{}
	cleaned  bool // stale filters of an earlier run removed
}

var npt = &nptRuntime{stats: -1}

const (
	tcParentIngress = 0xfffffff2
	tcParentEgress  = 0xfffffff3
)

func nptFilter(ifindex int, parent uint32) []byte {
	return tcMsg(ifindex, 1, parent, uint32(nptTCPrio)<<16|uint32(htons(0x86dd)))
}

func nptAttach(ifindex, prog int, parent uint32) error {
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	q := rtattr(tcMsg(ifindex, 0xffff0000, 0xfffffff1, 0), 1, []byte("clsact\x00"))
	if err := s.request(syscall.RTM_NEWQDISC, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, q); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("clsact qdisc: %w", err)
	}
	var opts []byte
	opts = rtattr(opts, 6, nlU32(uint32(prog)))
	opts = rtattr(opts, 7, []byte(nptProgName+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := nptFilter(ifindex, parent)
	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

// nptDetach removes our classifiers from a device; none there is not an error.
func nptDetach(ifindex int) {
	s, err := newNLSock()
	if err != nil {
		return
	}
	defer s.Close()
	for _, parent := range []uint32{tcParentIngress, tcParentEgress} {
		m := nptFilter(ifindex, parent)
		binary.NativeEndian.PutUint32(m[8:], 0) // every handle at our priority
		err := s.request(syscall.RTM_DELTFILTER, 0, m)
		if err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENODEV) {
			slog.Warn("nptv6: removing the translator failed", "ifindex", ifindex, "err", err)
		}
	}
}

// nptPresent tells whether our classifier is still on the device's ingress
// (someone may have removed the clsact qdisc).
func nptPresent(ifindex int) bool {
	nl, err := newNLSock()
	if err != nil {
		return true
	}
	defer nl.Close()
	return l2tcHas(nl, ifindex, nptProgName)
}

// nptL3 is the offset of the IPv6 header on a device: 14 on Ethernet, 0 on
// layer-3 devices (PPP, WireGuard, tunnels).
func nptL3(dev string) int16 {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/type")
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return 14
	}
	if err != nil {
		return 14
	}
	return 0
}

func (n *nptRuntime) prog(egress bool, l3 int16) (int, error) {
	key := [2]int16{0, l3}
	if egress {
		key[0] = 1
	}
	if fd, ok := n.progs[key]; ok {
		return fd, nil
	}
	code, err := nptProgram(n.spec.Rules, egress, l3, n.stats).assemble()
	if err != nil {
		return -1, err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, nptProgName)
	if err != nil {
		return -1, err
	}
	n.progs[key] = fd
	return fd, nil
}

// attachDev attaches both directions to one device; ok is false while it is absent.
func (n *nptRuntime) attachDev(dev string) (bool, error) {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return false, nil
	}
	l3 := nptL3(dev)
	if a, ok := n.attached[dev]; ok && a[0] == ifc.Index && int16(a[1]) == l3 && nptPresent(ifc.Index) {
		return true, nil
	}
	for _, egress := range []bool{true, false} {
		fd, err := n.prog(egress, l3)
		if err != nil {
			return false, err
		}
		parent := uint32(tcParentIngress)
		if egress {
			parent = tcParentEgress
		}
		if err := nptAttach(ifc.Index, fd, parent); err != nil {
			return false, fmt.Errorf("%s: %w", dev, err)
		}
	}
	n.attached[dev] = [2]int{ifc.Index, int(l3)}
	slog.Info("nptv6: translator attached", "interface", dev, "rules", len(n.spec.Rules))
	return true, nil
}

func (n *nptRuntime) release() {
	for _, fd := range n.progs {
		syscall.Close(fd)
	}
	n.progs = map[[2]int16]int{}
	if n.stats >= 0 {
		syscall.Close(n.stats)
		n.stats = -1
	}
}

// nptSync makes the kernel translate what spec says (nothing for a zero spec).
func nptSync(spec nptSpec) error {
	n := npt
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stop != nil {
		close(n.stop)
		n.stop = nil
	}
	if !n.cleaned {
		n.cleaned = true
		if ifs, err := net.Interfaces(); err == nil { // an earlier run's filters
			for _, ifc := range ifs {
				nptDetach(ifc.Index)
			}
		}
	}
	old := n.attached
	oldProgs, oldStats := n.progs, n.stats
	n.spec, n.attached, n.progs, n.stats = spec, map[string][2]int{}, map[[2]int16]int{}, -1
	var errs []error
	if len(spec.Rules) > 0 {
		fd, err := bpfMapNew(bpfMapArray, 4, 8, uint32(2*len(spec.Rules)))
		if err != nil {
			errs = append(errs, fmt.Errorf("nptv6 counters: %w", err))
		} else {
			n.stats = fd
			for _, dev := range spec.Devs {
				if ok, err := n.attachDev(dev); err != nil {
					errs = append(errs, err)
				} else if !ok {
					slog.Warn("nptv6: interface not present yet; attaching when it appears", "interface", dev)
				}
			}
		}
	}
	// devices that no longer translate (a replaced filter needs no removal)
	for dev, a := range old {
		if _, still := n.attached[dev]; !still {
			nptDetach(a[0])
		}
	}
	for _, fd := range oldProgs {
		syscall.Close(fd)
	}
	if oldStats >= 0 {
		syscall.Close(oldStats)
	}
	if len(spec.Rules) == 0 {
		n.release()
		return errors.Join(errs...)
	}
	stop := make(chan struct{})
	n.stop = stop
	go n.keep(stop)
	return errors.Join(errs...)
}

// keep attaches the translator to devices that appear or are recreated.
func (n *nptRuntime) keep(stop chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		n.mu.Lock()
		if n.stop == stop {
			for _, dev := range n.spec.Devs {
				if _, err := n.attachDev(dev); err != nil {
					warnOnce("npt "+dev, "nptv6: attaching the translator failed", "interface", dev, "err", err)
				}
			}
		}
		n.mu.Unlock()
	}
}

// counters are the packets each statement translated: "nat66 N out|in".
func (n *nptRuntime) counters() map[string]uint64 {
	out := map[string]uint64{}
	if n.stats < 0 {
		return out
	}
	for k, r := range n.spec.Rules {
		for d, dir := range []string{"out", "in"} {
			key := make([]byte, 4)
			binary.NativeEndian.PutUint32(key, uint32(2*k+d))
			val := make([]byte, 8)
			if bpfMapOp(bpfMapLookup, n.stats, key, val) == nil {
				out[fmt.Sprintf("nat66 %d %s", r.ID, dir)] = binary.NativeEndian.Uint64(val)
			}
		}
	}
	return out
}

// nptCounters adds the translators' counters to the NAT statistics.
func nptCounters(into map[string]uint64) {
	npt.mu.Lock()
	defer npt.mu.Unlock()
	for k, v := range npt.counters() {
		into[k] += v
	}
}

// nptAttached lists the devices translating now, for show.
func nptAttached() []string {
	npt.mu.Lock()
	defer npt.mu.Unlock()
	var out []string
	for dev := range npt.attached {
		out = append(out, dev)
	}
	return out
}
