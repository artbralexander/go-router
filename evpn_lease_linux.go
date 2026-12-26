//go:build linux

package main

import (
	"encoding/binary"
	"sync"
	"syscall"
	"time"
)

// evGateMaps are the two maps of a gate (evpn_lease.go). Never pin the program array and
// never hand its descriptor to another process: the kernel empties it when the last one
// closes, and that is what closes the ports of a daemon that died.
type evGateMaps struct {
	mu           sync.Mutex
	lease, progs int
	until        time.Time
}

func (g *evGateMaps) open() (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.progs > 0 {
		return nil
	}
	lease, err := bpfMapNewNamed(bpfMapArray, 4, evGateLeaseV, 1, 0, "bgpr_ev_lease")
	if err != nil {
		return err
	}
	progs, err := bpfMapNewNamed(bpfMapProgs, 4, 4, 1, 0, "bgpr_ev_alive")
	if err != nil {
		syscall.Close(lease)
		return err
	}
	code, err := evGatePass().assemble()
	if err == nil {
		var pass int
		if pass, err = bpfProgNew(bpfProgSchedCl, code, evGateName); err == nil {
			err = bpfMapOp(bpfMapUpdate, progs, nlU32(0), nlU32(uint32(pass)))
			syscall.Close(pass) // the array holds it
		}
	}
	if err != nil {
		syscall.Close(lease)
		syscall.Close(progs)
		return err
	}
	g.lease, g.progs = lease, progs
	if g.until.IsZero() {
		g.until = time.Now().Add(leaseFirst)
	}
	return g.write()
}

func (g *evGateMaps) write() error {
	ns := monotonicNS() + int64(time.Until(g.until))
	return bpfMapOp(bpfMapUpdate, g.lease, nlU32(0), binary.NativeEndian.AppendUint64(nil, uint64(max(ns, 0))))
}

func (g *evGateMaps) set(until time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.until = until
	if g.progs <= 0 {
		return nil
	}
	return g.write()
}

func (g *evGateMaps) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.progs > 0 {
		syscall.Close(g.progs)
		syscall.Close(g.lease)
	}
	g.lease, g.progs = 0, 0
}

// The engine finds out at run time what its dataplane can do; a method that is missing would
// only turn a feature off.
var (
	_ evOps       = (*linuxL2DP)(nil)
	_ mhDataplane = (*linuxEVPNDataplane)(nil)
	_ mhDataplane = (*evpnMPLSKernel)(nil)
)

func (d *linuxEVPNDataplane) SetLease(until time.Time) error { return d.gate.set(until) }

func (k *evpnMPLSKernel) SetLease(until time.Time) error {
	err := k.linuxEVPNDataplane.SetLease(until)
	if e := k.ev.SetLease(until); err == nil {
		err = e
	}
	return err
}

// SetLease is for the designated forwarder's part of all-active segments, whose filter
// belongs to the dataplane the pseudowires share.
func (d *linuxL2DP) SetLease(until time.Time) error { return d.evGate.set(until) }
