//go:build linux

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"syscall"
	"time"
)

const l2tpDFEvery = 3 * time.Second // how soon the program follows a route

// l2tpDFState is where the DF program is (l2tp_df.go). It belongs to linuxL2DP and is
// under its lock.
type l2tpDFState struct {
	m     int              // the map of address pairs
	progs map[int16]int    // by where the IPv4 header starts
	keys  map[string]bool  // what the map holds
	on    map[int]struct{} // the devices, by index
	stop  chan struct{}
}

// l2tpDFSync is l2tpDF, with a warning when something new is wrong: without the DF bit a
// pseudowire still works.
func (d *linuxL2DP) l2tpDFSync() {
	msg := ""
	if err := d.l2tpDF(); err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != d.dfErr {
		slog.Warn("l2vpn: L2TPv3 packets leave without the DF bit", "err", msg)
	}
	d.dfErr = msg
}

// l2tpDF brings the program in line with the pseudowires that want the DF bit and with
// the routes to their peers.
func (d *linuxL2DP) l2tpDF() error {
	keys, devs := map[string]bool{}, map[int]struct{}{}
	for _, st := range d.pws {
		if st.l2tp == nil || !st.l2tp.plan.DF {
			continue
		}
		path := st.l2tp.plan.Path
		if !path.Local.Is4() || !path.Remote.Is4() {
			continue
		}
		keys[string(l2tpDFKey(path))] = true
		for _, i := range d.l2tpRoute(path) {
			devs[i] = struct{}{}
		}
	}
	if len(keys) == 0 {
		d.l2tpDFClose()
		return nil
	}
	if d.df == nil {
		m, err := bpfMapNewNamed(bpfMapHash, l2tpDFKeyLen, 4, l2vpnMapSize, 0, l2tpDFName)
		if err != nil {
			return fmt.Errorf("tc program: %w", err)
		}
		d.df = &l2tpDFState{m: m, progs: map[int16]int{}, keys: map[string]bool{}, on: map[int]struct{}{}, stop: make(chan struct{})}
		go d.l2tpDFFollow(d.df)
	}
	x := d.df
	var errs []error
	for k := range x.keys {
		if !keys[k] {
			_ = bpfMapOp(bpfMapDelete, x.m, []byte(k), nil)
			delete(x.keys, k)
		}
	}
	for k := range keys {
		if x.keys[k] {
			continue
		}
		if err := bpfMapOp(bpfMapUpdate, x.m, []byte(k), l2key(1)); err != nil {
			errs = append(errs, err)
			continue
		}
		x.keys[k] = true
	}
	for i := range x.on {
		if _, ok := devs[i]; !ok {
			_ = l2tcDetachAt(d.nl, i, tcEgressParent, l2tpDFName)
			delete(x.on, i)
		}
	}
	for _, i := range slices.Sorted(maps.Keys(devs)) {
		// asked every time: a device that was made again, or somebody's `tc qdisc del`
		if l2tcHasAt(d.nl, i, tcEgressParent, l2tpDFName) {
			x.on[i] = struct{}{}
			continue
		}
		fd, err := x.prog(nptL3(ifNameOf(i)))
		if err == nil {
			err = l2tcAttachAt(d.nl, i, tcEgressParent, fd, l2tpDFName, l2tpDFPrio, syscall.ETH_P_IP)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", ifNameOf(i), err))
			continue
		}
		x.on[i] = struct{}{}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("tc program: %w", err)
	}
	return nil
}

func (x *l2tpDFState) prog(l3 int16) (int, error) {
	if fd, ok := x.progs[l3]; ok {
		return fd, nil
	}
	code, err := l2tpDFProgram(x.m, l3).assemble()
	if err != nil {
		return -1, err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, l2tpDFName)
	if err != nil {
		return -1, err
	}
	x.progs[l3] = fd
	return fd, nil
}

// l2tpRoute lists the devices packets of a path can leave by; none without a route.
func (d *linuxL2DP) l2tpRoute(path l2tpPath) []int {
	req := routeGetReq{Dst: path.Remote, Src: path.Local}
	if path.VRF != "" {
		i, err := ifIndex(path.VRF)
		if err != nil {
			return nil
		}
		req.OIF = i
	}
	var out []int
	for _, req.FibMatch = range []bool{false, true} { // the second has every path of the route
		b, err := d.nl.query(syscall.RTM_GETROUTE, routeGetMsg(req))
		if err != nil {
			continue
		}
		for _, i := range routeOIFs(b) {
			if i != req.OIF && !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
	}
	return out
}

// l2tpDFFollow moves the program when the routes to the peers move.
func (d *linuxL2DP) l2tpDFFollow(x *l2tpDFState) {
	t := time.NewTicker(l2tpDFEvery)
	defer t.Stop()
	for {
		select {
		case <-x.stop:
			return
		case <-t.C:
		}
		d.mu.Lock()
		if d.df == x {
			d.l2tpDFSync()
		}
		d.mu.Unlock()
	}
}

func (d *linuxL2DP) l2tpDFClose() {
	x := d.df
	if x == nil {
		return
	}
	d.df = nil
	close(x.stop)
	for i := range x.on {
		_ = l2tcDetachAt(d.nl, i, tcEgressParent, l2tpDFName)
	}
	for _, fd := range x.progs {
		syscall.Close(fd)
	}
	syscall.Close(x.m)
}
