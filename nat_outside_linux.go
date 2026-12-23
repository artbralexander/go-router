package main

// Loading and attaching the outside NAT program: per table one hash map, per direction
// and header offset one program, on the clsact ingress and egress of each interface.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
)

type natOutKernel struct {
	tables  []*natOutLoaded
	cleaned bool
}

type natOutLoaded struct {
	ctx      natOutCtx
	hash     int
	progs    map[[2]int16]int  // {egress, l3} -> program
	attached map[string][2]int // device -> {ifindex, l3}
}

func newNATOutBackend() natOutBackend { return &natOutKernel{} }

func natOutFilter(ifindex int, parent uint32) []byte {
	return tcMsg(ifindex, 1, parent, uint32(natOutTCPrio)<<16|uint32(htons(0x0800)))
}

func natOutAttach(ifindex, prog int, parent uint32) error {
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
	opts = rtattr(opts, 7, []byte(natOutProgName+"\x00"))
	opts = rtattr(opts, 8, nlU32(1)) // direct action
	f := natOutFilter(ifindex, parent)
	f = rtattr(f, 1, []byte("bpf\x00"))
	f = rtattr(f, 2|0x8000, opts)
	if err := s.request(syscall.RTM_NEWTFILTER, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, f); err != nil {
		return fmt.Errorf("tc bpf filter: %w", err)
	}
	return nil
}

func natOutDetach(ifindex int) {
	s, err := newNLSock()
	if err != nil {
		return
	}
	defer s.Close()
	for _, parent := range []uint32{tcParentIngress, tcParentEgress} {
		m := natOutFilter(ifindex, parent)
		binary.NativeEndian.PutUint32(m[8:], 0) // every handle at our priority
		err := s.request(syscall.RTM_DELTFILTER, 0, m)
		if err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENODEV) {
			slog.Warn("nat outside: removing the translator failed", "ifindex", ifindex, "err", err)
		}
	}
}

func natOutPresent(ifindex int) bool {
	nl, err := newNLSock()
	if err != nil {
		return true
	}
	defer nl.Close()
	return l2tcHas(nl, ifindex, natOutProgName)
}

func (l *natOutLoaded) prog(egress bool, l3 int16) (int, error) {
	key := [2]int16{int16(b2i(egress)), l3}
	if fd, ok := l.progs[key]; ok {
		return fd, nil
	}
	code, err := natOutProgram(l.ctx.Rules, egress, l3, l.hash).assemble()
	if err != nil {
		return -1, err
	}
	fd, err := bpfProgNew(bpfProgSchedCl, code, natOutProgName)
	if err != nil {
		return -1, err
	}
	l.progs[key] = fd
	return fd, nil
}

// attachDev puts both directions on a device; one that is absent is left for later.
func (l *natOutLoaded) attachDev(dev string) error {
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return nil
	}
	l3 := nptL3(dev)
	if at, ok := l.attached[dev]; ok && at == [2]int{ifc.Index, int(l3)} && natOutPresent(ifc.Index) {
		return nil
	}
	for _, egress := range []bool{true, false} {
		fd, err := l.prog(egress, l3)
		if err != nil {
			return err
		}
		parent := uint32(tcParentIngress)
		if egress {
			parent = tcParentEgress
		}
		if err := natOutAttach(ifc.Index, fd, parent); err != nil {
			return fmt.Errorf("%s: %w", dev, err)
		}
	}
	l.attached[dev] = [2]int{ifc.Index, int(l3)}
	slog.Info("nat outside: translator attached", "interface", dev)
	return nil
}

func (l *natOutLoaded) close() {
	for _, fd := range l.progs {
		syscall.Close(fd)
	}
	if l.hash >= 0 {
		syscall.Close(l.hash)
	}
}

func (k *natOutKernel) load(ctxs []natOutCtx, maps []*natOutMapper) error {
	if !k.cleaned {
		k.cleaned = true
		if ifs, err := net.Interfaces(); err == nil { // an earlier run's filters
			for _, ifc := range ifs {
				natOutDetach(ifc.Index)
			}
		}
	}
	old := k.tables
	k.tables = nil
	var errs []error
	now := map[string]bool{}
	for i, x := range ctxs {
		size := len(maps[i].hash) + 16
		for _, l := range x.Lists {
			size += 2 * len(l.Addrs)
		}
		l := &natOutLoaded{ctx: x, hash: -1, progs: map[[2]int16]int{}, attached: map[string][2]int{}}
		fd, err := bpfMapNew(bpfMapHash, natOutKeyLen, natOutValLen, uint32(size))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		l.hash = fd
		for key, v := range maps[i].hash {
			if err := bpfMapOp(bpfMapUpdate, fd, []byte(key), v); err != nil {
				errs = append(errs, fmt.Errorf("nat outside: map: %w", err))
				break
			}
		}
		for _, d := range x.Devs {
			if err := l.attachDev(d); err != nil {
				errs = append(errs, err)
			}
			if _, ok := l.attached[d]; ok {
				now[d] = true
			}
		}
		k.tables = append(k.tables, l)
	}
	for _, l := range old {
		for d, at := range l.attached {
			if !now[d] {
				natOutDetach(at[0])
			}
		}
		l.close()
	}
	return errors.Join(errs...)
}

func (k *natOutKernel) set(table string, og, ol netip.Addr, on bool) error {
	for _, l := range k.tables {
		if l.ctx.Table != table {
			continue
		}
		in, out := natOutKey(og, 0, 0, false), natOutKey(ol, 0, 0, true)
		if on {
			return errors.Join(bpfMapOp(bpfMapUpdate, l.hash, in, natOutVal(ol, 0)), bpfMapOp(bpfMapUpdate, l.hash, out, natOutVal(og, 0)))
		}
		return errors.Join(bpfMapOp(bpfMapDelete, l.hash, in, nil), bpfMapOp(bpfMapDelete, l.hash, out, nil))
	}
	return fmt.Errorf("no translator for table %q", table)
}

func (k *natOutKernel) attach() {
	for _, l := range k.tables {
		for _, d := range l.ctx.Devs {
			if err := l.attachDev(d); err != nil {
				warnOnce("natout "+d, "nat outside: attaching the translator failed", "interface", d, "err", err)
			}
		}
	}
}
