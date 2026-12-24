package main

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
)

type tcKernel struct {
	nl    *nlSock
	defs  []guardMapDef
	fds   []int
	progs []tcProg
	pfds  []int
}

func openTCBackend() (tcBackend, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	return &tcKernel{nl: nl}, nil
}

func (k *tcKernel) Load(maps []guardMapDef, progs []tcProg) error {
	if k.fds == nil {
		for _, d := range maps {
			fd, err := bpfMapNewNamed(d.typ, d.key, d.value, d.entries, d.flags, d.name)
			if err != nil {
				k.closeFDs()
				return err
			}
			k.fds = append(k.fds, fd)
		}
		k.defs = maps
	}
	var pfds []int
	for _, p := range progs {
		a := p.build(k.fds)
		a.prune()
		code, err := a.assemble()
		var fd int
		if err == nil {
			fd, err = bpfProgNew(bpfProgSchedCl, code, p.name)
		}
		if err != nil {
			for _, fd := range pfds {
				syscall.Close(fd)
			}
			return err
		}
		pfds = append(pfds, fd)
	}
	for _, fd := range k.pfds {
		syscall.Close(fd)
	}
	k.pfds, k.progs = pfds, progs
	return nil
}

func (k *tcKernel) closeFDs() {
	for _, fd := range append(k.fds, k.pfds...) {
		syscall.Close(fd)
	}
	k.fds, k.pfds = nil, nil
}

func (k *tcKernel) Close() {
	k.closeFDs()
	k.nl.Close()
}

func (k *tcKernel) Index(port string) int {
	b, err := os.ReadFile("/sys/class/net/" + port + "/ifindex")
	if err != nil {
		return 0
	}
	return atoi(strings.TrimSpace(string(b)))
}

func tcParent(egress bool) uint32 {
	if egress {
		return tcEgressParent
	}
	return tcIngressParent
}

func (k *tcKernel) Attach(prog int, port string) error {
	idx := k.Index(port)
	if idx == 0 {
		return errNoIface
	}
	p := k.progs[prog]
	return l2tcAttachAt(k.nl, idx, tcParent(p.egress), k.pfds[prog], p.name, p.prio, syscall.ETH_P_ALL)
}

func (k *tcKernel) Attached(prog int, port string) bool {
	p := k.progs[prog]
	idx := k.Index(port)
	return idx != 0 && l2tcHasAt(k.nl, idx, tcParent(p.egress), p.name)
}

func (k *tcKernel) Detach(prog int, port string) {
	p := k.progs[prog]
	if idx := k.Index(port); idx != 0 {
		if err := l2tcDetachAt(k.nl, idx, tcParent(p.egress), p.name); err != nil && !errors.Is(err, syscall.ENODEV) {
			slog.Warn("removing a classifier failed", "interface", port, "classifier", p.name, "err", err)
		}
	}
}

func (k *tcKernel) Sweep(prog int, keep map[string]bool) {
	p := k.progs[prog]
	tcSweep(k.nl, p.name, p.egress, keep)
}

func tcSweep(nl *nlSock, name string, egress bool, keep map[string]bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, i := range ifs {
		if !keep[i.Name] && l2tcHasAt(nl, i.Index, tcParent(egress), name) {
			_ = l2tcDetachAt(nl, i.Index, tcParent(egress), name)
		}
	}
}

// tcCleanupStale removes the switching features' programs that a crash left on ports.
// The units attach theirs again right after.
func tcCleanupStale(c *Config) {
	nl, err := newNLSock()
	if err != nil {
		return
	}
	defer nl.Close()
	for _, p := range tcStalePrograms(c) {
		tcSweep(nl, p.name, p.egress, nil)
	}
}

func (k *tcKernel) Put(m int, key, val []byte) error {
	return bpfMapOp(bpfMapUpdate, k.fds[m], key, val)
}
func (k *tcKernel) Del(m int, key []byte) error {
	if err := bpfMapOp(bpfMapDelete, k.fds[m], key, nil); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}
func (k *tcKernel) Get(m int, key []byte) []byte {
	val := make([]byte, k.defs[m].value)
	if bpfMapOp(bpfMapLookup, k.fds[m], key, val) != nil {
		return nil
	}
	return val
}

func (k *tcKernel) Dump(m int) ([]guardKV, error) {
	d := k.defs[m]
	var out []guardKV
	var prev []byte
	for n := uint32(0); n < 2*d.entries; n++ {
		next := make([]byte, d.key)
		if err := bpfMapOp(bpfMapGetNextKey, k.fds[m], prev, next); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return out, nil
			}
			return out, err
		}
		if val := k.Get(m, next); val != nil {
			out = append(out, guardKV{next, val})
		}
		prev = next
	}
	return out, nil
}
