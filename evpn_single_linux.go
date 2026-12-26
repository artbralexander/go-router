//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// The kernel side of single-active segments: a classifier on both directions of a blocked
// port. It stays when the daemon crashes, or restarts EVPN: a VTEP that does not know its
// role yet must not forward.

const saTCProto = 0x0003 // ETH_P_ALL

// saBlocked are the ports blocked by this process. EVPN over VXLAN and over MPLS share the
// ports' classifiers, so that one does not take the other's for a leftover.
var saBlocked = struct {
	sync.Mutex
	on map[string]saPort
}{on: map[string]saPort{}}

type saPort struct {
	by   *linuxEVPNDataplane
	idx  int
	pass []uint16
	open bool
}

// saOwn: a port this engine looks after, or one before it of the same encapsulation, which
// stopped without giving the port up.
func (d *linuxEVPNDataplane) saOwn(p saPort) bool {
	return p.by == d || p.by.saStopped && p.by.saMPLS == d.saMPLS
}

func (d *linuxEVPNDataplane) SetBlocked(want []mhBlock) error {
	saBlocked.Lock()
	defer saBlocked.Unlock()
	var errs []error
	keep := map[string]bool{}
	for _, b := range want {
		keep[b.Port] = true
		idx, err := ifIndex(b.Port)
		if err != nil {
			continue // it comes later, with a link event
		}
		if have, ok := saBlocked.on[b.Port]; ok && have.by == d && have.idx == idx && slices.Equal(have.pass, b.Pass) && have.open == b.Open {
			continue
		}
		if err := d.block(idx, b); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.Port, err))
			delete(saBlocked.on, b.Port)
			continue
		}
		saBlocked.on[b.Port] = saPort{d, idx, slices.Clone(b.Pass), b.Open}
		if b.Open {
			continue
		}
		// what the port has learned leads nowhere now
		if out, err := exec.Command("ip", "link", "set", "dev", b.Port, "type", "bridge_slave", "fdb_flush").CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("flush %s: %w: %s", b.Port, err, strings.TrimSpace(string(out))))
		}
	}
	for name, p := range saBlocked.on {
		if d.saOwn(p) && !keep[name] {
			d.unblock(p.idx)
			delete(saBlocked.on, name)
		}
	}
	if !d.saSwept { // those of a run before
		d.saSwept = true
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			parent, _, sub := subInterface(i.Name)
			if !sub {
				parent = i.Name
			}
			if _, ours := saBlocked.on[i.Name]; !ours && poIfRE.MatchString(parent) && (l2tcHasAt(d.nl, i.Index, tcIngressParent, saProgName) || l2tcHasAt(d.nl, i.Index, tcIngressParent, saOpenName)) {
				d.unblock(i.Index)
			}
		}
	}
	return errors.Join(errs...)
}

func (d *linuxEVPNDataplane) block(idx int, b mhBlock) error {
	p, name := saProgram(b.Pass), saProgName
	if b.Open {
		name = saOpenName
		if err := d.gate.open(); err != nil {
			return err
		}
		p = saOpenProgram(b.Pass, d.gate.lease, d.gate.progs)
	}
	code, err := p.assemble()
	if err != nil {
		return err
	}
	prog, err := bpfProgNew(bpfProgSchedCl, code, name)
	if err != nil {
		return err
	}
	defer syscall.Close(prog) // the classifier holds it
	for _, parent := range []uint32{tcIngressParent, tcEgressParent} {
		if err := l2tcAttachAt(d.nl, idx, parent, prog, name, saTCPrio, saTCProto); err != nil {
			return err
		}
	}
	return nil
}

func (d *linuxEVPNDataplane) unblock(idx int) {
	for _, parent := range []uint32{tcEgressParent, tcIngressParent} {
		_ = d.nl.request(syscall.RTM_DELTFILTER, 0, tcMsg(idx, 1, parent, saTCPrio<<16|uint32(htons(saTCProto))))
	}
}

func (d *linuxEVPNDataplane) AnnounceMACs(port string, macs []net.HardwareAddr) error {
	idx, err := ifIndex(port)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Ifindex: idx, Protocol: htons(0x8035)}
	for _, m := range macs {
		if err := syscall.Sendto(fd, macMoveFrame(m), syscall.MSG_DONTWAIT, to); err != nil {
			return err
		}
	}
	return nil
}
