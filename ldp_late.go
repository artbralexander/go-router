package main

import (
	"errors"
	"net/netip"
	"slices"
)

// What LDP asks the kernel, and the labels it gives to it, without waiting (late.go): hellos
// and keepalives are sent from the same loop, with the same lock.

// errNotYet: the kernel has not answered. The caller asks again.
var errNotYet = errors.New("waiting for the kernel")

// lateLDPNet answers with what the kernel said last while it is slow.
type lateLDPNet struct {
	ldpNet
	ifaces late[string, ldpIfaceState]
	addrs  late[struct{}, []netip.Addr]
	hellos late[ldpHelloKey, ldpHelloOpened]
	wanted map[ldpHelloKey]bool // asked for since the last call of unwanted
}

type ldpIfaceState struct {
	index int
	up    bool
	addrs []netip.Addr
}

type ldpHelloKey struct {
	iface string
	local netip.Addr
}

type ldpHelloOpened struct {
	conn ldpHelloConn
	err  error
}

func (n *lateLDPNet) Interface(name string) (index int, up bool, addrs []netip.Addr) {
	s, _ := n.ifaces.ask(name, func() (s ldpIfaceState) {
		s.index, s.up, s.addrs = n.ldpNet.Interface(name)
		return s
	})
	return s.index, s.up, slices.Clone(s.addrs)
}

func (n *lateLDPNet) Addresses() []netip.Addr {
	a, _ := n.addrs.ask(struct{}{}, n.ldpNet.Addresses)
	return slices.Clone(a)
}

// OpenHello opens the socket for the hellos of an interface, or for the targeted ones, which
// Run waits for.
func (n *lateLDPNet) OpenHello(iface string, local netip.Addr) (ldpHelloConn, error) {
	if iface == "" {
		return n.ldpNet.OpenHello("", local)
	}
	k := ldpHelloKey{iface, local}
	if n.wanted == nil {
		n.wanted = map[ldpHelloKey]bool{}
	}
	n.wanted[k] = true
	o, ok := n.hellos.take(k, func() (o ldpHelloOpened) {
		o.conn, o.err = n.ldpNet.OpenHello(iface, local)
		return o
	})
	if !ok {
		return nil, errNotYet
	}
	return o.conn, o.err
}

// unwanted closes the sockets that nobody has asked for since it was called last.
func (n *lateLDPNet) unwanted() {
	n.hellos.forget(func(k ldpHelloKey) bool { return n.wanted[k] }, func(o ldpHelloOpened) {
		if o.err == nil {
			o.conn.Close()
		}
	})
	n.wanted = nil
}

// lateLFIB takes note of the labels the kernel refused after LDP had gone on. Caller holds mu.
func (l *LDP) lateLFIB() {
	for _, label := range l.dpw.allRefused() {
		if e, ok := l.lfib[label]; ok {
			l.lfibFailed(label, e, errors.New("refused by the kernel"))
		}
	}
}
