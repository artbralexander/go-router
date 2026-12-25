package main

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Babel's loop sends the Hellos, so it does not wait for the kernel (late.go): it looks at the
// interfaces, opens and closes its sockets through these. The tests that run in simulated time
// (sync) ask directly.

type babelOpenKey struct {
	name  string
	index int
	ll    netip.Addr
}

type babelOpened struct {
	c   babelConn
	err error
}

func (o babelOpened) drop() {
	if o.err == nil && o.c != nil {
		_ = o.c.Close()
	}
}

func (d *babelLink) openKey() babelOpenKey { return babelOpenKey{d.Name, d.Index, d.LL} }

// babelRescan is when the loop asks again after the kernel did not answer.
const babelRescan = 100 * time.Millisecond

// lookIfaces finds the configured interfaces. While the kernel does not answer, they are as they
// were; before its first answer about this configuration those that run already are.
func (r *Babel) lookIfaces() []babelLink {
	names := make([]string, 0, len(r.cfg.Ifaces))
	for n := range r.cfg.Ifaces {
		names = append(names, n)
	}
	slices.Sort(names)
	if r.sync {
		return r.scan(names)
	}
	k, scan := strings.Join(names, " "), r.scan
	out, known := r.links.ask(k, func() []babelLink { return scan(names) })
	r.links.forget(func(x string) bool { return x == k }, func([]babelLink) {})
	if !known {
		for _, i := range r.sortedIfs() {
			if _, ok := r.cfg.Ifaces[i.Name]; ok {
				out = append(out, i.babelLink)
			}
		}
	}
	return out
}

// openIface opens the socket of an interface; the error is errNotYet until the kernel has done it.
func (r *Babel) openIface(d babelLink) (babelConn, error) {
	if r.sync {
		return r.open(&d)
	}
	open := r.open
	o, ok := r.opens.take(d.openKey(), func() (o babelOpened) {
		o.c, o.err = open(&d)
		return o
	})
	if !ok {
		return nil, errNotYet
	}
	return o.c, o.err
}

// lateIfaces closes sockets that came too late for their interface, and has the loop ask again
// soon for what is still to come.
func (r *Babel) lateIfaces(now time.Time) {
	r.opens.forget(func(k babelOpenKey) bool {
		i := r.ifs[k.name]
		return i != nil && i.conn == nil && !i.passive && i.openKey() == k
	}, babelOpened.drop)
	if r.links.waiting() || r.opens.waiting() {
		r.rescan = now.Add(babelRescan)
	}
}
