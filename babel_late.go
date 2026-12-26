package main

import (
	"fmt"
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

// followLinks makes an interface without link one that is down (igp_linkdown.go). It asks where
// the scan runs, without the instance's lock.
func (r *Babel) followLinks(up func(index int) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	scan := r.scan
	r.scan = func(names []string) []babelLink {
		out := scan(names)
		for n := range out {
			out[n].Up = out[n].Up && (out[n].Loop || up(out[n].Index))
		}
		return out
	}
}

// linkEvent handles a report about the link of interface index, called name. A lost link takes
// the interface down at once, although it may be back by now: the neighbors saw it go. What the
// kernel says about it afterwards must be asked anew: an answer from before is about the old link.
func (r *Babel) linkEvent(index int, name string, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hit := false
	if up {
		_, hit = r.cfg.Ifaces[name]
		hit = hit && r.ifs[name] == nil
	} else {
		for _, i := range r.sortedIfs() {
			if i.Index == index && !i.Loop {
				r.log.Info("interface lost its link", "if", i.Name)
				r.closeIf(i)
				hit = true
			}
		}
	}
	if !hit || !r.started {
		return
	}
	r.linkGen++
	if !up {
		r.updateLocal()
	}
	r.rescan = r.now()
	r.wake()
}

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
	k, scan := fmt.Sprint(r.linkGen, " ", strings.Join(names, " ")), r.scan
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
