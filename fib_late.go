package main

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"syscall"
)

// lateFIB is a kernel FIB that does not keep the RIB waiting. OSPF, IS-IS, BGP and LDP hand
// their routes to the RIB with their own lock held, and the RIB writes them with its lock held:
// one route that waits for the kernel would stop every hello and keepalive of the router
// (late.go). A write that takes longer than lateGrace goes on in the background; the RIB takes
// the route for installed, says "pending" when BGP asks (bgp_fibpending.go), and hears of it
// if the kernel refuses the route after all.
type lateFIB struct {
	inner FIB
	table uint32 // of the kernel; 0: not known
	w     lateWriter[netip.Prefix]
	used  bool // the next Replace is for a prefix that has a route (MainRIB.program); the RIB's lock guards it

	mu      sync.Mutex
	written func([]netip.Prefix)                               // onWritten
	told    func(p netip.Prefix, still func() bool, err error) // onEnded
}

func newLateFIB(inner FIB) *lateFIB {
	f := &lateFIB{inner: inner}
	f.table, _ = f.kernelTable()
	f.w.after, f.w.bulk = f.ended, true
	return f
}

// lateTeller is a FIB that tells what became of a write it had accepted: err is why the kernel
// refused the route, nil when all is well.
type lateTeller interface {
	onEnded(f func(p netip.Prefix, still func() bool, err error))
}

// Replace and Delete keep r: the RIB does not change a route that it has given away.
//
// While a new table is written, a link can fail: the routes that carry traffic now must not
// wait behind thousands that carry none yet. So another route for a prefix that has one goes
// first. A discard route does too: what it stops must not leave through a wider route that
// changes after it. The end of a route keeps its place, because its packets may have to go to
// a wider or to narrower routes that were ordered before.
func (f *lateFIB) Replace(r *Route) error {
	f.ordered(r.Prefix)
	return f.w.order(r.Prefix, true, f.used || r.Type != "", func() error { return f.inner.Replace(r) })
}

func (f *lateFIB) Delete(r *Route) error { return f.deleteAfter(r, func() {}) }

// deleteAfter is Delete once first has returned.
func (f *lateFIB) deleteAfter(r *Route, first func()) error {
	f.ordered(r.Prefix)
	return f.w.do(r.Prefix, false, func() error { first(); return f.inner.Delete(r) })
}

// ordered takes p out of what a graceful restart sweeps. The write itself does the same, but
// the sweep may come before it and delete the route that is still forwarding.
func (f *lateFIB) ordered(p netip.Prefix) {
	if f.table != 0 {
		noteKernelWrite(f.table, p)
	}
}

// ended is told of a write that the RIB did not wait for.
func (f *lateFIB) ended(p netip.Prefix, set bool, err error) {
	if !p.IsValid() {
		return // refreshMapped
	}
	if !set && err != nil {
		if !errors.Is(err, syscall.ESRCH) {
			slog.Warn("fib delete failed", "prefix", p, "err", err)
		}
		err = nil
	}
	f.mu.Lock()
	written, told := f.written, f.told
	f.mu.Unlock()
	if told != nil {
		told(p, func() bool { return f.w.takeRefused(p) }, err)
	}
	if written != nil {
		written([]netip.Prefix{p})
	}
}

func (f *lateFIB) onEnded(fn func(netip.Prefix, func() bool, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.told = fn
}

func (f *lateFIB) onWritten(fn func([]netip.Prefix)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = fn
}

func (f *lateFIB) fibState(r *Route) fibState {
	if f.unwritten(r.Prefix) {
		return fibPending
	}
	return fibOK
}

// unwritten reports whether the kernel has yet to carry out an order about p, or has refused it
// and the RIB has not heard of that.
func (f *lateFIB) unwritten(p netip.Prefix) bool {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	_, bad := f.w.refused[p]
	return bad || len(f.w.ops[p]) > 0
}

// refreshMapped reads the kernel's neighbors. It is one more order in the queue, so that it
// never runs beside a write.
func (f *lateFIB) refreshMapped() {
	if in, ok := f.inner.(interface{ refreshMapped() }); ok {
		_ = f.w.order(netip.Prefix{}, true, true, func() error { in.refreshMapped(); return nil })
	}
}

func (f *lateFIB) kernelTable() (table, port uint32) {
	if in, ok := f.inner.(interface{ kernelTable() (uint32, uint32) }); ok {
		return in.kernelTable()
	}
	return 0, 0
}

// flush waits until the kernel has everything.
func (f *lateFIB) flush() { f.w.flush() }

func (f *lateFIB) Close() error {
	f.flush()
	if c, ok := f.inner.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// lateOf is the queue in front of the kernel's table, nil when there is none.
func lateOf(f FIB) *lateFIB {
	for {
		switch x := f.(type) {
		case *lateFIB:
			return x
		case *vppTeeFIB:
			f = x.inner
		case *vrfFIB:
			f = x.inner
		default:
			return nil
		}
	}
}

// program orders a route for the prefix of e with write (the FIB's Replace or Refresh): ahead of
// the prefixes that have none yet, when this one has one. Caller holds mu.
func (m *MainRIB) program(e *ribEntry, r *Route, write func(*Route) error) error {
	if l := lateOf(m.fib); l != nil && e.inst != nil {
		l.used = true
		defer func() { l.used = false }()
	}
	return write(r)
}

// fibEnded is what the FIB calls after a write that the RIB did not wait for. When the kernel
// refused the route, still, asked with mu held, says whether that is the last word about p.
func (m *MainRIB) fibEnded(p netip.Prefix, still func() bool, err error) {
	if err == nil && m.nreplaced.Load() == 0 {
		return // the usual case: a full table must not take the lock once more per route
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		if m.replaced[p] != nil && m.written(p) {
			m.forgetReplaced(p)
		}
		return
	}
	if !still() || m.fib == nil {
		return
	}
	e := m.table[p]
	if e == nil || e.inst == nil {
		return
	}
	r := e.inst
	_ = m.deleteAll(p, r) // whatever is there is not what we believe
	e.inst = nil
	if !m.quietFIB {
		m.logFIB(p, r, err)
	}
	if !errors.Is(err, errFIBSkipped) {
		m.failInstall(p)
	}
}

// inKernel reports whether the kernel has the route that e believes installed. e.inst is what the
// RIB has ordered, which the next order is compared with; what an operator sees, and what must
// not go before the route is there, asks here. Caller holds mu.
func (m *MainRIB) inKernel(p netip.Prefix, e *ribEntry) bool {
	return e.inst != nil && m.written(p)
}

// written reports whether the kernel has carried out every order about p. Caller holds mu.
func (m *MainRIB) written(p netip.Prefix) bool {
	f, ok := m.fib.(interface{ unwritten(netip.Prefix) bool })
	return !ok || !f.unwritten(p)
}

// MainRIB.replaced has the routes that may still be in the kernel besides the one the RIB
// ordered last: those of other protocols that a write under way replaces, and those whose delete
// is under way. Such a delete is not carried out when another route is ordered in the meantime,
// which would replace whatever is there; if the kernel refuses that one, they must go after all.

// noteReplaced is called after want was ordered in the place of inst. Caller holds mu.
func (m *MainRIB) noteReplaced(p netip.Prefix, inst, want *Route) {
	if inst != nil && inst.Proto == want.Proto {
		inst = nil // want has its place also in a delete
	}
	m.remember(p, inst)
}

// deleteAll deletes inst and everything remembered about p. The error is that of inst. Caller
// holds mu.
func (m *MainRIB) deleteAll(p netip.Prefix, inst *Route) (err error) {
	if inst != nil {
		err = m.fib.Delete(inst)
	}
	for _, r := range m.replaced[p] {
		if inst == nil || r.Proto != inst.Proto {
			_ = m.fib.Delete(r)
		}
	}
	m.remember(p, inst)
	return err
}

// remember adds r (nil: nothing) to what may be in the kernel, or forgets all of it when every
// order has been carried out. Caller holds mu.
func (m *MainRIB) remember(p netip.Prefix, r *Route) {
	// before asking: a write that ends right after the question must find the note (fibEnded)
	m.nreplaced.Add(1)
	defer func() { m.nreplaced.Store(int32(len(m.replaced))) }()
	if m.written(p) {
		delete(m.replaced, p)
		return
	}
	if r != nil && !slices.ContainsFunc(m.replaced[p], func(o *Route) bool { return o.Proto == r.Proto }) {
		if m.replaced == nil {
			m.replaced = map[netip.Prefix][]*Route{}
		}
		m.replaced[p] = append(m.replaced[p], r)
	}
}

// forgetReplaced ends what remember has about p. Caller holds mu.
func (m *MainRIB) forgetReplaced(p netip.Prefix) {
	delete(m.replaced, p)
	m.nreplaced.Store(int32(len(m.replaced)))
}

// flushFIB waits until the kernel has every route the RIB gave it.
func (m *MainRIB) flushFIB() {
	m.mu.Lock()
	fib := m.fib
	m.mu.Unlock()
	if f, ok := fib.(interface{ flush() }); ok {
		f.flush()
	}
}
