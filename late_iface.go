package main

import (
	"errors"
	"io"
	"log/slog"
)

// lateIfaces is how an IGP or PIM looks at its interfaces and opens its sockets (late.go). Both
// happen in the loop that sends the hellos. K names a configured interface, C is what is opened.
type lateIfaces[K comparable, C any] struct {
	facts late[K, lateIface]
	opens late[K, lateOpened[C]]
}

type lateIface struct {
	info *ifaceInfo
	err  error
}

type lateOpened[C any] struct {
	lateIface
	c C
}

// look finds an interface again that runs already. The error is errNotYet when the kernel never
// answered about it.
func (l *lateIfaces[K, C]) look(k K, resolve func() (*ifaceInfo, error)) (*ifaceInfo, error) {
	a, ok := l.facts.ask(k, func() (a lateIface) {
		a.info, a.err = resolve()
		return a
	})
	switch {
	case !ok:
		return nil, errNotYet
	case a.err != nil:
		return nil, a.err
	}
	cp := *a.info // the caller keeps it, and changes it
	return &cp, nil
}

// open finds an interface and opens it. The error is errNotYet until the kernel has answered:
// the caller asks again soon.
func (l *lateIfaces[K, C]) open(k K, resolve func() (*ifaceInfo, error), open func(*ifaceInfo) (C, error)) (*ifaceInfo, C, error) {
	o, ok := l.opens.take(k, func() (o lateOpened[C]) {
		if o.info, o.err = resolve(); o.err == nil {
			lateSpeeds.learn(o.info.Name, linkSpeedMbps(o.info.Name)) // ospf_autocost.go
			o.c, o.err = open(o.info)
		}
		return o
	})
	if !ok {
		o.err = errNotYet
	}
	if o.err != nil {
		return nil, o.c, o.err
	}
	cp := *o.info
	l.facts.learn(k, lateIface{info: o.info})
	return &cp, o.c, nil
}

// keep closes what was opened for interfaces that nobody wants any more (nil: all).
func (l *lateIfaces[K, C]) keep(want func(K) bool) {
	l.opens.forget(want, func(o lateOpened[C]) {
		if c, ok := any(o.c).(io.Closer); ok && o.err == nil && c != nil {
			_ = c.Close()
		}
	})
}

// notReadyLevel: a kernel that takes a moment longer when the router starts is nothing to warn of.
func notReadyLevel(err error) slog.Level {
	if errors.Is(err, errNotYet) {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}
