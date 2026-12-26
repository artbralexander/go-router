package main

import (
	"bytes"
	"slices"
	"time"
)

// How an IKE engine leaves (docs/ipsec.md, "Stopping the router"). The peers are told at
// every stop, a restart's too: a peer that still has its SAs sends into them until its
// liveness check fails, minutes later, although the router has been back for long.

// ipsecGoodbye is how long a stopping router waits for its peers to acknowledge the end of
// their SAs: enough to send a lost message once more (ikeRequestTimeout).
const ipsecGoodbye = 2500 * time.Millisecond

// Leave begins the end of every IKE SA, in an exchange with the peer. From now on nothing
// new is negotiated: a peer that connects again at once finds nobody.
func (e *ikeEngine) Leave() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.leaving = true
	for _, sa := range e.allSAs() {
		sa.close("router stopping")
	}
}

// tickLeaving sends again what was not answered. The caller holds mu.
func (e *ikeEngine) tickLeaving(now time.Time) {
	for _, sa := range e.allSAs() {
		sa.tick(now)
	}
}

// Left reports whether every peer has answered, or was given up.
func (e *ikeEngine) Left() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.allSAs()) == 0
}

func (e *ikeEngine) allSAs() (out []*ikeSA) {
	for _, c := range e.conns {
		out = append(out, c.sas...)
	}
	if e.env.Ordered {
		slices.SortFunc(out, func(a, b *ikeSA) int {
			x, y := a.ourSPI(), b.ourSPI()
			return bytes.Compare(x[:], y[:])
		})
	}
	return out
}

// openIPsec opens the runner's sockets and says how the unit ends. What is added last stops
// first: the sockets close only after the peers were told.
func (r *Router) openIPsec(x *ipsecRunner, closeKernel func()) error {
	r.st.ipsec.Store(x)
	err := r.startBinder("ipsec", x.binder)
	r.onStop("ipsec", func() {
		r.st.ipsec.Store(nil)
		x.goodbye()
		x.engine.Shutdown()
		x.acct.drain(vpnAcctDrain)
		x.stopMaps()
		if ipsecKept.Load() == nil { // else guards and interfaces stay
			x.pools.set(nil, nil)
		}
		closeKernel()
	})
	return err
}

// goodbye tells the peers, while the sockets are open, and waits a moment for them.
func (x *ipsecRunner) goodbye() {
	x.engine.Leave()
	for end := time.Now().Add(ipsecGoodbye); time.Now().Before(end) && !x.engine.Left(); time.Sleep(20 * time.Millisecond) {
		x.engine.Tick() // the unit's loop has ended already
	}
}

// moveSockets runs change, which may end connections, while the sockets of the VRFs before
// it and after it are open: the peers in a VRF that is not used any more are told too.
func (x *ipsecRunner) moveSockets(from, to svcVRFs, change func()) {
	if x.binder == nil {
		change()
		return
	}
	both := slices.Clone(to)
	for _, v := range from {
		both = appendUnique(both, v)
	}
	x.binder.set(both)
	change()
	x.binder.set(to)
}
