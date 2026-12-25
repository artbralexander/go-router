package main

// What the first hop redundancy protocols (VRRP, HSRP) share: the life of a
// group's goroutine and its hooks (here), and the socket, the virtual addresses,
// their announcements and the checks of the interface (fhrp_linux.go).

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// fhrpRun is the part of a running group that does not depend on the protocol.
type fhrpRun struct {
	cancel  context.CancelFunc
	done    chan struct{}
	master  atomic.Bool // holds the addresses (set before the transition hook runs)
	faulted atomic.Bool // the last serve failed: the "delay minimum" applies
}

// supervise runs serve again and again until ctx ends, and reports each failure.
func (r *fhrpRun) supervise(ctx context.Context, retry time.Duration, serve func() error, fault func(reason string)) {
	for ctx.Err() == nil {
		err := serve()
		if ctx.Err() != nil {
			return
		}
		reason := "stopped"
		if err != nil {
			reason = err.Error()
		}
		r.faulted.Store(true)
		fault(reason)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}

// took runs the transition hook before the group takes its addresses.
func (r *fhrpRun) took(ha *vrrpHA, group string) {
	r.master.Store(true)
	if f := ha.onTransition; f != nil {
		f(group, true)
	}
}

// gave runs the transition hook after the group gave its addresses up.
func (r *fhrpRun) gave(ha *vrrpHA, group string) {
	if !r.master.Swap(false) {
		return
	}
	if f := ha.onTransition; f != nil {
		f(group, false)
	}
}

// stopRuns ends groups and waits for them.
func stopRuns(rs []*fhrpRun) {
	for _, r := range rs {
		r.cancel()
	}
	for _, r := range rs {
		<-r.done
	}
}

// fhrpHold is how long a group must still wait before it takes part: the rest of
// the reload delay, or the minimum delay after a fault.
func fhrpHold(now time.Time, minimum, reload int, faulted bool) (wait time.Duration, reloading bool) {
	if rest := vrrpBoot.Add(time.Duration(reload) * time.Second).Sub(now); rest > 0 {
		wait, reloading = rest, true
	}
	if m := time.Duration(minimum) * time.Second; faulted && m > wait {
		wait, reloading = m, false
	}
	return wait, reloading
}

func fhrpWait(ctx context.Context, wait time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// groupMaster tells whether a VRRP group of the sync group, or an HSRP group of
// that name, holds its addresses ("": any group). Conntrack and configuration
// synchronisation ask it.
func (h *haRuntime) groupMaster(group string) bool {
	h.mu.Lock()
	v, s := h.vrrp, h.hsrp
	h.mu.Unlock()
	return v.groupMaster(group) || s.groupMaster(group)
}

// hasFHRP tells whether any redundancy group is configured.
func hasFHRP(c *Config) bool { return len(c.VRRP) > 0 || len(c.HSRP) > 0 }

// hasFHRPGroup tells whether a VRRP group has the sync group name, or an HSRP group the name.
func hasFHRPGroup(c *Config, name string) bool {
	return slices.ContainsFunc(c.VRRP, func(g VRRPGroup) bool { return g.SyncGroup == name }) ||
		slices.ContainsFunc(c.HSRP, func(g HSRPGroup) bool { return g.name() == name })
}

// fhrpAddrs finds an address that is used twice: by an interface and a group, or by
// two groups. Addresses are scoped by routing table, link-local ones by link.
type fhrpAddrs struct {
	vrf  map[string]string
	used map[fhrpAddrKey]string
}

type fhrpAddrKey struct {
	vrf, link string
	a         netip.Addr
}

func newFHRPAddrs(c *Config) *fhrpAddrs {
	u := &fhrpAddrs{vrf: map[string]string{}, used: map[fhrpAddrKey]string{}}
	for i := range c.Interfaces {
		ic := &c.Interfaces[i]
		u.vrf[ic.Name] = ic.VRF
		for _, s := range ic.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil {
				u.used[u.key(ic.Name, p.Addr())] = "interface " + ic.Name
			}
		}
	}
	return u
}

func (u *fhrpAddrs) key(iface string, a netip.Addr) fhrpAddrKey {
	k := fhrpAddrKey{vrf: u.vrf[iface], a: a}
	if a.IsLinkLocalUnicast() {
		k.link = iface
	}
	return k
}

// claim records a as used by who; it returns the other user of the address, if any.
func (u *fhrpAddrs) claim(iface string, a netip.Addr, who string) string {
	k := u.key(iface, a)
	if other, ok := u.used[k]; ok {
		return other
	}
	u.used[k] = who
	return ""
}

// overlapsVRF6 tells whether a global IPv6 virtual address on an interface of the
// global table lies inside a prefix of an interface in a VRF: its local route must
// then move behind the VRF lookup (see fhrpLink.install).
func overlapsVRF6(c *Config, iface string, vips []netip.Addr) bool {
	if c.interfaceVRF(iface) != "" {
		return false
	}
	for _, vip := range vips {
		if !vip.Is6() || vip.IsLinkLocalUnicast() {
			continue
		}
		for _, ic := range c.Interfaces {
			if ic.VRF == "" {
				continue
			}
			for _, s := range ic.Addresses {
				if p, err := netip.ParsePrefix(s); err == nil && p.Contains(vip) {
					return true
				}
			}
		}
	}
	return false
}

// ip4Packet wraps body in an IPv4 header.
func ip4Packet(src, dst netip.Addr, tos, ttl, proto byte, body []byte) []byte {
	pkt := make([]byte, 20, 20+len(body))
	pkt[0], pkt[1], pkt[8], pkt[9] = 0x45, tos, ttl, proto
	copy(pkt[12:], src.AsSlice())
	copy(pkt[16:], dst.AsSlice())
	pkt = append(pkt, body...)
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[10:], ipChecksum(pkt[:20]))
	return pkt
}

// fhrpVersionGrammar is "fhrp version vrrp v2|v3" (global).
func fhrpVersionGrammar(g map[string]*cliNode) {
	set := func(v int) func(b *iosB, t []string) error {
		return func(b *iosB, _ []string) error { b.c.VRRPVersion = v; return nil }
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("fhrp", "First hop redundancy protocols",
			kw("version", "Protocol version",
				kw("vrrp", "The VRRP version of the IPv4 groups",
					kw("v2", "VRRPv2 (RFC 3768); IPv6 groups stay VRRPv3").set(set(2)),
					kw("v3", "VRRPv3 (RFC 9568), the default").set(set(0))))))
}

// renderFHRP writes the global lines.
func renderFHRP(c *Config, w func(depth int, f string, a ...any), sep func()) {
	if c.VRRPVersion == 2 {
		w(0, "fhrp version vrrp v2")
		sep()
	}
}

// standbySpelling writes the group number of an HSRP line out: "standby ip ..." is
// shown, replaced and removed as "standby 0 ip ...", as on IOS XE.
func standbySpelling(mode string, t []string) []string {
	if mode != modeIf || len(t) < 2 || t[0] != "standby" || t[1][0] >= '0' && t[1][0] <= '9' ||
		slices.Contains([]string{"version", "delay", "use-bia"}, t[1]) {
		return t
	}
	return slices.Concat([]string{"standby", "0"}, t[1:])
}

// fhrpWatch is what a group asks about its interface while it runs. The hellos are sent from
// the same loop, and a backup that misses three takes the addresses over: so the kernel's
// answer is not waited for (late.go), and the last one counts meanwhile.
type fhrpWatch struct {
	look  func() fhrpFacts
	last  fhrpFacts
	facts late[struct{}, fhrpFacts]
	alive late[int, bool]
	taken int // how often the addresses were taken
}

type fhrpFacts struct {
	err     error          // why the group cannot run
	subnets []netip.Prefix // of the interface's IPv4 addresses
}

// begin looks for the first time, and waits: the group has sent nothing yet.
func (w *fhrpWatch) begin() error {
	w.last = w.look()
	return w.last.err
}

// check looks at the interface again, once a second.
func (w *fhrpWatch) check() error {
	if f, ok := w.facts.ask(struct{}{}, w.look); ok {
		w.last = f
	}
	return w.last.err
}

// onLink accepts IPv4 messages from the interface's subnets only.
func (w *fhrpWatch) onLink(src netip.Addr) bool {
	return slices.ContainsFunc(w.last.subnets, func(p netip.Prefix) bool { return p.Contains(src) })
}

// took: what still asks is about addresses that the group has given up since.
func (w *fhrpWatch) took() {
	w.taken++
	w.alive.forget(nil, func(bool) {})
}

// lost asks whether what the group made to hold its addresses is gone.
func (w *fhrpWatch) lost(present func() bool) bool {
	there, ok := w.alive.ask(w.taken, present)
	return ok && !there
}
