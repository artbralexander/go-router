package main

// ============================================================================
// Stateful NAT64, configured as on Cisco IOS XE. Each VRF that translates gets a
// TUN device. Routes send the NAT64 prefix (IPv6) and an internal IPv4 range into
// it, and a translator (nat64_xlat.go) turns the packets it reads into the other
// family. The kernel then translates the internal range to the outside address
// with conntrack, as for "ip nat inside source ... overload".
// ============================================================================

import (
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NAT64Config is everything under the "nat64" commands.
type NAT64Config struct {
	Interfaces []string       `json:"interfaces,omitempty"` // "nat64 enable"
	Prefixes   []NAT64Prefix  `json:"prefixes,omitempty"`
	Pools      []NAT64Pool    `json:"pools,omitempty"`
	Dynamic    []NAT64Dynamic `json:"dynamic,omitempty"`
	Static     []NAT64Static  `json:"static,omitempty"`
}

// NAT64Prefix is "nat64 prefix stateful P [vrf V]". The one without a VRF is
// also used by the VRFs that have none of their own.
type NAT64Prefix struct {
	Prefix string `json:"prefix"`
	VRF    string `json:"vrf,omitempty"`
}

// NAT64Pool is "nat64 v4 pool NAME START END".
type NAT64Pool struct {
	Name  string `json:"name"`
	Start string `json:"start"`
	End   string `json:"end"`
}

// NAT64Dynamic is "nat64 v6v4 list ACL interface IF|pool NAME [vrf V] overload".
type NAT64Dynamic struct {
	List      string `json:"list"`
	Interface string `json:"interface,omitempty"`
	Pool      string `json:"pool,omitempty"`
	VRF       string `json:"vrf,omitempty"`
}

// NAT64Static is "nat64 v6v4 static V6 V4 [vrf V]": a one-to-one mapping in both
// directions, which lets IPv4 hosts reach an IPv6 one.
type NAT64Static struct {
	IPv6 string `json:"ipv6"`
	IPv4 string `json:"ipv4"`
	VRF  string `json:"vrf,omitempty"`
}

// IPv6AccessList is "ipv6 access-list NAME": first match wins, implicit deny.
type IPv6AccessList struct {
	Name    string    `json:"name"`
	Entries []IPv6ACE `json:"entries"`
}

func nat64PoolRange(p NAT64Pool) (netip.Addr, netip.Addr, error) {
	start, err1 := netip.ParseAddr(p.Start)
	end, err2 := netip.ParseAddr(p.End)
	if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() || end.Less(start) {
		return start, end, fmt.Errorf("nat64 v4 pool %s: bad range %s - %s", p.Name, p.Start, p.End)
	}
	if nat64Range.Contains(start) || nat64Range.Contains(end) || start.Less(nat64Range.Addr()) && !end.Less(nat64Range.Addr()) {
		return start, end, fmt.Errorf("nat64 v4 pool %s: overlaps the internal range %s", p.Name, nat64Range)
	}
	return start, end, nil
}

func ace6Prefix(s string) (netip.Prefix, error) {
	if s == "any" {
		return netip.MustParsePrefix("::/0"), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
		return p, fmt.Errorf("bad IPv6 prefix %q", s)
	}
	return p.Masked(), nil
}

// nat64Plan is what one VRF translates.
type nat64Plan struct {
	VRF     string
	Device  string
	Prefix  netip.Prefix
	Enabled []string // "nat64 enable" interfaces in the VRF
	Dynamic bool
	ACL     []nat64ACE
	Outside string // "interface IF overload"
	Pool    [2]netip.Addr
	Static  [][2]netip.Addr // IPv6, IPv4
	List    string          // for show
	NoFast  string          // why the packets must go through the kernel's IP stack
}

func (p *nat64Plan) snap() *nat64Snap {
	s := &nat64Snap{prefix: p.Prefix, dynamic: p.Dynamic, acl: p.ACL,
		static6: map[netip.Addr]netip.Addr{}, static4: map[netip.Addr]netip.Addr{}}
	for _, m := range p.Static {
		s.static6[m[0]], s.static4[m[1]] = m[1], m[0]
	}
	return s
}

// v4Routes are the IPv4 destinations routed into the device.
func (p *nat64Plan) v4Routes() []netip.Prefix {
	out := []netip.Prefix{nat64Range}
	for _, m := range p.Static {
		out = append(out, netip.PrefixFrom(m[1], 32))
	}
	return out
}

// nat64Device names a VRF's TUN device.
func nat64Device(vrf string) string {
	switch {
	case vrf == "":
		return "nat64"
	case len("nat64-"+vrf) <= 15:
		return "nat64-" + vrf
	}
	h := fnv.New32a()
	h.Write([]byte(vrf))
	return fmt.Sprintf("nat64-%08x", h.Sum32())
}

// planNAT64 checks the NAT64 statements and works out what each VRF translates.
// As on IOS a statement does nothing while what it names is missing: a VRF
// translates once it has a prefix, an enabled interface, and a static mapping or
// an overload statement whose list, and pool or enabled interface, exist.
func planNAT64(c *Config) ([]nat64Plan, error) {
	if c.Firewall == nil || c.Firewall.NAT64 == nil {
		return nil, nil
	}
	n := c.Firewall.NAT64
	for _, i := range n.Interfaces {
		if err := validIfname(i); err != nil {
			return nil, fmt.Errorf("nat64 enable: %w", err)
		}
	}
	prefixes := map[string]netip.Prefix{}
	for _, p := range n.Prefixes {
		pfx, err := netip.ParsePrefix(p.Prefix)
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || !nat64PrefixLen(pfx.Bits()) {
			return nil, fmt.Errorf("nat64 prefix %s: need an IPv6 prefix of length 32, 40, 48, 56, 64 or 96", p.Prefix)
		}
		if pfx.Masked() != pfx {
			return nil, fmt.Errorf("nat64 prefix %s: host bits are set", p.Prefix)
		}
		if _, dup := prefixes[p.VRF]; dup {
			return nil, fmt.Errorf("nat64 prefix: more than one for vrf %q", p.VRF)
		}
		prefixes[p.VRF] = pfx
	}
	pools := map[string][2]netip.Addr{}
	for _, p := range n.Pools {
		s, e, err := nat64PoolRange(p)
		if err != nil {
			return nil, err
		}
		pools[p.Name] = [2]netip.Addr{s, e}
	}
	acls := map[string][]nat64ACE{}
	nat64Lists := map[string]bool{}
	for _, d := range n.Dynamic {
		nat64Lists[d.List] = true
	}
	for _, l := range c.Firewall.IPv6AccessLists {
		for _, e := range l.Entries {
			if e.Action == "remark" || e.Inactive || !nat64Lists[l.Name] { // firewall: comments, and lists NAT64 does not use
				continue
			}
			src, err1 := ace6Prefix(e.Source)
			dst, err2 := ace6Prefix(e.Destination)
			if err := errors.Join(err1, err2); err != nil || e.Action != "permit" && e.Action != "deny" {
				return nil, fmt.Errorf("ipv6 access-list %s: bad entry %s %s %s", l.Name, e.Action, e.Source, e.Destination)
			}
			if nat64Lists[l.Name] && (e.Protocol != "" || e.SourcePort != "" || e.DestPort != "" || e.ICMPType != nil || e.Established) {
				return nil, fmt.Errorf("ipv6 access-list %s: nat64 matches addresses only, not %q", l.Name, aceText(e, true))
			}
			acls[l.Name] = append(acls[l.Name], nat64ACE{e.Action == "permit", src, dst})
		}
		if _, ok := acls[l.Name]; !ok {
			acls[l.Name] = []nat64ACE{}
		}
	}
	vrfs := map[string]bool{}
	dyn := map[string]NAT64Dynamic{}
	for _, d := range n.Dynamic {
		if (d.Interface == "") == (d.Pool == "") {
			return nil, fmt.Errorf("nat64 v6v4 list %s: give an interface or a pool", d.List)
		}
		if d.Interface != "" {
			if err := validIfname(d.Interface); err != nil {
				return nil, err
			}
			if v := c.vrfOf(d.Interface); v != d.VRF {
				return nil, fmt.Errorf("nat64 v6v4 list %s: interface %s is in vrf %q, the statement in vrf %q", d.List, d.Interface, v, d.VRF)
			}
		}
		if _, dup := dyn[d.VRF]; dup {
			return nil, fmt.Errorf("nat64 v6v4 list: more than one overload statement for vrf %q", d.VRF)
		}
		dyn[d.VRF] = d
		vrfs[d.VRF] = true
	}
	static := map[string][][2]netip.Addr{}
	seen := map[string]bool{}
	for _, s := range n.Static {
		v6, err1 := netip.ParseAddr(s.IPv6)
		v4, err2 := netip.ParseAddr(s.IPv4)
		if err1 != nil || err2 != nil || !v6.Is6() || v6.Is4In6() || !v4.Is4() || !unicast4(v4) {
			return nil, fmt.Errorf("nat64 v6v4 static %s %s: need an IPv6 and a unicast IPv4 address outside %s", s.IPv6, s.IPv4, nat64Range)
		}
		k6, k4 := s.VRF+" "+v6.String(), s.VRF+" "+v4.String()
		if seen[k6] || seen[k4] {
			return nil, fmt.Errorf("nat64 v6v4 static %s %s: address already mapped", s.IPv6, s.IPv4)
		}
		seen[k6], seen[k4] = true, true
		static[s.VRF] = append(static[s.VRF], [2]netip.Addr{v6, v4})
		vrfs[s.VRF] = true
	}
	var out []nat64Plan
	for _, vrf := range slices.Sorted(func(yield func(string) bool) {
		for v := range vrfs {
			if !yield(v) {
				return
			}
		}
	}) {
		p := nat64Plan{VRF: vrf, Device: nat64Device(vrf), Static: static[vrf]}
		pfx, ok := prefixes[vrf]
		if !ok {
			pfx, ok = prefixes[""]
		}
		for _, i := range n.Interfaces {
			if c.vrfOf(i) == vrf {
				p.Enabled = append(p.Enabled, i)
			}
		}
		if vrf != "" && !c.hasVRF(vrf) || !ok || len(p.Enabled) == 0 {
			continue
		}
		p.Prefix = pfx
		if c.IPsec != nil && slices.ContainsFunc(c.IPsec.MapBindings, func(b CryptoMapBinding) bool { return c.vrfOf(b.Interface) == vrf }) {
			p.NoFast = "an interface has a crypto map, whose packets the kernel must see" // cmap_config.go
		}
		if d, ok := dyn[vrf]; ok {
			acl, aclOK := acls[d.List]
			pool, poolOK := pools[d.Pool]
			switch {
			case !aclOK:
			case d.Interface != "" && slices.Contains(p.Enabled, d.Interface):
				p.Dynamic, p.ACL, p.Outside, p.List = true, acl, d.Interface, d.List
			case d.Pool != "" && poolOK:
				p.Dynamic, p.ACL, p.Pool, p.List = true, acl, pool, d.List
			}
		}
		if !p.Dynamic && len(p.Static) == 0 {
			continue
		}
		for _, ic := range c.Interfaces {
			if c.vrfOf(ic.Name) != vrf {
				continue
			}
			for _, a := range ic.Addresses {
				if q, err := netip.ParsePrefix(a); err == nil && q.Overlaps(nat64Range) {
					return nil, fmt.Errorf("nat64: interface %s address %s overlaps the internal range %s", ic.Name, a, nat64Range)
				}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func (c *Config) hasVRF(name string) bool {
	for _, v := range c.VRFs {
		if v.Name == name {
			return true
		}
	}
	return false
}

// nat64Rules adds what the plans need to the ruleset: forward rules that let the
// enabled interfaces, and IPv4 hosts to static addresses, into the device; and
// the NAT44 overload of the internal range.
func nat64Rules(plans []nat64Plan) (forward, snat []string, err error) {
	for _, p := range plans {
		en, err := nftIfset(p.Enabled)
		if err != nil {
			return nil, nil, err
		}
		dev := nftQuote(p.Device)
		in := "iifname"
		if p.VRF != "" {
			in = "meta sdifname" // past routing, iifname is the VRF device
		}
		forward = append(forward, fmt.Sprintf("oifname %s meta nfproto ipv6 %s %s counter accept comment \"nat64\"", dev, in, en))
		if len(p.Static) > 0 {
			var a []string
			for _, m := range p.Static {
				a = append(a, m[1].String())
			}
			forward = append(forward, fmt.Sprintf("oifname %s ip daddr { %s } counter accept comment \"nat64 static\"", dev, strings.Join(a, ", ")))
		}
		forward = append(forward,
			fmt.Sprintf("oifname %s ct state new counter drop comment \"nat64\"", dev),
			fmt.Sprintf("%s %s counter accept comment \"nat64\"", in, dev))
		switch {
		case p.Dynamic && p.Outside != "":
			snat = append(snat, fmt.Sprintf("ip saddr %s oifname %s counter masquerade comment \"nat64\"", nat64Range, nftQuote(p.Outside)))
		case p.Dynamic:
			snat = append(snat, fmt.Sprintf("ip saddr %s oifname %s counter snat to %s-%s comment \"nat64\"", nat64Range, en, p.Pool[0], p.Pool[1]))
		}
	}
	return forward, snat, nil
}

// nat64Globals are the pool and static IPv4 addresses the router answers ARP for:
// on each enabled interface whose subnet holds them. Others must be routed to it.
func nat64Globals(c *Config, add func(addr netip.Addr, iface, vrf string)) {
	plans, _ := planNAT64(c)
	for _, p := range plans {
		var addrs []netip.Addr
		if p.Dynamic && p.Outside == "" {
			for a := p.Pool[0]; !p.Pool[1].Less(a) && len(addrs) < maxPoolSize; a = a.Next() {
				addrs = append(addrs, a)
			}
		}
		for _, m := range p.Static {
			addrs = append(addrs, m[1])
		}
		for _, ic := range c.Interfaces {
			if !slices.Contains(p.Enabled, ic.Name) {
				continue
			}
			for _, s := range ic.Addresses {
				q, err := netip.ParsePrefix(s)
				if err != nil || !q.Addr().Is4() {
					continue
				}
				for _, a := range addrs {
					if q.Contains(a) && a != q.Addr() {
						add(a, ic.Name, p.VRF)
					}
				}
			}
		}
	}
}

// nat64Routed lists the static IPv4 addresses that NAT64 routes into its own
// device. Proxy ARP for them needs no host route on the NAT dummy device: the
// kernel answers for a proxied address that routes out of another interface, and
// a dummy route would replace the NAT64 one and swallow the traffic.
func nat64Routed(c *Config) map[natHostRoute]bool {
	out := map[natHostRoute]bool{}
	plans, _ := planNAT64(c)
	for _, p := range plans {
		for _, m := range p.Static {
			out[natHostRoute{m[1].String(), p.VRF}] = true
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// runtime

// nat64Fast is the kernel fast path of one device (nat64_bpf.go). The
// translator tells it about bindings; it reports when it last used them.
type nat64Fast interface {
	load(p *nat64Plan) error
	bind(v6, v4 netip.Addr)
	unbind(v6, v4 netip.Addr)
	used(v6, v4 netip.Addr) int64 // unix nanoseconds, 0 for never
	counters() (v6to4, v4to6 uint64)
	close()
}

// nat64Inst is one VRF's device and translator.
type nat64Inst struct {
	plan   nat64Plan
	x      *nat64Xlat
	dev    io.ReadWriteCloser
	done   chan struct{}
	routes map[string]bool // "4 prefix" / "6 prefix" routed into the device
	fast   nat64Fast       // nil when the kernel fast path could not be set up
	noFast string          // why
}

var (
	nat64Mu    sync.Mutex
	nat64Insts = map[string]*nat64Inst{} // by VRF
	// openTUN creates a TUN device and newFastPath its eBPF program; replaced by tests.
	openTUN     = openTUNDevice
	newFastPath = newNAT64Fast
	// nat64Sync is replaced by tests that load a ruleset with NAT64 in it.
	nat64Sync = syncNAT64
)

func nat64RouteArgs(verb string, dst netip.Prefix, p *nat64Plan) []string {
	args := []string{"-4", "route", verb, dst.String(), "dev", p.Device}
	if dst.Addr().Is6() {
		args[0] = "-6"
	} else if verb != "del" {
		args = append(args, "mtu", fmt.Sprint(nat64V4MTU))
	}
	if p.VRF != "" {
		args = append(args, "vrf", p.VRF)
	}
	return args
}

// setup puts the device in its VRF, brings it up, and routes into it.
func (in *nat64Inst) setup() error {
	p := &in.plan
	steps := [][]string{{"link", "set", "dev", p.Device, "mtu", fmt.Sprint(nat64MTU)}}
	if p.VRF != "" {
		steps = append(steps, []string{"link", "set", "dev", p.Device, "vrf", p.VRF})
	} else {
		steps = append(steps, []string{"link", "set", "dev", p.Device, "nomaster"})
	}
	steps = append(steps, []string{"link", "set", "dev", p.Device, "up"})
	for _, s := range steps {
		if err := runIP(s...); err != nil {
			return err
		}
	}
	want := map[string]netip.Prefix{"6 " + p.Prefix.String(): p.Prefix}
	for _, r := range p.v4Routes() {
		want["4 "+r.String()] = r
	}
	for k, r := range want {
		if err := runIP(nat64RouteArgs("replace", r, p)...); err != nil {
			return err
		}
		in.routes[k] = true
	}
	for k := range in.routes {
		if _, ok := want[k]; !ok {
			_, s, _ := strings.Cut(k, " ")
			if err := runIP(nat64RouteArgs("del", netip.MustParsePrefix(s), p)...); err != nil {
				slog.Debug("nat64: route cleanup", "err", err)
			}
			delete(in.routes, k)
		}
	}
	return nil
}

// run moves packets between the device and the translator until it is closed.
func (in *nat64Inst) run() {
	defer close(in.done)
	buf := make([]byte, 65536)
	out := make([]byte, 65536+64)
	for {
		n, err := in.dev.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		var r []byte
		switch buf[0] >> 4 {
		case 6:
			r = in.x.from6(buf[:n], out)
		case 4:
			r = in.x.from4(buf[:n], out)
		}
		if r != nil {
			if _, err := in.dev.Write(r); err != nil {
				slog.Debug("nat64: write", "device", in.plan.Device, "err", err)
			}
		}
	}
}

func (in *nat64Inst) stop() {
	in.dev.Close()
	<-in.done
	if in.fast != nil {
		in.fast.close()
	}
}

// startFast attaches the kernel fast path, or says why there is none: the
// translator then handles every packet.
func (in *nat64Inst) startFast() {
	if in.plan.NoFast != "" {
		if in.fast != nil {
			in.x.setFast(nil)
			in.fast.close()
			in.fast = nil
		}
		in.noFast = in.plan.NoFast
		return
	}
	if in.fast != nil {
		if err := in.fast.load(&in.plan); err != nil {
			slog.Warn("nat64: cannot reload the eBPF fast path", "device", in.plan.Device, "err", err)
		}
		return
	}
	f, err := newFastPath(&in.plan)
	if err != nil {
		in.noFast = err.Error()
		slog.Warn("nat64: no eBPF fast path, translating every packet in user space", "device", in.plan.Device, "err", err)
		return
	}
	in.fast, in.noFast = f, ""
	in.x.setFast(f)
}

// syncNAT64 makes the devices and translators match the plans. A translator that
// stays keeps its bindings, whatever else changes.
func syncNAT64(plans []nat64Plan) error {
	nat64Mu.Lock()
	defer nat64Mu.Unlock()
	want := map[string]*nat64Plan{}
	for i := range plans {
		want[plans[i].VRF] = &plans[i]
	}
	for vrf, in := range nat64Insts {
		if p, ok := want[vrf]; !ok || p.Device != in.plan.Device {
			in.stop()
			delete(nat64Insts, vrf)
			slog.Info("nat64 stopped", "vrf", vrf, "device", in.plan.Device)
		}
	}
	var errs []error
	for _, p := range plans {
		in := nat64Insts[p.VRF]
		if in == nil {
			dev, err := openTUN(p.Device)
			if err != nil {
				errs = append(errs, fmt.Errorf("nat64 vrf %q: %w", p.VRF, err))
				continue
			}
			in = &nat64Inst{x: newNAT64Xlat(p.snap()), dev: dev, done: make(chan struct{}), routes: map[string]bool{}}
			nat64Insts[p.VRF] = in
			go in.run()
			nat64Ticker.Do(func() {
				go func() {
					for range time.Tick(30 * time.Second) {
						nat64Maintain()
					}
				}()
			})
			slog.Info("nat64 started", "vrf", p.VRF, "device", p.Device, "prefix", p.Prefix)
		}
		in.plan = p
		in.x.setSnap(p.snap())
		if err := in.setup(); err != nil {
			errs = append(errs, fmt.Errorf("nat64 vrf %q: %w", p.VRF, err))
			continue
		}
		in.startFast()
	}
	return errors.Join(errs...)
}

// nat64Maintain expires idle bindings, and sets up again a device that lost its
// VRF or its routes (a VRF device that was recreated takes them away).
func nat64Maintain() {
	nat64Mu.Lock()
	defer nat64Mu.Unlock()
	for _, in := range nat64Insts {
		in.x.expire()
		if !nat64LinkOK(in.plan.Device, in.plan.VRF) {
			if err := in.setup(); err != nil {
				slog.Warn("nat64: cannot set up the device again", "device", in.plan.Device, "err", err)
			}
		}
	}
}

var nat64Ticker sync.Once

// ---------------------------------------------------------------------------
// status

type NAT64Binding struct {
	IPv6   string `json:"ipv6"`
	IPv4   string `json:"ipv4"`
	Static bool   `json:"static,omitempty"`
	Age    int64  `json:"age"`  // seconds since it was created (0 for static)
	Idle   int64  `json:"idle"` // seconds since its last packet
}

type NAT64Status struct {
	VRF      string            `json:"vrf"`
	Device   string            `json:"device"`
	Prefix   string            `json:"prefix"`
	List     string            `json:"list,omitempty"`
	Outside  string            `json:"outside,omitempty"` // interface or pool range
	Range    string            `json:"range"`
	FastPath string            `json:"fast_path"` // "ebpf", or why there is none
	Bindings []NAT64Binding    `json:"bindings"`
	Counters map[string]uint64 `json:"counters"`
}

func nat64Status() []NAT64Status {
	nat64Mu.Lock()
	defer nat64Mu.Unlock()
	out := []NAT64Status{}
	for _, vrf := range slices.Sorted(func(yield func(string) bool) {
		for v := range nat64Insts {
			if !yield(v) {
				return
			}
		}
	}) {
		in := nat64Insts[vrf]
		p, x := &in.plan, in.x
		s := NAT64Status{VRF: vrf, Device: p.Device, Prefix: p.Prefix.String(), List: p.List, Range: nat64Range.String(), FastPath: "ebpf"}
		if in.fast == nil {
			s.FastPath = "none: " + in.noFast
		}
		switch {
		case p.Outside != "":
			s.Outside = "interface " + p.Outside
		case p.Dynamic:
			s.Outside = "pool " + p.Pool[0].String() + "-" + p.Pool[1].String()
		}
		for _, m := range p.Static {
			s.Bindings = append(s.Bindings, NAT64Binding{IPv6: m[0].String(), IPv4: m[1].String(), Static: true})
		}
		now := x.now()
		x.mu.Lock()
		for _, b := range x.by6 {
			s.Bindings = append(s.Bindings, NAT64Binding{IPv6: b.v6.String(), IPv4: b.v4.String(),
				Age: int64(now.Sub(b.created).Seconds()), Idle: max(0, int64(time.Duration(sinceStart(now)-x.lastUsed(b)).Seconds()))})
		}
		x.mu.Unlock()
		sort.SliceStable(s.Bindings, func(i, j int) bool {
			a, b := s.Bindings[i], s.Bindings[j]
			if a.Static != b.Static {
				return a.Static
			}
			return netip.MustParseAddr(a.IPv4).Less(netip.MustParseAddr(b.IPv4))
		})
		c := &x.stats
		s.Counters = map[string]uint64{
			"ipv6_in": c.in6.Load(), "ipv4_out": c.out4.Load(), "ipv4_in": c.in4.Load(), "ipv6_out": c.out6.Load(),
			"dropped": c.dropped.Load(), "denied": c.denied.Load(), "no_binding": c.noBinding.Load(), "exhausted": c.exhausted.Load(),
		}
		if in.fast != nil {
			s.Counters["fast_ipv6_to_ipv4"], s.Counters["fast_ipv4_to_ipv6"] = in.fast.counters()
		}
		out = append(out, s)
	}
	return out
}

// openWithModule opens a device node, and when the node or its driver is missing
// (ENOENT, ENODEV), calls load (modprobe) once and tries again.
func openWithModule(open func() (int, error), load func()) (int, error) {
	fd, err := open()
	if err != nil && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENODEV)) {
		load()
		fd, err = open()
	}
	return fd, err
}
