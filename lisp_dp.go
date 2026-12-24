package main

// The LISP data plane: packets in UDP port 4341 (RFC 9300).
//
// Linux has no LISP device. What it has is VXLAN-GPE, whose packets have the same UDP
// and tunnel headers with other flags, and eBPF programs that can say for each packet
// where such a device sends it. So:
//
//	EID -> route to lisp0 (a TUN device, one for each instance)
//	       tc egress, bgpr_lisp_tx: longest match in the map cache
//	         a mapping: tunnel key (locator, instance) and on to lisp-encap, the
//	                    VXLAN-GPE device; nftables takes the GPE flag off the header
//	         none:      into the TUN device, where this process reads the packet, asks
//	                    for the mapping and sends the packet again when it is there
//
//	UDP 4341 -> tc ingress of the interface, bgpr_lisp_rx: LISP header to GPE header
//	       lisp-encap, tc ingress, bgpr_lisp_decap: checks, and on to lisp0 as received
//
// The alternatives: a TUN device for every packet costs two copies and a process switch
// each, and eBPF that builds the headers itself (as nat64_bpf.go and l2vpn_bpf.go do) has
// to do fragmentation, path MTU and segmentation offload again. Here the kernel's tunnel
// code does them, and the firewall sees the tunnel's packets like any others.
//
// One goroutine (Run) owns everything outside: devices, maps, rules, routes. It follows
// the engine's snapshot and looks every two seconds whether all is still there.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	lispEncapDev = "lisp-encap"

	lispTableBase = 0x4c000000 // plus the instance: the table with its default route
	lispMark      = 0x30000000 // tunnel packets whose locators are in a VRF
	lispMarkMask  = 0xf8000000
	lispMarkPref  = 971
	lispVRFPref   = 991  // and the next: EIDs in a VRF, before the l3mdev rule
	lispMainPref  = 1101 // and the next: EIDs in the default table

	// just before the unreachable default of a VRF (vrfUnreachableMetric): that one ends
	// a lookup, and this one lets it go on to the instance's table
	lispLastMetric = vrfUnreachableMetric - 1

	protoLISP         = "lisp"
	lispRouteDistance = 250

	lispOverhead4 = 36 // IPv4, UDP and LISP headers
	lispOverhead6 = 56
)

func lispDevice(iid uint32) string { return fmt.Sprintf("lisp%d", iid) }

// ---------------------------------------------------------------- what the engine knows

type lispFwdInst struct {
	Key      lispKey
	Table    string
	ITR, ETR bool
	PITR     bool
	PETR     bool
	DB       []netip.Prefix // our EIDs
	V6RLOC   bool           // packets may leave with IPv6 locators
	Attract  []netip.Prefix // a proxy ITR's: routes to them lead into LISP
}

type lispFwdEntry struct {
	Act  uint32
	Locs []lispFwdLoc
	// Native: the destination is no EID. Its packets take the ordinary routes.
	Native bool
}

// lispSnapshot does not change any more once it is made.
type lispSnapshot struct {
	LocatorVRF string
	Insts      []lispFwdInst
	Entries    map[lispEID]lispFwdEntry
	Native     map[lispKey][]netip.Prefix // of Entries
	Own        []netip.Addr
	Underlay   []string // interfaces with an address in the locator table
	RLOCIfs    []string // those that have one of our locators
}

func (e *lispEngine) forwarding() *lispSnapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snap != nil && !e.dirty {
		return e.snap
	}
	s := &lispSnapshot{Entries: map[lispEID]lispFwdEntry{}, Native: map[lispKey][]netip.Prefix{}}
	if e.snap = s; e.plan == nil {
		return s
	}
	s.LocatorVRF = e.plan.LocatorVRF
	rlocs := map[netip.Addr]bool{}
	for _, k := range e.keys() {
		in := e.insts[k]
		p := &in.plan.S
		f := lispFwdInst{Key: k, Table: in.plan.Table, ITR: p.ITR, ETR: p.ETR, PITR: len(in.plan.PITR) > 0, PETR: p.PETR, V6RLOC: in.rloc[1].IsValid()}
		for _, m := range in.mappings {
			f.DB = append(f.DB, m.Prefix)
		}
		if f.PITR {
			for _, m := range p.MapCache {
				if q, err := lispPrefix(m.Prefix); err == nil && m.Action != "native-forward" && q.Bits() > 0 {
					f.Attract = append(f.Attract, q)
				}
			}
		}
		for _, a := range in.rloc {
			rlocs[a] = a.IsValid()
		}
		s.Insts = append(s.Insts, f)
	}
	for _, eid := range e.cache.keys() {
		x, _ := e.cache.get(eid)
		if in := e.insts[lispKeyOf(eid)]; in != nil && !x.Implied {
			f := e.forwardingEntry(in, x)
			if s.Entries[eid] = f; f.Native && eid.Prefix.Bits() > 0 {
				s.Native[lispKeyOf(eid)] = append(s.Native[lispKeyOf(eid)], eid.Prefix)
			}
		}
	}
	for a, up := range e.own {
		if up && lispUsableRLOC(a) {
			s.Own = append(s.Own, a)
		}
	}
	slices.SortFunc(s.Own, netip.Addr.Compare)
	for n, as := range e.ifaddrs {
		s.Underlay = append(s.Underlay, n)
		if slices.ContainsFunc(as, func(a lispIfAddr) bool { return rlocs[a.Addr] }) {
			s.RLOCIfs = append(s.RLOCIfs, n)
		}
	}
	slices.Sort(s.Underlay)
	slices.Sort(s.RLOCIfs)
	return s
}

// forwardingEntry picks the locators of the best priority that can be used.
func (e *lispEngine) forwardingEntry(in *lispInst, x *lispEntry) (f lispFwdEntry) {
	if len(x.Locs) == 0 {
		switch x.Act {
		case lispActRequest:
			f.Act = lispFwdMiss
			return f
		case lispActNative, 0:
			var petr []lispLocator
			for _, l := range in.plan.S.UsePETR {
				if a, err := netip.ParseAddr(l.Address); err == nil {
					petr = append(petr, lispLocator{Addr: a, Priority: uint8(l.Priority), Weight: uint8(l.Weight), Reach: true})
				}
			}
			if len(petr) > 0 {
				f.Locs = e.bestLocators(in, petr)
			} else {
				f.Native = true
			}
		}
	} else {
		f.Locs = e.bestLocators(in, x.Locs)
	}
	if len(f.Locs) == 0 {
		f.Act = lispFwdDrop
	}
	return f
}

func (e *lispEngine) bestLocators(in *lispInst, ls []lispLocator) (out []lispFwdLoc) {
	best := uint8(255)
	for _, l := range ls {
		if p := e.paths[l.Addr]; !l.Addr.IsValid() || !l.Reach || l.Priority > best || l.Priority == 255 || p != nil && !p.Up || e.isOwn(l.Addr) {
			continue
		}
		if l.Priority < best {
			best, out = l.Priority, nil
		}
		if len(out) < lispFwdLocs {
			out = append(out, lispFwdLoc{l.Addr, in.rloc[lispFam(l.Addr.Is6())], l.Weight})
		}
	}
	return out
}

// ---------------------------------------------------------------- the plan

// lispOps is the operating system.
type lispOps interface {
	backend() (tcBackend, error)
	ip(args ...string) error
	batch(v6 bool, lines []string) error // ip -batch
	nft(script string) error
	sysctl(path, val string) error
	tun(name string) (io.ReadWriteCloser, error)
	inject(ifindex int, packet []byte) error // send a packet out of an instance's device
	ether(ifname string) bool
	mtu(ifname string) int
	members(vrf string) []string // interfaces in a VRF
	master(ifname string) string
}

// lispRoutes are ip rules and routes, as the words after "rule add" and "route add".
type lispRoutes struct {
	Rules  [2][]string // by family
	Routes [2][]string
}

func lispInstTable(iid uint32) uint32 { return lispTableBase + iid }

// lispServed says why packets of an instance's family are not forwarded; "" if they are.
func lispServed(insts []lispFwdInst, f lispFwdInst) string {
	if f.Table == "" {
		return "no eid-table"
	}
	for _, o := range insts {
		if o.Key.IID == f.Key.IID && !o.Key.V6 && o.Table != "" && o.Table != f.Table {
			return "the eid-table of service ipv4 is " + o.Table + ": both have to be the same"
		}
	}
	return ""
}

// planLISPRoutes leads packets from our EIDs into LISP when the table has no route to
// their destination, or only a default route: what IOS does. A router that is no ITR gets
// no rules.
func planLISPRoutes(s *lispSnapshot, tables map[string]uint32, members func(string) []string) lispRoutes {
	var out lispRoutes
	all := []string{"0.0.0.0/0", "::/0"}
	if t := tables[s.LocatorVRF]; s.LocatorVRF != "" && t != 0 {
		for f := range out.Rules {
			out.Rules[f] = append(out.Rules[f], fmt.Sprintf("pref %d fwmark %#x/%#x lookup %d", lispMarkPref, uint32(lispMark), uint32(lispMarkMask), t))
		}
	}
	for _, in := range s.Insts {
		if lispServed(s.Insts, in) != "" || !in.ITR || len(in.DB) == 0 {
			continue
		}
		f, dev, t := lispFam(in.Key.V6), lispDevice(in.Key.IID), lispInstTable(in.Key.IID)
		out.Routes[f] = append(out.Routes[f], fmt.Sprintf("%s dev %s table %d", all[f], dev, t))
		for _, p := range in.DB {
			if p.Bits() > 0 {
				out.Routes[f] = append(out.Routes[f], fmt.Sprintf("throw %s table %d", p, t))
			}
		}
		for _, p := range s.Native[in.Key] {
			if !slices.Contains(in.DB, p) {
				out.Routes[f] = append(out.Routes[f], fmt.Sprintf("throw %s table %d", p, t))
			}
		}
		if in.Table == lispDefaultTable {
			for _, p := range in.DB {
				out.Rules[f] = append(out.Rules[f],
					fmt.Sprintf("pref %d from %s lookup main suppress_prefixlength 0", lispMainPref, p),
					fmt.Sprintf("pref %d from %s lookup %d", lispMainPref+1, p, t))
			}
			continue
		}
		vt := tables[in.Table]
		if vt == 0 {
			continue
		}
		// for the lookup with suppress_prefixlength, and for the router's own packets: from
		// Linux 5.19 on many kernels forget the VRF device before they look at "oif"
		out.Routes[f] = append(out.Routes[f], fmt.Sprintf("%s dev %s table %d metric %d", all[f], dev, vt, uint32(lispLastMetric)))
		// before Linux 5.18 the VRF device takes the place of its member in the lookup
		from := []string{"iif " + in.Table, "oif " + in.Table}
		for _, m := range members(in.Table) {
			if m != dev {
				from = append(from, "iif "+m)
			}
		}
		for _, w := range from {
			for _, p := range in.DB {
				out.Rules[f] = append(out.Rules[f],
					fmt.Sprintf("pref %d from %s %s lookup %d suppress_prefixlength 0", lispVRFPref, p, w, vt),
					fmt.Sprintf("pref %d from %s %s lookup %d", lispVRFPref+1, p, w, t))
			}
		}
	}
	for f := range out.Rules {
		slices.Sort(out.Routes[f])
		slices.Sort(out.Rules[f])
		out.Rules[f], out.Routes[f] = slices.Compact(out.Rules[f]), slices.Compact(out.Routes[f])
	}
	return out
}

// lispNftScript turns the GPE header our device writes into a LISP header: the P bit says
// that the header names a next protocol, which only routers with RFC 9305 know. Instance
// 0 has no instance bit either. The header has no UDP checksum to be kept right.
func lispNftScript() string {
	return `table inet bgprouter_lisp
delete table inet bgprouter_lisp
table inet bgprouter_lisp {
	chain output {
		type filter hook output priority -150; policy accept;
		udp dport 4341 @th,64,8 0x0c @th,96,24 0 @th,64,32 set 0
		udp dport 4341 @th,64,8 0x0c @th,64,32 set 0x08000000
	}
}
`
}

// ---------------------------------------------------------------- the runtime

type lispTUN struct {
	f     io.ReadWriteCloser
	index int
	table string
	mtu   int
}

type lispDP struct {
	eng    *lispEngine
	ops    lispOps
	rib    func(vrf string) *MainRIB
	tables func(vrf string) uint32

	wake chan struct{}

	relMu    sync.Mutex
	released []lispReleased

	// the rest belongs to the goroutine
	be      tcBackend
	ports   []tcPorts
	tabs    map[int]*tcTable
	mapped  *lispSnapshot         // what the maps hold
	members map[string][]string   // of the VRFs, as of the last check
	cache   [2]map[lispEID]string // what was written
	tuns    map[string]*lispTUN
	encap   int
	nftDone bool
	routes  lispRoutes
	clean   [2]bool // the rules of an earlier run are gone
	ribs    map[lispRIBKey]int
	slow    int
	used    map[lispEID]uint64
	heard   map[string]uint64

	stMu sync.Mutex
	st   LISPForwarding
	vals map[lispEID][2]uint64 // packets and octets of an entry
}

type lispReleased struct {
	k lispKey
	p []byte
}

type lispRIBKey struct {
	vrf string
	p   netip.Prefix
}

// LISPForwarding is the state of the data plane.
type LISPForwarding struct {
	State      string              `json:"state"` // ebpf, off, unavailable
	Problem    string              `json:"problem,omitempty"`
	Interfaces []LISPInterface     `json:"interfaces"`
	Dropped    map[string]uint64   `json:"dropped"`
	Idle       []LISPIdleForwarder `json:"not_forwarded,omitempty"`
}

type LISPInterface struct {
	Name       string `json:"name"`
	Instance   uint32 `json:"instance"`
	Table      string `json:"eid_table"`
	MTU        int    `json:"mtu"`
	InPackets  uint64 `json:"decapsulated_packets"`
	InBytes    uint64 `json:"decapsulated_bytes"`
	OutPackets uint64 `json:"encapsulated_packets"`
	OutBytes   uint64 `json:"encapsulated_bytes"`
}

type LISPIdleForwarder struct {
	Instance uint32 `json:"instance"`
	Family   string `json:"family"`
	Reason   string `json:"reason"`
}

var lispStatNames = [lispStatCount]string{"encrypted", "bad-packet", "unknown-instance", "not-our-eid", "source-is-our-eid", "tunnel-key", "mapping-drops"}

func newLISPDP(eng *lispEngine, ops lispOps, rib func(string) *MainRIB, tables func(string) uint32) *lispDP {
	d := &lispDP{eng: eng, ops: ops, rib: rib, tables: tables, wake: make(chan struct{}, 1), tuns: map[string]*lispTUN{},
		tabs: map[int]*tcTable{}, ribs: map[lispRIBKey]int{}, used: map[lispEID]uint64{}, members: map[string][]string{}, heard: map[string]uint64{}, vals: map[lispEID][2]uint64{}}
	d.cache = [2]map[lispEID]string{{}, {}}
	d.st = LISPForwarding{State: "off", Interfaces: []LISPInterface{}}
	return d
}

func (d *lispDP) changed() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// release takes packets whose mapping came. They go out after the maps are written.
func (d *lispDP) release(k lispKey, ps [][]byte) {
	d.relMu.Lock()
	for _, p := range ps {
		if len(d.released) < 2*lispMaxWaiting {
			d.released = append(d.released, lispReleased{k, p})
		}
	}
	d.relMu.Unlock()
	d.changed()
}

func (d *lispDP) Run(ctx context.Context) error {
	defer d.stop()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	check := true
	for {
		d.sync(check)
		select {
		case <-ctx.Done():
			return nil
		case <-d.wake:
			check = false
		case <-t.C:
			check = true
		}
	}
}

func (d *lispDP) problem(state string, err error) {
	d.stMu.Lock()
	defer d.stMu.Unlock()
	text := ""
	if err != nil {
		text = err.Error()
		if d.st.Problem != text {
			slog.Warn("lisp: packets are not forwarded as they should", "err", err)
		}
	}
	d.st.State, d.st.Problem = state, text
}

// needed: without an instance that has a table there is nothing to forward.
func (s *lispSnapshot) needed() bool {
	return slices.ContainsFunc(s.Insts, func(f lispFwdInst) bool { return f.Table != "" && (f.ITR || f.ETR || f.PITR || f.PETR) })
}

func (d *lispDP) sync(check bool) {
	s := d.eng.forwarding()
	if !s.needed() {
		d.stop()
		d.problem("off", nil)
		return
	}
	var errs []error
	fail := func(what string, err error) bool {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
		return err != nil
	}
	if d.be == nil {
		be, err := d.ops.backend()
		if err == nil {
			if err = be.Load(lispMaps[:], lispProgs); err != nil {
				be.Close()
			}
		}
		if err != nil {
			d.problem("unavailable", fmt.Errorf("eBPF programs: %w", err))
			return
		}
		for i := range lispStatNames { // the programs only add to what is there
			fail("counters", be.Put(lmStat, binary.NativeEndian.AppendUint32(nil, uint32(i)), make([]byte, 8)))
		}
		d.be, d.ports = be, nil
		for i := range lispProgs {
			d.ports = append(d.ports, tcPorts{prog: i})
			be.Sweep(i, nil)
		}
	}
	if err := d.syncDevices(s); err != nil {
		d.problem("unavailable", err)
		return
	}
	if !d.nftDone {
		d.nftDone = !fail("nftables", d.ops.nft(lispNftScript()))
	}
	if d.mapped != s {
		d.mapped = nil
		if !fail("maps", d.syncMaps(s)) {
			d.mapped = s
		}
	}
	for i, want := range d.wantPorts(s) {
		for port, err := range d.ports[i].sync(d.be, want, check) {
			if err != errNoIface {
				fail(lispProgs[i].name+" on "+port, err)
			}
		}
	}
	members := func(vrf string) []string {
		if _, ok := d.members[vrf]; !ok || check {
			d.members[vrf] = d.ops.members(vrf)
		}
		return d.members[vrf]
	}
	fail("routes", d.syncRoutes(planLISPRoutes(s, d.tableMap(s), members)))
	d.syncRIB(s)
	d.syncReleased(s)
	if d.slow++; check && d.slow >= 5 {
		d.slow = 0
		d.poll(s)
	}
	d.problem("ebpf", errors.Join(errs...))
}

func (d *lispDP) tableMap(s *lispSnapshot) map[string]uint32 {
	m := map[string]uint32{}
	for _, n := range append([]string{s.LocatorVRF}, func() (o []string) {
		for _, f := range s.Insts {
			o = append(o, f.Table)
		}
		return o
	}()...) {
		if n != "" && n != lispDefaultTable {
			m[n] = d.tables(n)
		}
	}
	return m
}

// mtuFor is what fits into a packet of the underlay with the headers of an instance.
func (d *lispDP) mtuFor(s *lispSnapshot, iid uint32) int {
	mtu, over := 0, lispOverhead4
	for _, n := range s.RLOCIfs {
		if m := d.ops.mtu(n); m > 0 && (mtu == 0 || m < mtu) {
			mtu = m
		}
	}
	for _, f := range s.Insts {
		if f.Key.IID == iid && f.V6RLOC {
			over = lispOverhead6
		}
	}
	// IPv6 needs 1280 inside; the kernel fragments the outer packets then
	return max(min(cmp.Or(mtu, 1500), 9216)-over, 1280)
}

func (d *lispDP) syncDevices(s *lispSnapshot) error {
	if d.be.Index(lispEncapDev) == 0 {
		// zero checksums, as RFC 9300 asks for; learning and VNI filters have no meaning here
		if err := d.ops.ip("link", "add", lispEncapDev, "mtu", "65000", "type", "vxlan", "external", "gpe", "dstport", "4341",
			"nolearning", "noudpcsum", "udp6zerocsumtx", "udp6zerocsumrx"); err != nil {
			return fmt.Errorf("creating %s: %w", lispEncapDev, err)
		}
	}
	if i := d.be.Index(lispEncapDev); i != d.encap {
		_ = d.ops.ip("link", "set", lispEncapDev, "addrgenmode", "none")
		_ = d.ops.sysctl("net/ipv4/conf/"+lispEncapDev+"/rp_filter", "0")
		if err := d.ops.ip("link", "set", lispEncapDev, "up"); err != nil {
			return err
		}
		d.encap, d.mapped = i, nil
		d.forgetRoutes(lispEncapDev)
	}
	want := map[string]lispFwdInst{}
	for _, f := range s.Insts {
		if n := lispDevice(f.Key.IID); lispServed(s.Insts, f) == "" && (f.ITR || f.ETR || f.PITR || f.PETR) {
			want[n] = f
		}
	}
	for n, t := range d.tuns {
		if _, ok := want[n]; !ok || d.be.Index(n) != t.index {
			t.f.Close()
			delete(d.tuns, n)
		}
	}
	for n, f := range want {
		t := d.tuns[n]
		if t == nil {
			rw, err := d.ops.tun(n)
			if err != nil {
				return err
			}
			t = &lispTUN{f: rw, index: d.be.Index(n), table: lispDefaultTable}
			d.tuns[n], d.mapped = t, nil
			_ = d.ops.ip("link", "set", n, "addrgenmode", "none")
			_ = d.ops.ip("link", "set", n, "txqueuelen", "1000")
			// a packet from another site comes from where no route of the table leads
			_ = d.ops.sysctl("net/ipv4/conf/"+n+"/rp_filter", "0")
			_ = d.ops.sysctl("net/ipv6/conf/"+n+"/disable_ipv6", "0")
			go d.read(f.Key.IID, rw)
			d.forgetRoutes(n)
		}
		vrf := f.Table
		if vrf == lispDefaultTable {
			vrf = ""
		}
		if d.ops.master(n) != vrf {
			args := []string{"link", "set", n, "nomaster"}
			if vrf != "" {
				args = []string{"link", "set", n, "master", vrf}
			}
			if err := d.ops.ip(args...); err != nil {
				return err
			}
			d.forgetRoutes(n)
		}
		t.table = f.Table
		if m := d.mtuFor(s, f.Key.IID); m != t.mtu {
			if err := d.ops.ip("link", "set", n, "mtu", fmt.Sprint(m), "up"); err != nil {
				return err
			}
			t.mtu = m
		}
	}
	return nil
}

// read takes the packets that have no mapping.
func (d *lispDP) read(iid uint32, f io.Reader) {
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		if dst, ok := lispInnerDst(buf[:n]); ok {
			d.eng.miss(lispKey{iid, dst.Is6()}, dst, bytes.Clone(buf[:n]))
		}
	}
}

// lispInnerDst is the destination of a packet that can be to another site.
func lispInnerDst(b []byte) (a netip.Addr, ok bool) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		a = netip.AddrFrom4([4]byte(b[16:20]))
	case len(b) >= 40 && b[0]>>4 == 6:
		a = netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return a, false
	}
	return a, lispUsableRLOC(a) // the same addresses: global unicast
}

func (d *lispDP) wantPorts(s *lispSnapshot) []map[string]bool {
	w := make([]map[string]bool, len(lispProgs))
	for i := range w {
		w[i] = map[string]bool{}
	}
	w[lpDecap][lispEncapDev] = true
	for n := range d.tuns {
		w[lpTx][n] = true
	}
	for _, n := range s.Underlay {
		if n == "lo" || n == lispEncapDev || d.tuns[n] != nil {
			continue
		}
		if d.ops.ether(n) {
			w[lpRx][n] = true
		} else {
			w[lpRx3][n] = true
		}
	}
	return w
}

func (d *lispDP) syncMaps(s *lispSnapshot) error {
	want := map[int]map[string][]byte{lmDev: {}, lmInst: {}, lmDB4: {}, lmDB6: {}, lmOwn: {}}
	var mark uint32
	if s.LocatorVRF != "" {
		mark = lispMark
	}
	cache := [2]map[lispEID]string{{}, {}}
	served := map[lispKey]bool{}
	one := []byte{1, 0, 0, 0}
	for _, f := range s.Insts {
		t := d.tuns[lispDevice(f.Key.IID)]
		if t == nil || lispServed(s.Insts, f) != "" {
			continue
		}
		dev := binary.NativeEndian.AppendUint32(nil, uint32(t.index))
		if f.ITR || f.PITR {
			served[f.Key] = true
			v := want[lmDev][string(dev)]
			if v == nil {
				v = binary.BigEndian.AppendUint32(nil, f.Key.IID)
				v = binary.NativeEndian.AppendUint32(v, uint32(d.encap))
				v = append(binary.NativeEndian.AppendUint32(v, mark), 0, 0, 0, 0)
				want[lmDev][string(dev)] = v
			}
			if f.PITR { // from anybody, not only our EIDs
				binary.NativeEndian.PutUint32(v[12:], binary.NativeEndian.Uint32(v[12:])|1<<lispFam(f.Key.V6))
			}
		}
		// each family has a bit for "takes packets in" and one for "to anybody"
		if k := string(lispInstKey(f.Key.IID)); f.ETR || f.PETR {
			v := want[lmInst][k]
			if v == nil {
				v = append(bytes.Clone(dev), make([]byte, 20)...)
				want[lmInst][k] = v
			}
			flags := binary.NativeEndian.Uint32(v[4:]) | lispInstIn<<lispFam(f.Key.V6)
			if f.PETR {
				flags |= lispInstPETR << lispFam(f.Key.V6)
			}
			binary.NativeEndian.PutUint32(v[4:], flags)
		}
		for _, p := range f.DB {
			want[lmDB4+lispFam(f.Key.V6)][string(lispLPMKey(lispEID{f.Key.IID, p}))] = one
		}
	}
	for eid, x := range s.Entries {
		if k := lispKeyOf(eid); served[k] {
			act := x.Act
			if x.Native { // throw routes lead around the device; what comes anyway is dropped
				act = lispFwdDrop
			}
			cache[lispFam(k.V6)][eid] = string(lispCacheValue(act, x.Locs))
		}
	}
	for _, a := range s.Own {
		b := a.As16()
		want[lmOwn][string(b[:])] = one
	}
	var errs []error
	for _, m := range slices.Sorted(maps.Keys(want)) {
		if d.tabs[m] == nil {
			d.tabs[m] = &tcTable{m: m}
		}
		// the counters in the value are the program's
		if err := d.tabs[m].sync(d.be, want[m]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", lispMaps[m].name, err))
		}
	}
	for f := range cache {
		if err := d.syncCache(f, cache[f]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// syncCache writes the entries that changed. Their counters go on.
func (d *lispDP) syncCache(f int, want map[lispEID]string) error {
	m, have := lmCache4+f, d.cache[f]
	for eid := range have {
		if _, ok := want[eid]; !ok {
			if err := d.be.Del(m, lispLPMKey(eid)); err != nil {
				return err
			}
			delete(have, eid)
			delete(d.used, eid)
		}
	}
	for eid, v := range want {
		o, ok := have[eid]
		if ok && o == v {
			continue
		}
		b := []byte(v)
		if ok {
			if cur := d.be.Get(m, lispLPMKey(eid)); len(cur) == lvLen {
				copy(b[lvUsed:lvSlots], cur[lvUsed:lvSlots])
			}
		}
		if err := d.be.Put(m, lispLPMKey(eid), b); err != nil {
			return fmt.Errorf("%s: %w", lispMaps[m].name, err)
		}
		have[eid] = v
	}
	return nil
}

func lispDiff(old, want []string) (del, add []string) {
	o, w := map[string]bool{}, map[string]bool{}
	for _, x := range old {
		o[x] = true
	}
	for _, x := range want {
		w[x] = true
		if !o[x] {
			add = append(add, x)
		}
	}
	for _, x := range old {
		if !w[x] {
			del = append(del, x)
		}
	}
	return del, add
}

// forgetRoutes: the kernel dropped the routes through a device with the device.
func (d *lispDP) forgetRoutes(dev string) {
	for f := range d.routes.Routes {
		d.routes.Routes[f] = slices.DeleteFunc(d.routes.Routes[f], func(x string) bool { return strings.Contains(x, " dev "+dev+" ") })
	}
}

// syncRoutes: routes before the rules that lead to them, and the other way round.
func (d *lispDP) syncRoutes(want lispRoutes) error {
	var errs []error
	for f := range want.Rules {
		if !d.clean[f] { // an earlier run's
			lispClearRoutes(d.ops, f == 1)
			d.clean[f] = true
		}
		delRu, addRu := lispDiff(d.routes.Rules[f], want.Rules[f])
		delRo, addRo := lispDiff(d.routes.Routes[f], want.Routes[f])
		if lines := append(prefixed("rule del ", delRu), prefixed("route del ", delRo)...); len(lines) > 0 {
			_ = d.ops.batch(f == 1, lines) // what went with its device is gone already
		}
		d.routes.Rules[f], d.routes.Routes[f] = slices.Clone(want.Rules[f]), slices.Clone(want.Routes[f])
		if lines := append(prefixed("route replace ", addRo), prefixed("rule add ", addRu)...); len(lines) > 0 {
			if err := d.ops.batch(f == 1, lines); err != nil {
				errs = append(errs, err)
				d.routes.Rules[f], d.routes.Routes[f], d.clean[f] = nil, nil, false // from the start next time
			}
		}
	}
	return errors.Join(errs...)
}

func prefixed(p string, l []string) (out []string) {
	for _, x := range l {
		out = append(out, p+x)
	}
	return out
}

// lispClearRoutes removes all rules of ours; the tables they led to do nothing without
// them, and "route replace" writes over what they hold.
func lispClearRoutes(ops lispOps, v6 bool) {
	fam := "-4"
	if v6 {
		fam = "-6"
	}
	for _, p := range []int{lispMarkPref, lispVRFPref, lispVRFPref + 1, lispMainPref, lispMainPref + 1} {
		for range 65536 {
			if ops.ip(fam, "rule", "del", "pref", fmt.Sprint(p)) != nil {
				break
			}
		}
	}
}

// syncRIB announces what a proxy ITR attracts to the router's own tables, so that BGP and
// the IGPs can advertise it.
func (d *lispDP) syncRIB(s *lispSnapshot) {
	want := map[lispRIBKey]int{}
	for _, f := range s.Insts {
		if t := d.tuns[lispDevice(f.Key.IID)]; t != nil && lispServed(s.Insts, f) == "" {
			for _, p := range f.Attract {
				vrf := f.Table
				if vrf == lispDefaultTable {
					vrf = ""
				}
				want[lispRIBKey{vrf, p}] = t.index
			}
		}
	}
	d.setRIB(want)
}

func (d *lispDP) setRIB(want map[lispRIBKey]int) {
	for k := range d.ribs {
		if want[k] != d.ribs[k] {
			if m := d.rib(k.vrf); m != nil {
				m.Delete(protoLISP, k.p)
			}
			delete(d.ribs, k)
		}
	}
	for k, i := range want {
		if m := d.rib(k.vrf); m != nil && d.ribs[k] == 0 {
			m.Set(&Route{Prefix: k.p, Ifindex: i, Proto: protoLISP, Distance: lispRouteDistance})
			d.ribs[k] = i
		}
	}
}

// syncReleased sends the packets that waited, if their address has locators now.
func (d *lispDP) syncReleased(s *lispSnapshot) {
	d.relMu.Lock()
	ps := d.released
	d.released = nil
	d.relMu.Unlock()
	if len(ps) == 0 {
		return
	}
	var t lispTable[bool]
	for eid, x := range s.Entries {
		t.set(eid, x.Act == lispFwdEncap && !x.Native)
	}
	for _, r := range ps {
		dst, ok := lispInnerDst(r.p)
		if !ok || d.tuns[lispDevice(r.k.IID)] == nil {
			continue
		}
		if _, fwd, ok := t.lookup(r.k.IID, dst); ok && fwd {
			if err := d.ops.inject(d.tuns[lispDevice(r.k.IID)].index, r.p); err != nil {
				slog.Debug("lisp: cannot send a packet that waited", "to", dst, "err", err)
			}
		}
	}
}

// poll reads what the programs counted, and tells the engine what is in use.
func (d *lispDP) poll(s *lispSnapshot) {
	st := LISPForwarding{Interfaces: []LISPInterface{}, Dropped: map[string]uint64{}}
	vals, out := map[lispEID][2]uint64{}, map[uint32][2]uint64{}
	var used []lispEID
	for f, have := range d.cache {
		for eid := range have {
			v := d.be.Get(lmCache4+f, lispLPMKey(eid))
			if len(v) != lvLen {
				continue
			}
			c := [2]uint64{binary.NativeEndian.Uint64(v[lvPackets:]), binary.NativeEndian.Uint64(v[lvBytes:])}
			vals[eid] = c
			o := out[eid.IID]
			out[eid.IID] = [2]uint64{o[0] + c[0], o[1] + c[1]}
			if ns := binary.NativeEndian.Uint64(v[lvUsed:]); ns > d.used[eid] {
				d.used[eid] = ns
				used = append(used, eid)
			}
		}
	}
	d.eng.used(used)
	if kv, err := d.be.Dump(lmPeers); err == nil {
		next := map[string]uint64{}
		for _, x := range kv {
			ns := binary.NativeEndian.Uint64(x.Val)
			next[string(x.Key)] = ns
			if ns <= d.heard[string(x.Key)] {
				continue
			}
			from, k := lispPeersKey(x.Key)
			src := netip.AddrFrom16([16]byte(x.Val[8:24]))
			if !k.V6 {
				src = netip.AddrFrom4([4]byte(x.Val[8:12]))
			}
			d.eng.heard(from, k, src)
		}
		d.heard = next
	}
	for n, t := range d.tuns {
		i := LISPInterface{Name: n, Table: t.table, MTU: t.mtu, Instance: uint32(atoi(strings.TrimPrefix(n, "lisp")))}
		if v := d.be.Get(lmInst, lispInstKey(i.Instance)); len(v) == 24 {
			i.InPackets, i.InBytes = binary.NativeEndian.Uint64(v[8:]), binary.NativeEndian.Uint64(v[16:])
		}
		i.OutPackets, i.OutBytes = out[i.Instance][0], out[i.Instance][1]
		st.Interfaces = append(st.Interfaces, i)
	}
	slices.SortFunc(st.Interfaces, func(a, b LISPInterface) int { return cmp.Compare(a.Instance, b.Instance) })
	for i, n := range lispStatNames {
		if v := d.be.Get(lmStat, binary.NativeEndian.AppendUint32(nil, uint32(i))); len(v) == 8 {
			st.Dropped[n] = binary.NativeEndian.Uint64(v)
		}
	}
	for _, f := range s.Insts {
		if why := lispServed(s.Insts, f); why != "" {
			st.Idle = append(st.Idle, LISPIdleForwarder{f.Key.IID, f.Key.family(), why})
		}
	}
	d.stMu.Lock()
	st.State, st.Problem = d.st.State, d.st.Problem
	d.st, d.vals = st, vals
	d.stMu.Unlock()
}

// stop takes everything back.
func (d *lispDP) stop() {
	d.setRIB(nil)
	if d.be == nil {
		return
	}
	for i := range d.ports {
		d.ports[i].sync(d.be, nil, false)
	}
	if err := d.syncRoutes(lispRoutes{}); err != nil {
		slog.Warn("lisp: removing routes failed", "err", err)
	}
	for n, t := range d.tuns {
		t.f.Close()
		delete(d.tuns, n)
	}
	if d.encap != 0 {
		_ = d.ops.ip("link", "del", lispEncapDev)
	}
	if d.nftDone {
		_ = d.ops.nft("table inet bgprouter_lisp\ndelete table inet bgprouter_lisp\n")
	}
	d.be.Close()
	d.be, d.ports, d.encap, d.nftDone, d.routes, d.clean, d.mapped = nil, nil, 0, false, lispRoutes{}, [2]bool{}, nil
	d.tabs, d.cache = map[int]*tcTable{}, [2]map[lispEID]string{{}, {}}
	clear(d.used)
	clear(d.heard)
	d.stMu.Lock()
	d.st, d.vals = LISPForwarding{State: "off", Interfaces: []LISPInterface{}}, map[lispEID][2]uint64{}
	d.stMu.Unlock()
}

func (d *lispDP) status() (LISPForwarding, map[lispEID][2]uint64) {
	d.stMu.Lock()
	defer d.stMu.Unlock()
	return d.st, d.vals
}
