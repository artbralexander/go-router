package main

// The group members' data path: devices, IPsec SAs and policies, classifiers and the
// nftables shield (docs/getvpn.md, "The data path"). gkm_bpf.go has the programs and the
// idea. gkmDP is given what each interface should do and makes it so; everything that
// touches the system is in gkmOps, which the tests replace.
//
// Nothing here may open a gap. What closes an interface is there before what opens it, a
// new key can decrypt at every member before any uses it (the key server's delays), and
// what a crash leaves behind is a closed or a working interface: the programs, the SAs and
// the shield belong to the kernel. The SAs end there with their lifetime.

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	gkmNftTable = "bgprouter_gkm"
	gkmNftClear = "table inet " + gkmNftTable + "\ndelete table inet " + gkmNftTable + "\n"

	gkmDevPrefix = "gkm"
	gkmMaxPorts  = 256
	gkmTableBase = 0x47000000 // plus the device's number: its routing table
	gkmRulePref  = 60         // before every other rule that looks at marks

	gkmPrioBase  = 0x44000000 // of IPsec policies, behind those of crypto maps
	gkmPrioFrag  = gkmPrioBase | 0x100000
	gkmPrioIn    = gkmPrioBase | 0xffff00
	gkmPrioBlock = gkmPrioBase | 0xffff01

	gkmLifeSlack = 5 * time.Second // the kernel ends an SA this much later than this program
	gkmOutLinger = 5 * time.Second // a replaced outbound SA: packets on their way still use it
)

var (
	gkmNet = netip.MustParsePrefix("240.71.0.0/16") // the kernel's inner addresses, never on a wire
	any4   = netip.PrefixFrom(netip.IPv4Unspecified(), 0)

	gkmFrom = gkmNet.Addr() // the source of every inbound SA, by which the policies know them
)

func gkmAddrs(n int) (in, out netip.Addr) {
	return netip.AddrFrom4([4]byte{240, 71, byte(n), 1}), netip.AddrFrom4([4]byte{240, 71, byte(n), 2})
}

// gkmTEK is a group's traffic key as the kernel needs it.
type gkmTEK struct {
	SPI         uint32
	Suite       ikeSuite
	Encr, Integ secretBytes
	Expires     time.Time
}

// gkmFlow says which key a part of the policy is encrypted with.
type gkmFlow struct {
	Box cmapBox
	SPI uint32
}

// gkmPortConf is what one outside interface should do.
type gkmPortConf struct {
	Items   []gkmItem
	Default gkmAct
	Open    bool // fail-open: without a key, protected traffic passes in clear
	Own     []netip.Addr
	Keys    []gkmTEK  // accepted
	Flows   []gkmFlow // for what leaves, in order
}

// gkmOps are the system.
type gkmOps interface {
	ip(args ...string) error
	sysctl(path, val string) error
	mac(dev string) ([6]byte, error)
	mtu(dev string) int
	alias(dev string) string
	addSA(espSA) error
	delSA(dst netip.Addr, spi uint32) error
	policy(del bool, body []byte) error
	nft(script string) error
	close()
}

type gkmPort struct {
	n       int
	dev     string
	conf    gkmPortConf
	progs   string // what the loaded programs were made from
	outside int
	index   int
	mtu     int
	in, out map[uint32]gkmTEK
	retired map[uint32]time.Time // outbound SAs to remove
	pols    map[string][]byte
	err     error
}

type gkmDP struct {
	mu     sync.Mutex
	ops    gkmOps
	be     tcBackend
	shield *gkmShield
	now    func() time.Time
	ports  map[string]*gkmPort
	order  []string // of the loaded programs: three for each
	sas    tcTable
	slots  []tcPorts
}

func newGKMDP(ops gkmOps, be tcBackend, sh *gkmShield, now func() time.Time) *gkmDP {
	return &gkmDP{ops: ops, be: be, shield: sh, now: now, ports: map[string]*gkmPort{}, sas: tcTable{m: gkmMapSA}}
}

func gkmDevName(n int) string { return fmt.Sprintf("%s%d", gkmDevPrefix, n) }

// set makes the interfaces do what want says; others are released.
func (d *gkmDP) set(want map[string]gkmPortConf) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, p := range d.ports {
		if _, ok := want[name]; !ok {
			d.release(name, p)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		p := d.ports[name]
		if p == nil {
			n := d.number(name)
			if n < 0 {
				return fmt.Errorf("more than %d interfaces with groups", gkmMaxPorts)
			}
			p = &gkmPort{n: n, dev: gkmDevName(n)}
			d.ports[name] = p
		}
		p.conf = want[name]
	}
	return d.sync()
}

// number finds the device of an interface that an earlier run made, or a free number.
func (d *gkmDP) number(name string) int {
	used := map[int]bool{}
	for _, p := range d.ports {
		used[p.n] = true
	}
	for n := range gkmMaxPorts {
		if !used[n] && d.ops.alias(gkmDevName(n)) == gkmAlias+name {
			return n
		}
	}
	for n := range gkmMaxPorts {
		if !used[n] {
			return n
		}
	}
	return -1
}

const gkmAlias = "bgprouter:gkm:"

// tick looks after what others may have changed: devices made anew, programs taken off.
func (d *gkmDP) tick() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ports) == 0 {
		return
	}
	if err := d.sync(); err != nil {
		slog.Debug("getvpn: data path", "err", err)
	}
}

func (d *gkmDP) sync() error {
	var errs []error
	fail := func(name string, p *gkmPort, err error) {
		if err != nil && (p.err == nil || p.err.Error() != err.Error()) {
			slog.Warn("getvpn: the interface stays closed", "interface", name, "err", err)
		}
		if p.err = err; err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	names := slices.Sorted(maps.Keys(d.ports))
	var up []string
	for _, name := range names {
		p := d.ports[name]
		if err := d.device(name, p); err != nil {
			d.shield.ready(name, 0)
			fail(name, p, err)
			continue
		}
		up = append(up, name)
	}
	if err := d.programs(up); err != nil {
		for _, name := range up {
			fail(name, d.ports[name], err)
		}
		return errors.Join(errs...)
	}
	// first every key that may arrive, then what is sent with them
	sas := map[string][]byte{}
	for _, name := range up {
		p := d.ports[name]
		err := d.keys(p, true)
		if err == nil {
			err = d.keys(p, false)
		}
		if err == nil {
			err = d.policies(p)
		}
		fail(name, p, err)
		for spi := range p.in {
			sas[string(gkmSAKey(p.n, spi))] = []byte{1, 0, 0, 0}
		}
		if err == nil && len(p.conf.Flows) > 0 {
			sas[string(gkmSAKey(p.n, 0))] = []byte{1, 0, 0, 0}
		}
	}
	if err := d.sas.sync(d.be, sas); err != nil {
		errs = append(errs, err)
	}
	for _, name := range up {
		p := d.ports[name]
		d.retire(p)
		if err := d.shield.ready(name, p.outside); err != nil && p.err == nil {
			fail(name, p, err)
		}
	}
	return errors.Join(errs...)
}

// device makes the group device of an interface.
func (d *gkmDP) device(name string, p *gkmPort) error {
	out := d.be.Index(name)
	if out == 0 {
		p.outside = 0
		return errNoIface
	}
	p.outside = out
	if d.be.Index(p.dev) == 0 || p.index == 0 && d.ops.alias(p.dev) != gkmAlias+name {
		if d.be.Index(p.dev) != 0 {
			if err := d.ops.ip("link", "del", p.dev); err != nil {
				return err
			}
		}
		if err := d.ops.ip("link", "add", p.dev, "type", "dummy"); err != nil {
			return fmt.Errorf("creating %s: %w", p.dev, err)
		}
		if err := d.ops.ip("link", "set", p.dev, "alias", gkmAlias+name); err != nil {
			return err
		}
	}
	if i := d.be.Index(p.dev); i != p.index {
		in, gw := gkmAddrs(p.n)
		for _, s := range [][2]string{
			{"net/ipv6/conf/" + p.dev + "/disable_ipv6", "1"},
			// loose, not off: the kernel takes the larger of this and conf/all, and a strict
			// check refuses the router's own addresses
			{"net/ipv4/conf/" + p.dev + "/rp_filter", "2"},
			{"net/ipv4/conf/" + p.dev + "/src_valid_mark", "1"}, // for conf/all/rp_filter
			{"net/ipv4/conf/" + p.dev + "/accept_local", "1"},   // the router's own packets
			{"net/ipv4/conf/" + p.dev + "/send_redirects", "0"},
			{"net/ipv4/conf/" + p.dev + "/forwarding", "1"},
		} {
			if err := d.ops.sysctl(s[0], s[1]); err != nil {
				slog.Debug("getvpn: sysctl", "name", s[0], "err", err)
			}
		}
		tab := fmt.Sprint(gkmTableBase + p.n)
		gkmRules(p.n, func(a ...string) { _ = d.ops.ip(append([]string{"-4", "rule", "del"}, a...)...) })
		for _, a := range [][]string{
			{"link", "set", p.dev, "up"},
			{"addr", "replace", in.String() + "/32", "dev", p.dev, "scope", "host"},
			// a gateway, so that the kernel does not think that the hosts are neighbors here and
			// tells them so with ICMP redirects
			{"-4", "route", "replace", "default", "via", gw.String(), "dev", p.dev, "onlink", "table", tab},
		} {
			if err := d.ops.ip(a...); err != nil {
				return err
			}
		}
		var err error
		gkmRules(p.n, func(a ...string) { err = cmp.Or(err, d.ops.ip(append([]string{"-4", "rule", "add"}, a...)...)) })
		if err != nil {
			return err
		}
		p.index, p.mtu, p.progs, p.pols = i, 0, "", nil
	}
	if m := d.ops.mtu(name); m > 0 && m != p.mtu {
		if err := d.ops.ip("link", "set", p.dev, "mtu", fmt.Sprint(m)); err != nil {
			return err
		}
		// where packets are fragmented to the size that ESP leaves
		_, gw := gkmAddrs(p.n)
		if err := d.ops.ip("-4", "route", "replace", "default", "via", gw.String(), "dev", p.dev, "onlink", "mtu", "lock", fmt.Sprint(gkmInnerMTU(m)),
			"table", fmt.Sprint(gkmTableBase+gkmMaxPorts+p.n)); err != nil {
			return err
		}
		p.mtu = m
	}
	return nil
}

func gkmRules(n int, f func(args ...string)) {
	for _, x := range [][2]int{{gkmMark, 0}, {gkmMarkFrag, gkmMaxPorts}} {
		f("pref", fmt.Sprint(gkmRulePref), "fwmark", fmt.Sprintf("%#x/0xffff0000", x[0]|n<<16), "lookup", fmt.Sprint(gkmTableBase+x[1]+n))
	}
}

// gkmInnerMTU is the largest clear packet whose ESP packet fits: the outer header, SPI and
// sequence number, IV, the longest check value; padding to 16 octets with its two.
func gkmInnerMTU(m int) int { return max((m-20-8-16-32)&^15-2, 68) }

func (p *gkmPort) device(mac [6]byte) gkmDevice {
	in, out := gkmAddrs(p.n)
	own := slices.Clone(p.conf.Own)
	slices.SortFunc(own, netip.Addr.Compare)
	g := gkmDevice{N: p.n, Outside: p.outside, Dev: p.index, DevMAC: mac, In: in, Out: out, Items: p.conf.Items,
		Default: p.conf.Default, NoKey: gkmDrop, Own: own, MTU: gkmInnerMTU(p.mtu)}
	if p.conf.Open {
		g.NoKey, g.AcceptClearIn = gkmPass, len(p.conf.Flows) == 0
	}
	return g
}

// programs loads the classifiers again when the policy or an interface index changed, and
// attaches them. The kernel replaces an attached one without a gap.
func (d *gkmDP) programs(up []string) error {
	var progs []tcProg
	same := slices.Equal(up, d.order)
	sigs := map[string]string{}
	for _, name := range up {
		p := d.ports[name]
		mac, err := d.ops.mac(p.dev)
		if err != nil {
			return err
		}
		g := p.device(mac)
		sigs[name] = fmt.Sprintf("%+v", g)
		same = same && sigs[name] == p.progs
		progs = append(progs, gkmProgs(g)...)
	}
	if !same {
		if err := d.be.Load(gkmMaps[:], progs); err != nil {
			return fmt.Errorf("the kernel refused the classifiers (it needs BPF_SYSCALL and NET_CLS_BPF, 4.18 or later): %w", err)
		}
		d.order = up
		d.slots = nil
		for i := range progs {
			d.slots = append(d.slots, tcPorts{prog: i})
		}
	}
	for i, name := range up {
		p := d.ports[name]
		// first what puts the addresses back, then what receives, then what sends
		for _, x := range []struct {
			prog int
			port string
		}{{2, p.dev}, {1, name}, {0, name}} {
			s := &d.slots[3*i+x.prog]
			if err := s.sync(d.be, map[string]bool{x.port: true}, true)[x.port]; err != nil {
				return fmt.Errorf("attaching a classifier to %s: %w", x.port, err)
			}
		}
		p.progs = sigs[name]
	}
	return nil
}

func (p *gkmPort) sa(k gkmTEK, in bool, now time.Time) espSA {
	local, remote := gkmAddrs(p.n)
	s := espSA{Tunnel: p.dev, Src: local, Dst: remote, SPI: k.SPI, In: in, Suite: k.Suite, Encr: k.Encr, Integ: k.Integ, V4: true,
		Reqid: uint32(gkmReqid | p.n), Box: cmapBox{Local: any4, Remote: any4}, Group: true, Life: max(k.Expires.Sub(now), 0) + gkmLifeSlack}
	if in {
		s.Src, s.Dst = gkmFrom, local
	}
	return s
}

// keys has the kernel hold the SAs of one direction.
func (d *gkmDP) keys(p *gkmPort, in bool) error {
	have := &p.out
	if in {
		have = &p.in
	}
	if *have == nil {
		*have = map[uint32]gkmTEK{}
	}
	now := d.now()
	want := map[uint32]gkmTEK{}
	for _, k := range p.conf.Keys {
		if k.Expires.After(now) && (in || slices.ContainsFunc(p.conf.Flows, func(f gkmFlow) bool { return f.SPI == k.SPI })) {
			want[k.SPI] = k
		}
	}
	for spi, k := range want {
		// the SA is made anew only when it would end too soon: lifetimes are told in seconds,
		// so that each registration gives another one. It is removed here when it ends sooner
		if old, ok := (*have)[spi]; ok && bytes.Equal(old.Encr, k.Encr) && bytes.Equal(old.Integ, k.Integ) && k.Expires.Sub(old.Expires) < gkmLifeSlack {
			continue
		}
		s := p.sa(k, in, now)
		if err := d.ops.delSA(s.Dst, spi); err != nil { // of an earlier run, too
			return err
		}
		if err := d.ops.addSA(s); err != nil {
			return fmt.Errorf("SA %08X: %w", spi, err)
		}
		(*have)[spi] = k
		delete(p.retired, spi)
	}
	for spi := range *have {
		if _, ok := want[spi]; ok {
			delete(p.retired, spi)
			continue
		}
		if in {
			local, _ := gkmAddrs(p.n)
			if err := d.ops.delSA(local, spi); err != nil {
				return err
			}
			delete(*have, spi)
		} else if _, ok := p.retired[spi]; !ok {
			if p.retired == nil {
				p.retired = map[uint32]time.Time{}
			}
			p.retired[spi] = now.Add(gkmOutLinger)
		}
	}
	return nil
}

func (d *gkmDP) retire(p *gkmPort) {
	_, remote := gkmAddrs(p.n)
	for spi, at := range p.retired {
		if p.err == nil && !d.now().Before(at) {
			if err := d.ops.delSA(remote, spi); err == nil {
				delete(p.retired, spi)
				delete(p.out, spi)
			}
		}
	}
}

// policyBodies are the group device's IPsec policies: each part of the group's policy with
// the SA it is encrypted with now, everything else refused; and what the SAs decrypt let in.
func (p *gkmPort) policyBodies() [][]byte {
	local, remote := gkmAddrs(p.n)
	var out [][]byte
	pol := func(b cmapBox, dir uint8, prio uint32, ifindex int) []byte {
		x := xfrmPolicyBody(b.selector(false), dir, prio)
		binary.NativeEndian.PutUint32(x[48:], uint32(ifindex))
		return x
	}
	// What was decrypted is let in here for all group devices: the kernel compares the
	// interface of such a policy with the one a packet leaves by. bgkm_rx looks at the device.
	// Two halves, because a policy for everything would take the place of the crypto maps'
	for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyFwd} {
		for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			out = append(out, rtattr(pol(cmapBox{Local: netip.MustParsePrefix(half), Remote: any4}, dir, gkmPrioIn, 0), xfrmaTmpl,
				cmapTemplate(gkmFrom, local, 0, false, true)))
		}
	}
	mark := append(nlU32(uint32(gkmMark|p.n<<16)), nlU32(0xffff0000)...) // not those to be fragmented first
	flow := func(b cmapBox, prio, spi uint32) {
		t := cmapTemplate(local, remote, uint32(gkmReqid|p.n), false, false)
		binary.BigEndian.PutUint32(t[16:], spi)
		out = append(out, rtattr(rtattr(pol(b, xfrmPolicyOut, prio, p.index), xfrmaTmpl, t), xfrmaMark, mark))
	}
	for i, f := range p.conf.Flows {
		flow(f.Box, gkmPrioBase+uint32(i), f.SPI)
	}
	for i, f := range p.conf.Flows { // later fragments have no ports
		if b := f.Box; b.ports() {
			b.LPort, b.RPort = 0, 0
			flow(b, gkmPrioFrag+uint32(i), f.SPI)
		}
	}
	block := pol(cmapBox{Local: any4, Remote: any4}, xfrmPolicyOut, gkmPrioBlock, p.index)
	if !slices.ContainsFunc(p.conf.Flows, func(f gkmFlow) bool { return f.Box == cmapBox{Local: any4, Remote: any4} }) {
		block[161] = xfrmActionBlock
		out = append(out, rtattr(block, xfrmaMark, mark))
	}
	return out
}

const xfrmaMark = 21

// gkmPolicyID is the body of DELPOLICY for a policy: the kernel wants its mark, too.
func gkmPolicyID(body []byte) []byte {
	b := xfrmPolicySel(body[:xfrmSelectorLen], body[160])
	for a := body[xfrmPolInfoLen:]; len(a) >= 4; {
		l, typ := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])&0x3fff
		if l < 4 || l > len(a) {
			break
		}
		if typ == xfrmaMark {
			return rtattr(b, xfrmaMark, a[4:l])
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	return b
}

func gkmPolicyKey(body []byte) string {
	return string(append([]byte{body[160]}, body[:xfrmSelectorLen]...))
}

func (d *gkmDP) policies(p *gkmPort) error {
	want := map[string]bool{}
	next := map[string][]byte{}
	for _, b := range p.policyBodies() {
		k := gkmPolicyKey(b)
		if want[k] {
			continue // the same traffic again: the first decides
		}
		want[k], next[k] = true, b
		if !bytes.Equal(p.pols[k], b) {
			if err := d.ops.policy(false, b); err != nil {
				return err
			}
		}
	}
	for k, b := range p.pols {
		if !want[k] {
			if err := d.ops.policy(true, b); err != nil {
				return err
			}
		}
	}
	p.pols = next
	return nil
}

// release gives an interface back: closed first, then empty, then gone.
func (d *gkmDP) release(name string, p *gkmPort) {
	d.shield.forget(name)
	if i := slices.Index(d.order, name); i >= 0 {
		for j := range 3 {
			d.slots[3*i+j].sync(d.be, nil, false)
		}
		d.order = append(slices.Clone(d.order[:i]), "") // have the programs loaded again
	}
	local, remote := gkmAddrs(p.n)
	for spi := range p.in {
		_ = d.ops.delSA(local, spi)
	}
	for spi := range p.out {
		_ = d.ops.delSA(remote, spi)
	}
	for _, b := range p.pols {
		if b[160] == xfrmPolicyOut || len(d.ports) == 1 { // the others are of all ports
			_ = d.ops.policy(true, b)
		}
	}
	gkmDropDevice(d.ops, p.n)
	delete(d.ports, name)
}

func gkmDropDevice(ops gkmOps, n int) {
	gkmRules(n, func(a ...string) { _ = ops.ip(append([]string{"-4", "rule", "del"}, a...)...) })
	_ = ops.ip("link", "del", gkmDevName(n)) // and its route, address and program
}

// stop ends the data path. With keep everything stays in the kernel for the next run.
func (d *gkmDP) stop(keep bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !keep {
		for name, p := range d.ports {
			d.release(name, p)
		}
	}
	d.be.Close()
	d.ops.close()
}

func (d *gkmDP) counters(name string) (c [gkmStatCount]uint64, dev string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.ports[name]
	if p == nil {
		return c, "", errNoIface
	}
	for i := range c {
		if v := d.be.Get(gkmMapStats, gkmStatKey(p.n, i)); len(v) == 8 {
			c[i] = binary.LittleEndian.Uint64(v)
		}
	}
	return c, p.dev, p.err
}

// ---------------------------------------------------------------- the shield

// gkmShield is the nftables table that closes the interfaces while the classifiers are not
// on them: at boot, and for an interface that was made anew, whose index is another one.
type gkmShield struct {
	mu     sync.Mutex
	active bool
	ifaces []string // closed unless ready
	index  map[string]int
	loaded string
	load   func(script string) error
}

func gkmShieldScript(active bool, ifaces []string, index map[string]int) string {
	if !active {
		return gkmNftClear
	}
	names := make([]string, len(ifaces))
	var ready []string
	for i, s := range ifaces {
		names[i] = nftQuote(s)
		if n := index[s]; n > 0 {
			ready = append(ready, fmt.Sprint(n))
		}
	}
	out, in := "", ""
	if on := "{ " + strings.Join(names, ", ") + " }"; len(names) > 0 {
		out = "oifname " + on + " oif != @ready meta nfproto ipv4 jump closedout"
		in = "iifname " + on + " iif != @ready meta nfproto ipv4 jump closedin"
	}
	elements := ""
	if ready != nil {
		elements = " elements = { " + strings.Join(ready, ", ") + " };"
	}
	ports := fmt.Sprintf("{ %d, %d, %d }", ikePort, gkmUDPPort, ikeNATTPort)
	return gkmNftClear + fmt.Sprintf(`table inet %[1]s {
  set ready { type iface_index;%[2]s }
  chain post {
    type filter hook postrouting priority 310; policy accept;
    %[3]s
  }
  chain closedout {
    fib saddr type local udp sport %[4]s return
    counter drop
  }
  chain pre {
    type filter hook prerouting priority -450; policy accept;
    iifname "%[5]s*" notrack return comment "before fragments are put together"
    ip daddr %[6]s notrack return
    %[7]s
  }
  chain closedin {
    fib daddr type local udp dport %[4]s return
    counter drop
  }
  chain own {
    type filter hook output priority -320; policy accept;
    oifname "%[5]s*" notrack
  }
}
`, gkmNftTable, elements, out, ports, gkmDevPrefix, gkmNet, in)
}

func (s *gkmShield) write() error {
	script := gkmShieldScript(s.active, s.ifaces, s.index)
	if script == s.loaded {
		return nil
	}
	if err := s.load(script); err != nil {
		return fmt.Errorf("the nftables table that closes the interfaces of GETVPN groups: %w", err)
	}
	s.loaded = script
	return nil
}

func (s *gkmShield) set(ifaces []string, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active, s.ifaces = active, slices.Sorted(slices.Values(ifaces))
	return s.write()
}

// ready opens the shield for an interface index: the classifiers are on it. 0 closes it.
func (s *gkmShield) ready(name string, index int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index[name] == index {
		return nil
	}
	if s.index == nil {
		s.index = map[string]int{}
	}
	s.index[name] = index
	return s.write()
}

func (s *gkmShield) forget(name string) {
	if err := s.ready(name, 0); err != nil {
		slog.Warn("getvpn", "err", err)
	}
}

// gkmEarlier are the policy items of an interface before its group's policy is known, or
// for a group that cannot work: the exceptions, and with them the router's own control
// protocols, so that it can find its way to the key server.
func gkmEarlier(except []cmapBox) []gkmItem {
	var out []gkmItem
	for _, b := range except {
		out = append(out, gkmItem{Box: b, Act: gkmPass})
	}
	for _, x := range gkmControl {
		b := cmapBox{Local: any4, Remote: any4, Proto: x.proto}
		if x.port == 0 {
			out = append(out, gkmItem{Box: b, Act: gkmPass, Local: true})
			continue
		}
		l, r := b, b
		l.LPort, r.RPort = x.port, x.port
		out = append(out, gkmItem{Box: l, Act: gkmPass, Local: true}, gkmItem{Box: r, Act: gkmPass, Local: true})
	}
	return out
}

// what a router needs to have neighbors, addresses and routes
var gkmControl = []struct {
	proto uint8
	port  uint16
}{{89, 0}, {2, 0}, {103, 0}, {112, 0}, {protoTCP, 179}, {protoTCP, 646}, {protoUDP, 646}, {protoUDP, 520}, {protoUDP, 67}, {protoUDP, 68},
	{protoUDP, 1985}, {protoUDP, 3784}, {protoUDP, 3785}, {protoUDP, 4784}}

func (k gkmTEK) String() string {
	return fmt.Sprintf("%08X %s", k.SPI, cmp.Or(k.Suite.String(), "?"))
}
