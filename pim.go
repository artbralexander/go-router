package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// PIM sparse mode (RFC 7761) with IGMPv2/v3 on the receiver side, and the same for IPv6
// with MLD (pim6.go has the differences).
//
// Hello, neighbors and DR election are here; pim_tree.go has the (*,G), (S,G) and
// (S,G,rpt) state, Join/Prune, Register and the kernel's forwarding entries;
// pim_assert.go asserts; pim_rp.go which RP serves a group. One goroutine per instance
// (Run) handles every packet, kernel upcall and timer; events change the state and
// settle() then derives everything else from it once.

// Timers are variables so that tests can run them quickly.
var (
	pimTick          = time.Second
	pimWakeStep      = 10 * time.Millisecond // wakeAt's precision
	pimHelloEvery    = 30 * time.Second
	pimJPEvery       = 60 * time.Second
	pimKeepalive     = 210 * time.Second
	pimRegSuppress   = 60 * time.Second
	pimRegProbe      = 5 * time.Second
	pimPruneDelay    = 3 * time.Second
	igmpQueryEvery   = 125 * time.Second
	igmpMaxResp      = 10 * time.Second
	igmpLastMember   = time.Second
	igmpRobustness   = 2
	pimOverrideDelay = 2500 * time.Millisecond
	pimPollEvery     = 5 * time.Second // how often forwarding counters are read
	pimScanEvery     = 3 * time.Second // how often the interfaces are compared with the kernel's
	pimHelloDelay    = 5 * time.Second // Triggered_Hello_Delay
)

// pimMaxRoutes and igmpMaxGroups bound what strangers can make the router remember.
const (
	pimMaxRoutes  = 100000
	igmpMaxGroups = 10000
)

type PIMConfig struct {
	Interfaces []PIMIfaceConf `json:"interfaces,omitempty"`
	// RPs are static rendezvous points. A group range of "" means 224.0.0.0/4.
	RPs []PIMRPConf `json:"rp_addresses,omitempty"`
	// SSMRange is the source-specific multicast range (default 232.0.0.0/8).
	SSMRange string `json:"ssm_range,omitempty"`
	// JoinPruneInterval in seconds (default 60).
	JoinPruneInterval int `json:"join_prune_interval,omitempty"`
	// KeepaliveTime is how long (S,G) state outlives its data, in seconds (default 210).
	KeepaliveTime int `json:"keepalive_time,omitempty"`
	// SPTThreshold "infinity" keeps last-hop routers on the shared tree; "" or "0"
	// moves them to the source's tree with its first packet.
	SPTThreshold string `json:"spt_threshold,omitempty"`
	// Learned RPs (pim_rp.go)
	BSRCandidate *PIMBSRConf      `json:"bsr_candidate,omitempty"`
	RPCandidates []PIMRPCandConf  `json:"rp_candidates,omitempty"`
	AutoRP       *PIMAutoRPConf   `json:"auto_rp,omitempty"`
	AnycastRP    []PIMAnycastConf `json:"anycast_rp,omitempty"`
	// BidirEnable turns on bidirectional PIM (pim_bidir.go). Without it, bidirectional RPs
	// are ignored, configured and learned ones.
	BidirEnable bool `json:"bidir_enable,omitempty"`

	// AcceptRegister is the access list of sources that may register with this RP.
	AcceptRegister string `json:"accept_register,omitempty"`
	acceptRegister *mcastList
	// GroupLimit bounds the memberships of hosts on all interfaces together.
	GroupLimit int         `json:"group_limit,omitempty"`
	Mroutes    []PIMMroute `json:"mroutes,omitempty"` // ip mroute (pim_mroute.go)
	MSDP       *MSDPConfig `json:"msdp,omitempty"`    // ip msdp (msdp.go)

	// IPv6 only. Enabled is "ipv6 multicast-routing": every IPv6 interface then runs PIM
	// and MLD. Without it the other settings wait.
	Enabled bool `json:"enabled,omitempty"`
	// NoEmbeddedRP: groups that name their RP (RFC 3956) are treated like others.
	NoEmbeddedRP bool `json:"no_embedded_rp,omitempty"`
}

type PIMRPConf struct {
	Address string `json:"address"`
	PIMGroups
	Override bool `json:"override,omitempty"`
	Bidir    bool `json:"bidir,omitempty"` // the groups have a bidirectional tree
}

type PIMIfaceConf struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	// DRPriority defaults to 1.
	DRPriority *int `json:"dr_priority,omitempty"`
	// HelloInterval in seconds (default 30).
	HelloInterval int `json:"hello_interval,omitempty"`
	// IGMPVersion is 2 or 3 (default 3).
	IGMPVersion int `json:"igmp_version,omitempty"`
	// QueryInterval is the IGMP general query interval in seconds (default 125).
	QueryInterval int `json:"igmp_query_interval,omitempty"`
	// MaxResponse is the time hosts have to answer a general query, in seconds (default 10).
	MaxResponse int `json:"igmp_max_response,omitempty"`
	// BSRBorder keeps Bootstrap messages from crossing the interface.
	BSRBorder bool `json:"bsr_border,omitempty"`
	// groups without a host's request, and what hosts may ask for (pim_groups.go)
	Static      []PIMMember `json:"static_groups,omitempty"`
	Join        []PIMMember `json:"join_groups,omitempty"`
	GroupLimit  int         `json:"group_limit,omitempty"`
	LimitExcept string      `json:"group_limit_except,omitempty"`
	AccessGroup string      `json:"access_group,omitempty"`
	// IGMP and MLD proxy (pim_proxy.go): the upstream interface, and on a downstream one
	// its name.
	ProxyService   bool   `json:"proxy_service,omitempty"`
	ProxyTo        string `json:"mroute_proxy,omitempty"`
	access, except *mcastList
	// IPv6: Disabled is "no ipv6 pim", On an explicit "ipv6 pim".
	Disabled bool `json:"disabled,omitempty"`
	On       bool `json:"on,omitempty"`
}

func (c *PIMConfig) validate() error { return c.validateAF(false) }

func (c *PIMConfig) validateAF(v6 bool) error {
	seen := map[string]bool{}
	for _, i := range c.Interfaces {
		if i.Name == "" && i.Address == "" {
			return fmt.Errorf("pim interface needs a name or an address")
		}
		k := i.Name + "/" + i.Address
		if seen[k] {
			return fmt.Errorf("pim interface %s listed twice", ifLabel(i.Name, i.Address))
		}
		seen[k] = true
		if i.IGMPVersion != 0 && i.IGMPVersion != 2 && i.IGMPVersion != 3 {
			return fmt.Errorf("pim interface %s: igmp version must be 2 or 3", ifLabel(i.Name, i.Address))
		}
		if i.DRPriority != nil && *i.DRPriority < 0 {
			return fmt.Errorf("pim interface %s: bad dr priority", ifLabel(i.Name, i.Address))
		}
	}
	for _, rp := range c.RPs {
		a, err := netip.ParseAddr(rp.Address)
		if err != nil || a.Is6() != v6 || v6 && !a.IsGlobalUnicast() {
			return fmt.Errorf("pim rp-address %q is not an %s address", rp.Address, map[bool]string{false: "IPv4", true: "IPv6 unicast"}[v6])
		}
		if err := rp.validate(v6); err != nil {
			return fmt.Errorf("pim rp-address %s: %w", rp.Address, err)
		}
	}
	if err := c.validateRPs(v6); err != nil {
		return err
	}
	if err := c.validateGroups(v6); err != nil {
		return err
	}
	if err := c.validateMroutes(v6); err != nil {
		return err
	}
	if err := c.validateMSDP(v6); err != nil {
		return err
	}
	if err := c.validateProxy(v6); err != nil {
		return err
	}
	if c.SPTThreshold != "" && c.SPTThreshold != "0" && c.SPTThreshold != "infinity" {
		return fmt.Errorf("pim spt-threshold must be 0 or infinity")
	}
	if c.SSMRange != "" {
		if v6 {
			return fmt.Errorf("the IPv6 ssm range is ff3x::/32 and cannot be changed")
		}
		if p, err := netip.ParsePrefix(c.SSMRange); err != nil || !p.Addr().IsMulticast() {
			return fmt.Errorf("bad pim ssm range %q", c.SSMRange)
		}
	}
	return nil
}

// ---------------------------------------------------------------- state

type pimNbr struct {
	addr       netip.Addr
	expires    time.Time
	drPrio     uint32
	hasDRPrio  bool
	genID      uint32
	hasGenID   bool
	up         time.Time
	secondary  []netip.Addr
	hasLAN     bool
	lanDelay   uint16
	overrideMS uint16
	bidir      bool // it announced to be capable of bidirectional PIM
	greeted    bool // it was sent a Hello since it came up: it accepts our Joins
}

type pimIface struct {
	cfg      PIMIfaceConf
	ifc      *ifaceInfo
	nets     []netip.Prefix // every subnet attached to the interface
	conn     pktConn        // PIM, protocol 103
	iconn    pktConn        // IGMP, protocol 2, or MLD
	vif      int
	stopped  atomic.Bool
	gone     bool // removed: nothing may be sent any more
	drPrio   uint32
	genID    uint32
	hello    time.Duration
	nextHel  time.Time
	nbrs     map[netip.Addr]*pimNbr
	dr       netip.Addr
	igmp     *igmpIface
	helloTx  uint64
	helloRx  uint64
	jpTx     uint64
	jpRx     uint64
	assertTx uint64
	assertRx uint64
	dfTx     uint64
	dfRx     uint64
	members  []sgKey             // static and joined groups
	joined   map[sgKey]io.Closer // what the router itself is a member of
	proxied  map[sgKey]io.Closer // joined for the hosts behind us (pim_proxy.go)
	refused  uint64              // memberships the access list or a limit refused
}

// addr is the interface's address in PIM messages: the IPv6 one is link-local.
func (i *pimIface) addr() netip.Addr { return i.ifc.Addr }

func (i *pimIface) isDR() bool { return i.dr == i.addr() }

// attached reports whether a is on one of the interface's subnets.
func (i *pimIface) attached(a netip.Addr) bool {
	for _, n := range i.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func (i *pimIface) owns(a netip.Addr) bool {
	if a == i.ifc.Addr {
		return true
	}
	for _, list := range [][]netip.Prefix{i.ifc.Secondary, i.ifc.Addr6} {
		for _, p := range list {
			if p.Addr() == a {
				return true
			}
		}
	}
	return false
}

func (i *pimIface) holdtime() uint16 { return uint16(min(i.hello.Seconds()*3.5, 65534)) }

// lanDelays are the propagation delay and override interval of the link: the largest
// any router on it announces, or the defaults when one announces none (RFC 7761 4.3.3).
func (i *pimIface) lanDelays() (prop, override time.Duration) {
	prop, override = pimPruneDelay-pimOverrideDelay, pimOverrideDelay
	if prop < 0 {
		prop = 0
	}
	p, o := prop, override
	for _, n := range i.nbrs {
		if !n.hasLAN {
			return prop, override
		}
		p = max(p, time.Duration(n.lanDelay)*time.Millisecond)
		o = max(o, time.Duration(n.overrideMS)*time.Millisecond)
	}
	return p, o
}

func (i *pimIface) pruneDelay() time.Duration {
	p, o := i.lanDelays()
	return p + o
}

func (i *pimIface) overrideInterval() time.Duration {
	_, o := i.lanDelays()
	return max(o, time.Millisecond)
}

type pimRx struct {
	ifc      *pimIface
	igmp     bool
	auto     bool // Auto-RP
	data     []byte
	src, dst netip.Addr
}

// pimUniConn sends unicast PIM messages from a chosen address (invalid: the kernel's choice).
type pimUniConn interface {
	SendFrom(from, to netip.Addr, pkt []byte) error
	Close() error
}

type PIM struct {
	mu     sync.Mutex
	cfg    *PIMConfig
	v6     bool   // PIM for IPv6, with MLD
	vrf    string // "" is the default table
	rid    netip.Addr
	mrib   *MainRIB
	log    *slog.Logger
	ctx    context.Context
	rx     chan pimRx
	rnd    *rand.Rand
	ifaces []*pimIface
	byName map[string]*pimIface
	byVif  map[int]*pimIface
	core   *pimIface // the way to other PEs (pim_core.go), not in ifaces
	mr     mrouteDP
	regVif int

	// questions to the kernel that nothing waits for, see pim_late.go
	links     lateIfaces[pimIfKey, pimSocks]
	owns      late[struct{}, map[netip.Addr]bool]
	autoOpens late[*pimIface, autoOpened]

	// test hooks
	resolve    func(name, addr string) (*ifaceInfo, error)
	openPIM    func(*ifaceInfo) (pktConn, error)
	openIGMP   func(*ifaceInfo) (pktConn, error)
	openUni    func() (pimUniConn, error)
	openAuto   func(*ifaceInfo) (autoRPConn, error)
	lookup     func(netip.Addr) (Route, bool)
	joinGroup  func(ifc *ifaceInfo, g, s netip.Addr) (io.Closer, error)
	localAddrs func() map[netip.Addr]bool                  // the addresses of this routing table's interfaces
	sendRaw    func(from, to netip.Addr, pkt []byte) error // unicast PIM; nil = a raw socket

	rps       []pimRP
	bsr       bsrState
	auto      autoRPState
	msdp      msdpState
	ssm       netip.Prefix
	own       map[netip.Addr]bool
	stars     map[netip.Addr]*pimStar
	sgs       map[sgKey]*pimSG
	mfc       map[sgKey]mfcEntry
	asserts   map[asKey]*pimAssertState
	sent      map[jpEntry]jpKey // the Joins and Prunes the upstream neighbors have
	overrides map[jpEntry]jpOverride
	df        map[netip.Addr]*dfRP // elections per bidirectional RP address
	rawUni    pimUniConn
	coreView  *pimCoreView
	coreTell  func(*pimCoreDemand)
	demand    *pimCoreDemand // the last one told
	regTx     uint64
	regRx     uint64

	dirty    bool // settle() has work
	bidirWas bool // what the last Hellos said
	nextJP   time.Time
	nextPoll time.Time
	nextScan time.Time
	fullNote time.Time
	notReady map[string]string // interfaces that cannot run yet, and why
	wake     *time.Timer
	wakes    map[int64]bool // times the run loop has to look at the timers, in pimWakeStep
}

func newPIM(cfg *PIMConfig, rid netip.Addr, mrib *MainRIB) (*PIM, error) {
	return newPIMAF(false, cfg, rid, mrib)
}

func newPIMAF(v6 bool, cfg *PIMConfig, rid netip.Addr, mrib *MainRIB) (*PIM, error) {
	if err := cfg.validateAF(v6); err != nil {
		return nil, err
	}
	p := &PIM{
		v6: v6, rid: rid, mrib: mrib, log: slog.With("proto", "pim"),
		rx: make(chan pimRx, 512), rnd: rand.New(rand.NewSource(time.Now().UnixNano())),
		byName: map[string]*pimIface{}, byVif: map[int]*pimIface{}, regVif: -1,
		openPIM: openPIMSocket, openIGMP: openIGMPSocket, joinGroup: openGroupMember,
		stars: map[netip.Addr]*pimStar{}, sgs: map[sgKey]*pimSG{}, mfc: map[sgKey]mfcEntry{},
		asserts: map[asKey]*pimAssertState{}, sent: map[jpEntry]jpKey{}, overrides: map[jpEntry]jpOverride{},
		df:       map[netip.Addr]*dfRP{},
		notReady: map[string]string{}, wake: time.NewTimer(time.Hour), wakes: map[int64]bool{},
	}
	p.bsr, p.auto, p.openAuto = newBSRState(), newAutoRPState(), openAutoRPSocket
	p.msdp = newMSDPState()
	p.openUni = func() (pimUniConn, error) { return openPIMUnicast(p.vrf) }
	if v6 {
		p.log = slog.With("proto", "pim6")
		p.openPIM, p.openIGMP, p.openAuto = openPIM6Socket, openMLDSocket, nil
		p.openUni = func() (pimUniConn, error) { return openPIM6Unicast(p.vrf) }
	}
	p.onlyIfaces(nil)
	p.setConfig(cfg)
	p.lookup = func(a netip.Addr) (Route, bool) {
		if p.mrib == nil {
			return Route{}, false
		}
		return p.mrib.Lookup(a)
	}
	return p, nil
}

// onlyIfaces limits the instance to the interfaces keep accepts (nil: all).
func (p *PIM) onlyIfaces(keep func(string) bool) {
	p.resolve = func(name, addr string) (*ifaceInfo, error) {
		if p.v6 {
			return resolvePIM6(name, keep)
		}
		info, err := resolveIfaceIn(name, addr, keep)
		if err == nil && !linkRunning(info.Name) {
			return nil, fmt.Errorf("%s is down", info.Name)
		}
		return info, err
	}
	p.localAddrs = func() map[netip.Addr]bool { return kernelAddrs(keep) }
}

// linkRunning: the interface is up and has a carrier.
func linkRunning(name string) bool {
	ifc, err := net.InterfaceByName(name)
	return err == nil && ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
}

// kernelAddrs lists the addresses of the interfaces keep accepts (nil: all).
func kernelAddrs(keep func(string) bool) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifs {
		if keep != nil && !keep(ifc.Name) {
			continue
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if x, err := netip.ParsePrefix(a.String()); err == nil {
				out[x.Addr().Unmap()] = true
			}
		}
	}
	return out
}

// setConfig takes over the settings of the instance; the interfaces follow in scan.
func (p *PIM) setConfig(cfg *PIMConfig) {
	p.cfg = cfg
	p.ssm = netip.MustParsePrefix("232.0.0.0/8")
	if cfg.SSMRange != "" {
		p.ssm = netip.MustParsePrefix(cfg.SSMRange)
	}
	if p.v6 {
		p.ssm = netip.MustParsePrefix("ff30::/12") // shown; isSSM has the exact rule
	}
	p.rps = cfg.staticRPs(p.v6)
	p.msdp.change = true
}

// Reconfigure moves a running instance to cfg. Interfaces and trees that the change
// does not concern keep forwarding.
func (p *PIM) Reconfigure(cfg *PIMConfig, rid netip.Addr) error {
	if err := cfg.validateAF(p.v6); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rid = rid
	p.setConfig(cfg)
	p.auto.nextAnn, p.auto.nextDisc = time.Time{}, time.Time{}
	p.recheckRegisters()
	p.scanIfaces(time.Now())
	p.settle()
	return nil
}

func (p *PIM) allRouters() netip.Addr {
	if p.v6 {
		return allPIMRouters6
	}
	return allPIMRouters
}

func (p *PIM) anyAddr() netip.Addr {
	if p.v6 {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

func (p *PIM) jpEvery() time.Duration {
	if p.cfg.JoinPruneInterval > 0 {
		return time.Duration(p.cfg.JoinPruneInterval) * time.Second
	}
	return pimJPEvery
}

func (p *PIM) keepalive() time.Duration {
	if p.cfg.KeepaliveTime > 0 {
		return time.Duration(p.cfg.KeepaliveTime) * time.Second
	}
	return pimKeepalive
}

// sptNever: "spt-threshold infinity" keeps receivers of g on the shared tree.
func (p *PIM) sptNever(netip.Addr) bool { return p.cfg.SPTThreshold == "infinity" }

func (p *PIM) isSSM(g netip.Addr) bool {
	if p.v6 {
		return ssmGroup6(g)
	}
	return p.ssm.Contains(g)
}

// isLocal reports whether a is one of our addresses.
func (p *PIM) isLocal(a netip.Addr) bool {
	if a == p.rid || p.own[a] {
		return true
	}
	for _, i := range p.ifaces {
		if i.owns(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- run loop

// wakeAt makes the run loop look at the timers at t; the regular tick is too coarse for
// some of them. Every time asked for is kept, in steps of pimWakeStep: one that got lost
// because an earlier one was pending would wait for the tick, and an override that late
// comes after the upstream router has stopped forwarding.
func (p *PIM) wakeAt(t time.Time) {
	k := sinceStart(t)/int64(pimWakeStep) + 1
	if p.wakes[k] {
		return
	}
	p.wakes[k] = true
	p.armWake()
}

// armWake sets the timer for the first time still to come.
func (p *PIM) armWake() {
	if len(p.wakes) == 0 {
		return
	}
	first := slices.Min(slices.Collect(maps.Keys(p.wakes)))
	p.wake.Reset(max(time.Until(processStart.Add(time.Duration(first)*pimWakeStep)), 0))
}

// woken forgets the times that have come and sets the timer for the next one.
func (p *PIM) woken(now time.Time) {
	n := sinceStart(now) / int64(pimWakeStep)
	maps.DeleteFunc(p.wakes, func(k int64, _ bool) bool { return k <= n })
	p.armWake()
}

func (p *PIM) Run(ctx context.Context, dp mrouteDP) error {
	p.mu.Lock()
	p.ctx = ctx
	p.mr = newLateMroute(dp, p.log)
	p.regVif = maxVIFs - 1
	if err := p.mr.AddVIF(p.regVif, &ifaceInfo{Name: "pimreg"}, true); err != nil {
		p.log.Warn("register vif", "err", err)
		p.regVif = -1
	}
	p.scanIfaces(time.Now())
	p.timers(time.Now())
	p.mu.Unlock()
	ev := dp.Events()
	tick := time.NewTicker(pimTick)
	defer tick.Stop()
	var ribCh <-chan struct{}
	if p.mrib != nil {
		ribCh = p.mrib.Subscribe()
		defer p.mrib.Unsubscribe(ribCh)
	}
	for {
		select {
		case <-ctx.Done():
			p.mu.Lock()
			p.bsrGoodbye(time.Now())
			p.msdpStop()
			for _, c := range p.auto.conns {
				lateClose(c)
			}
			for len(p.ifaces) > 0 {
				p.removeIface(p.ifaces[0], "stopped")
			}
			if p.rawUni != nil {
				p.rawUni.Close()
				p.rawUni = nil
			}
			p.links.keep(nil)
			p.autoOpens.forget(nil, autoOpened.close)
			if p.core != nil {
				p.dropCore()
			}
			mr := p.mr
			p.mu.Unlock()
			mr.Close()
			return nil
		case r := <-p.rx:
			p.mu.Lock()
			p.handle(r)
			// one settle for everything that is waiting
			for n := 0; n < 256; n++ {
				select {
				case r = <-p.rx:
					p.handle(r)
					continue
				case e := <-ev:
					p.upcall(e)
					continue
				default:
				}
				break
			}
		case e := <-ev:
			p.mu.Lock()
			p.upcall(e)
		case e := <-p.msdp.ev:
			p.mu.Lock()
			p.msdpHandle(e)
		case <-ribCh:
			p.mu.Lock()
			p.recompute()
		case <-p.wake.C:
			p.mu.Lock()
			now := time.Now()
			p.woken(now)
			p.treeTimers(now)
		case <-tick.C:
			p.mu.Lock()
			p.timers(time.Now())
		}
		if p.dirty {
			p.settle()
		}
		p.mu.Unlock()
	}
}

func (p *PIM) handle(r pimRx) {
	switch {
	case r.ifc.gone:
	case r.auto:
		p.autoReceive(r)
	case r.igmp:
		p.igmpReceive(r)
	default:
		p.receive(r)
	}
}

// scanIfaces brings the running interfaces in line with the configuration and the
// kernel: one that vanished, went down or changed its address is taken out, and comes
// back when it can run again.
func (p *PIM) scanIfaces(now time.Time) {
	p.nextScan = now.Add(pimScanEvery)
	p.links.keep(func(k pimIfKey) bool {
		return slices.ContainsFunc(p.cfg.Interfaces, func(ic PIMIfaceConf) bool { return ic.Name == k.name && ic.Address == k.addr })
	})
	if own, ok := p.owns.ask(struct{}{}, p.localAddrs); ok && !maps.Equal(own, p.own) {
		p.own = own
		p.recompute()
	} else if !ok {
		p.nextScan = now // at the next tick
	}
	conf := func(i *pimIface) *PIMIfaceConf {
		for k := range p.cfg.Interfaces {
			if ic := &p.cfg.Interfaces[k]; ic.Name == i.cfg.Name && ic.Address == i.cfg.Address {
				return ic
			}
		}
		return nil
	}
	for _, i := range slices.Clone(p.ifaces) {
		if conf(i) == nil {
			p.removeIface(i, "not configured")
		}
	}
	for _, ic := range p.cfg.Interfaces {
		var cur *pimIface
		for _, i := range p.ifaces {
			if i.cfg.Name == ic.Name && i.cfg.Address == ic.Address {
				cur = i
			}
		}
		label := ifLabel(ic.Name, ic.Address)
		key, resolve := pimIfKey{ic.Name, ic.Address}, p.resolver(ic.Name, ic.Address)
		if cur != nil {
			info, err := p.links.look(key, resolve)
			if err == errNotYet {
				p.setIfaceConf(cur, ic, now)
				continue
			}
			if err == nil && info.Index == cur.ifc.Index && info.Addr == cur.ifc.Addr && (p.v6 || slices.Equal(p.netsOf(info), cur.nets)) {
				if nets := p.netsOf(info); !slices.Equal(nets, cur.nets) || p.v6 && !slices.Equal(info.Addr6, cur.ifc.Addr6) {
					cur.nets, cur.nextHel = nets, now // another global address
					p.recompute()
				}
				cur.ifc.Secondary, cur.ifc.Addr6 = info.Secondary, info.Addr6
				p.setIfaceConf(cur, ic, now)
				continue
			}
			why := "address or device changed"
			if err != nil {
				why = err.Error()
			}
			p.removeIface(cur, why)
		}
		info, socks, err := p.links.open(key, resolve, p.openSocks())
		if err == errNotYet {
			p.nextScan = now // at the next tick
			continue
		}
		if err == nil {
			err = p.addIface(ic, info, socks)
		}
		switch {
		case err == nil:
			delete(p.notReady, label)
		case p.notReady[label] != err.Error():
			p.notReady[label] = err.Error()
			p.log.Warn("interface not ready", "if", label, "err", err)
		}
	}
}

// netsOf lists the subnets on an interface, in the instance's address family.
func (p *PIM) netsOf(info *ifaceInfo) []netip.Prefix {
	if p.v6 {
		var out []netip.Prefix
		for _, a := range info.Addr6 {
			if n := a.Masked(); !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
		return out
	}
	return append([]netip.Prefix{info.Prefix}, info.secondaryNets()...)
}

// addIface starts an interface, which owns the sockets from then on.
func (p *PIM) addIface(ic PIMIfaceConf, info *ifaceInfo, socks pimSocks) (err error) {
	defer func() {
		if err != nil {
			lateClose(socks)
		}
	}()
	if p.byName[info.Name] != nil {
		return fmt.Errorf("%s runs already", info.Name)
	}
	vif := p.freeVIF()
	if vif < 0 {
		return fmt.Errorf("too many interfaces for the kernel (%d)", maxVIFs-1)
	}
	conn, iconn := socks.pim, socks.igmp
	i := &pimIface{cfg: ic, ifc: info, nets: p.netsOf(info), conn: conn, iconn: iconn, vif: vif,
		genID: p.rnd.Uint32(), nbrs: map[netip.Addr]*pimNbr{}, dr: info.Addr, igmp: newIGMPIface(ic)}
	i.drPrio, i.hello = ic.drPriority(), ic.helloEvery()
	if err := p.mr.AddVIF(i.vif, info, false); err != nil {
		return fmt.Errorf("add vif: %w", err)
	}
	p.ifaces = append(p.ifaces, i)
	p.byName[info.Name] = i
	p.byVif[i.vif] = i
	go p.recvLoop(p.ctx, i, conn, false)
	go p.recvLoop(p.ctx, i, iconn, true)
	i.nextHel = time.Now()
	p.followMembers(i)
	p.log.Info("interface up", "if", info.Name, "addr", info.Addr, "vif", i.vif, "dr-priority", i.drPrio)
	p.recompute()
	return nil
}

func (ic *PIMIfaceConf) drPriority() uint32 {
	if ic.DRPriority != nil {
		return uint32(*ic.DRPriority)
	}
	return 1
}

func (ic *PIMIfaceConf) helloEvery() time.Duration {
	if ic.HelloInterval > 0 {
		return time.Duration(ic.HelloInterval) * time.Second
	}
	return pimHelloEvery
}

// setIfaceConf applies changed settings to a running interface.
func (p *PIM) setIfaceConf(i *pimIface, ic PIMIfaceConf, now time.Time) {
	if reflect.DeepEqual(i.cfg, ic) {
		return
	}
	i.cfg = ic
	i.drPrio, i.hello = ic.drPriority(), ic.helloEvery()
	i.nextHel = now
	i.igmp.configure(ic)
	p.followMembers(i)
	p.followProxy(i)
	for g, grp := range i.igmp.groups {
		if grp.exclude && !ic.access.permits(netip.Addr{}, g) {
			delete(i.igmp.groups, g)
		}
		for s := range grp.srcs {
			if !ic.access.permits(s, g) {
				delete(grp.srcs, s)
			}
		}
	}
	p.electDR(i)
	p.recompute()
}

// removeIface takes an interface and every trace of it out of the trees.
func (p *PIM) removeIface(i *pimIface, why string) {
	p.sendHello(i, 0) // goodbye: the neighbors elect a new DR at once
	i.gone = true
	i.stopped.Store(true)
	lateClose(pimSocks{i.conn, i.iconn})
	i.leaveGroups()
	_ = p.mr.DelVIF(i.vif)
	p.ifaces = slices.DeleteFunc(p.ifaces, func(x *pimIface) bool { return x == i })
	delete(p.byName, i.ifc.Name)
	delete(p.byVif, i.vif)
	for _, d := range p.df {
		delete(d.ifs, i)
	}
	for _, s := range p.stars {
		delete(s.down, i)
		delete(s.oifUp, i)
	}
	for _, sg := range p.sgs {
		delete(sg.down, i)
		delete(sg.rptPrune, i)
		delete(sg.oifUp, i)
	}
	for k := range p.asserts {
		if k.ifc == i {
			delete(p.asserts, k)
		}
	}
	for e, to := range p.sent {
		if to.ifc == i {
			delete(p.sent, e)
		}
	}
	for e, o := range p.overrides {
		if o.to.ifc == i {
			delete(p.overrides, e)
		}
	}
	p.log.Info("interface down", "if", i.ifc.Name, "reason", why)
	p.recompute()
}

func (p *PIM) recvLoop(ctx context.Context, i *pimIface, c pktConn, igmp bool) {
	buf := make([]byte, 65536)
	for {
		data, src, dst, err := c.Recv(buf)
		if err != nil {
			if ctx.Err() == nil && !i.stopped.Load() {
				p.log.Warn("recv", "if", i.ifc.Name, "err", err)
			}
			return
		}
		select {
		case p.rx <- pimRx{ifc: i, igmp: igmp, data: append([]byte(nil), data...), src: src, dst: dst}:
		case <-ctx.Done():
			return
		}
	}
}

// ---------------------------------------------------------------- hello and neighbors

func (p *PIM) sendHello(i *pimIface, hold uint16) {
	if i.cfg.ProxyService {
		return
	}
	h := &pimHelloMsg{Holdtime: hold, DRPriority: i.drPrio, HasDRPrio: true, GenID: i.genID, HasGenID: true,
		HasLAN: true, LANDelay: uint16((pimPruneDelay - pimOverrideDelay) / time.Millisecond), OverrideMS: uint16(pimOverrideDelay / time.Millisecond)}
	h.Bidir = p.bidirOn()
	more := i.ifc.Secondary
	if p.v6 {
		more = i.ifc.Addr6 // next hops of routes may be any of them
	}
	for _, s := range more {
		h.Secondary = append(h.Secondary, s.Addr())
	}
	p.multicastPIM(i, h.encode())
	i.helloTx++
	for _, n := range i.nbrs {
		n.greeted = hold > 0
	}
}

func (p *PIM) receive(r pimRx) {
	if !r.src.IsValid() || r.ifc.owns(r.src) {
		return
	}
	typ, body, err := p.parse(r)
	if err != nil {
		p.log.Debug("bad pim packet", "if", r.ifc.ifc.Name, "src", r.src, "err", err)
		return
	}
	switch typ {
	case pimHello:
		h, err := parsePIMHello(body)
		if err == nil && r.dst.IsMulticast() && !r.ifc.cfg.ProxyService {
			p.recvHello(r.ifc, r.src, h)
		}
		return
	case pimRegister:
		if m, err := parsePIMRegister(body); err == nil {
			p.recvRegister(r.src, r.dst, m)
		}
		return
	case pimCandRP:
		if m, err := parseCRPAdv(body); err == nil && !r.dst.IsMulticast() {
			p.recvCRPAdv(m, time.Now())
		}
		return
	case pimRegisterStop:
		if g, s, err := parsePIMRegisterStop(body); err == nil {
			p.recvRegisterStop(g, s)
		}
		return
	}
	// the other messages are link-local and only count from a neighbor (RFC 7761 4.3.1)
	if r.ifc.nbrs[r.src] == nil {
		p.log.Debug("pim packet from a router that sent no hello", "if", r.ifc.ifc.Name, "src", r.src, "type", typ)
		return
	}
	switch typ {
	case pimJoinPrune:
		if m, err := parsePIMJoinPrune(body); err == nil {
			r.ifc.jpRx++
			p.recvJoinPrune(r.ifc, r.src, m)
		}
	case pimBootstrap:
		p.recvBSM(r.ifc, r.src, r.dst, r.data[1], body)
	case pimDFElection:
		if m, err := parsePIMDF(r.data[1], body); err == nil {
			p.recvDF(r.ifc, r.src, m)
		}
	case pimAssert:
		if m, err := parsePIMAssert(body); err == nil {
			p.recvAssert(r.ifc, r.src, m)
		}
	}
}

func (p *PIM) recvHello(i *pimIface, src netip.Addr, h *pimHelloMsg) {
	i.helloRx++
	now := time.Now()
	n := i.nbrs[src]
	if h.Holdtime == 0 {
		if n != nil {
			p.nbrDown(i, n, "goodbye")
		}
		return
	}
	isNew := n == nil
	genChanged := n != nil && (h.HasGenID != n.hasGenID || n.genID != h.GenID)
	if isNew {
		n = &pimNbr{addr: src, up: now}
		i.nbrs[src] = n
	}
	if h.Holdtime == 0xffff {
		n.expires = now.Add(100 * 365 * 24 * time.Hour)
	} else {
		n.expires = now.Add(time.Duration(h.Holdtime) * time.Second)
	}
	n.drPrio, n.hasDRPrio, n.genID, n.hasGenID = h.DRPriority, h.HasDRPrio, h.GenID, h.HasGenID
	n.hasLAN, n.lanDelay, n.overrideMS = h.HasLAN, h.LANDelay, h.OverrideMS
	if !slices.Equal(n.secondary, h.Secondary) {
		n.secondary = h.Secondary
		p.recompute() // a next hop may be one of them
	}
	if isNew {
		p.log.Info("neighbor up", "if", i.ifc.Name, "nbr", src)
	}
	if genChanged {
		p.log.Info("neighbor restarted", "if", i.ifc.Name, "nbr", src)
		n.greeted = false
		p.dropAsserts(i, src)
		p.forgetSent(i, src) // it lost our Joins: send them again
		p.dfNbrLost(i, src)
	}
	if h.Bidir != n.bidir || isNew {
		n.bidir = h.Bidir
		if !h.Bidir && len(p.df) > 0 {
			p.log.Warn("neighbor without bidirectional PIM: it may lose or loop packets of bidirectional groups", "if", i.ifc.Name, "nbr", src)
		}
	}
	if isNew || genChanged {
		// answer promptly so that it learns about us (RFC 7761 4.3.1)
		if at := now.Add(time.Duration(p.rnd.Int63n(int64(pimHelloDelay)))); at.Before(i.nextHel) {
			i.nextHel = at
		}
		p.primeNeighbor(i, n)
		p.dfNbrNew(i)
		p.recompute()
	}
	p.electDR(i)
}

// forgetSent drops the record of what a neighbor was sent.
func (p *PIM) forgetSent(i *pimIface, nbr netip.Addr) {
	for e, to := range p.sent {
		if to.ifc == i && to.nbr == nbr {
			delete(p.sent, e)
		}
	}
}

func (p *PIM) nbrDown(i *pimIface, n *pimNbr, why string) {
	delete(i.nbrs, n.addr)
	p.log.Info("neighbor down", "if", i.ifc.Name, "nbr", n.addr, "reason", why)
	p.dropAsserts(i, n.addr)
	p.forgetSent(i, n.addr)
	p.dfNbrLost(i, n.addr)
	p.electDR(i)
	p.recompute()
}

// electDR picks the designated router: highest priority when every router
// advertises one, otherwise highest address (RFC 7761 4.3.2).
func (p *PIM) electDR(i *pimIface) {
	all := true
	for _, n := range i.nbrs {
		if !n.hasDRPrio {
			all = false
		}
	}
	best, bestPrio := i.addr(), i.drPrio
	for a, n := range i.nbrs {
		better := false
		switch {
		case all && n.drPrio != bestPrio:
			better = n.drPrio > bestPrio
		default:
			better = a.Compare(best) > 0
		}
		if better {
			best, bestPrio = a, n.drPrio
		}
	}
	if best != i.dr {
		old := i.dr
		i.dr = best
		p.log.Info("designated router", "if", i.ifc.Name, "dr", best, "was", old, "self", best == i.addr())
		p.recompute()
	}
}

// nbrFor returns the PIM neighbor with the given address (primary or secondary).
func (i *pimIface) nbrFor(a netip.Addr) *pimNbr {
	if n := i.nbrs[a]; n != nil {
		return n
	}
	for _, n := range i.nbrs {
		for _, s := range n.secondary {
			if s == a {
				return n
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- timers

func (p *PIM) timers(now time.Time) {
	p.lateRefusals()
	if !now.Before(p.nextScan) {
		p.scanIfaces(now)
	}
	if p.cfg.BidirEnable != p.bidirWas { // the neighbors learn it from a Hello
		p.bidirWas = p.cfg.BidirEnable
		for _, i := range p.ifaces {
			i.nextHel = now
		}
	}
	for _, i := range p.ifaces {
		if now.After(i.nextHel) || now.Equal(i.nextHel) {
			p.sendHello(i, i.holdtime())
			i.nextHel = now.Add(i.hello)
		}
		var dead []*pimNbr
		for _, n := range i.nbrs {
			if now.After(n.expires) {
				dead = append(dead, n)
			}
		}
		for _, n := range dead {
			p.nbrDown(i, n, "holdtime expired")
		}
		p.igmpTimers(i, now)
	}
	p.bsrTimers(now)
	p.autoTimers(now)
	p.msdpTimers(now)
	p.treeTimers(now)
	if now.After(p.nextJP) {
		if p.dirty {
			p.settle()
		}
		p.syncUpstream(now, true)
		p.nextJP = now.Add(p.jpEvery())
	}
}

// ---------------------------------------------------------------- status

type PIMNeighborStatus struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Uptime    string `json:"uptime"`
	Expires   string `json:"expires"`
	DRPrio    uint32 `json:"dr_priority"`
	GenID     uint32 `json:"generation_id"`
	Bidir     bool   `json:"bidir_capable,omitempty"`
}

type PIMIfaceStatus struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	DR          string `json:"dr"`
	DRPriority  uint32 `json:"dr_priority"`
	Neighbors   int    `json:"neighbors"`
	HelloTx     uint64 `json:"hello_tx"`
	HelloRx     uint64 `json:"hello_rx"`
	JoinPruneTx uint64 `json:"join_prune_tx"`
	JoinPruneRx uint64 `json:"join_prune_rx"`
	AssertTx    uint64 `json:"assert_tx,omitempty"`
	AssertRx    uint64 `json:"assert_rx,omitempty"`
	DFTx        uint64 `json:"df_election_tx,omitempty"`
	DFRx        uint64 `json:"df_election_rx,omitempty"`
	HelloEvery  int    `json:"hello_interval,omitempty"`
	IGMPVersion int    `json:"igmp_version"`
	Querier     string `json:"igmp_querier"`
	States      int    `json:"igmp_states,omitempty"`
	GroupLimit  int    `json:"igmp_limit,omitempty"`
	Refused     uint64 `json:"igmp_refused,omitempty"`  // by the limit or the access list
	Proxy       bool   `json:"proxy_service,omitempty"` // upstream interface of the IGMP or MLD proxy
	// Proxied are the groups it joined there; a source is written as (S,G).
	Proxied []string `json:"proxy_joined,omitempty"`
}

type PIMStatus struct {
	Interfaces []PIMIfaceStatus    `json:"interfaces"`
	Neighbors  []PIMNeighborStatus `json:"neighbors"`
	RPs        []PIMRPStatus       `json:"rps"`
	SSMRange   string              `json:"ssm_range"`
	EmbeddedRP bool                `json:"embedded_rp,omitempty"` // IPv6: RPs named by group addresses are used
	Groups     []IGMPGroupStatus   `json:"igmp_groups"`
	Mroutes    []MrouteStatus      `json:"mroutes"`
	Asserts    []PIMAssertStatus   `json:"asserts,omitempty"`
	Bidir      bool                `json:"bidir_enabled,omitempty"`
	Forwarders []PIMDFStatus       `json:"designated_forwarders,omitempty"`
	BSR        *PIMBSRStatus       `json:"bsr,omitempty"`
	NotReady   map[string]string   `json:"not_ready,omitempty"`
	Static     []PIMMroute         `json:"static_mroutes,omitempty"`
	RegisterTx uint64              `json:"register_tx,omitempty"`
	RegisterRx uint64              `json:"register_rx,omitempty"`
}

func (p *PIM) Status() PIMStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	st := PIMStatus{SSMRange: p.ssm.String(), Asserts: p.assertStatus(now), RegisterTx: p.regTx, RegisterRx: p.regRx}
	st.Static = p.cfg.sortedMroutes()
	st.Bidir, st.Forwarders = p.bidirOn(), p.dfStatus(now)
	if len(p.notReady) > 0 {
		st.NotReady = maps.Clone(p.notReady)
	}
	if p.v6 {
		st.SSMRange, st.EmbeddedRP = "ff3x::/32", !p.cfg.NoEmbeddedRP
	}
	st.RPs, st.BSR = p.rpStatus(now), p.bsrStatus(now)
	for _, i := range p.ifaces {
		is := PIMIfaceStatus{Name: i.ifc.Name, Address: i.ifc.Addr.String(), DR: i.dr.String(), DRPriority: i.drPrio,
			Neighbors: len(i.nbrs), HelloTx: i.helloTx, HelloRx: i.helloRx, JoinPruneTx: i.jpTx, JoinPruneRx: i.jpRx,
			AssertTx: i.assertTx, AssertRx: i.assertRx, DFTx: i.dfTx, DFRx: i.dfRx, HelloEvery: int(i.hello.Seconds()),
			IGMPVersion: p.hostVersion(i.igmp.version), Querier: i.igmp.querierAddr(i.ifc.Addr).String(),
			States: i.states(), GroupLimit: i.cfg.GroupLimit, Refused: i.refused}
		p.proxyStatus(i, &is)
		st.Interfaces = append(st.Interfaces, is)
		for _, n := range i.nbrs {
			st.Neighbors = append(st.Neighbors, PIMNeighborStatus{Interface: i.ifc.Name, Address: n.addr.String(),
				Uptime: now.Sub(n.up).Round(time.Second).String(), Expires: n.expires.Sub(now).Round(time.Second).String(),
				DRPrio: n.drPrio, GenID: n.genID, Bidir: n.bidir})
		}
		for _, g := range i.igmp.status(i.ifc.Name, now) {
			g.Version = p.hostVersion(g.Version)
			st.Groups = append(st.Groups, g)
		}
		st.Groups = append(st.Groups, p.memberStatus(i)...)
	}
	sort.Slice(st.Neighbors, func(a, b int) bool {
		if st.Neighbors[a].Interface != st.Neighbors[b].Interface {
			return st.Neighbors[a].Interface < st.Neighbors[b].Interface
		}
		return st.Neighbors[a].Address < st.Neighbors[b].Address
	})
	st.Mroutes = p.mrouteStatus(now)
	return st
}
