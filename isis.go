package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ============================================================================
// IS-IS (ISO 10589 / RFC 1195, RFC 5305, RFC 5308): Level-1 and Level-2,
// point-to-point (RFC 5303 three-way handshake) and broadcast circuits with
// DIS election and pseudonodes, wide and narrow metrics, LSP fragmentation,
// authentication (RFC 1195, 5304, 5310), overload bit, attached bit and
// route leaking. Files: isis.go (state, timers, helpers), isis_adj.go
// (hellos, adjacencies, DIS), isis_lsp.go (flooding, origination),
// isis_spf.go, isis_auth.go, isis_status.go.
// ============================================================================

const (
	isisLANHello1 = 15
	isisLANHello2 = 16
	isisP2PHello  = 17
	isisL1LSP     = 18
	isisL2LSP     = 20
	isisL1CSNP    = 24
	isisL2CSNP    = 25
	isisL1PSNP    = 26
	isisL2PSNP    = 27

	tlvAreaAddr   = 1
	tlvISReachOld = 2
	tlvISNeighbor = 6
	tlvPadding    = 8
	tlvLSPEntries = 9
	tlvExtISReach = 22
	tlvIPIntReach = 128
	tlvProtocols  = 129
	tlvIPExtReach = 130
	tlvIPIfAddr   = 132
	tlvExtIPReach = 135
	tlvHostname   = 137
	tlvIPv6IfAddr = 232
	tlvIPv6Reach  = 236
	tlvP2P3Way    = 240

	isisHelloInt   = 3
	isisHelloMult  = 10
	isisLSPLife    = 1200
	isisLSPRefresh = 900
	isisLSPMTU     = 1492
	isisCSNPInt    = 10
	isisMTU        = 1497

	adjDown = 2
	adjInit = 1
	adjUp   = 0
)

var (
	allISs     = net.HardwareAddr{0x09, 0x00, 0x2b, 0x00, 0x00, 0x05}
	allL1ISs   = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x14}
	allL2ISs   = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x15}
	adjStateNm = map[int]string{adjUp: "Up", adjInit: "Initializing", adjDown: "Down"}
)

// frameConn is a per-interface link-layer socket.
type frameConn interface {
	Send(dst net.HardwareAddr, pdu []byte) error
	Recv(buf []byte) ([]byte, net.HardwareAddr, error)
	Close() error
}

type sysID [6]byte
type lspID [8]byte
type isisNode [7]byte

func (s sysID) String() string {
	h := hex.EncodeToString(s[:])
	return h[0:4] + "." + h[4:8] + "." + h[8:12]
}

func (l lspID) String() string {
	var s sysID
	copy(s[:], l[:6])
	return fmt.Sprintf("%s.%02x-%02x", s, l[6], l[7])
}

func (n isisNode) sys() sysID { var s sysID; copy(s[:], n[:6]); return s }

func (n isisNode) String() string {
	return fmt.Sprintf("%s.%02x", n.sys(), n[6])
}

func nodeOf(s sysID, pn byte) isisNode {
	var n isisNode
	copy(n[:], s[:])
	n[6] = pn
	return n
}

// isisLevel is the link-state database and results of one level.
type isisLevel struct {
	srv6Nets map[netip.Prefix]bool // locators of the other routers (srv6_isis.go)
	srv6Topo []srv6TopoNode        // the routers with their SIDs (srte_srv6.go)
	n        int
	lsdb     map[lspID]*isisLSP
	seqs     map[lspID]uint32 // highest sequence number used for our own fragments
	ownAt    time.Time
	dirty    bool
	spfDirty bool
	spfAt    time.Time
	spfRuns  int
	auth     *ISISAuth
	routes   map[netip.Prefix]*Route
	auto     map[netip.Prefix]*Route // the same with traffic engineering tunnels (te_auto.go)
	leakUp   map[netip.Prefix]uint32 // L1 routes the L2 LSP advertises
	tree     map[isisNode]*isisVertex
	attached bool                   // L1: a reachable router has the ATT bit; L2: another area is reachable
	down     map[netip.Prefix]bool  // routes learned with the up/down bit set
	sr       *isisSRLevel           // segment routing (sr_isis.go)
	flex     *flexArea              // flexible algorithms (flexalgo_isis.go)
	flexFull bool                   // warned: too many SIDs for one prefix
	flexLocs map[netip.Prefix]uint8 // the algorithm of each locator (srv6_flex.go)
	lfa      *lfaResult             // fast-reroute, of the last SPF run (igp_lfa_proto.go)

	tree6     map[isisNode]*isisVertex // the IPv6 topology's, with multi-topology (isis_mt.go)
	attached6 bool                     // L2: another area is reachable in it
	sched     isisSPFSched             // spf-interval and spf-delay-ietf (isis_spfdelay.go)
}

// isisNH is one first hop of a shortest path.
type isisNH struct {
	v4, v6 netip.Addr
	ifx    int
	ifname string
	circ   *isisCircuit // set while the path ends at a LAN pseudonode we are a member of
}

type isisVertex struct {
	dist   uint32
	nhs    []isisNH // equal-cost first hops
	done   bool
	parent isisNode
}

type ISIS struct {
	installed map[netip.Prefix]*Route // as last given to the RIB
	hold      frrHold                 // igp_microloop.go
	cfg       *ISISConfig
	sys       sysID
	area      []byte
	hostname  string
	routerID  netip.Addr
	mrib      *MainRIB
	log       *slog.Logger
	vrf       string // "" for the default instance (igp_vrf.go)
	rmask     uint8  // levels this router runs: 1 = L1, 2 = L2
	style     string

	mu       sync.Mutex
	circuits []*isisCircuit
	lv       [3]*isisLevel
	redist   map[netip.Prefix]Route // with the IS-IS metric (isis_redist.go)
	redistLv map[netip.Prefix]uint8 // levels of redistributed prefixes, when configured (isis_levels.go)
	pol      *routePolicy           // redistribute route-maps (isis_redist.go)
	names    map[sysID]string
	areas    map[sysID][][]byte // area addresses learned from LSPs
	rx       chan isisRx
	started  time.Time
	overload time.Time // when the on-startup overload bit clears

	openSock func(*ifaceInfo) (frameConn, error)
	resolve  func(name, addr string) (*ifaceInfo, error)
	links    lateIfaces[string, frameConn] // both, without waiting (late_iface.go)

	te        *TE // traffic engineering (te_isis.go); nil in a VRF
	sr        *SR // segment routing (sr_isis.go); nil in a VRF
	bfd       *BFD
	srv6      func() *srv6Node        // srv6_isis.go; nil in a VRF
	locUnused map[netip.Prefix]string // locators without a route, and why (srv6_flex.go)
	ctx       context.Context
	pending   []pendingCircuit // interfaces that are missing and retried
	asking    bool             // the kernel has not answered yet about one of them
	lastWatch time.Time
	carrier   igpLinks // igp_linkdown.go

	sums    [3]map[netip.Prefix]bool // active summaries per level (isis_summary.go)
	wake    chan struct{}            // an SPF run is due (isis_spfdelay.go)
	ldps    ospfLDPSync              // links that wait for LDP (isis_ldpsync.go)
	gr      igpGR                    // graceful restart (isis_gr.go)
	leaving bool                     // the goodbye is on its way (igp_goodbye.go)
}

// pendingCircuit is a configured interface that is not up; it keeps its circuit ID.
type pendingCircuit struct {
	cfg ISISIfaceConf
	id  byte
}

type isisRx struct {
	c   *isisCircuit
	pdu []byte
	src net.HardwareAddr
}

type isisLSP struct {
	id       lspID
	seq      uint32
	checksum uint16
	life     uint16
	at       time.Time
	raw      []byte
	content  []byte // own LSPs: flags + TLVs without authentication, to detect changes
	zeroAt   time.Time
}

func (l *isisLSP) remaining() int {
	r := int(l.life) - int(time.Since(l.at)/time.Second)
	if r < 0 {
		r = 0
	}
	return r
}

// wire returns the LSP PDU with the current remaining lifetime.
func (l *isisLSP) wire() []byte {
	b := append([]byte(nil), l.raw...)
	binary.BigEndian.PutUint16(b[10:], uint16(l.remaining()))
	return b
}

func (l *isisLSP) tlvs() []tlv { return parseTLVs(l.raw[27:]) }

func (l *isisLSP) flags() byte { return l.raw[26] }

// circLevel is the per-level state of a circuit.
type circLevel struct {
	srm     map[lspID]time.Time // LSPs to (re)send, with next send time
	ssn     map[lspID]bool      // LSPs to acknowledge with a PSNP
	req     map[lspID]bool      // LSPs to request with a PSNP
	helloAt time.Time
	csnpAt  time.Time
	// broadcast circuits
	gr     isisGRSync
	dis    bool    // we are the designated IS
	lanID  [7]byte // LAN ID of the elected DIS (zero when none)
	pnSeen bool
}

type isisCircuit struct {
	cfg        ISISIfaceConf
	ifc        *ifaceInfo
	conn       frameConn
	passive    bool
	lan        bool
	levels     uint8
	id         byte // local circuit ID (pseudonode ID when we are the DIS)
	metric     uint32
	metric6    uint32 // in the IPv6 topology (isis_mt.go)
	prio       uint8
	helloInt   time.Duration
	mult       int
	csnpInt    time.Duration
	auth       *ISISAuth
	padding    bool
	adjs       []*isisAdj
	ls         [3]*circLevel
	p2pHelloAt time.Time
	stopped    atomic.Bool
	bigLSP     bool // an LSP did not fit; warned (isis_interop.go)
}

type isisAdj struct {
	sys     sysID
	level   uint8 // level of a broadcast adjacency; point-to-point uses mask
	mask    uint8 // levels this adjacency serves
	state   int
	hold    time.Duration
	last    time.Time
	since   time.Time
	ipv4    []netip.Addr
	ipv6    []netip.Addr // link-local addresses from TLV 232
	mac     net.HardwareAddr
	extCirc uint32
	prio    uint8
	lanID   [7]byte
	areas   [][]byte
	ctype   uint8
	bfdStop []func()
	seenUs  bool        // broadcast: our MAC is listed in the neighbor's hello
	mt6     bool        // the neighbor takes part in the IPv6 topology on this link (isis_mt.go)
	helping bool        // it is restarting, and we keep the adjacency (isis_gr.go)
	excused atomic.Bool // helping, for BFD's callback, which must not wait for the lock
	rrAt    time.Time   // helping: its last request for the databases
	ra      bool        // it confirmed our restart, or that one is planned
	tlv3way bool        // point-to-point: its hellos have the three-way option, so extCirc is known
}

type tlv struct {
	t uint8
	v []byte
}

func parseTLVs(b []byte) []tlv {
	var out []tlv
	for len(b) >= 2 {
		t, l := b[0], int(b[1])
		if len(b) < 2+l {
			break
		}
		out = append(out, tlv{t, b[2 : 2+l]})
		b = b[2+l:]
	}
	return out
}

func appendTLV(b []byte, t uint8, v []byte) []byte {
	return append(append(b, t, byte(len(v))), v...)
}

// parseNET splits "49.0001.0000.0000.0001.00" into area and system ID.
func parseNET(s string) ([]byte, sysID, error) {
	var id sysID
	b, err := hex.DecodeString(strings.ReplaceAll(s, ".", ""))
	if err != nil || len(b) < 8 || b[len(b)-1] != 0 {
		return nil, id, fmt.Errorf("bad NET %q", s)
	}
	copy(id[:], b[len(b)-7:len(b)-1])
	return b[:len(b)-7], id, nil
}

func newISIS(cfg *ISISConfig, routerID netip.Addr, mrib *MainRIB) (*ISIS, error) {
	area, sys, err := parseNET(cfg.NET)
	if err != nil {
		return nil, err
	}
	mask, err := levelMask(cfg.IsType)
	if err != nil {
		return nil, err
	}
	hn := cfg.Hostname
	if hn == "" {
		hn = "bgprouter"
	}
	s := &ISIS{
		cfg: cfg, sys: sys, area: area, hostname: hn, routerID: routerID, mrib: mrib, rmask: mask,
		style:    orStr(cfg.MetricStyle, "wide"),
		log:      slog.With("proto", "isis"),
		redist:   map[netip.Prefix]Route{},
		names:    map[sysID]string{},
		areas:    map[sysID][][]byte{},
		rx:       make(chan isisRx, 256),
		wake:     make(chan struct{}, 1),
		openSock: openISISSocket,
		resolve:  resolveIface,
	}
	for n := 1; n <= 2; n++ {
		if mask&(1<<(n-1)) == 0 {
			continue
		}
		auth := cfg.AreaAuth
		if n == 2 {
			auth = cfg.DomainAuth
		}
		s.lv[n] = &isisLevel{n: n, lsdb: map[lspID]*isisLSP{}, seqs: map[lspID]uint32{}, auth: auth,
			routes: map[netip.Prefix]*Route{}, leakUp: map[netip.Prefix]uint32{}, tree: map[isisNode]*isisVertex{}}
	}
	return s, nil
}

func newCircuitLevels() [3]*circLevel {
	var l [3]*circLevel
	for n := 1; n <= 2; n++ {
		l[n] = &circLevel{srm: map[lspID]time.Time{}, ssn: map[lspID]bool{}, req: map[lspID]bool{}}
	}
	return l
}

// newCircuit builds the runtime state of a circuit from its configuration.
func (s *ISIS) newCircuit(ic ISISIfaceConf, info *ifaceInfo, id byte) *isisCircuit {
	m, _ := levelMask(ic.CircuitType)
	if ic.CircuitType == "" {
		m = s.rmask
	}
	c := &isisCircuit{cfg: ic, ifc: info, passive: ic.Passive || info.Loop, levels: m & s.rmask, id: id, metric: 10,
		lan: ic.Network == "broadcast" && !info.Loop, prio: 64, helloInt: isisHelloInt * time.Second, mult: isisHelloMult,
		csnpInt: isisCSNPInt * time.Second, auth: ic.Auth, padding: ic.HelloPadding == nil || *ic.HelloPadding,
		ls: newCircuitLevels()}
	if ic.Metric > 0 {
		c.metric = uint32(ic.Metric)
	}
	c.metric6 = c.metric
	if ic.Metric6 > 0 {
		c.metric6 = uint32(ic.Metric6)
	}
	if ic.HelloInterval > 0 {
		c.helloInt = time.Duration(ic.HelloInterval) * time.Second
	}
	if ic.HelloMultiplier > 0 {
		c.mult = ic.HelloMultiplier
	}
	if ic.CSNPInterval > 0 {
		c.csnpInt = time.Duration(ic.CSNPInterval) * time.Second
	}
	if ic.Priority != nil {
		c.prio = uint8(*ic.Priority)
	}
	return c
}

func (c *isisCircuit) holdTime() uint16 { return uint16(c.helloInt/time.Second) * uint16(c.mult) }

// upAdjs lists the adjacencies that are Up and serve a level.
func (c *isisCircuit) upAdjs(level int) []*isisAdj {
	var out []*isisAdj
	for _, a := range c.adjs {
		if a.state == adjUp && a.mask&(1<<(level-1)) != 0 {
			out = append(out, a)
		}
	}
	return out
}

func (c *isisCircuit) hasLevel(level int) bool { return c.levels&(1<<(level-1)) != 0 }

// openCircuit resolves an interface and starts its circuit.
func (s *ISIS) openCircuit(ctx context.Context, ic ISISIfaceConf, id byte) (*isisCircuit, error) {
	info, conn, err := s.links.open(isisKey(ic), func() (*ifaceInfo, error) { return s.resolve(ic.Name, ic.Address) },
		func(info *ifaceInfo) (frameConn, error) {
			if ic.Passive || info.Loop {
				return nil, nil
			}
			return s.openSock(info)
		})
	if err != nil {
		return nil, err
	}
	if s.carrier.fails(info.Index) {
		if conn != nil {
			lateClose(conn)
		}
		return nil, noLink(info)
	}
	c := s.newCircuit(ic, info, id)
	if c.passive != (conn == nil) { // that changed while the socket was being opened
		if conn != nil {
			lateClose(conn)
		}
		return nil, errNotYet
	}
	if !c.passive {
		c.conn = conn
		go s.recvLoop(ctx, c)
	}
	s.circuits = append(s.circuits, c)
	s.log.Info("circuit up", "if", info.Name, "addr", info.Prefix, "passive", c.passive, "metric", c.metric,
		"lan", c.lan, "levels", c.levels)
	return c, nil
}

// watchIfaces drops circuits whose interface vanished or changed, and brings
// them (and interfaces that were missing at start-up) back when they return.
func (s *ISIS) watchIfaces() {
	if time.Since(s.lastWatch) < 2*time.Second || s.ctx == nil {
		return
	}
	s.lastWatch = time.Now()
	for _, c := range slices.Clone(s.circuits) {
		info, err := lookAttached(&s.carrier, c.ifc, &s.links, isisKey(c.cfg), func() (*ifaceInfo, error) { return s.resolve(c.cfg.Name, c.cfg.Address) })
		if err == errNotYet {
			continue
		}
		if err == nil && info.Index == c.ifc.Index && info.Prefix == c.ifc.Prefix && info.LL == c.ifc.LL {
			// secondary and IPv6 addresses (which arrive after the rest on a recreated
			// interface) only change what is advertised: the adjacencies stay
			if !slices.Equal(info.Secondary, c.ifc.Secondary) || !slices.Equal(info.Addr6, c.ifc.Addr6) {
				s.log.Info("addresses changed", "if", c.ifc.Name, "secondary", info.Secondary, "ipv6", info.Addr6)
				c.ifc.Secondary, c.ifc.Addr6 = info.Secondary, info.Addr6
				s.markDirty()
				s.markSPF()
			}
			s.setMTU(c, info.MTU)
			continue
		}
		s.log.Log(context.Background(), missLevel(err), "interface changed or gone", "if", c.ifc.Name, "err", err)
		if err != nil {
			s.linkLost(c) // igp_linkdown.go
		}
		c.stopped.Store(true)
		if c.conn != nil {
			lateClose(c.conn)
		}
		for _, a := range slices.Clone(c.adjs) {
			s.adjDown(c, a)
		}
		s.circuits = slices.DeleteFunc(s.circuits, func(x *isisCircuit) bool { return x == c })
		s.pending = append(s.pending, pendingCircuit{c.cfg, c.id})
		s.markDirty()
		s.markSPF()
	}
	var still []pendingCircuit
	s.asking = false
	for _, p := range s.pending {
		if _, err := s.openCircuit(s.ctx, p.cfg, p.id); err != nil {
			s.asking = s.carrier.unanswered(isisKey(p.cfg), err) || s.asking
			if err == errNotYet {
				s.lastWatch = time.Time{} // see at the next tick
			}
			still = append(still, p)
			continue
		}
		s.markDirty()
		s.markSPF()
	}
	s.pending = still
	s.links.keep(func(k string) bool {
		return slices.ContainsFunc(still, func(p pendingCircuit) bool { return isisKey(p.cfg) == k })
	})
}

func (s *ISIS) Run(ctx context.Context) error {
	s.mu.Lock()
	s.ctx = ctx
	s.pending = nil // a change before this has queued every interface, and they open below
	for i, ic := range s.cfg.Interfaces {
		if _, err := s.openCircuit(ctx, ic, byte(i+1)); err != nil {
			s.log.Log(context.Background(), missLevel(err), "interface not ready, will retry", "if", ifLabel(ic.Name, ic.Address), "err", err)
			s.pending = append(s.pending, pendingCircuit{ic, byte(i + 1)})
			s.asking = s.asking || err == errNotYet
		}
	}
	s.started = time.Now()
	s.grBegin()                                                  // isis_gr.go
	if d := s.cfg.OverloadOnStartup; d > 0 && !s.gr.restarting { // a graceful restart takes no traffic away
		s.overload = s.started.Add(time.Duration(d) * time.Second)
	}
	s.mu.Unlock()
	s.log.Info("started", "system_id", s.sys, "area", hex.EncodeToString(s.area), "hostname", s.hostname, "levels", s.rmask)
	redistCh := s.mrib.Subscribe()
	defer s.mrib.Unsubscribe(redistCh)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	s.mu.Lock()
	s.markDirty()
	s.updateRedist()
	s.timers()
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			s.goodbyeAll() // igp_goodbye.go
			for _, c := range s.circuits {
				if c.conn != nil {
					c.conn.Close()
				}
			}
			s.links.keep(nil)
			s.gr.abandon()
			s.stopSPFTimers()
			s.mu.Unlock()
			return nil
		case p := <-s.rx:
			s.mu.Lock()
			s.receive(p)
			s.scheduleSPF(time.Now()) // isis_spfdelay.go
			s.mu.Unlock()
		case <-s.wake:
			s.mu.Lock()
			s.runSPFs(time.Now())
			s.mu.Unlock()
		case <-redistCh:
			s.mu.Lock()
			s.updateRedist()
			s.mu.Unlock()
		case <-tick.C:
			s.mu.Lock()
			s.timers()
			s.mu.Unlock()
		}
	}
}

// eachLevel runs f for every level this router runs.
func (s *ISIS) eachLevel(f func(lv *isisLevel)) {
	for n := 1; n <= 2; n++ {
		if s.lv[n] != nil {
			f(s.lv[n])
		}
	}
}

func (s *ISIS) markDirty() { s.eachLevel(func(lv *isisLevel) { lv.dirty = true }) }
func (s *ISIS) markSPF()   { s.eachLevel(func(lv *isisLevel) { lv.spfDirty = true }) }

func (s *ISIS) recvLoop(ctx context.Context, c *isisCircuit) {
	buf := make([]byte, 16384) // a hello may be padded to a jumbo MTU
	for {
		pdu, src, err := c.conn.Recv(buf)
		if err != nil {
			if ctx.Err() == nil && !c.stopped.Load() {
				s.log.Warn("recv", "if", c.ifc.Name, "err", err)
			}
			return
		}
		select {
		case s.rx <- isisRx{c: c, pdu: append([]byte(nil), pdu...), src: src}:
		case <-ctx.Done():
			return
		}
	}
}

func isisHeader(pduType uint8, hdrLen uint8) []byte {
	return []byte{0x83, hdrLen, 1, 0, pduType, 1, 0, 0}
}

// send transmits a PDU. Broadcast circuits use the per-level multicast group.
func (s *ISIS) send(c *isisCircuit, level int, pdu []byte) {
	if c.conn == nil {
		return
	}
	dst := allISs
	if c.lan {
		dst = allL1ISs
		if level == 2 {
			dst = allL2ISs
		}
	}
	if err := c.conn.Send(dst, pdu); err != nil {
		s.log.Debug("send", "if", c.ifc.Name, "err", err)
		if errors.Is(err, syscall.EMSGSIZE) && len(pdu)+3 <= c.ifc.MTU {
			s.lastWatch = time.Time{} // the MTU is not what it was: look at the next tick
		}
	}
}

// setMTU follows the MTU of a circuit's interface, whoever changed it. Hellos are padded to
// it: with the old one they are too long to be sent, or do not show that long packets pass.
// One goes out at once, since those of the last seconds may not have arrived.
func (s *ISIS) setMTU(c *isisCircuit, mtu int) {
	if mtu == c.ifc.MTU {
		return
	}
	s.log.Info("MTU changed", "if", c.ifc.Name, "from", c.ifc.MTU, "to", mtu)
	i := *c.ifc
	i.MTU = mtu
	c.ifc, c.bigLSP = &i, false
	if !c.passive {
		s.sendHellos(c)
	}
}

func (s *ISIS) overloaded() bool {
	return s.cfg.SetOverload || (!s.overload.IsZero() && time.Now().Before(s.overload))
}

// ---------------------------------------------------------------- timers

func (s *ISIS) timers() {
	s.watchIfaces()
	now := time.Now()
	for _, c := range s.circuits {
		if c.passive {
			continue
		}
		s.helloTimers(c, now)
		for _, a := range append([]*isisAdj(nil), c.adjs...) {
			if now.Sub(a.last) > a.hold {
				s.log.Warn("adjacency hold time expired", "if", c.ifc.Name, "nbr", s.name(a.sys))
				s.adjDown(c, a)
			}
		}
		for n := 1; n <= 2; n++ {
			if s.lv[n] == nil || !c.hasLevel(n) {
				continue
			}
			cl := c.ls[n]
			if len(c.upAdjs(n)) == 0 && !(c.lan && cl.dis) {
				continue
			}
			lv := s.lv[n]
			var send []*isisLSP
			for id, due := range cl.srm {
				l := lv.lsdb[id]
				if l == nil {
					delete(cl.srm, id)
					continue
				}
				if now.After(due) {
					send = append(send, l)
					if c.lan {
						delete(cl.srm, id) // one shot; CSNPs repair losses
					} else {
						cl.srm[id] = now.Add(5 * time.Second)
					}
				}
			}
			for _, l := range send {
				s.checkLSPSize(c, l)
				s.send(c, n, l.wire())
			}
			if c.lan && cl.dis && now.After(cl.csnpAt) {
				s.sendCSNP(c, n)
				cl.csnpAt = now.Add(c.csnpInt)
			}
			s.sendPSNP(c, n)
		}
	}
	// aging
	s.eachLevel(func(lv *isisLevel) {
		for id, l := range lv.lsdb {
			if l.remaining() > 0 {
				continue
			}
			if l.zeroAt.IsZero() {
				l.zeroAt = now
				lv.spfDirty = true
			} else if now.Sub(l.zeroAt) > 60*time.Second {
				delete(lv.lsdb, id)
			}
		}
	})
	if !s.overload.IsZero() && now.After(s.overload) {
		s.overload = time.Time{}
		s.markDirty()
	}
	gen := time.Second
	if s.cfg.LSPGen > 0 {
		gen = time.Duration(s.cfg.LSPGen) * time.Second
	}
	s.ldpSyncTick(now) // isis_ldpsync.go
	s.grTick(now)      // isis_gr.go
	if s.gr.frozen() {
		return
	}
	s.eachLevel(func(lv *isisLevel) {
		s.refreshDue(lv, now) // isis_interop.go
		if lv.dirty && now.Sub(lv.ownAt) > gen {
			s.originate(lv)
		}
	})
	s.runSPFs(now) // isis_spfdelay.go
}

func (s *ISIS) lspRefresh() time.Duration {
	if s.cfg.LSPRefresh > 0 {
		return time.Duration(s.cfg.LSPRefresh) * time.Second
	}
	if s.cfg.LSPLife > 0 {
		return time.Duration(s.cfg.LSPLife-300) * time.Second
	}
	return isisLSPRefresh * time.Second
}

func (s *ISIS) lspLife() uint16 {
	if s.cfg.LSPLife > 0 {
		return uint16(s.cfg.LSPLife)
	}
	return isisLSPLife
}

func (s *ISIS) name(id sysID) string {
	if n := s.names[id]; n != "" {
		return n
	}
	return id.String()
}

func (s *ISIS) updateRedist() {
	set := isisRedistRoutes(s.mrib.RedistSet("isis", s.cfg.Redistribute), s.cfg.RedistOptions, s.pol)
	same := len(set) == len(s.redist)
	for p, r := range set {
		if o, ok := s.redist[p]; !ok || o.Metric != r.Metric {
			same = false
		}
	}
	if lv := s.computeRedistLevels(); !maps.Equal(lv, s.redistLv) { // isis_levels.go
		s.redistLv, same = lv, false
	}
	if !same {
		s.redist = set
		s.markDirty()
	}
}

func (s *ISIS) receive(p isisRx) {
	b := p.pdu
	if len(b) < 8 || b[0] != 0x83 || (b[3] != 0 && b[3] != 6) {
		return
	}
	if int(b[1]) > len(b) {
		return
	}
	switch t := b[4] & 0x1f; t {
	case isisP2PHello:
		s.recvP2PHello(p.c, b, p.src)
	case isisLANHello1, isisLANHello2:
		s.recvLANHello(p.c, int(t-14), b, p.src)
	case isisL1LSP, isisL2LSP:
		s.recvLSP(p.c, int(t-16)/2, b, p.src)
	case isisL1CSNP, isisL2CSNP:
		s.recvSNP(p.c, int(t-23), b, true, p.src)
	case isisL1PSNP, isisL2PSNP:
		s.recvSNP(p.c, int(t-25), b, false, p.src)
	}
}

func (s *ISIS) sortedIDs(lv *isisLevel) []lspID {
	ids := make([]lspID, 0, len(lv.lsdb))
	for id := range lv.lsdb {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(a, b int) bool { return bytes.Compare(ids[a][:], ids[b][:]) < 0 })
	return ids
}

// timeNow is a variable so tests can control the SPF throttle.
var timeNow = time.Now
