package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// IS-IS (ISO 10589 / RFC 1195): Level-2, point-to-point circuits over
// Ethernet with RFC 5303 three-way adjacencies, wide metrics (RFC 5305),
// LSP flooding with SRM/SSN, CSNP/PSNP, SPF.
// ============================================================================

const (
	isisP2PHello = 17
	isisL2LSP    = 20
	isisL2CSNP   = 25
	isisL2PSNP   = 27

	tlvAreaAddr   = 1
	tlvPadding    = 8
	tlvLSPEntries = 9
	tlvExtISReach = 22
	tlvProtocols  = 129
	tlvIPIfAddr   = 132
	tlvExtIPReach = 135
	tlvHostname   = 137
	tlvIPv6IfAddr = 232
	tlvIPv6Reach  = 236
	tlvP2P3Way    = 240

	isisHelloInt   = 3 * time.Second
	isisHoldTime   = 30
	isisLSPLife    = 1200
	isisLSPRefresh = 900 * time.Second
	isisMTU        = 1497

	adjDown = 2
	adjInit = 1
	adjUp   = 0
)

var (
	allISs     = net.HardwareAddr{0x09, 0x00, 0x2b, 0x00, 0x00, 0x05}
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

func (s sysID) String() string {
	h := hex.EncodeToString(s[:])
	return h[0:4] + "." + h[4:8] + "." + h[8:12]
}

func (l lspID) String() string {
	var s sysID
	copy(s[:], l[:6])
	return fmt.Sprintf("%s.%02x-%02x", s, l[6], l[7])
}

type ISIS struct {
	cfg      *ISISConfig
	sys      sysID
	area     []byte
	hostname string
	routerID netip.Addr
	mrib     *MainRIB
	log      *slog.Logger

	mu       sync.Mutex
	circuits []*isisCircuit
	lsdb     map[lspID]*isisLSP
	ownSeq   uint32
	ownAt    time.Time
	dirty    bool
	spfDirty bool
	redist   map[netip.Prefix]Route
	routes   map[netip.Prefix]*Route
	names    map[sysID]string
	rx       chan isisRx

	openSock func(*ifaceInfo) (frameConn, error)
	resolve  func(name, addr string) (*ifaceInfo, error)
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

type isisCircuit struct {
	cfg     ISISIfaceConf
	ifc     *ifaceInfo
	conn    frameConn
	passive bool
	metric  uint32
	adj     *isisAdj
	helloAt time.Time
	srm     map[lspID]time.Time // LSPs to (re)send, with next send time
	ssn     map[lspID]bool      // LSPs to acknowledge with a PSNP
	req     map[lspID]bool      // LSPs to request with a PSNP
}

type isisAdj struct {
	sys     sysID
	state   int
	hold    time.Duration
	last    time.Time
	since   time.Time
	ipv4    []netip.Addr
	ipv6    []netip.Addr // link-local addresses from TLV 232
	mac     net.HardwareAddr
	extCirc uint32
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
	hn := cfg.Hostname
	if hn == "" {
		hn = "bgprouter"
	}
	return &ISIS{
		cfg: cfg, sys: sys, area: area, hostname: hn, routerID: routerID, mrib: mrib,
		log:      slog.With("proto", "isis"),
		lsdb:     map[lspID]*isisLSP{},
		redist:   map[netip.Prefix]Route{},
		routes:   map[netip.Prefix]*Route{},
		names:    map[sysID]string{},
		rx:       make(chan isisRx, 256),
		openSock: openISISSocket,
		resolve:  resolveIface,
	}, nil
}

func (s *ISIS) Run(ctx context.Context) error {
	for _, ic := range s.cfg.Interfaces {
		info, err := s.resolve(ic.Name, ic.Address)
		if err != nil {
			return fmt.Errorf("isis: %w", err)
		}
		c := &isisCircuit{cfg: ic, ifc: info, passive: ic.Passive || info.Loop, metric: 10,
			srm: map[lspID]time.Time{}, ssn: map[lspID]bool{}, req: map[lspID]bool{}}
		if ic.Metric > 0 {
			c.metric = uint32(ic.Metric)
		}
		if !c.passive {
			conn, err := s.openSock(info)
			if err != nil {
				return fmt.Errorf("isis %s: %w", info.Name, err)
			}
			c.conn = conn
			go s.recvLoop(ctx, c)
		}
		s.circuits = append(s.circuits, c)
		s.log.Info("circuit up", "if", info.Name, "addr", info.Prefix, "passive", c.passive, "metric", c.metric)
	}
	s.log.Info("started", "system_id", s.sys, "area", hex.EncodeToString(s.area), "hostname", s.hostname)
	var redistCh <-chan struct{}
	if len(s.cfg.Redistribute) > 0 {
		redistCh = s.mrib.Subscribe()
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	s.mu.Lock()
	s.dirty = true
	s.updateRedist()
	s.timers()
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			for _, c := range s.circuits {
				if c.conn != nil {
					c.conn.Close()
				}
			}
			s.mu.Unlock()
			return nil
		case p := <-s.rx:
			s.mu.Lock()
			s.receive(p)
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

func (s *ISIS) recvLoop(ctx context.Context, c *isisCircuit) {
	buf := make([]byte, 9000)
	for {
		pdu, src, err := c.conn.Recv(buf)
		if err != nil {
			if ctx.Err() == nil {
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

func (s *ISIS) send(c *isisCircuit, pdu []byte) {
	if c.conn == nil {
		return
	}
	if err := c.conn.Send(allISs, pdu); err != nil {
		s.log.Debug("send", "if", c.ifc.Name, "err", err)
	}
}

// ---------------------------------------------------------------- timers

func (s *ISIS) timers() {
	now := time.Now()
	for _, c := range s.circuits {
		if c.passive {
			continue
		}
		if now.After(c.helloAt) {
			s.sendHello(c)
			c.helloAt = now.Add(isisHelloInt)
		}
		if a := c.adj; a != nil && now.Sub(a.last) > a.hold {
			s.log.Warn("adjacency hold time expired", "if", c.ifc.Name, "nbr", s.name(a.sys))
			s.adjDown(c)
		}
		if c.adj == nil || c.adj.state != adjUp {
			continue
		}
		var send []*isisLSP
		for id, due := range c.srm {
			l := s.lsdb[id]
			if l == nil {
				delete(c.srm, id)
				continue
			}
			if now.After(due) {
				send = append(send, l)
				c.srm[id] = now.Add(5 * time.Second)
			}
		}
		for _, l := range send {
			s.send(c, l.wire())
		}
		s.sendPSNP(c)
	}
	// aging
	for id, l := range s.lsdb {
		if l.remaining() > 0 {
			continue
		}
		if l.zeroAt.IsZero() {
			l.zeroAt = now
			s.spfDirty = true
		} else if now.Sub(l.zeroAt) > 60*time.Second {
			delete(s.lsdb, id)
		}
	}
	if now.Sub(s.ownAt) > isisLSPRefresh {
		s.dirty = true
	}
	if s.dirty && now.Sub(s.ownAt) > time.Second {
		s.originate()
	}
	if s.spfDirty {
		s.spfDirty = false
		s.spf()
	}
}

func (s *ISIS) name(id sysID) string {
	if n := s.names[id]; n != "" {
		return n
	}
	return id.String()
}

// ---------------------------------------------------------------- hellos & adjacency

func (s *ISIS) sendHello(c *isisCircuit) {
	b := isisHeader(isisP2PHello, 20)
	b = append(b, 2) // circuit type: L2 only
	b = append(b, s.sys[:]...)
	b = binary.BigEndian.AppendUint16(b, isisHoldTime)
	b = append(b, 0, 0, 1) // pdu length (patched), local circuit id
	b = appendTLV(b, tlvAreaAddr, append([]byte{byte(len(s.area))}, s.area...))
	if c.ifc.LL.IsValid() {
		b = appendTLV(b, tlvProtocols, []byte{0xcc, 0x8e})
	} else {
		b = appendTLV(b, tlvProtocols, []byte{0xcc})
	}
	ip := c.ifc.Addr.As4()
	b = appendTLV(b, tlvIPIfAddr, ip[:])
	if c.ifc.LL.IsValid() {
		b = appendTLV(b, tlvIPv6IfAddr, c.ifc.LL.AsSlice())
	}
	state := byte(adjDown)
	v := []byte{0}
	v = binary.BigEndian.AppendUint32(v, uint32(c.ifc.Index))
	if a := c.adj; a != nil {
		state = byte(a.state)
		v = append(v, a.sys[:]...)
		v = binary.BigEndian.AppendUint32(v, a.extCirc)
	}
	v[0] = state
	b = appendTLV(b, tlvP2P3Way, v)
	// hello padding up to the circuit MTU (ISO 10589 8.2.3)
	mtu := min(isisMTU, c.ifc.MTU-3)
	for len(b) < mtu {
		n := min(255, mtu-len(b)-2)
		if n < 0 {
			break
		}
		b = appendTLV(b, tlvPadding, make([]byte, n))
	}
	binary.BigEndian.PutUint16(b[17:], uint16(len(b)))
	s.send(c, b)
}

func (s *ISIS) receive(p isisRx) {
	b := p.pdu
	if len(b) < 8 || b[0] != 0x83 || (b[3] != 0 && b[3] != 6) {
		return
	}
	hl := int(b[1])
	if hl > len(b) {
		return
	}
	switch b[4] & 0x1f {
	case isisP2PHello:
		s.recvHello(p.c, b, p.src)
	case isisL2LSP:
		s.recvLSP(p.c, b)
	case isisL2CSNP:
		s.recvSNP(p.c, b, true)
	case isisL2PSNP:
		s.recvSNP(p.c, b, false)
	}
}

func (s *ISIS) recvHello(c *isisCircuit, b []byte, mac net.HardwareAddr) {
	if c.passive || len(b) < 20 {
		return
	}
	ctype := b[8]
	if ctype&2 == 0 {
		return // not L2 capable
	}
	var nsys sysID
	copy(nsys[:], b[9:15])
	if nsys == s.sys {
		return
	}
	hold := time.Duration(binary.BigEndian.Uint16(b[15:17])) * time.Second
	pl := int(binary.BigEndian.Uint16(b[17:19]))
	if pl > len(b) || pl < 20 {
		return
	}
	var (
		has3way   bool
		rState    int
		rExt      uint32
		rNbr      *sysID
		ipv4      []netip.Addr
		ipv6      []netip.Addr
		protoIPv4 bool
	)
	for _, t := range parseTLVs(b[20:pl]) {
		switch t.t {
		case tlvP2P3Way:
			if len(t.v) >= 1 {
				has3way = true
				rState = int(t.v[0])
			}
			if len(t.v) >= 5 {
				rExt = binary.BigEndian.Uint32(t.v[1:5])
			}
			if len(t.v) >= 11 {
				var n sysID
				copy(n[:], t.v[5:11])
				rNbr = &n
			}
		case tlvIPIfAddr:
			for i := 0; i+4 <= len(t.v); i += 4 {
				ipv4 = append(ipv4, addr4(t.v[i:]))
			}
		case tlvIPv6IfAddr:
			for i := 0; i+16 <= len(t.v); i += 16 {
				ipv6 = append(ipv6, netip.AddrFrom16([16]byte(t.v[i:i+16])))
			}
		case tlvProtocols:
			protoIPv4 = bytes.IndexByte(t.v, 0xcc) >= 0
		}
	}
	_ = protoIPv4
	a := c.adj
	if a == nil || a.sys != nsys {
		if a != nil {
			s.adjDown(c)
		}
		a = &isisAdj{sys: nsys, state: adjDown}
		c.adj = a
	}
	a.hold, a.last, a.ipv4, a.ipv6, a.mac, a.extCirc = hold, time.Now(), ipv4, ipv6, mac, rExt
	old := a.state
	if !has3way {
		rState = adjUp // RFC 5303 legacy neighbor: treat as two-way capable
	}
	if rNbr != nil && *rNbr != s.sys {
		a.state = adjDown
	} else {
		switch {
		case rState == adjDown:
			a.state = adjInit
		case rState == adjInit:
			a.state = adjUp
		case rState == adjUp && old == adjInit:
			a.state = adjUp
		case rState == adjUp && old == adjDown:
			a.state = adjDown
		}
	}
	if old != a.state {
		s.log.Info("adjacency", "if", c.ifc.Name, "nbr", s.name(nsys), "from", adjStateNm[old], "to", adjStateNm[a.state])
		if a.state == adjUp {
			a.since = time.Now()
			s.sendCSNP(c)
			s.sendHello(c)
		}
		if old == adjUp || a.state == adjUp {
			s.dirty = true
			s.spfDirty = true
		}
	}
}

func (s *ISIS) adjDown(c *isisCircuit) {
	if c.adj != nil && c.adj.state == adjUp {
		s.dirty = true
		s.spfDirty = true
	}
	c.adj = nil
	c.srm = map[lspID]time.Time{}
	c.ssn = map[lspID]bool{}
	c.req = map[lspID]bool{}
}

// ---------------------------------------------------------------- LSPs

func lspNewer(seqA uint32, lifeA int, seqB uint32, lifeB int) int {
	if seqA != seqB {
		if seqA > seqB {
			return 1
		}
		return -1
	}
	if lifeA == 0 && lifeB != 0 {
		return 1
	}
	if lifeB == 0 && lifeA != 0 {
		return -1
	}
	return 0
}

func parseLSP(b []byte) (*isisLSP, error) {
	if len(b) < 27 {
		return nil, errors.New("short lsp")
	}
	pl := int(binary.BigEndian.Uint16(b[8:10]))
	if pl < 27 || pl > len(b) {
		return nil, errors.New("bad lsp length")
	}
	b = b[:pl]
	l := &isisLSP{life: binary.BigEndian.Uint16(b[10:12]), seq: binary.BigEndian.Uint32(b[20:24]),
		checksum: binary.BigEndian.Uint16(b[24:26]), at: time.Now(), raw: append([]byte(nil), b...)}
	copy(l.id[:], b[12:20])
	if l.life > 0 && !fletcherValid(l.raw[12:]) {
		return nil, errors.New("bad lsp checksum")
	}
	return l, nil
}

func (s *ISIS) recvLSP(c *isisCircuit, b []byte) {
	if c.adj == nil || c.adj.state != adjUp {
		return
	}
	l, err := parseLSP(b)
	if err != nil {
		s.log.Debug("drop lsp", "err", err)
		return
	}
	ours := s.lsdb[l.id]
	var sysid sysID
	copy(sysid[:], l.id[:6])
	if sysid == s.sys {
		// a copy of our own LSP: if it claims to be newer, jump past it and re-flood ours
		if ours == nil || l.seq > ours.seq || (l.seq == ours.seq && l.checksum != ours.checksum && l.remaining() > 0) ||
			(l.seq == ours.seq && l.remaining() == 0) {
			if l.seq >= s.ownSeq {
				s.ownSeq = l.seq
			}
			s.dirty = true
			s.ownAt = time.Time{}
		} else {
			delete(c.srm, l.id) // the neighbor already holds our current LSP
		}
		c.ssn[l.id] = true
		return
	}
	cmp := 1
	if ours != nil {
		cmp = lspNewer(l.seq, l.remaining(), ours.seq, ours.remaining())
	}
	switch {
	case cmp > 0:
		if ours == nil || !bytes.Equal(ours.raw[27:], l.raw[27:]) || (ours.remaining() == 0) != (l.remaining() == 0) {
			s.spfDirty = true
		}
		s.lsdb[l.id] = l
		s.recordHostname(l)
		for _, o := range s.circuits {
			if o == c {
				delete(o.srm, l.id)
				continue
			}
			if !o.passive {
				o.srm[l.id] = time.Time{}
			}
		}
		delete(c.req, l.id)
		c.ssn[l.id] = true
	case cmp == 0:
		delete(c.srm, l.id)
		delete(c.req, l.id)
		c.ssn[l.id] = true
	default:
		c.srm[l.id] = time.Time{}
		delete(c.ssn, l.id)
	}
}

func (s *ISIS) recordHostname(l *isisLSP) {
	var id sysID
	copy(id[:], l.id[:6])
	for _, t := range l.tlvs() {
		if t.t == tlvHostname {
			s.names[id] = string(t.v)
		}
	}
}

// recvSNP processes CSNPs and PSNPs on a point-to-point circuit.
func (s *ISIS) recvSNP(c *isisCircuit, b []byte, complete bool) {
	if c.adj == nil || c.adj.state != adjUp {
		return
	}
	hl := 17
	if complete {
		hl = 33
	}
	if len(b) < hl {
		return
	}
	pl := int(binary.BigEndian.Uint16(b[8:10]))
	if pl > len(b) || pl < hl {
		return
	}
	listed := map[lspID]bool{}
	for _, t := range parseTLVs(b[hl:pl]) {
		if t.t != tlvLSPEntries {
			continue
		}
		for e := t.v; len(e) >= 16; e = e[16:] {
			life := int(binary.BigEndian.Uint16(e[0:2]))
			var id lspID
			copy(id[:], e[2:10])
			seq := binary.BigEndian.Uint32(e[10:14])
			listed[id] = true
			ours := s.lsdb[id]
			if ours == nil {
				if seq != 0 && life != 0 {
					c.req[id] = true
				}
				continue
			}
			switch lspNewer(seq, life, ours.seq, ours.remaining()) {
			case 0:
				delete(c.srm, id) // acknowledged / in sync
			case 1:
				c.req[id] = true
				delete(c.srm, id)
			case -1:
				c.srm[id] = time.Time{}
			}
		}
	}
	if complete {
		var start, end lspID
		copy(start[:], b[17:25])
		copy(end[:], b[25:33])
		for id, l := range s.lsdb {
			if listed[id] || l.remaining() == 0 {
				continue
			}
			if bytes.Compare(id[:], start[:]) >= 0 && bytes.Compare(id[:], end[:]) <= 0 {
				c.srm[id] = time.Time{}
			}
		}
	}
}

func lspEntry(life uint16, id lspID, seq uint32, cs uint16) []byte {
	e := binary.BigEndian.AppendUint16(nil, life)
	e = append(e, id[:]...)
	e = binary.BigEndian.AppendUint32(e, seq)
	return binary.BigEndian.AppendUint16(e, cs)
}

func (s *ISIS) sortedIDs() []lspID {
	ids := make([]lspID, 0, len(s.lsdb))
	for id := range s.lsdb {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(a, b int) bool { return bytes.Compare(ids[a][:], ids[b][:]) < 0 })
	return ids
}

func (s *ISIS) sendCSNP(c *isisCircuit) {
	ids := s.sortedIDs()
	const perPDU = 90 // 15 entries per TLV, 6 TLVs
	for i := 0; i == 0 || i < len(ids); i += perPDU {
		chunk := ids[i:min(i+perPDU, len(ids))]
		start := lspID{}
		end := lspID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		if i > 0 {
			start = chunk[0]
		}
		if i+perPDU < len(ids) {
			end = chunk[len(chunk)-1]
		}
		b := isisHeader(isisL2CSNP, 33)
		b = append(b, 0, 0)
		b = append(b, s.sys[:]...)
		b = append(b, 0)
		b = append(b, start[:]...)
		b = append(b, end[:]...)
		b = append(b, s.entryTLVs(chunk, false)...)
		binary.BigEndian.PutUint16(b[8:], uint16(len(b)))
		s.send(c, b)
	}
}

func (s *ISIS) entryTLVs(ids []lspID, request bool) []byte {
	var out, v []byte
	n := 0
	for _, id := range ids {
		if l := s.lsdb[id]; l != nil && !request {
			v = append(v, lspEntry(uint16(l.remaining()), id, l.seq, l.checksum)...)
		} else if l != nil {
			v = append(v, lspEntry(uint16(l.remaining()), id, l.seq, l.checksum)...)
		} else {
			v = append(v, lspEntry(0, id, 0, 0)...)
		}
		n++
		if n == 15 {
			out = appendTLV(out, tlvLSPEntries, v)
			v, n = nil, 0
		}
	}
	if n > 0 {
		out = appendTLV(out, tlvLSPEntries, v)
	}
	return out
}

// sendPSNP acknowledges (SSN) and requests (req) LSPs.
func (s *ISIS) sendPSNP(c *isisCircuit) {
	if len(c.ssn) == 0 && len(c.req) == 0 {
		return
	}
	var ids []lspID
	for id := range c.ssn {
		ids = append(ids, id)
	}
	for id := range c.req {
		if !c.ssn[id] {
			ids = append(ids, id)
		}
	}
	c.ssn = map[lspID]bool{}
	// requests stay pending until the LSP arrives, but are re-sent at most every few seconds
	for len(ids) > 0 {
		chunk := ids[:min(90, len(ids))]
		ids = ids[len(chunk):]
		b := isisHeader(isisL2PSNP, 17)
		b = append(b, 0, 0)
		b = append(b, s.sys[:]...)
		b = append(b, 0)
		b = append(b, s.entryTLVs(chunk, true)...)
		binary.BigEndian.PutUint16(b[8:], uint16(len(b)))
		s.send(c, b)
	}
	c.req = map[lspID]bool{}
}

// ---------------------------------------------------------------- origination

func (s *ISIS) updateRedist() {
	set := s.mrib.RedistSet("isis", s.cfg.Redistribute)
	same := len(set) == len(s.redist)
	for p, r := range set {
		if o, ok := s.redist[p]; !ok || o.Metric != r.Metric {
			same = false
		}
	}
	if !same {
		s.redist = set
		s.dirty = true
	}
}

func appendIPReach(v []byte, p netip.Prefix, metric uint32) []byte {
	v = binary.BigEndian.AppendUint32(v, metric)
	v = append(v, byte(p.Bits()))
	a := p.Addr().As4()
	return append(v, a[:(p.Bits()+7)/8]...)
}

func (s *ISIS) originate() {
	s.dirty = false
	var b []byte
	b = appendTLV(b, tlvAreaAddr, append([]byte{byte(len(s.area))}, s.area...))
	b = appendTLV(b, tlvProtocols, []byte{0xcc, 0x8e})
	b = appendTLV(b, tlvHostname, []byte(s.hostname))
	rid := s.routerID.As4()
	b = appendTLV(b, tlvIPIfAddr, rid[:])

	var is []byte
	flushIS := func() {
		if len(is) > 0 {
			b = appendTLV(b, tlvExtISReach, is)
			is = nil
		}
	}
	for _, c := range s.circuits {
		if a := c.adj; a != nil && a.state == adjUp {
			if len(is)+11 > 255 {
				flushIS()
			}
			is = append(is, a.sys[:]...)
			is = append(is, 0, byte(c.metric>>16), byte(c.metric>>8), byte(c.metric), 0)
		}
	}
	flushIS()

	var ip []byte
	addIP := func(p netip.Prefix, m uint32) {
		if len(ip)+9 > 255 {
			b = appendTLV(b, tlvExtIPReach, ip)
			ip = nil
		}
		ip = appendIPReach(ip, p, m)
	}
	seen := map[netip.Prefix]bool{}
	for _, c := range s.circuits {
		p := c.ifc.Prefix
		m := c.metric
		if c.ifc.Loop {
			m = 0
		}
		seen[p] = true
		addIP(p, m)
	}
	ps := make([]netip.Prefix, 0, len(s.redist))
	for p := range s.redist {
		if !seen[p] && p.Addr().Is4() {
			ps = append(ps, p)
		}
	}
	sort.Slice(ps, func(a, c int) bool { return prefixLess(ps[a], ps[c]) })
	for _, p := range ps {
		addIP(p, 10)
	}
	if len(ip) > 0 {
		b = appendTLV(b, tlvExtIPReach, ip)
	}

	// IPv6 reachability (RFC 5308)
	var ip6 []byte
	addIP6 := func(p netip.Prefix, m uint32) {
		if len(ip6)+22 > 255 {
			b = appendTLV(b, tlvIPv6Reach, ip6)
			ip6 = nil
		}
		ip6 = appendIPv6Reach(ip6, p, m)
	}
	for _, c := range s.circuits {
		m := c.metric
		if c.ifc.Loop {
			m = 0
		}
		for _, p := range c.ifc.Addr6 {
			p = p.Masked()
			if !seen[p] {
				seen[p] = true
				addIP6(p, m)
			}
		}
	}
	ps = ps[:0]
	for p := range s.redist {
		if !seen[p] && p.Addr().Is6() {
			ps = append(ps, p)
		}
	}
	sort.Slice(ps, func(a, c int) bool { return prefixLess(ps[a], ps[c]) })
	for _, p := range ps {
		addIP6(p, 10)
	}
	if len(ip6) > 0 {
		b = appendTLV(b, tlvIPv6Reach, ip6)
	}

	var id lspID
	copy(id[:], s.sys[:])
	if old := s.lsdb[id]; old != nil && bytes.Equal(old.raw[27:], b) && time.Since(s.ownAt) < isisLSPRefresh && old.seq >= s.ownSeq {
		return
	}
	s.ownSeq++
	pdu := isisHeader(isisL2LSP, 27)
	pdu = binary.BigEndian.AppendUint16(pdu, 0)
	pdu = binary.BigEndian.AppendUint16(pdu, isisLSPLife)
	pdu = append(pdu, id[:]...)
	pdu = binary.BigEndian.AppendUint32(pdu, s.ownSeq)
	pdu = append(pdu, 0, 0, 0x03) // checksum, flags: L2 IS
	pdu = append(pdu, b...)
	binary.BigEndian.PutUint16(pdu[8:], uint16(len(pdu)))
	cs := fletcherChecksum(pdu[12:], 12)
	binary.BigEndian.PutUint16(pdu[24:], cs)
	l := &isisLSP{id: id, seq: s.ownSeq, checksum: cs, life: isisLSPLife, at: time.Now(), raw: pdu}
	if old := s.lsdb[id]; old == nil || !bytes.Equal(old.raw[27:], b) {
		s.spfDirty = true
	}
	s.lsdb[id] = l
	s.names[s.sys] = s.hostname
	s.ownAt = time.Now()
	for _, c := range s.circuits {
		if !c.passive {
			c.srm[id] = time.Time{}
		}
	}
}

// ---------------------------------------------------------------- SPF

type isisNode [7]byte

func appendIPv6Reach(v []byte, p netip.Prefix, metric uint32) []byte {
	v = binary.BigEndian.AppendUint32(v, metric)
	v = append(v, 0, byte(p.Bits()))
	a := p.Addr().As16()
	return append(v, a[:(p.Bits()+7)/8]...)
}

type isisNodeInfo struct {
	nbrs     map[isisNode]uint32
	prefixes map[netip.Prefix]uint32
	overload bool
}

// parseNodes groups live LSP fragments per node and extracts adjacencies and prefixes.
func (s *ISIS) parseNodes() map[isisNode]*isisNodeInfo {
	nodes := map[isisNode]*isisNodeInfo{}
	for id, l := range s.lsdb {
		if l.remaining() == 0 {
			continue
		}
		var n isisNode
		copy(n[:], id[:7])
		ni := nodes[n]
		if ni == nil {
			ni = &isisNodeInfo{nbrs: map[isisNode]uint32{}, prefixes: map[netip.Prefix]uint32{}}
			nodes[n] = ni
		}
		if id[7] == 0 && l.raw[26]&0x04 != 0 {
			ni.overload = true
		}
		addPfx := func(p netip.Prefix, m uint32) {
			if old, ok := ni.prefixes[p]; !ok || m < old {
				ni.prefixes[p] = m
			}
		}
		for _, t := range l.tlvs() {
			switch t.t {
			case tlvExtISReach:
				for v := t.v; len(v) >= 11; {
					var nb isisNode
					copy(nb[:], v[0:7])
					m := uint32(v[7])<<16 | uint32(v[8])<<8 | uint32(v[9])
					sub := int(v[10])
					if old, ok := ni.nbrs[nb]; !ok || m < old {
						ni.nbrs[nb] = m
					}
					if len(v) < 11+sub {
						break
					}
					v = v[11+sub:]
				}
			case tlvExtIPReach:
				for v := t.v; len(v) >= 5; {
					m := binary.BigEndian.Uint32(v[0:4])
					ctl := v[4]
					bits := int(ctl & 0x3f)
					nb := (bits + 7) / 8
					if bits > 32 || len(v) < 5+nb {
						break
					}
					var a [4]byte
					copy(a[:], v[5:5+nb])
					addPfx(netip.PrefixFrom(netip.AddrFrom4(a), bits).Masked(), m)
					off := 5 + nb
					if ctl&0x40 != 0 && len(v) > off {
						off += 1 + int(v[off])
					}
					if len(v) < off {
						break
					}
					v = v[off:]
				}
			case tlvIPv6Reach:
				for v := t.v; len(v) >= 6; {
					m := binary.BigEndian.Uint32(v[0:4])
					flags, bits := v[4], int(v[5])
					nb := (bits + 7) / 8
					if bits > 128 || len(v) < 6+nb {
						break
					}
					var a [16]byte
					copy(a[:], v[6:6+nb])
					addPfx(netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked(), m)
					off := 6 + nb
					if flags&0x20 != 0 && len(v) > off {
						off += 1 + int(v[off])
					}
					if len(v) < off {
						break
					}
					v = v[off:]
				}
			}
		}
	}
	return nodes
}

func (s *ISIS) spf() {
	nodes := s.parseNodes()
	var root isisNode
	copy(root[:], s.sys[:])
	routes := map[netip.Prefix]*Route{}
	if nodes[root] == nil {
		s.routes = routes
		s.mrib.Replace("isis", routes)
		return
	}
	type vtx struct {
		dist     uint32
		nh4, nh6 netip.Addr
		ifx      int
		done     bool
	}
	verts := map[isisNode]*vtx{root: {dist: 0}}
	for {
		var u isisNode
		var uv *vtx
		for n, v := range verts {
			if !v.done && (uv == nil || v.dist < uv.dist) {
				u, uv = n, v
			}
		}
		if uv == nil {
			break
		}
		uv.done = true
		ni := nodes[u]
		if ni == nil || (ni.overload && u != root) {
			continue
		}
		for nb, m := range ni.nbrs {
			nn := nodes[nb]
			if nn == nil {
				continue
			}
			if _, back := nn.nbrs[u]; !back {
				continue // two-way check
			}
			d := uv.dist + m
			w := verts[nb]
			if w != nil && (w.done || d >= w.dist) {
				continue
			}
			nv := &vtx{dist: d, nh4: uv.nh4, nh6: uv.nh6, ifx: uv.ifx}
			if u == root {
				nv.nh4, nv.nh6, nv.ifx = netip.Addr{}, netip.Addr{}, 0
				best := ^uint32(0)
				for _, c := range s.circuits {
					a := c.adj
					if a == nil || a.state != adjUp || isisNode(append(a.sys[:], 0)) != nb || c.metric >= best {
						continue
					}
					best = c.metric
					nv.ifx = c.ifc.Index
					if len(a.ipv4) > 0 {
						nv.nh4 = a.ipv4[0]
					}
					if len(a.ipv6) > 0 {
						nv.nh6 = a.ipv6[0]
					}
				}
				if nv.ifx == 0 {
					continue
				}
			}
			verts[nb] = nv
		}
	}
	for n, v := range verts {
		if n == root || !v.done {
			continue
		}
		for p, m := range nodes[n].prefixes {
			nh := v.nh4
			if p.Addr().Is6() {
				nh = v.nh6
			}
			if !nh.IsValid() {
				continue
			}
			cost := v.dist + m
			if r := routes[p]; r != nil && r.Metric <= cost {
				continue
			}
			routes[p] = &Route{Prefix: p, NextHop: nh, Ifindex: v.ifx, Proto: "isis", Distance: distISIS, Metric: cost}
		}
	}
	s.routes = routes
	s.mrib.Replace("isis", routes)
}

// ---------------------------------------------------------------- status

type ISISAdjStatus struct {
	System    string `json:"system"`
	Interface string `json:"interface"`
	State     string `json:"state"`
	Holdtime  string `json:"holdtime"`
	Uptime    string `json:"uptime,omitempty"`
	IPv4      string `json:"ipv4,omitempty"`
	SNPA      string `json:"snpa"`
}

type ISISLSPStatus struct {
	ID       string `json:"id"`
	Seq      string `json:"seq"`
	Checksum string `json:"checksum"`
	Lifetime int    `json:"lifetime"`
	Self     bool   `json:"self"`
}

type ISISStatus struct {
	SystemID  string          `json:"system_id"`
	Hostname  string          `json:"hostname"`
	Area      string          `json:"area"`
	Adjacency []ISISAdjStatus `json:"adjacencies"`
	LSDB      []ISISLSPStatus `json:"lsdb"`
	Routes    []Route         `json:"routes"`
}

func (s *ISIS) Status() ISISStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := ISISStatus{SystemID: s.sys.String(), Hostname: s.hostname, Area: hex.EncodeToString(s.area)}
	for _, c := range s.circuits {
		a := c.adj
		if a == nil {
			continue
		}
		as := ISISAdjStatus{System: s.name(a.sys), Interface: c.ifc.Name, State: adjStateNm[a.state],
			Holdtime: (a.hold - time.Since(a.last)).Round(time.Second).String(), SNPA: a.mac.String()}
		if a.state == adjUp {
			as.Uptime = time.Since(a.since).Round(time.Second).String()
		}
		if len(a.ipv4) > 0 {
			as.IPv4 = a.ipv4[0].String()
		}
		st.Adjacency = append(st.Adjacency, as)
	}
	for _, id := range s.sortedIDs() {
		l := s.lsdb[id]
		var sid sysID
		copy(sid[:], id[:6])
		name := fmt.Sprintf("%s.%02x-%02x", s.name(sid), id[6], id[7])
		st.LSDB = append(st.LSDB, ISISLSPStatus{ID: name, Seq: fmt.Sprintf("0x%08x", l.seq),
			Checksum: fmt.Sprintf("0x%04x", l.checksum), Lifetime: l.remaining(), Self: sid == s.sys})
	}
	for _, r := range s.routes {
		st.Routes = append(st.Routes, *r)
	}
	sort.Slice(st.Routes, func(a, b int) bool { return prefixLess(st.Routes[a].Prefix, st.Routes[b].Prefix) })
	return st
}
