package main

// The SNMP agent (docs/monitoring.md#snmp): SNMPv1/v2c with communities, SNMPv3 with
// USM users, both within the views of snmp_vacm.go, SET (snmp_set.go), and notifications (SNMPv2c and SNMPv3 traps) for link
// changes, cold start, authentication failures and BGP sessions. The objects come
// from snmp_mib.go; the wire format from snmp_msg.go.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// snmpStateFile keeps the engine ID and boot counter across restarts (RFC 3414
// needs snmpEngineBoots to grow).
var snmpStateFile = "/var/lib/bgprouter/snmp-engine"

// snmpAgentPort is the agent's UDP port; tests change it.
var snmpAgentPort = 161

type snmpAgent struct {
	mu       sync.Mutex
	cfg      *SNMPConfig
	acl      map[string][2]*mgmtACL // community or group -> IPv4, IPv6 source list
	keys     map[string]*usmKeys    // user -> keys localized to our engine
	engineID []byte
	boots    int32
	started  time.Time
	input    func() mibInput                                    // the router's state
	inputVRF func(vrf string) mibInput                          // what a VRF's context shows
	acm      *vacm                                              // views, groups, contexts (snmp_vacm.go)
	snaps    map[string]snmpSnap                                // by context, and context and view
	commit   func(e snmpEdit, user string, from netip.Addr) int // changes the configuration (snmp_set.go)
	stats    snmpCounters
	msgID    atomic.Int32
	salt     atomic.Uint64
	traps    chan snmpTrap
	conns    []net.PacketConn
	lastErr  string
	trapErrs uint64
	inf      *informState // informs (snmp_inform.go)
}

// snmpSnap is a snapshot of what a context, or a view of it, shows.
type snmpSnap struct {
	view mibView
	at   time.Time
}

type snmpTrap struct {
	trapOID oid
	vbs     []varBind
}

// snmpEngineState loads, advances and saves the engine ID and boots.
func snmpEngineState(configured string) ([]byte, int32) {
	var st struct {
		EngineID string `json:"engine_id"`
		Boots    int32  `json:"boots"`
	}
	if b, err := os.ReadFile(snmpStateFile); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	id, err := hex.DecodeString(st.EngineID)
	if err != nil || len(id) < 5 {
		// net-snmp's format: enterprise 8072, a random identifier
		id = append([]byte{0x80, 0x00, 0x1f, 0x88, 0x80}, make([]byte, 8)...)
		_, _ = rand.Read(id[5:])
		st.Boots = 0
	}
	if configured != "" {
		c, _ := hex.DecodeString(configured)
		if !slices.Equal(c, id) {
			st.Boots = 0
		}
		id = c
	}
	st.EngineID = hex.EncodeToString(id)
	st.Boots++
	if st.Boots <= 0 || st.Boots == 1<<31-1 {
		st.Boots = 1
	}
	b, _ := json.Marshal(st)
	_ = os.MkdirAll(filepath.Dir(snmpStateFile), 0o755)
	if err := os.WriteFile(snmpStateFile, b, 0o600); err != nil {
		slog.Warn("snmp: engine boots not saved; SNMPv3 managers may see stale time after a restart", "err", err)
	}
	return id, st.Boots
}

func newSNMPAgent(cfg *SNMPConfig, c *Config, input func() mibInput) *snmpAgent {
	a := &snmpAgent{input: input, started: time.Now(), traps: make(chan snmpTrap, 256)}
	a.engineID, a.boots = snmpEngineState(cfg.EngineID)
	var s [8]byte
	_, _ = rand.Read(s[:])
	a.salt.Store(binary.BigEndian.Uint64(s[:]))
	a.msgID.Store(int32(binary.BigEndian.Uint32(s[:4]) & 0x7fffffff))
	a.setConfig(cfg, c)
	return a
}

// setConfig takes new communities, users, hosts and traps without a restart.
func (a *snmpAgent) setConfig(cfg *SNMPConfig, c *Config) {
	acl := map[string][2]*mgmtACL{}
	compile := func(key, v4, v6 string) {
		var p [2]*mgmtACL
		if v4 != "" {
			p[0], _ = compileMgmtACL(c, v4, false)
		}
		if v6 != "" {
			p[1], _ = compileMgmtACL(c, v6, true)
		}
		acl[key] = p
	}
	for _, m := range cfg.Communities {
		compile("c:"+m.Community, m.ACL, m.ACL6)
	}
	for _, g := range cfg.Groups {
		compile(g.aclKey(), g.ACL, g.ACL6)
	}
	a.mu.Lock()
	old := a.cfg
	oldKeys := a.keys
	a.mu.Unlock()
	keys := map[string]*usmKeys{}
	for _, u := range cfg.Users {
		if old != nil {
			if ou := old.user(u.Name); ou != nil && *ou == u && oldKeys[u.Name] != nil {
				keys[u.Name] = oldKeys[u.Name] // a megabyte of hashing per password: keep what did not change
				continue
			}
		}
		auth, _ := usmAuthByName(u.Auth)
		keys[u.Name] = newUSMKeys(auth, u.AuthPass, u.Priv != "", u.PrivPass, a.engineID)
	}
	a.mu.Lock()
	a.cfg, a.acl, a.keys, a.acm = cfg, acl, keys, compileVACM(cfg, c)
	a.snaps = nil
	a.mu.Unlock()
}

func aclPermits(p [2]*mgmtACL, from netip.Addr) bool {
	from = from.Unmap()
	if from.Is4() {
		return p[0] == nil || p[0].permits(from)
	}
	return p[1] == nil || p[1].permits(from)
}

func (a *snmpAgent) engineTime() int32 {
	return int32(min(time.Since(a.started)/time.Second, 1<<31-1))
}

func (a *snmpAgent) upTicks() uint64 { return uint64(time.Since(a.started) / (10 * time.Millisecond)) }

// contextView returns everything a context has, rebuilt at most every two seconds.
func (a *snmpAgent) contextView(ctx string) mibView {
	a.mu.Lock()
	if s, ok := a.snaps[ctx]; ok && time.Since(s.at) < 2*time.Second {
		a.mu.Unlock()
		return s.view
	}
	cfg, st, acm := a.cfg, a.stats, a.acm
	a.mu.Unlock()
	var in mibInput
	var extra []varBind
	if ctx == "" {
		in = a.input()
		in.Agent = st
		in.AuthTraps = cfg.trapOn("authentication")
		extra = acm.mib()
	} else {
		in.Scoped = true
		if vrf := acm.contexts[ctx]; vrf != "" && a.inputVRF != nil {
			in = a.inputVRF(vrf)
			in.Scoped = true
		}
	}
	in.Contact, in.Location = cfg.Contact, cfg.Location
	in.UpTicks = a.upTicks()
	in.EngineID, in.Boots, in.EngineTime = a.engineID, a.boots, a.engineTime()
	v := mibView(buildMIB(in, extra...))
	a.keepSnap(acm, ctx, v)
	return v
}

// keepSnap caches a snapshot, unless the configuration changed while it was built.
func (a *snmpAgent) keepSnap(acm *vacm, key string, v mibView) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.acm != acm {
		return
	}
	if a.snaps == nil {
		a.snaps = map[string]snmpSnap{}
	}
	a.snaps[key] = snmpSnap{v, time.Now()}
}

// readView is what a request may read: its context through its read view.
func (a *snmpAgent) readView(acc snmpAccess) mibView {
	key := acc.context + "\x00" + acc.readName
	a.mu.Lock()
	acm := a.acm
	if s, ok := a.snaps[key]; ok && time.Since(s.at) < 2*time.Second {
		a.mu.Unlock()
		return s.view
	}
	a.mu.Unlock()
	v := a.contextView(acc.context).filtered(acc.read)
	a.keepSnap(acm, key, v)
	return v
}

func (a *snmpAgent) count(f func(s *snmpCounters)) {
	a.mu.Lock()
	f(&a.stats)
	a.mu.Unlock()
}

// process answers one request; nil means no answer.
func (a *snmpAgent) process(raw []byte, from netip.Addr) []byte {
	out, later := a.handle(raw, from)
	if later != nil {
		return later()
	}
	return out
}

// handle answers one request, or returns what makes the answer when that changes the
// configuration, which the caller must not wait for in the receive loop.
func (a *snmpAgent) handle(raw []byte, from netip.Addr) (out []byte, later func() []byte) {
	a.count(func(s *snmpCounters) { s.InPkts++ })
	m, err := decodeSNMP(raw)
	if err != nil {
		a.count(func(s *snmpCounters) {
			if m.Version != 0 && m.Version != 1 && m.Version != 3 && len(raw) > 4 {
				s.BadVersions++
			} else {
				s.ParseErrs++
			}
		})
		return nil, nil
	}
	a.mu.Lock()
	cfg, acm := a.cfg, a.acm
	a.mu.Unlock()
	if m.Version != 3 {
		i := slices.IndexFunc(cfg.Communities, func(c SNMPCommunity) bool { return c.Community == string(m.Community) })
		a.mu.Lock()
		ok := i >= 0 && aclPermits(a.acl["c:"+string(m.Community)], from)
		a.mu.Unlock()
		if !ok {
			a.count(func(s *snmpCounters) { s.BadCommunityNames++ })
			a.authFailure()
			return nil, nil
		}
		acc := acm.community(&cfg.Communities[i])
		if !acm.contextKnown(acc.context) {
			a.count(func(s *snmpCounters) { s.UnknownContexts++ })
			return nil, nil
		}
		acc.context = acm.settleContext(acc.context)
		if m.PDU.Type == pduSet && !cfg.Communities[i].Write {
			a.count(func(s *snmpCounters) { s.BadCommunityUses++ })
		}
		answer := func(resp snmpPDU) []byte {
			a.count(func(s *snmpCounters) { s.OutPkts++ })
			return encodeCommunity(m.Version, m.Community, resp)
		}
		if m.PDU.Type == pduSet {
			return nil, func() []byte { return answer(a.set(m.PDU, m.Version == 0, acc, from)) }
		}
		resp, ok := a.respond(m.PDU, m.Version == 0, snmpMaxMsg-64, acc)
		if !ok {
			return nil, nil
		}
		return answer(resp), nil
	}
	return a.processV3(raw, m, from, cfg, acm)
}

// processV3 runs a request through the User-based Security Model.
func (a *snmpAgent) processV3(raw []byte, m snmpMessage, from netip.Addr, cfg *SNMPConfig, acm *vacm) (reply []byte, later func() []byte) {
	if m.SecModel != usmSecurityModel {
		a.count(func(s *snmpCounters) { s.SilentDrops++ })
		return nil, nil
	}
	reportOf := func(name oid, n uint64, flags byte, keys *usmKeys) []byte {
		if m.Flags&flagReportable == 0 {
			return nil
		}
		var salt []byte
		if flags&flagPriv != 0 {
			salt = a.nextSalt()
		}
		r := &snmpMessage{Version: 3, MsgID: m.MsgID, MaxSize: snmpMaxMsg, Flags: flags,
			Sec:       usmParams{EngineID: a.engineID, Boots: a.boots, Time: a.engineTime(), User: m.Sec.User},
			ContextID: a.engineID, ContextName: m.ContextName,
			PDU: snmpPDU{Type: pduReport, RequestID: m.PDU.RequestID,
				VarBinds: []varBind{{name, vCounter32(n)}}}}
		out, err := encodeV3(r, keys, salt)
		if err != nil {
			return nil
		}
		return out
	}
	report := func(stat int, keys *usmKeys) ([]byte, func() []byte) {
		var n uint64
		a.count(func(s *snmpCounters) { s.USM[stat]++; n = s.USM[stat] })
		flags := byte(0)
		if keys != nil {
			flags = flagAuth
		}
		return reportOf(oidUSMStats.add(uint32(stat), 0), n, flags, keys), nil
	}
	if !slices.Equal(m.Sec.EngineID, a.engineID) {
		return report(usmUnknownEngineIDs, nil) // discovery (RFC 3414 section 4)
	}
	u := cfg.user(string(m.Sec.User))
	a.mu.Lock()
	keys := a.keys[string(m.Sec.User)]
	a.mu.Unlock()
	if u == nil || keys == nil {
		a.authFailure()
		return report(usmUnknownUserNames, nil)
	}
	if m.Flags&flagAuth != 0 && keys.auth == usmNoAuth || m.Flags&flagPriv != 0 && !keys.priv {
		return report(usmUnsupportedSecLevels, nil)
	}
	if m.Flags&flagAuth != 0 {
		if !keys.authenticate(raw, m.authOff) {
			a.authFailure()
			return report(usmWrongDigests, nil)
		}
		if m.Sec.Boots != a.boots || abs32(m.Sec.Time-a.engineTime()) > 150 {
			return report(usmNotInTimeWindows, keys)
		}
	}
	if m.Flags&flagPriv != 0 {
		plain, err := aesCFB(keys.privKey, m.Sec.Boots, m.Sec.Time, m.Sec.PrivParams, m.Encrypted, true)
		if err != nil || m.decodeScopedPDU(plain) != nil {
			return report(usmDecryptionErrors, nil)
		}
	}
	level := "noauth"
	if m.Flags&flagPriv != 0 {
		level = "priv"
	} else if m.Flags&flagAuth != 0 {
		level = "auth"
	}
	ctx := string(m.ContextName)
	known := acm.contextKnown(ctx)
	ctx = acm.settleContext(ctx)
	g := acm.group(u.Group, ctx, level)
	// who may ask does not depend on the level reached: a source that no entry of the
	// group admits gets no answer at all
	a.mu.Lock()
	permitted := false
	if g != nil {
		permitted = aclPermits(a.acl[g.aclKey()], from)
	} else {
		for i := range cfg.Groups {
			if e := &cfg.Groups[i]; e.Name == u.Group && aclPermits(a.acl[e.aclKey()], from) {
				permitted = true
			}
		}
	}
	a.mu.Unlock()
	if !permitted {
		a.count(func(s *snmpCounters) { s.SilentDrops++ })
		return nil, nil
	}
	if !known {
		var n uint64
		a.count(func(s *snmpCounters) { s.UnknownContexts++; n = s.UnknownContexts })
		return reportOf(oidUnknownContexts, n, m.Flags&(flagAuth|flagPriv), keys), nil
	}
	answer := func(resp snmpPDU) []byte {
		r := &snmpMessage{Version: 3, MsgID: m.MsgID, MaxSize: snmpMaxMsg, Flags: m.Flags &^ flagReportable,
			Sec:       usmParams{EngineID: a.engineID, Boots: a.boots, Time: a.engineTime(), User: m.Sec.User},
			ContextID: a.engineID, ContextName: m.ContextName, PDU: resp}
		out, err := encodeV3(r, keys, a.nextSalt())
		if err != nil {
			return nil
		}
		a.count(func(s *snmpCounters) { s.OutPkts++ })
		return out
	}
	if g == nil { // too low a level, or no entry for the context
		return answer(snmpPDU{Type: pduResponse, RequestID: m.PDU.RequestID, ErrorStatus: snmpAuthorization, VarBinds: m.PDU.VarBinds}), nil
	}
	acc := acm.groupAccess(g, ctx, u.Name)
	if m.PDU.Type == pduSet {
		return nil, func() []byte { return answer(a.set(m.PDU, false, acc, from)) }
	}
	resp, ok := a.respond(m.PDU, false, int(min(m.MaxSize, snmpMaxMsg))-256, acc)
	if !ok {
		return nil, nil
	}
	return answer(resp), nil
}

func abs32(x int32) int32 {
	if x < 0 {
		return -x
	}
	return x
}

func (a *snmpAgent) nextSalt() []byte {
	return binary.BigEndian.AppendUint64(nil, a.salt.Add(1))
}

// respond runs a read PDU against the snapshot. limit is the room for the PDU.
func (a *snmpAgent) respond(p snmpPDU, v1 bool, limit int, acc snmpAccess) (snmpPDU, bool) {
	r := snmpPDU{Type: pduResponse, RequestID: p.RequestID}
	switch p.Type {
	case pduGet, pduGetNext, pduGetBulk:
	default:
		a.count(func(s *snmpCounters) { s.SilentDrops++ })
		return r, false // responses, traps and reports are not requests
	}
	if p.Type == pduGetBulk && v1 {
		return r, false
	}
	view := a.readView(acc)
	fail := func(i int) (snmpPDU, bool) {
		r.ErrorStatus, r.ErrorIndex, r.VarBinds = snmpNoSuchName, i+1, p.VarBinds
		return r, true
	}
	switch p.Type {
	case pduGet:
		for i, vb := range p.VarBinds {
			v := view.get(vb.Name)
			if v1 && (v.isException() || v.Type == berCounter64) {
				return fail(i)
			}
			r.VarBinds = append(r.VarBinds, varBind{vb.Name, v})
		}
	case pduGetNext:
		for i, vb := range p.VarBinds {
			n, ok := view.next(vb.Name, v1)
			if !ok {
				if v1 {
					return fail(i)
				}
				n = varBind{vb.Name, vException(berEndOfMibView)}
			}
			r.VarBinds = append(r.VarBinds, n)
		}
	case pduGetBulk:
		nonRep := min(p.ErrorStatus, len(p.VarBinds))
		reps := min(p.ErrorIndex, 200)
		next := func(o oid) varBind {
			if n, ok := view.next(o, false); ok {
				return n
			}
			return varBind{o, vException(berEndOfMibView)}
		}
		for _, vb := range p.VarBinds[:nonRep] {
			r.VarBinds = append(r.VarBinds, next(vb.Name))
		}
		cur := slices.Clone(p.VarBinds[nonRep:])
		size := len(encodePDU(r))
	rounds:
		for range reps {
			if len(cur) == 0 {
				break
			}
			allEnd := true
			for j := range cur {
				n := next(cur[j].Name)
				vb := encodePDU(snmpPDU{VarBinds: []varBind{n}})
				if size+len(vb) > limit || len(r.VarBinds) >= 1000 {
					break rounds // a GetBulk answer is cut to fit (RFC 3416 4.2.3)
				}
				size += len(vb)
				r.VarBinds = append(r.VarBinds, n)
				cur[j] = n
				if n.Value.Type != berEndOfMibView {
					allEnd = false
				}
			}
			if allEnd {
				break
			}
		}
		return r, true
	}
	if len(encodePDU(r)) > limit {
		r.ErrorStatus, r.ErrorIndex, r.VarBinds = snmpTooBig, 0, nil
	}
	return r, true
}

// ---------------------------------------------------------------- notifications

func (a *snmpAgent) notify(kind string, trapOID oid, vbs ...varBind) {
	a.mu.Lock()
	on := a.cfg.trapOn(kind) && len(a.cfg.Hosts) > 0
	a.mu.Unlock()
	if !on {
		return
	}
	select {
	case a.traps <- snmpTrap{trapOID, vbs}:
	default: // never block the caller (the link monitor holds its lock)
	}
}

func (a *snmpAgent) authFailure() { a.notify("authentication", oidAuthFailure) }

// linkChanged is the link monitor's hook: linkUp or linkDown for an interface.
func (a *snmpAgent) linkChanged(name string, index int, admin, up bool) {
	x := uint32(index)
	adm, oper := int64(2), int64(2)
	if admin {
		adm = 1
	}
	if up {
		oper = 1
	}
	kind, o := "linkdown", oidLinkDown
	if up {
		kind, o = "linkup", oidLinkUp
	}
	a.notify(kind, o,
		varBind{oidIfEntry.add(1, x), vInt(int64(index))},
		varBind{oidIfEntry.add(7, x), vInt(adm)},
		varBind{oidIfEntry.add(8, x), vInt(oper)},
		varBind{oidIfEntry.add(2, x), vStr(name)})
}

// bgpChanged sends bgpEstablishedNotification or bgpBackwardTransNotification.
func (a *snmpAgent) bgpChanged(peer netip.Addr, oldState, newState int64, lastErr []byte) {
	if !peer.Is4() {
		return // BGP4-MIB indexes peers by an IPv4 address
	}
	idx := ip4Arcs(peer)
	o := oidBGPBackward
	if newState == 6 {
		o = oidBGPEstab
	} else if newState >= oldState {
		return
	}
	if len(lastErr) != 2 {
		lastErr = []byte{0, 0}
	}
	a.notify("bgp", o,
		varBind{oidBGPPeerEntry.add(7).add(idx...), vIP(peer.As4())},
		varBind{oidBGPPeerEntry.add(14).add(idx...), vBytes(lastErr)},
		varBind{oidBGPPeerEntry.add(2).add(idx...), vInt(newState)})
}

// encodeTrap builds the notification for one receiver.
func (a *snmpAgent) encodeTrap(h SNMPHost, t snmpTrap) ([]byte, error) {
	p := snmpPDU{Type: pduTrapV2, RequestID: a.msgID.Add(1) & 0x7fffffff,
		VarBinds: append([]varBind{{oidSysUpTime, vTicks(a.upTicks())}, {oidSnmpTrapOID, vOID(t.trapOID)}}, t.vbs...)}
	if h.Version != "3" {
		return encodeCommunity(1, []byte(h.Community), p), nil
	}
	a.mu.Lock()
	keys := a.keys[h.User]
	a.mu.Unlock()
	flags := byte(0)
	switch h.Level {
	case "auth":
		flags = flagAuth
	case "priv":
		flags = flagAuth | flagPriv
	}
	m := &snmpMessage{Version: 3, MsgID: a.msgID.Add(1) & 0x7fffffff, MaxSize: snmpMaxMsg, Flags: flags,
		Sec:       usmParams{EngineID: a.engineID, Boots: a.boots, Time: a.engineTime(), User: []byte(h.User)},
		ContextID: a.engineID, PDU: p}
	return encodeV3(m, keys, a.nextSalt())
}

// snmpDialTrap opens the socket to a receiver; tests replace it.
var snmpDialTrap = func(h SNMPHost, source string) (net.Conn, error) {
	addr := netip.MustParseAddr(h.Address)
	d := net.Dialer{Timeout: 3 * time.Second}
	if h.VRF != "" {
		d.Control = bindToDevice(h.VRF)
	}
	if source != "" {
		la, err := ifaceSourceAddr(source, addr.Is6())
		if err != nil {
			return nil, err
		}
		d.LocalAddr = &net.UDPAddr{IP: la.AsSlice()}
	}
	return d.Dial("udp", netip.AddrPortFrom(addr, uint16(orInt(h.Port, 162))).String())
}

// sendTraps delivers queued notifications until ctx ends.
func (a *snmpAgent) sendTraps(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-a.traps:
			a.mu.Lock()
			cfg, acm := a.cfg, a.acm
			a.mu.Unlock()
			for _, h := range cfg.Hosts {
				if !acm.mayNotify(h, t) {
					continue
				}
				if h.Informs {
					a.startInform(h, t, cfg.TrapSource, orInt(cfg.InformRetries, defaultInformRetries), orInt(cfg.InformTimeout, defaultInformTimeout))
					continue
				}
				err := func() error {
					b, err := a.encodeTrap(h, t)
					if err != nil {
						return err
					}
					c, err := snmpDialTrap(h, cfg.TrapSource)
					if err != nil {
						return err
					}
					defer c.Close()
					_, err = c.Write(b)
					return err
				}()
				a.mu.Lock()
				if err != nil {
					a.trapErrs++
					a.lastErr = fmt.Sprintf("trap to %s: %v", h.Address, err)
				} else {
					a.stats.OutTraps++
				}
				a.mu.Unlock()
			}
		}
	}
}

// watchBGP turns BGP session changes into notifications.
func (a *snmpAgent) watchBGP(ctx context.Context, bgp func() *BGP) {
	states := map[string]int64{}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		b := bgp()
		if b == nil {
			clear(states)
			continue
		}
		seen := map[string]bool{}
		for _, n := range b.peerStates() { // without counting prefixes (callhome_collect.go)
			seen[n.Name] = true
			st := bgpStateNum(n.State)
			old, known := states[n.Name]
			states[n.Name] = st
			if known && old != st && (st == 6 || old == 6) {
				addr, _ := netip.ParseAddr(n.Name)
				a.bgpChanged(addr.Unmap(), old, st, nil)
			}
		}
		for k := range states {
			if !seen[k] {
				delete(states, k)
			}
		}
	}
}

// ---------------------------------------------------------------- listener

// snmpListen opens the agent's sockets: IPv4 and IPv6, in a VRF if configured.
var snmpListen = func(vrf string, port int) ([]net.PacketConn, error) {
	return listenSvc(vrf, fmt.Sprintf(":%d", port))
}

func (a *snmpAgent) serve(ctx context.Context, c net.PacketConn) {
	defer context.AfterFunc(ctx, func() { c.Close() })()
	buf := make([]byte, 65536)
	var sets snmpSets
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ua, ok := udpSource(from)
		if !ok {
			continue
		}
		src, _ := netip.AddrFromSlice(ua.IP)
		raw := buf[:n]
		out, later := a.handle(raw, src.Unmap())
		if later != nil {
			// a retransmission of a request at work, or too many at once: the manager
			// asks again
			if done := sets.begin(from.String(), raw); done != nil {
				go func() {
					defer done()
					if out := later(); out != nil {
						_, _ = c.WriteTo(out, from)
					}
				}()
			}
			continue
		}
		if out != nil {
			_, _ = c.WriteTo(out, from)
		}
	}
}

// SNMPStatus is "show snmp".
type SNMPStatus struct {
	EngineID    string        `json:"engine_id"`
	Boots       int32         `json:"engine_boots"`
	Uptime      int64         `json:"uptime_seconds"`
	VRF         string        `json:"vrf,omitempty"`
	Listeners   []SvcListener `json:"listeners,omitempty"`
	TrapsOnly   bool          `json:"traps_only,omitempty"` // no community or user: it answers no requests
	Communities int           `json:"communities"`
	Users       []string      `json:"users,omitempty"`
	Hosts       []string      `json:"hosts,omitempty"`
	Traps       []string      `json:"traps,omitempty"`
	Counters    struct {
		InPkts            uint64 `json:"in_packets"`
		OutPkts           uint64 `json:"out_packets"`
		BadVersions       uint64 `json:"bad_versions"`
		BadCommunityNames uint64 `json:"bad_community_names"`
		BadCommunityUses  uint64 `json:"bad_community_uses"`
		UnknownContexts   uint64 `json:"unknown_contexts"`
		ParseErrs         uint64 `json:"asn_parse_errors"`
		SilentDrops       uint64 `json:"silent_drops"`
		OutTraps          uint64 `json:"traps_sent"`
		TrapErrors        uint64 `json:"trap_errors"`
		UnknownUsers      uint64 `json:"usm_unknown_users"`
		UnknownEngineIDs  uint64 `json:"usm_unknown_engine_ids"`
		WrongDigests      uint64 `json:"usm_wrong_digests"`
		NotInTimeWindows  uint64 `json:"usm_not_in_time_windows"`
		DecryptionErrors  uint64 `json:"usm_decryption_errors"`
		UnsupportedLevels uint64 `json:"usm_unsupported_sec_levels"`
	} `json:"counters"`
	LastError string        `json:"last_error,omitempty"`
	Informs   *InformStatus `json:"informs,omitempty"`
}

func (a *snmpAgent) status() SNMPStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	var s SNMPStatus
	s.EngineID, s.Boots, s.Uptime = hex.EncodeToString(a.engineID), a.boots, int64(time.Since(a.started)/time.Second)
	s.VRF, s.Communities, s.Traps = a.cfg.VRF, len(a.cfg.Communities), a.cfg.Traps
	s.TrapsOnly = !a.cfg.enabled()
	for _, u := range a.cfg.Users {
		s.Users = append(s.Users, u.Name)
	}
	for _, h := range a.cfg.Hosts {
		kind := "traps"
		if h.Informs {
			kind = "informs"
		}
		s.Hosts = append(s.Hosts, fmt.Sprintf("%s:%d %s version %s", h.Address, orInt(h.Port, 162), kind, h.Version))
	}
	st := a.stats
	c := &s.Counters
	c.InPkts, c.OutPkts, c.BadVersions, c.BadCommunityNames, c.ParseErrs, c.SilentDrops = st.InPkts, st.OutPkts, st.BadVersions, st.BadCommunityNames, st.ParseErrs, st.SilentDrops
	c.OutTraps, c.TrapErrors = st.OutTraps, a.trapErrs
	c.BadCommunityUses, c.UnknownContexts = st.BadCommunityUses, st.UnknownContexts
	c.UnknownUsers, c.UnknownEngineIDs, c.WrongDigests = st.USM[usmUnknownUserNames], st.USM[usmUnknownEngineIDs], st.USM[usmWrongDigests]
	c.NotInTimeWindows, c.DecryptionErrors, c.UnsupportedLevels = st.USM[usmNotInTimeWindows], st.USM[usmDecryptionErrors], st.USM[usmUnsupportedSecLevels]
	s.LastError = a.lastErr
	a.mu.Unlock()
	s.Informs = a.informStatus()
	a.mu.Lock()
	return s
}

func snmpDescr() string {
	return fmt.Sprintf("bgprouter %s, %s/%s", version, runtime.GOOS, runtime.GOARCH)
}
