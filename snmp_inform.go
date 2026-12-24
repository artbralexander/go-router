package main

// SNMP informs (RFC 3416 InformRequest): a notification the receiver acknowledges with
// a Response carrying the same request-id; the router sends it again after a timeout,
// up to a number of retries (IOS: "snmp-server host ADDR informs version 2c|3 ...",
// "snmp-server inform retries N timeout SECONDS").
//
// For SNMPv3 the receiver is the authoritative engine (RFC 3414 section 4): the router
// first discovers the receiver's engine ID, boots and time with an unauthenticated
// request that draws a Report, then localizes the user's keys to that engine. The
// receiver's engine state is cached per host and refreshed when a Report says the
// time window was missed.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults of "snmp-server inform": IOS sends again after 15 s, 3 times.
const (
	defaultInformRetries = 3
	defaultInformTimeout = 15
)

// informLimit bounds the informs waiting for an answer at once; more are dropped and
// counted, as IOS does with "snmp-server inform pending".
const informLimit = 25

// informState is what the agent keeps about informs.
type informState struct {
	mu      sync.Mutex
	pending int
	peers   map[string]*informPeer // host address -> receiver engine (v3)
	sent    uint64                 // informs sent (first attempts)
	acked   uint64
	failed  uint64 // no answer after every retry, or an error
	retries uint64
	dropped uint64 // too many pending
}

// informPeer is a v3 receiver's engine, as discovered.
type informPeer struct {
	engineID []byte
	boots    int32
	time     int32
	at       time.Time
}

func (p *informPeer) now() int32 { return p.time + int32(time.Since(p.at)/time.Second) }

func (a *snmpAgent) informs() *informState {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inf == nil {
		a.inf = &informState{peers: map[string]*informPeer{}}
	}
	return a.inf
}

// startInform sends an inform in the background, unless too many are pending.
func (a *snmpAgent) startInform(h SNMPHost, t snmpTrap, source string, retries, timeout int) {
	st := a.informs()
	st.mu.Lock()
	if st.pending >= informLimit {
		st.dropped++
		st.mu.Unlock()
		return
	}
	st.pending++
	st.sent++
	st.mu.Unlock()
	go func() {
		err := a.sendInform(h, t, source, retries, time.Duration(timeout)*time.Second)
		st.mu.Lock()
		st.pending--
		if err != nil {
			st.failed++
		} else {
			st.acked++
		}
		st.mu.Unlock()
		if err != nil {
			a.mu.Lock()
			a.lastErr = fmt.Sprintf("inform to %s: %v", h.Address, err)
			a.mu.Unlock()
		}
	}()
}

// errInformTimeout is an inform nobody answered.
var errInformTimeout = errors.New("no response")

// sendInform delivers one inform and waits for its acknowledgement.
func (a *snmpAgent) sendInform(h SNMPHost, t snmpTrap, source string, retries int, timeout time.Duration) error {
	c, err := snmpDialTrap(h, source)
	if err != nil {
		return err
	}
	defer c.Close()
	st := a.informs()
	var keys *usmKeys
	var peer *informPeer
	if h.Version == "3" {
		if peer, keys, err = a.informPeer(c, h, timeout, false); err != nil {
			return err
		}
	}
	reqID := a.msgID.Add(1) & 0x7fffffff
	buf := make([]byte, snmpMaxMsg)
	for try := 0; try <= retries; try++ {
		if try > 0 {
			st.mu.Lock()
			st.retries++
			st.mu.Unlock()
		}
		msg, err := a.encodeInform(h, t, reqID, peer, keys)
		if err != nil {
			return err
		}
		if _, err := c.Write(msg); err != nil {
			return err
		}
		deadline := time.Now().Add(timeout)
		for {
			_ = c.SetReadDeadline(deadline)
			n, err := c.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				// ICMP port unreachable surfaces as a read error on a connected
				// socket: wait out the timeout as for a lost packet
				time.Sleep(time.Until(deadline))
				break
			}
			ok, refresh := a.informAnswer(buf[:n], h, reqID, peer, keys)
			if ok {
				return nil
			}
			if refresh && h.Version == "3" {
				// the receiver said our idea of its time is off: learn it and resend
				if peer, keys, err = a.informPeer(c, h, timeout, true); err != nil {
					return err
				}
				break
			}
		}
	}
	return errInformTimeout
}

// encodeInform builds the InformRequest for one attempt.
func (a *snmpAgent) encodeInform(h SNMPHost, t snmpTrap, reqID int32, peer *informPeer, keys *usmKeys) ([]byte, error) {
	p := snmpPDU{Type: pduInform, RequestID: reqID,
		VarBinds: append([]varBind{{oidSysUpTime, vTicks(a.upTicks())}, {oidSnmpTrapOID, vOID(t.trapOID)}}, t.vbs...)}
	if h.Version != "3" {
		return encodeCommunity(1, []byte(h.Community), p), nil
	}
	m := &snmpMessage{Version: 3, MsgID: a.msgID.Add(1) & 0x7fffffff, MaxSize: snmpMaxMsg, Flags: snmpLevelFlags(h.Level) | flagReportable,
		Sec:       usmParams{EngineID: peer.engineID, Boots: peer.boots, Time: peer.now(), User: []byte(h.User)},
		ContextID: peer.engineID, PDU: p}
	return encodeV3(m, keys, a.nextSalt())
}

func snmpLevelFlags(level string) byte {
	switch level {
	case "auth":
		return flagAuth
	case "priv":
		return flagAuth | flagPriv
	}
	return 0
}

// informAnswer checks a datagram from the receiver: ok when it acknowledges reqID;
// refresh when it is a Report that our time or engine ID is wrong.
func (a *snmpAgent) informAnswer(b []byte, h SNMPHost, reqID int32, peer *informPeer, keys *usmKeys) (ok, refresh bool) {
	m, err := decodeSNMP(b)
	if err != nil {
		return false, false
	}
	if h.Version != "3" {
		return m.Version == 1 && bytes.Equal(m.Community, []byte(h.Community)) && m.PDU.Type == pduResponse && m.PDU.RequestID == reqID, false
	}
	if m.Version != 3 {
		return false, false
	}
	if m.Flags&flagPriv == 0 && m.PDU.Type == pduReport {
		// an unauthenticated Report: usmStatsNotInTimeWindows or unknown engine
		return false, true
	}
	if m.Flags&flagAuth != 0 && (keys == nil || !keys.authenticate(b, m.authOff)) {
		return false, false
	}
	if m.Flags&flagPriv != 0 {
		plain, err := aesCFB(keys.privKey, m.Sec.Boots, m.Sec.Time, m.Sec.PrivParams, m.Encrypted, true)
		if err != nil || m.decodeScopedPDU(plain) != nil {
			return false, false
		}
	}
	if m.PDU.Type == pduReport {
		return false, true
	}
	if snmpLevelRank(h.Level) > 0 && m.Flags&flagAuth == 0 {
		return false, false // an acknowledgement must be as protected as the inform
	}
	return m.PDU.Type == pduResponse && m.PDU.RequestID == reqID, false
}

// informPeer returns the receiver's engine and the user's keys localized to it,
// discovering it when not known or when refresh is set.
func (a *snmpAgent) informPeer(c net.Conn, h SNMPHost, timeout time.Duration, refresh bool) (*informPeer, *usmKeys, error) {
	a.mu.Lock()
	var user *SNMPUser
	for i := range a.cfg.Users {
		if a.cfg.Users[i].Name == h.User {
			u := a.cfg.Users[i]
			user = &u
		}
	}
	a.mu.Unlock()
	if user == nil {
		return nil, nil, fmt.Errorf("no snmp-server user %s", h.User)
	}
	st := a.informs()
	st.mu.Lock()
	p := st.peers[h.Address]
	st.mu.Unlock()
	if p == nil || refresh {
		var err error
		if p, err = a.discoverEngine(c, timeout); err != nil {
			return nil, nil, err
		}
		st.mu.Lock()
		st.peers[h.Address] = p
		st.mu.Unlock()
	}
	auth, _ := usmAuthByName(user.Auth)
	return p, newUSMKeys(auth, user.AuthPass, user.Priv != "", user.PrivPass, p.engineID), nil
}

// discoverEngine asks the receiver for its engine ID, boots and time (RFC 3414
// section 4): a reportable request without one draws a Report that carries them.
func (a *snmpAgent) discoverEngine(c net.Conn, timeout time.Duration) (*informPeer, error) {
	reqID := a.msgID.Add(1) & 0x7fffffff
	probe, err := encodeV3(&snmpMessage{Version: 3, MsgID: a.msgID.Add(1) & 0x7fffffff, MaxSize: snmpMaxMsg, Flags: flagReportable,
		PDU: snmpPDU{Type: pduGet, RequestID: reqID}}, nil, nil)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, snmpMaxMsg)
	for try := 0; try < 2; try++ {
		if _, err := c.Write(probe); err != nil {
			return nil, err
		}
		_ = c.SetReadDeadline(time.Now().Add(timeout))
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			m, err := decodeSNMP(buf[:n])
			if err != nil || m.Version != 3 || m.PDU.Type != pduReport || len(m.Sec.EngineID) == 0 {
				continue
			}
			return &informPeer{engineID: bytes.Clone(m.Sec.EngineID), boots: m.Sec.Boots, time: m.Sec.Time, at: time.Now()}, nil
		}
	}
	return nil, errors.New("engine ID discovery: no report from the receiver")
}

// InformStatus is the inform part of "show snmp".
type InformStatus struct {
	Sent    uint64 `json:"sent"`
	Acked   uint64 `json:"acknowledged"`
	Failed  uint64 `json:"failed"`
	Retries uint64 `json:"retries"`
	Dropped uint64 `json:"dropped"`
	Pending int    `json:"pending"`
}

func (a *snmpAgent) informStatus() *InformStatus {
	a.mu.Lock()
	st := a.inf
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return &InformStatus{Sent: st.sent, Acked: st.acked, Failed: st.failed, Retries: st.retries, Dropped: st.dropped, Pending: st.pending}
}

// ---------------------------------------------------------------- VRRP notifications

// snmpVRRPHook is called by VRRP on every state change while the agent runs.
var snmpVRRPHook atomic.Pointer[func(s VRRPStatus, from string)]

// VRRPv3-MIB (RFC 6527).
var (
	oidVRRPv3NewMaster       = mustOID("1.3.6.1.2.1.207.0.1")
	oidVRRPv3OperationsEntry = mustOID("1.3.6.1.2.1.207.1.1.1.1") // ifIndex, vrId, addrType
	oidVRRPv3StatisticsEntry = mustOID("1.3.6.1.2.1.207.1.2.5.1")
)

// vrrpNewMasterReason is vrrpv3StatisticsNewMasterReason: priority(1) when the router
// starts as master (address owner or highest priority), preempted(2) when it took over
// from a lower priority master, masterNoResponse(3) when the master went silent.
func vrrpNewMasterReason(from, reason string) int64 {
	switch {
	case from != "Backup":
		return 1
	case strings.Contains(strings.ToLower(reason), "preempt"):
		return 2
	}
	return 3
}

// vrrpChanged sends vrrpv3NewMaster when this router becomes master.
func (a *snmpAgent) vrrpChanged(s VRRPStatus, from string) {
	if s.State != "Master" {
		return
	}
	ifi, err := net.InterfaceByName(s.Interface)
	if err != nil {
		return
	}
	addrType, master := uint32(1), netip.Addr{}
	if s.Family == "ipv6" {
		addrType = 2
	}
	master, _ = netip.ParseAddr(s.Local)
	if !master.IsValid() && len(s.Addresses) > 0 {
		master, _ = netip.ParseAddr(strings.Split(s.Addresses[0], "/")[0])
	}
	idx := []uint32{uint32(ifi.Index), uint32(s.ID), addrType}
	var addr []byte
	if master.IsValid() {
		addr = master.Unmap().AsSlice()
	}
	a.notify("vrrp", oidVRRPv3NewMaster,
		varBind{oidVRRPv3OperationsEntry.add(3).add(idx...), vBytes(addr)},
		varBind{oidVRRPv3StatisticsEntry.add(2).add(idx...), vInt(vrrpNewMasterReason(from, s.Reason))})
}

// CISCO-PORT-STORM-CONTROL-MIB: cpscEventRev1 and cpscStatus.ifIndex.trafficType
var (
	oidStormEvent  = oid{1, 3, 6, 1, 4, 1, 9, 9, 362, 0, 2}
	oidStormStatus = oid{1, 3, 6, 1, 4, 1, 9, 9, 362, 1, 2, 1, 1, 1}
)

// stormDetected is storm control's hook (storm.go).
func (a *snmpAgent) stormDetected(iface string, index, kind, status int) {
	a.notify("storm-control", oidStormEvent,
		varBind{oidStormStatus.add(uint32(index), uint32(kind+1)), vInt(int64(status))},
		varBind{oidIfEntry.add(2, uint32(index)), vStr(iface)})
}

// IEEE8021-CFM-MIB: dot1agCfmFaultAlarm and dot1agCfmMepHighestPrDefect.md.ma.mep
var (
	oidCFMFaultAlarm = oid{1, 3, 111, 2, 802, 1, 1, 8, 0, 1}
	oidCFMMEPDefect  = oid{1, 3, 111, 2, 802, 1, 1, 8, 1, 7, 1, 1, 19}
)

// cfmAlarm is Ethernet CFM's hook (cfm_run.go).
func (a *snmpAgent) cfmAlarm(x cfmAlarm) {
	a.notify("ethernet-cfm", oidCFMFaultAlarm,
		varBind{oidCFMMEPDefect.add(uint32(x.Index[0]), uint32(x.Index[1]), uint32(x.Index[2])), vInt(int64(x.Defect))})
}
