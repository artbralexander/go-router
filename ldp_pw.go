package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Pseudowire signalling in LDP (RFC 4447, RFC 6723): the L2VPN code says which
// pseudowires exist (SetPseudowires); LDP allocates their labels, keeps targeted
// sessions to their peers, exchanges label mappings and status, negotiates the
// control word and publishes each pseudowire's state (PWStates). LDP never calls
// into L2VPN: it only wakes it through pwNotify.

// Control-word modes.
const (
	pwCWAuto    = "auto"    // offer it, fall back to none if the peer does not (default, as Cisco's autosense)
	pwCWInclude = "include" // required: the pseudowire stays down without it
	pwCWExclude = "exclude" // never
)

// PWSpec is one pseudowire L2VPN wants signalled.
type PWSpec struct {
	Peer        netip.Addr // the remote PE (its LSR ID)
	FEC         pwFEC      // what we advertise; the C bit comes from CW
	GenParams   pwParams   // interface parameters for FEC 129 (FEC 128 carries them in FEC.Params)
	CW          string     // pwCWAuto, pwCWInclude or pwCWExclude
	Status      uint32     // local status bits (attachment circuit faults)
	NoStatusTLV bool       // signal faults by withdrawing the label instead
}

func (s *PWSpec) params() pwParams {
	if s.FEC.Gen {
		return s.GenParams
	}
	return s.FEC.Params
}

// PWState is what LDP knows of a pseudowire.
type PWState struct {
	Key             string
	Peer            netip.Addr
	Up              bool   // the control plane is complete and both sides report no fault
	Reason          string // why it is not up
	Session         bool   // an operational LDP session with the peer exists
	LocalLabel      uint32 // 0: none allocated yet
	RemoteLabel     uint32
	HasRemote       bool
	CW              bool   // the control word is in use (both sides agreed)
	LocalStatus     uint32 // what we last signalled
	RemoteStatus    uint32
	RemoteType      uint16
	RemoteMTU       uint16
	RemoteGroup     uint32
	RemoteDesc      string
	RemoteVCCV      string
	RemoteStatusTLV bool // the peer signals status with the PW Status TLV
	Since           time.Time
	Released        string // the peer released our label, and why
}

// pwLocal is our side of one pseudowire.
type pwLocal struct {
	spec      PWSpec
	label     uint32
	adv       bool   // a mapping is outstanding on the current session
	advCW     bool   // the C bit of that mapping
	advStatus uint32 // the status last signalled
	withdrawn bool   // label withdrawn to signal a fault (peer without status TLV)
	released  string // the peer released our label
	acks      int    // releases still due for withdraws we sent
	since     time.Time
	up        bool
	session   *ldpSession // the session the mapping went out on
}

// pwRemote is a mapping received from a peer.
type pwRemote struct {
	fec       pwFEC
	params    pwParams
	label     uint32
	status    uint32
	hasStatus bool
}

// pwID names a pseudowire: its FEC seen from our side and its peer. A FEC 128
// PW ID is only unique per peer (a VPLS instance uses its VPN ID with all of them).
func pwID(peer netip.Addr, f *pwFEC) string { return f.key(false) + "@" + peer.String() }

// SetPseudowires replaces the set of pseudowires LDP signals. The map's keys
// are not used: pseudowires are known by pwID. Called by L2VPN, without any of
// its locks held.
func (l *LDP) SetPseudowires(specs map[string]PWSpec) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.handing {
		return
	}
	if l.live != nil {
		l.live.pws = true // ldp_live.go
	}
	l.setPseudowires(specs)
}

// setPseudowires is SetPseudowires; the caller holds mu.
func (l *LDP) setPseudowires(specs map[string]PWSpec) {
	want := make(map[string]PWSpec, len(specs))
	for _, s := range specs {
		want[pwID(s.Peer, &s.FEC)] = s
	}
	if l.pws == nil {
		l.pws = map[string]*pwLocal{}
	}
	for k, p := range l.pws {
		if s, ok := want[k]; ok && pwSameSignal(&p.spec, &s) {
			continue
		}
		l.pwWithdraw(p, 0)
		l.release(p.label)
		delete(l.pws, k)
	}
	for k, s := range want {
		p := l.pws[k]
		if p == nil {
			label, ok := l.allocate()
			if !ok {
				l.log.Warn("out of labels: pseudowire not signalled", "pw", k)
				continue
			}
			p = &pwLocal{label: label, since: time.Now()}
			l.pws[k] = p
		}
		oldStatus := p.spec.Status
		p.spec = s
		if p.adv && oldStatus != s.Status {
			l.pwSignalStatus(p)
		}
	}
	l.pwPeers = map[netip.Addr]bool{}
	for _, p := range l.pws {
		l.pwPeers[p.spec.Peer] = true
	}
	l.nextTgt = time.Time{} // send targeted hellos now
	l.pwSync()
}

// pwSameSignal reports whether two specs advertise the same thing, so that only
// a status change separates them.
func pwSameSignal(a, b *PWSpec) bool {
	fa, fb := a.FEC, b.FEC
	fa.CW, fb.CW = false, false
	pa, pb := a.params(), b.params()
	return a.Peer == b.Peer && a.CW == b.CW && a.NoStatusTLV == b.NoStatusTLV &&
		fa.key(false) == fb.key(false) && fa.Type == fb.Type && fa.Group == fb.Group &&
		pa.MTU == pb.MTU && pa.Desc == pb.Desc && pa.VLAN == pb.VLAN && pa.HasVCCV == pb.HasVCCV
}

// pwSession returns the operational session with a pseudowire's peer: the one
// whose LSR ID is the peer, or failing that the one that owns the address.
// Caller holds mu.
func (l *LDP) pwSession(peer netip.Addr) *ldpSession {
	if s := l.sessions[ldpID{LSR: peer}]; s != nil && s.state == "operational" {
		return s
	}
	for _, s := range l.sessions {
		if s.state == "operational" && s.addrs[peer] {
			return s
		}
	}
	return nil
}

// pwFECOut is the FEC we advertise for p, with the C bit we offer.
func (p *pwLocal) fecOut(cw bool) *pwFEC {
	f := p.spec.FEC
	f.CW = cw
	return &f
}

func (p *pwLocal) wantCW() bool { return p.spec.CW != pwCWExclude }

// pwAdvertise sends our mapping on s. Caller holds mu.
func (l *LDP) pwAdvertise(p *pwLocal, s *ldpSession, cw bool) {
	status := int64(p.spec.Status)
	if p.spec.NoStatusTLV {
		status = -1
	}
	l.send(s, ldpPWMapping(l.nextID(), p.fecOut(cw), p.label, status, p.spec.GenParams))
	p.adv, p.advCW, p.advStatus, p.session, p.withdrawn = true, cw, p.spec.Status, s, false
}

// pwWithdraw withdraws our mapping (with an LDP status code when not zero).
// Caller holds mu.
func (l *LDP) pwWithdraw(p *pwLocal, code uint32) {
	if p.adv && p.session != nil && !p.session.closed {
		l.send(p.session, ldpPWLabelMsg(ldpMsgLabelWithdraw, l.nextID(), p.fecOut(p.advCW), int64(p.label), code))
		p.acks++
	}
	p.adv = false
}

// pwSignalStatus tells the peer about a local status change: with a PW status
// notification, or by withdrawing (and later re-advertising) the label when the
// peer does not use the PW Status TLV. Caller holds mu.
func (l *LDP) pwSignalStatus(p *pwLocal) {
	s := p.session
	if s == nil || s.closed {
		return
	}
	r := s.pwRemote[p.spec.FEC.key(false)]
	if p.spec.NoStatusTLV || r != nil && !r.hasStatus {
		if p.spec.Status != 0 && p.adv {
			l.pwWithdraw(p, 0)
			p.withdrawn = true
		}
		return // pwSync advertises again once the fault clears
	}
	l.send(s, ldpPWNotification(l.nextID(), p.fecOut(p.advCW), p.spec.Status))
	p.advStatus = p.spec.Status
}

// pwSync advertises the pseudowires whose session is up, works out their state
// and wakes L2VPN when anything changed. Caller holds mu.
func (l *LDP) pwSync() {
	var sig strings.Builder
	for k, p := range l.pws {
		s := l.pwSession(p.spec.Peer)
		if p.session != nil && p.session != s {
			p.adv, p.session, p.acks = false, nil, 0 // the session it went out on is gone
		}
		if s != nil && !p.adv && p.released == "" && !(p.withdrawn && p.spec.Status != 0) {
			cw := p.wantCW()
			// a peer that already told us it has no control word: offer none (RFC 6723)
			if r := s.pwRemote[p.spec.FEC.key(false)]; r != nil && !r.fec.CW && p.spec.CW == pwCWAuto {
				cw = false
			}
			l.pwAdvertise(p, s, cw)
		}
		st := l.pwStateOf(k, p)
		if st.Up != p.up {
			p.up, p.since = st.Up, time.Now()
		}
	}
	// wake L2VPN only when a state it can see changed: it calls SetPseudowires on
	// every pass, which ends here, so waking it unconditionally would loop
	for _, k := range l.pwKeys() {
		st := l.pwStateOf(k, l.pws[k])
		st.Since = time.Time{}
		fmt.Fprintf(&sig, "%s=%+v;", k, st)
	}
	for _, f := range l.macFlush {
		fmt.Fprintf(&sig, "flush %s;", f.Key)
	}
	if sig.String() == l.pwLastSig {
		return
	}
	l.pwLastSig = sig.String()
	l.pwVersion++
	select {
	case l.pwNotify <- struct{}{}:
	default:
	}
}

// pwStateOf works out a pseudowire's state. Caller holds mu.
func (l *LDP) pwStateOf(k string, p *pwLocal) PWState {
	st := PWState{Key: k, Peer: p.spec.Peer, LocalLabel: p.label, LocalStatus: p.advStatus, Since: p.since, Released: p.released}
	s := l.pwSession(p.spec.Peer)
	if s == nil {
		st.Reason = "no LDP session with the peer"
		return st
	}
	st.Session = true
	r := s.pwRemote[p.spec.FEC.key(false)]
	if r == nil {
		st.Reason = "waiting for the peer's label"
		if p.released != "" {
			st.Reason = "the peer released our label: " + p.released
		}
		return st
	}
	st.HasRemote, st.RemoteLabel, st.RemoteStatus, st.RemoteType = true, r.label, r.status, r.fec.Type
	st.RemoteMTU, st.RemoteGroup, st.RemoteDesc, st.RemoteStatusTLV = r.params.MTU, r.fec.Group, r.params.Desc, r.hasStatus
	if r.params.HasVCCV {
		st.RemoteVCCV = fmt.Sprintf("CC 0x%02x CV 0x%02x", r.params.CC, r.params.CV)
	}
	local := p.spec.params()
	switch {
	case r.fec.Type != p.spec.FEC.Type:
		st.Reason = fmt.Sprintf("PW type mismatch: local %s, remote %s", pwTypeName(p.spec.FEC.Type), pwTypeName(r.fec.Type))
	case local.MTU != 0 && r.params.MTU != 0 && local.MTU != r.params.MTU:
		st.Reason = fmt.Sprintf("MTU mismatch: local %d, remote %d", local.MTU, r.params.MTU)
	case !p.adv:
		st.Reason = "our label is not advertised"
		if p.withdrawn {
			st.Reason = "local fault signalled by withdrawing our label"
		} else if p.released != "" {
			st.Reason = "the peer released our label: " + p.released
		}
	case p.advCW != r.fec.CW:
		st.Reason = "control word negotiation: local " + pwOnOff(p.advCW) + ", remote " + pwOnOff(r.fec.CW)
		if p.spec.CW == pwCWInclude {
			st.Reason = "control word mismatch: required here, the peer has none"
		}
	case p.spec.Status != 0:
		st.Reason = "local fault: " + pwStatusText(p.spec.Status)
	case r.status != 0:
		st.Reason = "remote fault: " + pwStatusText(r.status)
	default:
		st.Up, st.CW = true, p.advCW
	}
	return st
}

func pwOnOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// PWStates returns the state of every pseudowire LDP signals.
func (l *LDP) PWStates() map[string]PWState {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]PWState, len(l.pws))
	for k, p := range l.pws {
		out[k] = l.pwStateOf(k, p)
	}
	return out
}

// PWNotify is woken whenever pseudowire state may have changed.
func (l *LDP) PWNotify() <-chan struct{} { return l.pwNotify }

// pwMapping handles a received mapping for a pseudowire. Caller holds mu.
func (l *LDP) pwMapping(s *ldpSession, m *ldpMsg, f *pwFEC, label uint32) {
	if s.pwRemote == nil {
		s.pwRemote = map[string]*pwRemote{}
	}
	k := f.key(true)
	r := &pwRemote{fec: *f, label: label, params: f.Params}
	if f.Gen {
		if gp, err := pwGenParams(m); err == nil {
			r.params = gp
		}
	}
	if st, ok := pwMsgStatus(m); ok {
		r.status, r.hasStatus = st, true
	}
	p := l.pws[k+"@"+s.peer.LSR.String()]
	if p != nil && p.adv && p.session == s {
		switch {
		case f.CW && !p.advCW:
			// RFC 4447 section 6.2: we offered no control word and the peer wants
			// one: release its label and wait for a mapping without it
			l.send(s, ldpPWLabelMsg(ldpMsgLabelRelease, l.nextID(), f, int64(label), ldpStatusWrongCBit))
			delete(s.pwRemote, k)
			l.log.Info("pseudowire: peer offers the control word, we do not; released its label", "pw", k, "peer", s.peer)
			l.pwSync()
			return
		case !f.CW && p.advCW && p.spec.CW == pwCWAuto:
			// RFC 6723: we offered the control word and the peer has none: withdraw
			// ours with "wrong C-bit" and advertise again without it
			l.log.Info("pseudowire: peer has no control word, falling back", "pw", k, "peer", s.peer)
			l.pwWithdraw(p, ldpStatusWrongCBit)
			s.pwRemote[k] = r
			l.pwAdvertise(p, s, false)
			l.pwSync()
			return
		}
	}
	if p != nil && p.released != "" {
		p.released = "" // the peer is (re)configured: offer our label again
	}
	s.pwRemote[k] = r
	l.pwSync()
}

// pwLabelWithdraw handles a received withdraw: one pseudowire, or with a FEC
// 128 element without a PW ID every pseudowire of that group. Caller holds mu.
func (l *LDP) pwLabelWithdraw(s *ldpSession, f *pwFEC) {
	var gone []string
	if !f.Gen && !f.HasID {
		for k, r := range s.pwRemote {
			if !r.fec.Gen && r.fec.Group == f.Group {
				gone = append(gone, k)
			}
		}
	} else {
		gone = append(gone, f.key(true))
	}
	for _, k := range gone {
		delete(s.pwRemote, k)
		// RFC 6723 section 3: a PE that fell back to no control word offers it
		// again when the peer withdraws, so that a reconfigured peer can use it
		if p := l.pws[k+"@"+s.peer.LSR.String()]; p != nil && p.adv && p.session == s && !p.advCW && p.spec.CW == pwCWAuto {
			l.pwWithdraw(p, 0)
			l.pwAdvertise(p, s, true)
		}
	}
	l.pwSync()
}

// pwLabelRelease handles the peer releasing our label. Caller holds mu.
func (l *LDP) pwLabelRelease(s *ldpSession, m *ldpMsg, f *pwFEC, label int64) {
	p := l.pws[f.key(true)+"@"+s.peer.LSR.String()]
	if p == nil || p.session != s || label >= 0 && uint32(label) != p.label {
		return // not about the label we advertise now
	}
	if p.acks > 0 {
		p.acks-- // the peer answering one of our withdraws
		return
	}
	if f.CW && !p.advCW {
		// about the mapping with the control word that we withdrew: the peer refused it
		// (RFC 4447 section 6.2) and answered our withdraw as well
		return
	}
	if !p.adv {
		return
	}
	code := ldpMsgStatusCode(m)
	p.adv = false
	switch {
	case code == ldpStatusWrongCBit && p.advCW && p.spec.CW == pwCWAuto:
		l.pwAdvertise(p, s, false) // the peer (RFC 4447) wants no control word
	case code == ldpStatusWrongCBit || code == ldpStatusIllegalCBit:
		p.released = "control word not supported by the peer"
	case code == ldpStatusUnassignTAI:
		p.released = "the peer has no such pseudowire"
	case code == ldpStatusMisconfig:
		p.released = "the peer reports a misconfiguration"
	case code == 0:
		p.released = "released by the peer"
	default:
		p.released = ldpStatusName(code)
	}
	if p.released != "" {
		l.log.Warn("pseudowire: peer released our label", "pw", f.key(true), "peer", s.peer, "reason", p.released)
	}
	l.pwSync()
}

// pwStatusNotification handles a PW status notification. Caller holds mu.
func (l *LDP) pwStatusNotification(s *ldpSession, m *ldpMsg) {
	st, ok := pwMsgStatus(m)
	if !ok {
		return
	}
	fecs, err := ldpParseFEC(m.tlv(ldpTLVFEC))
	if err != nil {
		return
	}
	for _, f := range fecs {
		if f.PW == nil {
			continue
		}
		if !f.PW.Gen && !f.PW.HasID {
			for _, r := range s.pwRemote {
				if !r.fec.Gen && r.fec.Group == f.PW.Group {
					r.status, r.hasStatus = st, true
				}
			}
			continue
		}
		if r := s.pwRemote[f.PW.key(true)]; r != nil {
			r.status, r.hasStatus = st, true
		}
	}
	l.pwSync()
}

// pwLabelRequest answers a label request for a pseudowire. Caller holds mu.
func (l *LDP) pwLabelRequest(s *ldpSession, m *ldpMsg, f *pwFEC) {
	p := l.pws[f.key(true)+"@"+s.peer.LSR.String()]
	if p == nil {
		l.send(s, ldpPWLabelMsg(ldpMsgLabelRelease, l.nextID(), f, -1, ldpStatusUnassignTAI))
		return
	}
	if !p.adv {
		l.pwAdvertise(p, s, p.wantCW())
	}
}

// pwSessionUp and pwSessionDown keep the pseudowires in step with sessions.
// Caller holds mu.
func (l *LDP) pwSessionChanged() {
	if len(l.pws) > 0 {
		l.pwSync()
	}
}

// pwKeys lists the pseudowires, sorted, for status output.
func (l *LDP) pwKeys() []string {
	return slices.Sorted(maps.Keys(l.pws))
}

// ---------------------------------------------------------------- MAC withdrawal

// ldpTLVMACList is the MAC List TLV of an Address Withdraw message used for MAC
// address withdrawal in LDP VPLS (RFC 4762 section 6.2).
const ldpTLVMACList = 0x0404

// MACFlush is a MAC withdrawal received from a peer: flush the given MACs in the
// VPLS instance the FEC names, or with none, every MAC not learned from Peer.
type MACFlush struct {
	Peer netip.Addr
	Key  string // pwID of the pseudowire it arrived for
	VPLS bool   // FEC 129 or FEC 128: L2VPN maps the key to its instance
	MACs [][6]byte
}

// macWithdraw records a MAC address withdrawal for L2VPN. Caller holds mu.
func (l *LDP) macWithdraw(s *ldpSession, m *ldpMsg) {
	fecs, err := ldpParseFEC(m.tlv(ldpTLVFEC))
	if err != nil {
		return
	}
	var macs [][6]byte
	for v := m.tlv(ldpTLVMACList); len(v) >= 6; v = v[6:] {
		macs = append(macs, [6]byte(v[:6]))
	}
	for _, f := range fecs {
		if f.PW == nil {
			continue
		}
		l.macFlush = append(l.macFlush, MACFlush{Peer: s.peer.LSR, Key: f.PW.key(true) + "@" + s.peer.LSR.String(), VPLS: true, MACs: macs})
	}
	if len(l.macFlush) > 1024 {
		l.macFlush = l.macFlush[len(l.macFlush)-1024:]
	}
	select {
	case l.pwNotify <- struct{}{}:
	default:
	}
}

// TakeMACFlushes returns the MAC withdrawals received since the last call.
func (l *LDP) TakeMACFlushes() []MACFlush {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.macFlush
	l.macFlush = nil
	return out
}

const macWithdrawChunk = 500

// macWithdrawMsg is the MAC Address Withdraw message of RFC 4762 section 6.2.1:
// an Address Withdraw with the FEC TLV first, then the MAC List TLV, whose U
// bit must be 1 (F bit 0). macs is the list, 6 octets per address.
func macWithdrawMsg(id uint32, fec, macs []byte) ldpMsg {
	return ldpMsg{Type: ldpMsgAddressWithdraw, ID: id, TLVs: []ldpTLV{
		{Type: ldpTLVFEC, Value: fec},
		{Type: ldpTLVMACList, Unknown: true, Value: macs},
	}}
}

// SendMACWithdraw asks the peer of a pseudowire to flush MACs in its VPLS
// instance (an empty list: all but those learned from us). Used when a local
// attachment circuit fails.
func (l *LDP) SendMACWithdraw(key string, macs [][6]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.pws[key]
	if l.handing || p == nil || !p.adv || p.session == nil || p.session.closed {
		return
	}
	f := p.fecOut(p.advCW)
	f.Params = pwParams{}
	fec := f.append(nil)
	// at most macWithdrawChunk MACs a message, to stay well inside an LDP PDU
	for first := true; first || len(macs) > 0; first = false {
		n := min(len(macs), macWithdrawChunk)
		var v []byte
		for _, m := range macs[:n] {
			v = append(v, m[:]...)
		}
		macs = macs[n:]
		l.send(p.session, macWithdrawMsg(l.nextID(), fec, v))
	}
}

// AllocLabels takes n consecutive labels (a VPLS label block) from the shared
// label space for L2VPN, so that they never collide with any other label.
func (l *LDP) AllocLabels(n int) (uint32, bool) { return l.labelsp.For(labelOwnerL2VPN).AllocLabels(n) }

// FreeLabels returns a block from AllocLabels.
func (l *LDP) FreeLabels(base uint32, n int) { l.labelsp.For(labelOwnerL2VPN).FreeLabels(base, n) }
