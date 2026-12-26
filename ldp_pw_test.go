package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// The FEC TLV of a Label Mapping captured from a Cisco ISR1100 (IOS XE 17.15) for
// "xconnect 192.0.2.5 100 encapsulation mpls" on a dot1Q subinterface: PWid
// FEC, C bit, Ethernet (raw), group 6, PW ID 100, MTU 1500, a description and
// VCCV (CC: control word, router alert, TTL 1; CV: LSP ping).
const ciscoPWFEC = "8080052100000006000000640104" + "05dc" + "0315" +
	"6c3276706e2d6c616220456f4d504c53204143" + "0c040702"

func TestPWFECCisco(t *testing.T) {
	b, _ := hex.DecodeString(ciscoPWFEC)
	fecs, err := ldpParseFEC(b)
	if err != nil || len(fecs) != 1 || fecs[0].PW == nil {
		t.Fatalf("parse: %v %+v", err, fecs)
	}
	f := fecs[0].PW
	if f.Gen || !f.CW || f.Type != pwTypeEth || f.Group != 6 || !f.HasID || f.ID != 100 {
		t.Fatalf("fec = %+v", f)
	}
	p := f.Params
	if p.MTU != 1500 || p.Desc != "l2vpn-lab EoMPLS AC" || !p.HasVCCV || p.CC != vccvCCControlWord|vccvCCRouterAlert|vccvCCTTL1 || p.CV != vccvCVLSPPing {
		t.Fatalf("params = %+v", p)
	}
	if got := ldpFECValue(fecs); !bytes.Equal(got, b) {
		t.Errorf("re-encoded:\n got %x\nwant %x", got, b)
	}
	if k := f.key(true); k != "128/100" {
		t.Errorf("key %q", k)
	}
}

func TestPWMessagesRoundTrip(t *testing.T) {
	id := ldpID{LSR: netip.MustParseAddr("10.0.0.1")}
	gen := &pwFEC{Gen: true, CW: true, Type: pwTypeEth, AGIType: pwAGIType1, AGI: []byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 100},
		SAII: aiiAddr(netip.MustParseAddr("10.0.0.1")), TAII: aiiAddr(netip.MustParseAddr("10.0.0.2"))}
	p128 := &pwFEC{Type: pwTypeEthVLAN, Group: 7, ID: 42, HasID: true, Params: pwParams{MTU: 9000, VLAN: 200}}
	b := ldpPDU(id,
		ldpPWMapping(1, gen, 300, 0, pwParams{MTU: 1500}),
		ldpPWMapping(2, p128, 301, -1, pwParams{}),
		ldpPWNotification(3, p128, pwStatusACRxFault|pwStatusACTxFault),
		ldpPWLabelMsg(ldpMsgLabelRelease, 4, gen, 77, ldpStatusWrongCBit),
		ldpPWLabelMsg(ldpMsgLabelWithdraw, 5, &pwFEC{Type: pwTypeEth, Group: 7}, -1, 0))
	_, msgs, err := ldpParsePDU(b)
	if err != nil || len(msgs) != 5 {
		t.Fatalf("parse: %v %d", err, len(msgs))
	}
	f, l, err := ldpParseLabelMsg(&msgs[0])
	if err != nil || l != 300 || len(f) != 1 || f[0].PW == nil || f[0].PW.key(false) != gen.key(false) || !f[0].PW.CW {
		t.Fatalf("gen mapping: %v %d %+v", err, l, f)
	}
	if gp, err := pwGenParams(&msgs[0]); err != nil || gp.MTU != 1500 {
		t.Errorf("gen params %+v %v", gp, err)
	}
	if st, ok := pwMsgStatus(&msgs[0]); !ok || st != 0 {
		t.Errorf("status %v %v", st, ok)
	}
	// the remote's source AII is our target: keys match from either side
	if f[0].PW.key(true) == gen.key(false) {
		t.Error("FEC 129 keys must swap SAII and TAII")
	}
	f, l, _ = ldpParseLabelMsg(&msgs[1])
	if l != 301 || f[0].PW.ID != 42 || f[0].PW.Params.VLAN != 200 || f[0].PW.Params.MTU != 9000 || f[0].PW.Type != pwTypeEthVLAN {
		t.Errorf("128 mapping %+v", f[0].PW)
	}
	if _, ok := pwMsgStatus(&msgs[1]); ok {
		t.Error("status TLV sent although disabled")
	}
	if code, _ := ldpParseStatus(&msgs[2]); code != ldpStatusPWStatus {
		t.Errorf("notification code %x", code)
	}
	if st, _ := pwMsgStatus(&msgs[2]); st != pwStatusACRxFault|pwStatusACTxFault {
		t.Errorf("notification status %x", st)
	}
	if ldpMsgStatusCode(&msgs[3]) != ldpStatusWrongCBit {
		t.Errorf("release code %x", ldpMsgStatusCode(&msgs[3]))
	}
	f, _, _ = ldpParseLabelMsg(&msgs[4])
	if f[0].PW.HasID || f[0].PW.Group != 7 {
		t.Errorf("group withdraw %+v", f[0].PW)
	}
	if got := pwStatusText(pwStatusNotForwarding | pwStatusPSNTxFault); got != "not forwarding, PSN transmit fault" {
		t.Errorf("status text %q", got)
	}
}

func TestPWFECParseErrors(t *testing.T) {
	for name, h := range map[string]string{
		"short":         "8080",
		"truncated":     "808005210000000600000064",
		"bad param len": "8080050800000006000000640100",
		"bad mtu":       "80800509000000060000006401050102ff",
		"gen truncated": "8180050c010800",
		"gen bad aii":   "81800506010000010409",
		"short pw id":   "8080050200000006abcd",
	} {
		b, _ := hex.DecodeString(h)
		if _, err := ldpParseFEC(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// pwTestPair is two LDP routers that only share pseudowires (targeted sessions).
func pwTestPair(t *testing.T, base string) (a, b *ldpTestRouter, aID, bID netip.Addr) {
	t.Helper()
	if ln, err := net.Listen("tcp4", base+"1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	aID, bID = netip.MustParseAddr(base+"1"), netip.MustParseAddr(base+"2")
	a = newLDPTestRouter(t, bus, MPLSConfig{}, aID.String(), nil)
	b = newLDPTestRouter(t, bus, MPLSConfig{}, bID.String(), nil)
	return
}

func pw128(peer netip.Addr, id uint32, mtu uint16, cw string) PWSpec {
	return PWSpec{Peer: peer, CW: cw, FEC: pwFEC{Type: pwTypeEth, ID: id, HasID: true, Params: pwParams{MTU: mtu}}}
}

// pwState finds a pseudowire by its FEC key (each test router has one peer).
func pwState(r *ldpTestRouter, key string) PWState {
	for k, s := range r.l.PWStates() {
		if strings.HasPrefix(k, key+"@") {
			return s
		}
	}
	return PWState{}
}

func TestLDPPseudowire(t *testing.T) {
	t.Parallel()
	a, b, aID, bID := pwTestPair(t, "127.0.7.")
	k := "128/100"
	a.l.SetPseudowires(map[string]PWSpec{k: pw128(bID, 100, 1500, pwCWAuto)})
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWAuto)})
	ldpWait(t, "pseudowire up with the control word", func() bool {
		sa, sb := pwState(a, k), pwState(b, k)
		return sa.Up && sb.Up && sa.CW && sb.CW && sa.RemoteLabel == sb.LocalLabel && sb.RemoteLabel == sa.LocalLabel
	})
	if st := pwState(a, k); st.LocalLabel < 16 || st.RemoteMTU != 1500 || !st.RemoteStatusTLV {
		t.Errorf("state %+v", st)
	}

	// a local attachment circuit fault reaches the peer as a status notification
	fault := pw128(aID, 100, 1500, pwCWAuto)
	fault.Status = pwStatusACRxFault | pwStatusACTxFault
	b.l.SetPseudowires(map[string]PWSpec{k: fault})
	ldpWait(t, "remote fault seen", func() bool {
		s := pwState(a, k)
		return !s.Up && strings.Contains(s.Reason, "remote fault: AC receive fault, AC transmit fault")
	})
	if s := pwState(b, k); s.Up || !strings.Contains(s.Reason, "local fault") {
		t.Errorf("b: %+v", s)
	}
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWAuto)})
	ldpWait(t, "fault cleared", func() bool { return pwState(a, k).Up && pwState(b, k).Up })

	// the peer is configured without the control word: we fall back (RFC 6723)
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWExclude)})
	ldpWait(t, "up without the control word", func() bool {
		sa, sb := pwState(a, k), pwState(b, k)
		return sa.Up && sb.Up && !sa.CW && !sb.CW && sa.RemoteLabel == sb.LocalLabel
	})
	// a required control word against a peer without one stays down
	a.l.SetPseudowires(map[string]PWSpec{k: pw128(bID, 100, 1500, pwCWInclude)})
	ldpWait(t, "control word mismatch", func() bool {
		s := pwState(a, k)
		return !s.Up && strings.Contains(s.Reason, "control word")
	})
	// and once the peer has refused our label, the reason still says why
	ldpWait(t, "control word refused by the peer", func() bool {
		s := pwState(a, k)
		return s.Released != "" && !s.Up && strings.Contains(s.Reason, "control word")
	})
	a.l.SetPseudowires(map[string]PWSpec{k: pw128(bID, 100, 1500, pwCWAuto)})
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWAuto)})
	ldpWait(t, "control word back on", func() bool { return pwState(a, k).Up && pwState(a, k).CW && pwState(b, k).CW })

	// MTU mismatch keeps it down on both sides until it is fixed
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 9000, pwCWAuto)})
	ldpWait(t, "MTU mismatch", func() bool {
		return strings.Contains(pwState(a, k).Reason, "MTU mismatch: local 1500, remote 9000") &&
			strings.Contains(pwState(b, k).Reason, "MTU mismatch: local 9000, remote 1500")
	})
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWAuto)})
	ldpWait(t, "MTU fixed", func() bool { return pwState(a, k).Up && pwState(b, k).Up })

	// PW type mismatch (tagged against raw)
	vlan := pw128(aID, 100, 1500, pwCWAuto)
	vlan.FEC.Type = pwTypeEthVLAN
	b.l.SetPseudowires(map[string]PWSpec{k: vlan})
	ldpWait(t, "type mismatch", func() bool { return strings.Contains(pwState(a, k).Reason, "PW type mismatch") })

	// a PW ID the peer does not have: no remote label
	b.l.SetPseudowires(map[string]PWSpec{"128/101": pw128(aID, 101, 1500, pwCWAuto)})
	ldpWait(t, "peer removed it", func() bool {
		return strings.Contains(pwState(a, k).Reason, "waiting for the peer's label") && !pwState(b, "128/101").Up
	})
	// and the label it advertised for 100 is released, so it can be reused
	b.l.SetPseudowires(nil)
	a.l.SetPseudowires(nil)
	if len(a.l.PWStates()) != 0 {
		t.Error("pseudowires left")
	}
}

func TestLDPPseudowireGeneralized(t *testing.T) {
	t.Parallel()
	a, b, aID, bID := pwTestPair(t, "127.0.8.")
	agi := []byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 7}
	spec := func(local, peer netip.Addr) PWSpec {
		return PWSpec{Peer: peer, CW: pwCWAuto, GenParams: pwParams{MTU: 1500},
			FEC: pwFEC{Gen: true, Type: pwTypeEth, AGIType: pwAGIType1, AGI: agi, SAII: aiiAddr(local), TAII: aiiAddr(peer)}}
	}
	sa, sb := spec(aID, bID), spec(bID, aID)
	a.l.SetPseudowires(map[string]PWSpec{sa.FEC.key(false): sa})
	b.l.SetPseudowires(map[string]PWSpec{sb.FEC.key(false): sb})
	ldpWait(t, "FEC 129 pseudowire up", func() bool {
		x, y := pwState(a, sa.FEC.key(false)), pwState(b, sb.FEC.key(false))
		return x.Up && y.Up && x.RemoteLabel == y.LocalLabel && x.RemoteMTU == 1500
	})
	// the session goes away: the pseudowire goes down
	b.stop()
	ldpWait(t, "session lost", func() bool {
		s := pwState(a, sa.FEC.key(false))
		return !s.Up && s.Reason == "no LDP session with the peer"
	})
}

// The MAC Address Withdraw message on the wire (RFC 4762 section 6.2.1): the FEC
// TLV, then the MAC List TLV with the U bit set (0x8404).
func TestMACWithdrawWire(t *testing.T) {
	fec := []byte{0x80, 0x80, 0x05, 0x04, 0, 0, 0, 0, 0, 0, 0, 200}
	mac := []byte{0x02, 0, 0, 0, 0, 0x01}
	b := ldpAppendMsg(nil, macWithdrawMsg(7, fec, mac))
	want := "0301" + "001e" + "00000007" + "0100000c" + hex.EncodeToString(fec) + "84040006" + "020000000001"
	if got := hex.EncodeToString(b); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// One side stops using the control word while the other withdraws the mapping that offered
// it: the peer releases that label twice, once because it refuses the control word and once
// as the answer to the withdraw. The second is not about the mapping that replaced it.
func TestLDPPseudowireControlWordCrossing(t *testing.T) {
	t.Parallel()
	a, b, aID, bID := pwTestPair(t, "127.0.8.")
	k := "128/100"
	a.l.SetPseudowires(map[string]PWSpec{k: pw128(bID, 100, 1500, pwCWExclude)})
	b.l.SetPseudowires(map[string]PWSpec{k: pw128(aID, 100, 1500, pwCWAuto)})
	up := func() bool { return pwState(a, k).Up && pwState(b, k).Up && !pwState(b, k).CW }
	ldpWait(t, "up without the control word", up)

	release := func(cw bool, code uint32) {
		b.l.mu.Lock()
		defer b.l.mu.Unlock()
		for _, p := range b.l.pws {
			m := ldpPWLabelMsg(ldpMsgLabelRelease, 1, p.fecOut(cw), int64(p.label), code)
			b.l.pwLabelRelease(p.session, &m, p.fecOut(cw), int64(p.label))
		}
	}
	b.l.mu.Lock()
	for _, p := range b.l.pws {
		p.acks = 1
	}
	b.l.mu.Unlock()
	release(true, ldpStatusWrongCBit)
	release(true, 0)
	if !up() {
		t.Fatalf("after the late releases: %+v", pwState(b, k))
	}
	release(false, 0) // of the mapping in use: this one counts
	if st := pwState(b, k); st.Up || !strings.Contains(st.Reason+st.Released, "released") {
		t.Errorf("after a release: %+v", st)
	}
}
