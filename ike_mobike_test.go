package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func mobikeRig(t *testing.T) (*accessRig, *vpnClient) {
	r := newAccessRig(t, func(c *ikeConnConf) { c.Mobike = true })
	v := r.client("198.51.100.7:40001", "phone")
	v.roams()
	v.mustConnect("alice", "wonderland")
	if sa := v.sa(); sa == nil || !sa.mobike {
		t.Fatalf("MOBIKE was not agreed\n%s", r.log)
	}
	return r, v
}

// roams has the client offer MOBIKE and answer path tests.
func (v *vpnClient) roams() {
	v.extra = []ikePayload{ikeNotify{Type: ikeNMobike}.payload()}
	v.onInfo = func(ps []ikePayload) []ikePayload {
		ns, _ := parseIKENotifies(ps)
		if n, ok := ns.get(ikeNCookie2); ok {
			return []ikePayload{n.payload()}
		}
		return nil
	}
}

func (v *vpnClient) sa() *ikeSA { return v.r.e.sas[v.spiR] }

// path has the payloads of an update as seen from the client's present address.
func (v *vpnClient) path(nat bool) []ikePayload {
	src := v.at
	if nat {
		src = netip.MustParseAddrPort("192.168.1.5:4500")
	}
	return []ikePayload{ikeNotify{Type: ikeNUpdateSA}.payload(),
		ikeNotify{Type: ikeNNATSource, Data: ikeNATHash(v.spiI, v.spiR, src)}.payload(),
		ikeNotify{Type: ikeNNATDest, Data: ikeNATHash(v.spiI, v.spiR, netip.AddrPortFrom(ikeB, ikeNATTPort))}.payload()}
}

// moveTo changes the client's address and tells the router.
func (v *vpnClient) moveTo(at string, nat bool) ikeNotifies {
	v.r.t.Helper()
	v.at, v.direct = netip.MustParseAddrPort(at), !nat
	got, ok := v.ask(ikeInfo, v.path(nat))
	if !ok {
		v.r.t.Fatalf("no answer to the update\n%s", v.r.log)
	}
	ns, _ := parseIKENotifies(got)
	return ns
}

// quiet serves the router until it has nothing more to say.
func (v *vpnClient) quiet() {
	for {
		if _, _, ok := v.receive(); !ok {
			return
		}
	}
}

func (v *vpnClient) mustFollow() {
	v.r.t.Helper()
	v.quiet()
	if err := v.linked(); err != nil {
		v.r.t.Fatalf("%v\n%s", err, v.r.log)
	}
	if n := len(v.r.k.sas); n != 2 {
		v.r.t.Fatalf("%d SAs in the kernel", n)
	}
	if sa := v.sa(); sa != nil && (sa.trying != nil || sa.remote != v.at) {
		v.r.t.Fatalf("the router believes %v, trying %v", sa.remote, sa.trying)
	}
}

func TestMobikeMove(t *testing.T) {
	r, v := mobikeRig(t)
	hosts, key := slices.Clone(v.hosts), v.child.keyIn
	ns := v.moveTo("203.0.113.9:51000", true)
	if n, ok := ns.get(ikeNNATDest); !ok || !bytes.Equal(n.Data, ikeNATHash(v.spiI, v.spiR, v.at)) {
		t.Error("the answer does not say what the router sees")
	}
	v.mustFollow()
	if !slices.Equal(hosts, v.hosts) || !bytes.Equal(key, v.child.keyIn) || r.sessions() != 1 {
		t.Error("the session is another one")
	}
	st, _ := r.e.Status()
	if len(st) != 1 || len(st[0].IKE) != 1 || !st[0].IKE[0].Mobike || st[0].IKE[0].Moves != 1 {
		t.Errorf("status %+v", st)
	}

	v.moveTo("203.0.113.9:51001", true) // only the port
	v.mustFollow()
	v.moveTo("192.0.2.77:4500", false) // the NAT is gone, and with it UDP
	v.mustFollow()
	v.moveTo("198.51.100.7:40001", true) // and back
	v.mustFollow()
	if m := v.sa().moves; m != 4 {
		t.Errorf("%d moves", m)
	}
	v.moveTo("198.51.100.7:40001", true) // nothing new: no test, no move
	v.mustFollow()
	if m := v.sa().moves; m != 4 {
		t.Errorf("%d moves", m)
	}
	if err := v.rekeyChild(); err != nil {
		t.Fatal(err)
	}
	v.mustFollow()
	v.bye()
	r.run(time.Second)
	if len(r.k.sas) != 0 || len(r.k.policies) != 0 || r.sessions() != 0 {
		t.Error("something is left")
	}
}

// Until the client has shown that it is at the new address, ESP stays at the old one.
func TestMobikeProof(t *testing.T) {
	for name, answer := range map[string]func([]ikePayload) []ikePayload{
		"no cookie": func([]ikePayload) []ikePayload { return nil },
		"wrong cookie": func([]ikePayload) []ikePayload {
			return []ikePayload{ikeNotify{Type: ikeNCookie2, Data: make([]byte, 16)}.payload()}
		},
	} {
		r, v := mobikeRig(t)
		old, tests := v.at.Addr(), 0
		v.onInfo = func(ps []ikePayload) []ikePayload {
			if _, ok := r.k.sas[xkey(v.at.Addr(), v.child.in)]; ok {
				t.Errorf("%s: ESP is at an address without proof", name)
			}
			ns, _ := parseIKENotifies(ps)
			if _, test := ns.get(ikeNCookie2); test {
				tests++
				if _, ok := r.k.sas[xkey(old, v.child.in)]; !ok {
					t.Errorf("%s: ESP left the old address before the proof", name)
				}
			} else if findPayload(ps, ikePDelete) == nil { // the router gives up
				t.Errorf("%s: an unexpected request", name)
			}
			return answer(ps)
		}
		v.moveTo("203.0.113.9:51000", true)
		v.quiet()
		if _, ok := r.k.sas[xkey(v.at.Addr(), v.child.in)]; ok || r.sessions() != 0 {
			t.Errorf("%s: accepted", name)
		}
		if tests != 1 {
			t.Errorf("%s: %d tests of the address", name, tests)
		}
	}
}

// An update that arrives from an address where nobody answers never takes ESP there.
func TestMobikeVictim(t *testing.T) {
	r, v := mobikeRig(t)
	home := v.at
	victim := netip.MustParseAddrPort("203.0.113.200:4500")
	v.at = victim
	id := v.next
	v.next++
	v.send(v.seal(ikeInfo, 0, id, v.path(true)))
	r.run(10 * time.Second)
	if _, ok := r.k.sas[xkey(home.Addr(), v.child.in)]; !ok {
		t.Fatal("ESP left the client")
	}
	if n := len(r.inbox[victim]); n == 0 || n > 10 {
		t.Errorf("%d datagrams to the victim", n)
	}
	// the client itself says where it is
	delete(r.inbox, victim)
	v.at = home
	if _, ok := v.ask(ikeInfo, v.path(true)); !ok {
		t.Fatalf("no answer\n%s", r.log)
	}
	v.mustFollow()
	if r.sessions() != 1 {
		t.Error("the session is gone")
	}
}

func TestMobikeForged(t *testing.T) {
	r, v := mobikeRig(t)
	home := v.at
	v.at = netip.MustParseAddrPort("203.0.113.200:4500")
	b := v.seal(ikeInfo, 0, v.next, v.path(true))
	b[len(b)-1] ^= 1
	v.send(b)
	r.run(time.Second)
	if len(r.inbox[v.at]) != 0 || v.sa().trying != nil {
		t.Error("a forged update was heard")
	}
	// the last request again, forged, from elsewhere: no answer goes there
	v.at = home
	v.ask(ikeInfo, nil)
	v.at = netip.MustParseAddrPort("203.0.113.200:4500")
	b = v.seal(ikeInfo, 0, v.next-1, nil)
	b[len(b)-1] ^= 1
	v.send(b)
	if len(r.inbox[v.at]) != 0 {
		t.Error("a forged retransmission was answered")
	}
}

// The client moves again while the router tests the first address.
func TestMobikeMovesAgain(t *testing.T) {
	r, v := mobikeRig(t)
	v.at = netip.MustParseAddrPort("203.0.113.9:51000")
	id := v.next
	v.next++
	v.send(v.seal(ikeInfo, 0, id, v.path(true)))
	r.run(3 * time.Second)
	delete(r.inbox, v.at) // it left before anything came
	v.moveTo("192.0.2.77:51000", true)
	v.mustFollow()
	if v.sa().moves != 1 || r.sessions() != 1 {
		t.Errorf("%d moves\n%s", v.sa().moves, r.log)
	}
}

// The answer to the update is lost, and the client asks again from a third address.
func TestMobikeLostAnswer(t *testing.T) {
	r, v := mobikeRig(t)
	v.at = netip.MustParseAddrPort("203.0.113.9:51000")
	b := v.seal(ikeInfo, 0, v.next, v.path(true))
	v.next++
	v.send(b)
	r.run(time.Second)
	v.at = netip.MustParseAddrPort("192.0.2.77:51000")
	v.send(b)
	if m, _, ok := v.receive(); !ok || !m.response() {
		t.Fatal("the repeated request was not answered where it came from")
	}
	if v.sa().remote.Addr() != ip("198.51.100.7") {
		t.Error("ESP moved")
	}
	if _, ok := v.ask(ikeInfo, v.path(true)); !ok { // RFC 4555 3.5: a new request
		t.Fatal("no answer")
	}
	v.mustFollow()
}

// A request of the router is on its way to the old address when the client moves.
func TestMobikeDuringRequest(t *testing.T) {
	r, v := mobikeRig(t)
	r.now = r.now.Add(29 * time.Second)
	for i := 0; v.sa().pending == nil; i++ {
		if i > 1000 {
			t.Fatal("the router never asks")
		}
		r.run(time.Second)
	}
	r.run(3 * time.Second)
	delete(r.inbox, v.at)
	v.moveTo("203.0.113.9:51000", true)
	v.mustFollow()
	if r.sessions() != 1 {
		t.Error("the session is gone")
	}
}

func TestMobikeRekeyIKE(t *testing.T) {
	r, v := mobikeRig(t)
	sa := v.sa()
	n := sa.heir(false, ikeSPI{1}, ikeSPI{2}, sa.suite, v.ni, v.nr, []byte("shared"))
	if n == nil || !n.mobike {
		t.Fatal("the new SA lost MOBIKE")
	}
	v.moveTo("203.0.113.9:51000", true)
	v.mustFollow()
	sa.moveTo(n)
	if n.remote != v.at || n.moves != 1 {
		t.Errorf("the new SA is at %v", n.remote)
	}
	_ = r
}

func TestMobikeRefusals(t *testing.T) {
	_, v := mobikeRig(t)
	home := v.at
	inside := v.hosts[0]
	ns := v.moveTo(netip.AddrPortFrom(inside, 4500).String(), true)
	if _, ok := ns.get(ikeNUnacceptable); !ok {
		t.Error("the client's address inside the tunnel was accepted")
	}
	v.at = netip.MustParseAddrPort("203.0.113.9:51000")
	got, ok := v.ask(ikeInfo, v.path(true)[:1])
	ns, _ = parseIKENotifies(got)
	if _, bad := ns.get(ikeNUnacceptable); !ok || !bad {
		t.Error("an update without NAT detection was accepted")
	}
	noNAT := func(src netip.AddrPort) ikePayload {
		d := append(src.Addr().AsSlice(), ikeB.AsSlice()...)
		d = binary.BigEndian.AppendUint16(d, src.Port())
		return ikeNotify{Type: ikeNNoNATs, Data: binary.BigEndian.AppendUint16(d, ikeNATTPort)}.payload()
	}
	got, _ = v.ask(ikeInfo, append(v.path(true), noNAT(netip.MustParseAddrPort("192.168.1.5:4500"))))
	ns, _ = parseIKENotifies(got)
	if _, ok := ns.get(ikeNUnexpectedNAT); !ok {
		t.Error("NO_NATS_ALLOWED was ignored")
	}
	if v.sa().trying != nil || v.sa().remote != home {
		t.Error("a refused update changed something")
	}
	got, _ = v.ask(ikeInfo, append(v.path(false), noNAT(v.at)))
	ns, _ = parseIKENotifies(got)
	if _, ok := ns.failure(); ok {
		t.Error("NO_NATS_ALLOWED without a NAT was refused")
	}
	v.direct = true
	v.mustFollow()

	r := newAccessRig(t, func(c *ikeConnConf) { c.Mobike = true })
	c := r.client("198.51.100.8:40001", "strict")
	c.roams()
	c.extra = append(c.extra, noNAT(netip.MustParseAddrPort("192.168.1.5:4500")))
	if err := c.connect("bob", "builder"); err == nil || !strings.Contains(err.Error(), "UNEXPECTED_NAT") || r.sessions() != 0 {
		t.Errorf("connected through a NAT: %v", err)
	}
}

// Without the command nothing is different, whatever the client offers.
func TestMobikeOff(t *testing.T) {
	r := newAccessRig(t, nil)
	v := r.client("198.51.100.7:40001", "phone")
	v.roams()
	v.mustConnect("alice", "wonderland")
	if v.sa().mobike {
		t.Fatal("MOBIKE is on")
	}
	v.at = netip.MustParseAddrPort("203.0.113.9:51000")
	if _, ok := v.ask(ikeInfo, v.path(true)); ok {
		t.Error("the router answered at an address that it does not know")
	}
	// and a client that does not offer it is an ordinary one
	r = newAccessRig(t, func(c *ikeConnConf) { c.Mobike = true })
	v = r.client("198.51.100.7:40001", "laptop")
	v.mustConnect("bob", "builder")
	if v.sa().mobike {
		t.Error("MOBIKE without the client's offer")
	}
}

func TestMobikeCarry(t *testing.T) {
	msg := func(esn bool, typ uint16, val []byte) []byte {
		b := make([]byte, xfrmSAInfoLen)
		b[160], b[168] = 7, 9
		if esn {
			b[216] = xfrmStateESN
		}
		b = binary.NativeEndian.AppendUint16(b, uint16(4+len(val)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		return append(b, val...)
	}
	u32 := func(v ...uint32) (b []byte) {
		for _, x := range v {
			b = binary.NativeEndian.AppendUint32(b, x)
		}
		return
	}
	c, err := xfrmCarry(msg(false, xfrmaReplayVal, u32(5, 0, 0)), false)
	if err != nil || !bytes.Equal(c.replay, u32(5+espSkip, 0, 0)) || c.used[0] != 7 || c.used[8] != 9 {
		t.Errorf("%+v %v", c, err)
	}
	if c, err = xfrmCarry(msg(false, xfrmaReplayVal, u32(0, 44, 3)), true); err != nil || !bytes.Equal(c.replay, u32(0, 44, 3)) {
		t.Errorf("%+v %v", c, err)
	}
	if _, err = xfrmCarry(msg(false, xfrmaReplayVal, u32(0xffffff00, 0, 0)), false); err == nil {
		t.Error("sequence numbers begin again")
	}
	esn := u32(2, 0xffffff00, 8, 1, 0, 64, 0, 0) // bmp_len, oseq, seq, oseq_hi, seq_hi, window
	c, err = xfrmCarry(msg(true, xfrmaReplayESN, esn), false)
	if err != nil || !bytes.Equal(c.replay, u32(2, 0xf00, 8, 2, 0, 64, 0, 0)) {
		t.Errorf("%+v %v", c, err)
	}
	if _, err = xfrmCarry(msg(false, xfrmaReplayESN, esn), false); err == nil {
		t.Error("a window without ESN went over its end")
	}
	if _, err = xfrmCarry(make([]byte, xfrmSAInfoLen), true); err == nil {
		t.Error("nothing to carry was accepted")
	}
	for n := range 40 { // cut short
		m := msg(true, xfrmaReplayESN, esn)
		_, _ = xfrmCarry(m[:len(m)-n], false)
	}
}
