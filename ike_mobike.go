package main

// MOBIKE (RFC 4555) for the clients of a Virtual-Template (docs/ipsec.md, "Clients that
// change networks"): a client that has a new address says so in an authenticated message,
// and its SAs go there. The router is the responder and has one address, so it never
// moves itself and offers no other.
//
// The new address comes from the IP header, which nobody has signed. So it is first used
// for IKE only (ikeSA.trying). ESP follows when the client has sent back a secret that
// went to that address: otherwise somebody on the path could turn the traffic of a
// client toward a victim.

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
)

const (
	ikeNUnacceptable  = 40
	ikeNUnexpectedNAT = 41
	ikeNMobike        = 16396
	ikeNUpdateSA      = 16400
	ikeNCookie2       = 16401
	ikeNNoNATs        = 16402
)

// ikePath is where a peer is.
type ikePath struct {
	remote              netip.AddrPort
	natLocal, natRemote bool
}

func (sa *ikeSA) path() ikePath { return ikePath{sa.remote, sa.natLocal, sa.natRemote} }

// peerAt is where IKE messages go.
func (sa *ikeSA) peerAt() netip.AddrPort {
	if sa.trying != nil {
		return sa.trying.remote
	}
	return sa.remote
}

// mayComeFrom says whether a packet for this SA may have come this way. With MOBIKE the
// peer's address says nothing, only the message's authentication does.
func (sa *ikeSA) mayComeFrom(p ikePacket) bool {
	return p.Remote.Addr() == sa.remote.Addr() ||
		sa.mobike && sa.state != saAuthWait && p.Local == sa.local && mobikeUsable(p.Remote)
}

func mobikeUsable(a netip.AddrPort) bool {
	ip := a.Addr()
	return ip.IsValid() && a.Port() != 0 && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// agreeMobike looks for the client's offer in IKE_AUTH. RFC 4555 3.3 has it use port 4500
// from there on, NAT or not.
func (sa *ikeSA) agreeMobike(ns ikeNotifies) []ikePayload {
	c := &sa.conn.conf
	if _, ok := ns.get(ikeNMobike); !ok || !c.Mobike || c.Access == nil || sa.local.Port() != ikeNATTPort {
		return nil
	}
	sa.mobike = true
	return []ikePayload{ikeNotify{Type: ikeNMobike}.payload()}
}

// natForbidden says whether the client wants no NAT on its way and there is one: its
// notification has the addresses as it sees them.
func natForbidden(ns ikeNotifies, p ikePacket) bool {
	n, ok := ns.get(ikeNNoNATs)
	if !ok {
		return false
	}
	want := append(p.Remote.Addr().AsSlice(), p.Local.Addr().AsSlice()...)
	want = binary.BigEndian.AppendUint16(want, p.Remote.Port())
	want = binary.BigEndian.AppendUint16(want, p.Local.Port())
	return !bytes.Equal(n.Data, want)
}

// mobility handles what MOBIKE adds to the peer's INFORMATIONAL requests, and returns
// what it adds to the answer.
func (sa *ikeSA) mobility(p ikePacket, h ikeHeader, ns ikeNotifies) (out []ikePayload) {
	if n, ok := ns.get(ikeNCookie2); ok && len(n.Data) >= 8 && len(n.Data) <= 64 {
		out = append(out, n.payload()) // the client tests a path
	}
	_, src := ns.get(ikeNNATSource)
	_, dst := ns.get(ikeNNATDest)
	if _, ok := ns.get(ikeNUpdateSA); ok && sa.state == saUp {
		if natForbidden(ns, p) {
			return append(out, ikeNotify{Type: ikeNUnexpectedNAT}.payload())
		}
		// a client that comes through its own tunnel would have its ESP in its own ESP
		if !src || !dst || sa.conn.client == nil || slices.Contains(sa.conn.client.Hosts, p.Remote.Addr()) {
			return append(out, ikeNotify{Type: ikeNUnacceptable}.payload())
		}
		to := ikePath{remote: p.Remote}
		to.natLocal, to.natRemote = sa.natOnPath(h, ns, p)
		sa.head(to)
	}
	if src || dst {
		out = append(out, sa.natNotifies(sa.spiR, p.Remote)...)
	}
	return out
}

// head begins to use a new path for IKE, and to test it.
func (sa *ikeSA) head(to ikePath) {
	if sa.trying != nil && *sa.trying == to {
		return
	}
	if r := sa.pending; r != nil { // went to where the client is no more
		r.tries, r.at = 0, sa.e.env.Now()
	}
	if to == sa.path() {
		sa.trying = nil // back, or it never went: this path has been tested
		return
	}
	sa.trying = &to
	sa.e.log(sa.conn).Info("ipsec client says it moved", "from", sa.remote.String(), "to", to.remote.String())
	sa.testPath()
}

// testPath puts the test before all other requests that wait.
func (sa *ikeSA) testPath() {
	if sa.state == saUp && !sa.busyWith(taskPath, nil) {
		sa.tasks = slices.Insert(sa.tasks, 0, &ikeTask{kind: taskPath})
	}
}

// ikePathTest is a secret on its way to a new address and back.
type ikePathTest struct {
	to     ikePath
	secret []byte
}

func (sa *ikeSA) runPath(t *ikeTask, ask func(uint8, []ikePayload)) {
	if sa.trying == nil {
		return
	}
	t.test = &ikePathTest{*sa.trying, sa.e.random(16)}
	ask(ikeInfo, []ikePayload{ikeNotify{Type: ikeNCookie2, Data: t.test.secret}.payload()})
}

func (sa *ikeSA) pathAnswer(x *ikePathTest, ns ikeNotifies) {
	n, ok := ns.get(ikeNCookie2)
	switch {
	case !ok || subtle.ConstantTimeCompare(n.Data, x.secret) != 1:
		sa.close("the client did not prove its new address")
	case sa.trying == nil:
	case *sa.trying != x.to:
		sa.testPath() // it moved again: this secret may have been seen at either address
	default:
		sa.relocate(x.to)
	}
}

// relocate takes ESP to a path that has been tested. The policies change between the
// inbound and the outbound SAs: without a matching SA the kernel drops, it never sends in
// clear.
func (sa *ikeSA) relocate(to ikePath) {
	c, from := sa.conn, sa.remote
	sa.trying = nil
	sa.remote, sa.natLocal, sa.natRemote = to.remote, to.natLocal, to.natRemote
	c.conf.Remote = to.remote.Addr()
	sa.moves++
	move := func(in bool, dst netip.Addr) {
		for _, ch := range slices.Clone(sa.children) {
			has, spi := ch.hasIn, ch.spiIn
			if !in {
				has, spi = ch.hasOut, ch.spiOut
			}
			if !has {
				continue
			}
			if err := sa.e.env.Kernel.MoveSA(dst, spi, ch.kernelSA(in)); err != nil {
				sa.e.log(c).Error("ipsec sa not moved", "err", err)
				if !in {
					ch.hasOut = false
				}
				sa.e.delSA(c, dst, spi, !in)
				sa.closeChild(ch, "it could not follow the client")
			}
		}
	}
	move(true, sa.local.Addr())
	sa.e.syncPolicies(c)
	move(false, from.Addr())
	sa.e.log(c).Info("ipsec client moved", "from", from.String(), "to", to.remote.String(), "nat", to.natLocal || to.natRemote)
}

// ---------------------------------------------------------------- the kernel's SA

// espCarry is what an SA must keep when it is made again with other addresses: its
// sequence numbers, without which a number (and with GCM perhaps a nonce) would be used
// twice and old packets accepted again, and what counts toward its lifetime.
type espCarry struct {
	replayType uint16
	replay     []byte
	used       []byte
}

// espSkip is how many sequence numbers a moved SA leaves out, for packets that other CPUs
// send between the reading of the old SA and its removal.
const espSkip = 4096

// xfrmCarry reads it from the kernel's description of the SA.
func xfrmCarry(b []byte, in bool) (*espCarry, error) {
	if len(b) < xfrmSAInfoLen {
		return nil, errors.New("short SA message")
	}
	c := &espCarry{used: bytes.Clone(b[160:192])} // struct xfrm_lifetime_cur
	for a := b[xfrmSAInfoLen:]; len(a) >= 4; {
		l, typ := int(binary.NativeEndian.Uint16(a)), binary.NativeEndian.Uint16(a[2:])&0x3fff
		if l < 4 || l > len(a) {
			break
		}
		if typ == xfrmaReplayESN || typ == xfrmaReplayVal && c.replay == nil {
			c.replayType, c.replay = typ, bytes.Clone(a[4:l])
		}
		a = a[min((l+3)&^3, len(a)):]
	}
	seqAt := map[uint16]int{xfrmaReplayVal: 0, xfrmaReplayESN: 4}[c.replayType]
	if len(c.replay) < 12 || c.replayType == xfrmaReplayESN && len(c.replay) < 24 {
		return nil, errors.New("the kernel does not say where the sequence numbers are")
	}
	if in {
		return c, nil
	}
	seq := binary.NativeEndian.Uint32(c.replay[seqAt:])
	next := seq + espSkip
	binary.NativeEndian.PutUint32(c.replay[seqAt:], next)
	if next < seq {
		if c.replayType != xfrmaReplayESN || b[216]&xfrmStateESN == 0 {
			return nil, errors.New("no sequence numbers are left")
		}
		binary.NativeEndian.PutUint32(c.replay[12:], binary.NativeEndian.Uint32(c.replay[12:])+1)
	}
	return c, nil
}
