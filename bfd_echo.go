package main

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// BFD echo function (RFC 5880 section 6.4, RFC 5881 section 4) and demand mode
// (section 6.6).
//
// Echo: when the peer advertises a non-zero Required Min Echo RX Interval and we have
// echo enabled, we send echo packets that the peer's forwarding plane (its kernel, not
// its BFD process) routes straight back, because their source and destination are both
// our own address. Each returned packet pushes our echo detection deadline out; if none
// returns within DetectMult echo intervals the session goes down with the Echo Function
// Failed diagnostic. While echo runs the control packets slow to one per second, since
// they only carry state now.
//
// Demand: a system that has echo working may set the Demand bit. The peer then stops
// periodic control packets (it still answers Polls and sends Final), and neither side
// expects them: detection is up to the echo function plus a Poll Sequence every few
// detection times that proves the peer's control plane is alive.

// bfdEchoer transmits echo packets of one session.
type bfdEchoer interface {
	SendEcho(payload []byte) error
	Close()
}

const bfdEchoMagic = 0x42464445 // "BFDE"

func encodeEcho(disc, seq uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, bfdEchoMagic)
	b = binary.BigEndian.AppendUint32(b, disc)
	return binary.BigEndian.AppendUint32(b, seq)
}

func decodeEcho(b []byte) (disc, seq uint32, ok bool) {
	if len(b) < 12 || binary.BigEndian.Uint32(b) != bfdEchoMagic {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:]), true
}

func (s *bfdSession) echoInterval() time.Duration {
	return time.Duration(max(s.cfgEchoTx, s.remoteEchoRx)) * time.Microsecond
}

// echoDetectTime is how long without a returned echo packet the session survives.
func (s *bfdSession) echoDetectTime() time.Duration {
	return time.Duration(s.mult) * s.echoInterval()
}

// echoWanted reports whether the echo function should run now.
func (s *bfdSession) echoWanted() bool {
	return s.echoOn && s.echoer != nil && s.state == bfdUp && s.remoteState == bfdUp && s.remoteEchoRx > 0
}

// localDemand reports whether we ask the peer to stop periodic control packets.
func (s *bfdSession) localDemand() bool {
	return s.demand && s.echoActive && s.state == bfdUp && s.remoteState == bfdUp
}

// remoteDemandActive reports whether the peer has stopped periodic control packets.
func (s *bfdSession) remoteDemandActive() bool {
	return s.remoteDemand && s.state == bfdUp && s.remoteState == bfdUp
}

// noControlDetect reports whether no periodic control packets are expected, so the
// control detection timer must not run: the peer is in demand mode, or we asked it to be.
func (s *bfdSession) noControlDetect() bool { return s.remoteDemandActive() || s.localDemand() }

// demandPollEvery is the spacing of the verification polls of a session in demand mode.
func demandPollEvery(s *bfdSession) time.Duration {
	return max(2*s.detectTime(), time.Second)
}

// echoUpdate starts or stops the echo function (and the demand mode that rests on it) as
// the session state and the peer's advertisements allow. Caller holds b.mu.
func (b *BFD) echoUpdate(s *bfdSession, now time.Time) {
	want := s.echoWanted()
	switch {
	case want && !s.echoActive:
		s.echoActive, s.echoTxAt = true, now
		s.echoDetectAt = now.Add(s.echoDetectTime() + time.Second) // slack for the first round trip
		if slow := uint32(bfdSlowTx / time.Microsecond); s.advTx < slow {
			s.advTx, s.polling = slow, true // opTx stays fast until the peer confirms (Final)
		}
		s.pollAt = now.Add(demandPollEvery(s))
		b.log.Info("echo function active", "peer", s.key.peer, "interval", s.echoInterval())
	case !want && s.echoActive:
		s.echoActive, s.echoDetectAt, s.verify = false, time.Time{}, false
		if s.state == bfdUp {
			s.advTx, s.opTx, s.polling = s.cfgTx, s.cfgTx, true
			if !s.remoteDemandActive() {
				s.detectAt = now.Add(s.detectTime())
			}
		}
		b.log.Info("echo function stopped", "peer", s.key.peer)
	}
	if s.state == bfdUp && !s.noControlDetect() && s.detectAt.IsZero() && s.remoteState == bfdUp {
		s.detectAt = now.Add(s.detectTime()) // demand mode ended: control packets matter again
	}
}

// echoTick sends echo packets, enforces their detection time and runs the demand-mode
// verification poll. Caller holds b.mu.
func (b *BFD) echoTick(s *bfdSession, now time.Time) []func() {
	var notes []func()
	if s.echoActive {
		if !now.Before(s.echoTxAt) {
			s.echoSeq++
			if err := s.echoer.SendEcho(encodeEcho(s.myDisc, s.echoSeq)); err == nil {
				s.echoTx++
			}
			s.echoTxAt = now.Add(s.echoInterval())
		}
		if s.state == bfdUp && now.After(s.echoDetectAt) {
			notes = append(notes, b.setState(s, bfdDown, bfdDiagEchoFailed, now)...)
			s.remoteDisc, s.remoteMinRx, s.detectAt = 0, 1, time.Time{}
			b.echoUpdate(s, now)
			return notes
		}
	}
	if s.localDemand() && !s.polling && !now.Before(s.pollAt) {
		s.polling, s.verify = true, true
		s.pollDeadline = now.Add(s.detectTime())
		b.transmit(s, now)
	}
	if s.verify && s.polling && now.After(s.pollDeadline) && s.state == bfdUp {
		s.verify = false
		notes = append(notes, b.setState(s, bfdDown, bfdDiagTimeExpired, now)...)
		s.remoteDisc, s.remoteMinRx, s.detectAt = 0, 1, time.Time{}
		b.echoUpdate(s, now)
	}
	return notes
}

// receiveEcho handles a returned echo packet.
func (b *BFD) receiveEcho(data []byte, in bfdArrival) {
	disc, _, ok := decodeEcho(data)
	if !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.byDisc[disc]; s != nil && s.echoActive {
		if ok, _ := b.takes(s, in, time.Now()); !ok {
			return // a packet of another VRF
		}
		s.echoRxCnt++
		s.echoDetectAt = time.Now().Add(s.echoDetectTime())
	}
}

// buildEchoFrame is an Ethernet frame carrying one echo packet: IPv4 from local to
// local (so the neighbor's forwarding plane sends it back) in UDP port 3785, TTL 255.
func buildEchoFrame(srcMAC, dstMAC [6]byte, local netip.Addr, srcPort uint16, payload []byte) []byte {
	f := make([]byte, 0, 14+20+8+len(payload))
	f = append(f, dstMAC[:]...)
	f = append(f, srcMAC[:]...)
	f = append(f, 0x08, 0x00)
	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[1] = 0xc0 // DSCP CS6, as for other control traffic
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	ip[6] = 0x40 // don't fragment
	ip[8] = 255
	ip[9] = 17
	a := local.As4()
	copy(ip[12:], a[:])
	copy(ip[16:], a[:])
	binary.BigEndian.PutUint16(ip[10:], ipChecksum(ip))
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], srcPort)
	binary.BigEndian.PutUint16(udp[2:], bfdPortEcho)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	f = append(f, ip...)
	f = append(f, udp...)
	return append(f, payload...)
}
