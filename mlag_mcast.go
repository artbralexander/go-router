package main

// IGMP and MLD in a vPC domain (docs/vpc.md). A device behind a vPC sends each report on one
// of its links, so one router hears it, and the other one's snooping would not know the
// receiver. Therefore each router sends the other what it hears on its legs: reports,
// leaves, queries and PIM hellos. The other one plays the frame back as if its own leg had
// received it, and the bridge does the rest: groups, timers, ports with routers.
//
// Until both know of every receiver, that is one membership interval after the session
// started, and whenever the exchange does not work, the legs get all multicast. The peer
// link always gets all of it: receivers on the other router's own ports hang on it.
//
// vpcSnoop decides and does no I/O; vpcRuntime.snoop is its worker.

import (
	"cmp"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	vpcSnoopWait  = 270 * time.Second // the bridge's membership interval and a little more
	vpcSnoopMax   = 4096              // frames that are remembered, of all legs
	vpcSnoopFrame = 1518
	vpcSnoopRate  = 200 // new frames a second and leg that are passed on
	vpcSnoopBurst = 2000
	vpcSnoopBatch = 64
	vpcSnoopAgain = 2 * time.Second // after a leg opened: its trees may not have been forwarding

	vpcReplayMark = 0x56504353
)

// vpcSnoopMsg is a frame heard on a leg.
type vpcSnoopMsg struct {
	Leg   int    `json:"leg"`
	VLAN  int    `json:"vlan,omitempty"` // of its tag, 0 without one
	Frame []byte `json:"frame"`
}

func checkVPCSnoop(ms []vpcSnoopMsg) error {
	if len(ms) > vpcSnoopBatch {
		return errors.New("too many multicast frames")
	}
	for _, m := range ms {
		if m.Leg < 1 || m.Leg > vpcMaxLeg || m.VLAN < 0 || m.VLAN > 4094 || !vpcSnooped(m.Frame) {
			return errors.New("a frame that is neither IGMP nor MLD")
		}
	}
	return nil
}

// vpcSnooped reports whether a frame (without a tag) is one that snooping looks at: IGMP,
// PIM to all PIM routers, MLD.
func vpcSnooped(f []byte) bool {
	if len(f) < 34 || len(f) > vpcSnoopFrame || f[0]&1 == 0 || f[6]&1 != 0 {
		return false
	}
	switch p := f[14:]; binary.BigEndian.Uint16(f[12:]) {
	case 0x0800:
		if p[0]>>4 != 4 || p[0]&15 < 5 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
			return false
		}
		return p[9] == 2 || p[9] == 103 && [4]byte(p[16:20]) == [4]byte{224, 0, 0, 13}
	case 0x86dd:
		if len(p) < 52 || p[0]>>4 != 6 || p[6] != 0 || p[40] != 58 { // MLD has a hop-by-hop header with a router alert
			return false
		}
		t := 40 + 8*(int(p[41])+1)
		return len(p) > t && slices.Contains([]byte{130, 131, 132, 143, 151, 152, 153}, p[t])
	}
	return false
}

// vpcSnoopFilter lets a socket on a member link have IGMP, PIM and IPv6 with a hop-by-hop
// header that arrives. Each row is code, jt, jf, k.
var vpcSnoopFilter = [][4]uint32{
	{0x28, 0, 0, 0xfffff004}, // 0 ldh packet type
	{0x15, 8, 0, 4},          // 1 jeq outgoing -> drop (10)
	{0x28, 0, 0, 12},         // 2 ldh ethertype
	{0x15, 0, 3, 0x0800},     // 3 jeq IPv4, else 7
	{0x30, 0, 0, 23},         // 4 ldb protocol
	{0x15, 5, 0, 2},          // 5 jeq IGMP -> accept (11)
	{0x15, 4, 3, 103},        // 6 jeq PIM -> accept, else drop (10)
	{0x15, 0, 2, 0x86dd},     // 7 jeq IPv6, else drop (10)
	{0x30, 0, 0, 20},         // 8 ldb next header
	{0x15, 1, 0, 0},          // 9 jeq hop-by-hop -> accept (11)
	{0x06, 0, 0, 0},          // 10 drop
	{0x06, 0, 0, 0x40000},    // 11 accept
}

// vpcSnoopView is what the domain tells.
type vpcSnoopView struct {
	Session uint64 // 0: none, or the other router does not take part
	Legs    map[int]vpcSnoopLeg
}

type vpcSnoopLeg struct {
	Port    string
	Members []string
	Open    bool
}

// vpcReplay is a frame for the bridge.
type vpcReplay struct {
	Port string
	vpcSnoopMsg
}

type vpcSnoopKey struct {
	leg, vlan int
	frame     string
}

type vpcSnoopState struct {
	open  bool
	flood bool      // it gets all multicast
	again time.Time // replay once more
	left  float64   // what may still be passed on
	at    time.Time
	over  time.Time // the last time a frame was not
}

type vpcSnoop struct {
	mu    sync.Mutex
	view  vpcSnoopView
	since time.Time // of the session
	cache map[vpcSnoopKey]time.Time
	legs  map[int]*vpcSnoopState
	out   []vpcSnoopMsg
	in    []vpcReplay
}

func newVPCSnoop() *vpcSnoop {
	return &vpcSnoop{cache: map[vpcSnoopKey]time.Time{}, legs: map[int]*vpcSnoopState{}}
}

func (s *vpcSnoop) note(m vpcSnoopMsg, now time.Time) {
	k := vpcSnoopKey{m.Leg, m.VLAN, string(m.Frame)}
	if _, ok := s.cache[k]; !ok && len(s.cache) >= vpcSnoopMax {
		s.expire(now)
		if len(s.cache) >= vpcSnoopMax {
			if l := s.legs[m.Leg]; l != nil {
				l.over = now
			}
			return
		}
	}
	s.cache[k] = now
}

func (s *vpcSnoop) expire(now time.Time) {
	for k, at := range s.cache {
		if now.Sub(at) > vpcSnoopWait {
			delete(s.cache, k)
		}
	}
}

// heard takes a frame from a member link of a leg.
func (s *vpcSnoop) heard(leg, vlan int, frame []byte, now time.Time) {
	if !vpcSnooped(frame) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.legs[leg]
	if l == nil || !l.open {
		return
	}
	l.left = min(vpcSnoopBurst, l.left+now.Sub(l.at).Seconds()*vpcSnoopRate)
	l.at = now
	if l.left < 1 {
		l.over = now
		return
	}
	l.left--
	m := vpcSnoopMsg{leg, vlan, slices.Clone(frame)}
	s.note(m, now)
	if s.view.Session != 0 {
		s.out = append(s.out, m)
	}
}

// missed notes that a leg's frames may not all have been heard.
func (s *vpcSnoop) missed(leg int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.legs[leg]; l != nil {
		l.over = now
	}
}

// told takes frames the other router has heard.
func (s *vpcSnoop) told(ms []vpcSnoopMsg, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range ms {
		s.note(m, now)
		if l := s.legs[m.Leg]; l != nil && l.open && len(s.in) < vpcSnoopMax {
			s.in = append(s.in, vpcReplay{s.view.Legs[m.Leg].Port, m})
		}
	}
}

// take returns what is to be sent and what the bridge is to hear.
func (s *vpcSnoop) take() (out []vpcSnoopMsg, in []vpcReplay) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, in, s.out, s.in = s.out, s.in, nil, nil
	return out, in
}

// replay plays what was heard on a leg lately, by either router, in its order: a leave
// after the report it ends.
func (s *vpcSnoop) replay(leg int) {
	type item struct {
		vpcSnoopKey
		at time.Time
	}
	var all []item
	for k, at := range s.cache {
		if k.leg == leg {
			all = append(all, item{k, at})
		}
	}
	slices.SortFunc(all, func(a, b item) int { return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.frame, b.frame)) })
	for _, x := range all {
		s.in = append(s.in, vpcReplay{s.view.Legs[leg].Port, vpcSnoopMsg{leg, x.vlan, []byte(x.frame)}})
	}
}

// step takes the domain's view, and returns the legs' ports: true for one that gets all
// multicast. Of a port that does not any more, the caller tells the kernel before it
// replays, so that ports with routers are found again.
func (s *vpcSnoop) step(v vpcSnoopView, now time.Time) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Session != s.view.Session {
		s.since, s.out = now, nil
	}
	s.view = v
	s.expire(now)
	for id := range s.legs {
		if _, ok := v.Legs[id]; !ok {
			delete(s.legs, id)
		}
	}
	ports := map[string]bool{}
	for id, vl := range v.Legs {
		l := s.legs[id]
		if l == nil {
			l = &vpcSnoopState{left: vpcSnoopBurst, at: now, over: now.Add(-vpcSnoopWait), flood: true}
			s.legs[id] = l
		}
		flood := v.Session == 0 || now.Sub(s.since) < vpcSnoopWait || now.Sub(l.over) < vpcSnoopWait
		opened := vl.Open && !l.open
		l.open = vl.Open
		if opened {
			l.again = now.Add(vpcSnoopAgain)
		}
		due := !l.again.IsZero() && !now.Before(l.again)
		if due {
			l.again = time.Time{}
		}
		if l.open && (opened || due || l.flood && !flood) {
			s.replay(id)
		}
		l.flood = flood
		ports[vl.Port] = flood
	}
	return ports
}

// floods reports whether a leg gets all multicast, for the status.
func (s *vpcSnoop) floods(leg int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.legs[leg]
	return l == nil || l.flood
}
