package main

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// The messages between the two routers of a vPC domain (mlag.go).
//
// Hellos are UDP datagrams on both paths, the peer link's control VLAN and the keepalive
// path, authenticated with HMAC-SHA256 under a key made from the domain's:
//
//	magic "BRVP" | version | flags | path | role | domain(2) | priority(2) |
//	node(8) | you(8) | seq(8) | ping(4) | pong(4) | mac(6) | HMAC
//
// node is a random number of this run of the daemon, you is the other router's as last
// heard: a hello counts only if it names the receiver's, so one recorded earlier is worth
// nothing. pong repeats the highest ping received: it proves that the other router was
// there after an event here.
//
// The session is TLS 1.3 over TCP in the control VLAN (the identity of cfgsync_net.go, with
// a label of its own), with one JSON object per line.

const (
	vpcMagic    = "BRVP"
	vpcVersion  = 1
	vpcHelloLen = 50 + sha256.Size

	vpcFlagLinkDown = 1 // I have lost the peer link
	vpcFlagAsk      = 2 // answer at once
	vpcFlagSession  = 4 // my session is up

	vpcPathLink  = 0
	vpcPathAlive = 1

	vpcMaxLine = 1 << 20
	vpcMaxMACs = 65536
	vpcBatch   = 2000 // MACs in one message
)

type vpcHello struct {
	Flags    uint8
	Path     uint8
	Role     uint8
	Domain   uint16
	Priority uint16
	Node     uint64
	You      uint64
	Seq      uint64
	Ping     uint32
	Pong     uint32
	MAC      [6]byte
}

// vpcHelloKey keeps the hellos' key apart from every other use of the domain's key.
func vpcHelloKey(key string) []byte {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("bgprouter vpc hello v1"))
	return m.Sum(nil)
}

func (h vpcHello) encode(key []byte) []byte {
	b := append(make([]byte, 0, vpcHelloLen), vpcMagic...)
	b = append(b, vpcVersion, h.Flags, h.Path, h.Role)
	b = binary.BigEndian.AppendUint16(b, h.Domain)
	b = binary.BigEndian.AppendUint16(b, h.Priority)
	b = binary.BigEndian.AppendUint64(b, h.Node)
	b = binary.BigEndian.AppendUint64(b, h.You)
	b = binary.BigEndian.AppendUint64(b, h.Seq)
	b = binary.BigEndian.AppendUint32(b, h.Ping)
	b = binary.BigEndian.AppendUint32(b, h.Pong)
	b = append(b, h.MAC[:]...)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(b)
}

var (
	errVPCFormat  = errors.New("not a vpc hello")
	errVPCVersion = errors.New("the other router speaks another version of the vpc protocol")
	errVPCKey     = errors.New("the other router has another \"key\"")
)

func parseVPCHello(b, key []byte) (h vpcHello, err error) {
	if len(b) < 5 || string(b[:4]) != vpcMagic {
		return h, errVPCFormat
	}
	if b[4] != vpcVersion {
		return h, errVPCVersion
	}
	if len(b) != vpcHelloLen {
		return h, errVPCFormat
	}
	n := vpcHelloLen - sha256.Size
	m := hmac.New(sha256.New, key)
	m.Write(b[:n])
	if !hmac.Equal(m.Sum(nil), b[n:]) {
		return h, errVPCKey
	}
	h = vpcHello{Flags: b[5], Path: b[6], Role: b[7], Domain: binary.BigEndian.Uint16(b[8:]), Priority: binary.BigEndian.Uint16(b[10:]),
		Node: binary.BigEndian.Uint64(b[12:]), You: binary.BigEndian.Uint64(b[20:]), Seq: binary.BigEndian.Uint64(b[28:]),
		Ping: binary.BigEndian.Uint32(b[36:]), Pong: binary.BigEndian.Uint32(b[40:])}
	copy(h.MAC[:], b[44:50])
	return h, nil
}

// ---------------------------------------------------------------- session

// vpcLegMsg is the state of one of the sender's legs. Every change has a new number.
type vpcLegMsg struct {
	ID    int    `json:"id"`
	Seq   uint32 `json:"seq"`
	State string `json:"state"` // closed: no frame passes; want: it asks to open; open
}

// vpcAck says that the sender has blocked its leg for frames from the peer link since the
// other router's leg reported Seq.
type vpcAck struct {
	ID  int    `json:"id"`
	Seq uint32 `json:"seq"`
}

// vpcMACMsg is a MAC address the sender hears, or does not hear any more.
type vpcMACMsg struct {
	MAC  string `json:"mac"`
	VLAN int    `json:"vlan"`
	Leg  int    `json:"leg,omitempty"` // 0: a port of the sender alone
	Age  int    `json:"age,omitempty"` // seconds
	Gone bool   `json:"gone,omitempty"`
}

type vpcMsg struct {
	Full bool        `json:"full,omitempty"` // the first message: all legs
	LACP string      `json:"lacp,omitempty"` // LACP system, to compare
	Legs []vpcLegMsg `json:"legs,omitempty"`
	Acks []vpcAck    `json:"acks,omitempty"`
	MACs []vpcMACMsg `json:"macs,omitempty"`
	Done bool        `json:"done,omitempty"` // all MACs of the full state were sent
	// Again asks for the receiver's full state. Ping asks whether its engine runs, which
	// answers with the same number in Pong.
	Again bool   `json:"again,omitempty"`
	Ping  uint32 `json:"ping,omitempty"`
	Pong  uint32 `json:"pong,omitempty"`
	// Params are values to compare (mlag_check.go). They come before the full state, in
	// parts, and count from that on.
	Params     []vpcParam `json:"params,omitempty"`
	NoGraceful bool       `json:"no_graceful,omitempty"`

	STP *vpcSTPMsg `json:"stp,omitempty"` // mlag_stp.go
	// Snoops says with the full state that the sender passes on IGMP and MLD (mlag_mcast.go)
	Snoops bool          `json:"snoops,omitempty"`
	Snoop  []vpcSnoopMsg `json:"snoop,omitempty"`
	// Gateway are the addresses the sender routes for (mlag_gw.go), all of them
	Gateway *vpcGatewayMsg `json:"gateway,omitempty"`
	Track   *bool          `json:"track_down,omitempty"` // the sender's track object is down
}

func parseVPCMsg(b []byte) (m vpcMsg, err error) {
	if err = json.Unmarshal(bytes.TrimSpace(b), &m); err != nil {
		return m, err
	}
	for _, l := range m.Legs {
		if l.ID < 1 || l.ID > vpcMaxLeg {
			return m, fmt.Errorf("vpc %d is out of range", l.ID)
		}
		switch l.State {
		case vpcClosed, vpcWant, vpcOpen:
		default:
			return m, fmt.Errorf("vpc %d has the unknown state %q", l.ID, l.State)
		}
	}
	if err := cmp.Or(m.STP.check(), checkVPCParams(m.Params), checkVPCSnoop(m.Snoop), m.Gateway.check()); err != nil {
		return m, err
	}
	if len(m.Legs) > vpcMaxLeg || len(m.MACs) > vpcBatch {
		return m, errors.New("too many entries")
	}
	for _, x := range m.MACs {
		hw, err := net.ParseMAC(x.MAC)
		if err != nil || len(hw) != 6 || hw[0]&1 != 0 || x.VLAN < 1 || x.VLAN > 4094 || x.Leg < 0 || x.Leg > vpcMaxLeg || x.Age < 0 {
			return m, fmt.Errorf("bad MAC address entry %q, VLAN %d", x.MAC, x.VLAN)
		}
	}
	return m, nil
}
