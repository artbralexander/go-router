package main

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ============================================================================
// BFD control packet (RFC 5880 section 4.1)
// ============================================================================

const (
	bfdPortSingle = 3784 // RFC 5881
	bfdPortMulti  = 4784 // RFC 5883
	bfdPortEcho   = 3785
	bfdVersion    = 1
	bfdLen        = 24
)

// Session states (RFC 5880 4.1).
const (
	bfdAdminDown = 0
	bfdDown      = 1
	bfdInit      = 2
	bfdUp        = 3
)

// Diagnostic codes (RFC 5880 4.1).
const (
	bfdDiagNone        = 0
	bfdDiagTimeExpired = 1
	bfdDiagEchoFailed  = 2
	bfdDiagNbrDown     = 3
	bfdDiagFwdReset    = 4
	bfdDiagPathDown    = 5
	bfdDiagConcatDown  = 6
	bfdDiagAdminDown   = 7
	bfdDiagRevConcat   = 8
)

var bfdStateNames = [...]string{"AdminDown", "Down", "Init", "Up"}

var bfdDiagNames = [...]string{
	"No Diagnostic", "Control Detection Time Expired", "Echo Function Failed",
	"Neighbor Signaled Session Down", "Forwarding Plane Reset", "Path Down",
	"Concatenated Path Down", "Administratively Down", "Reverse Concatenated Path Down",
}

func bfdStateName(s uint8) string {
	if int(s) < len(bfdStateNames) {
		return bfdStateNames[s]
	}
	return fmt.Sprintf("State(%d)", s)
}

func bfdDiagName(d uint8) string {
	if int(d) < len(bfdDiagNames) {
		return bfdDiagNames[d]
	}
	return fmt.Sprintf("Diag(%d)", d)
}

// bfdPacket is a decoded control packet without authentication.
type bfdPacket struct {
	Version, Diag, State uint8
	Poll, Final, CPI     bool
	Auth, Demand, Multi  bool
	DetectMult           uint8
	MyDisc, YourDisc     uint32
	DesiredMinTx         uint32 // microseconds
	RequiredMinRx        uint32 // microseconds
	EchoRx               uint32 // required min echo rx interval, microseconds
}

func (p *bfdPacket) encode() []byte {
	b := make([]byte, bfdLen)
	b[0] = p.Version<<5 | p.Diag&0x1f
	b[1] = p.State << 6
	if p.Poll {
		b[1] |= 0x20
	}
	if p.Final {
		b[1] |= 0x10
	}
	if p.CPI {
		b[1] |= 0x08
	}
	if p.Auth {
		b[1] |= 0x04
	}
	if p.Demand {
		b[1] |= 0x02
	}
	if p.Multi {
		b[1] |= 0x01
	}
	b[2] = p.DetectMult
	b[3] = bfdLen
	binary.BigEndian.PutUint32(b[4:], p.MyDisc)
	binary.BigEndian.PutUint32(b[8:], p.YourDisc)
	binary.BigEndian.PutUint32(b[12:], p.DesiredMinTx)
	binary.BigEndian.PutUint32(b[16:], p.RequiredMinRx)
	binary.BigEndian.PutUint32(b[20:], p.EchoRx)
	return b
}

var errBFDShort = errors.New("bfd: packet too short")

// parseBFD validates a control packet as RFC 5880 6.8.6 requires.
func parseBFD(b []byte) (_ *bfdPacket, err error) {
	defer recoverInput("bfd packet", &err)
	if len(b) < bfdLen {
		return nil, errBFDShort
	}
	p := &bfdPacket{Version: b[0] >> 5, Diag: b[0] & 0x1f, State: b[1] >> 6,
		Poll: b[1]&0x20 != 0, Final: b[1]&0x10 != 0, CPI: b[1]&0x08 != 0,
		Auth: b[1]&0x04 != 0, Demand: b[1]&0x02 != 0, Multi: b[1]&0x01 != 0,
		DetectMult: b[2], MyDisc: binary.BigEndian.Uint32(b[4:]), YourDisc: binary.BigEndian.Uint32(b[8:]),
		DesiredMinTx: binary.BigEndian.Uint32(b[12:]), RequiredMinRx: binary.BigEndian.Uint32(b[16:]),
		EchoRx: binary.BigEndian.Uint32(b[20:])}
	switch {
	case p.Version != bfdVersion:
		return nil, fmt.Errorf("bfd: version %d", p.Version)
	case int(b[3]) < bfdLen || int(b[3]) > len(b):
		return nil, fmt.Errorf("bfd: bad length %d", b[3])
	case p.Auth && int(b[3]) < bfdLen+2:
		return nil, errors.New("bfd: auth bit without auth section")
	case p.DetectMult == 0:
		return nil, errors.New("bfd: detect multiplier zero")
	case p.Multi:
		return nil, errors.New("bfd: multipoint bit set")
	case p.MyDisc == 0:
		return nil, errors.New("bfd: my discriminator zero")
	case p.YourDisc == 0 && p.State != bfdDown && p.State != bfdAdminDown:
		return nil, errors.New("bfd: your discriminator zero in non-Down state")
	}
	return p, nil
}
