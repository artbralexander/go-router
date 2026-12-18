package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
)

// Pseudowire signalling over LDP: the PWid FEC element (FEC 128, RFC 4447
// section 5.2), the Generalized PWid FEC element (FEC 129, section 5.3), the PW
// Status TLV (section 5.4.3) and the interface parameters (RFC 4446 and RFC 5085
// for VCCV). Portable, so it is unit-tested everywhere.

const (
	ldpFECPWid   = 0x80
	ldpFECGenPW  = 0x81
	ldpTLVPWStat = 0x096A // PW Status TLV
	ldpTLVPWIfP  = 0x096B // PW Interface Parameters TLV (FEC 129)
	ldpTLVPWGrp  = 0x096C // PW Group ID TLV (FEC 129)

	// PW types (RFC 4446)
	pwTypeEthVLAN = 0x0004 // Ethernet tagged mode
	pwTypeEth     = 0x0005 // Ethernet raw mode

	// interface parameter sub-TLVs (RFC 4446 section 3.3, RFC 5085)
	pwParamMTU  = 0x01
	pwParamDesc = 0x03
	pwParamVLAN = 0x06 // requested VLAN ID (tagged mode)
	pwParamVCCV = 0x0C

	// PW status bits (RFC 4446 section 3.5)
	pwStatusNotForwarding = 0x01
	pwStatusACRxFault     = 0x02
	pwStatusACTxFault     = 0x04
	pwStatusPSNRxFault    = 0x08
	pwStatusPSNTxFault    = 0x10

	// LDP status codes for pseudowires (RFC 4447 section 7.2)
	ldpStatusIllegalCBit = 0x24
	ldpStatusWrongCBit   = 0x25
	ldpStatusPWStatus    = 0x28
	ldpStatusUnassignTAI = 0x29
	ldpStatusMisconfig   = 0x2A

	// AII and AGI types (RFC 4446): type 1 AGI is 8 octets, type 1 AII a 4-octet
	// prefix (an IPv4 address in practice, the router ID of a PE)
	pwAGIType1 = 1
	pwAIIType1 = 1

	// VCCV (RFC 5085): control channel and connectivity verification types
	vccvCCControlWord = 0x01
	vccvCCRouterAlert = 0x02
	vccvCCTTL1        = 0x04
	vccvCVLSPPing     = 0x02
)

// pwStatusText describes PW status bits.
func pwStatusText(v uint32) string {
	if v == 0 {
		return "forwarding"
	}
	var s []string
	for _, b := range []struct {
		bit  uint32
		name string
	}{{pwStatusNotForwarding, "not forwarding"}, {pwStatusACRxFault, "AC receive fault"}, {pwStatusACTxFault, "AC transmit fault"},
		{pwStatusPSNRxFault, "PSN receive fault"}, {pwStatusPSNTxFault, "PSN transmit fault"}} {
		if v&b.bit != 0 {
			s = append(s, b.name)
		}
	}
	if rest := v &^ 0x1F; rest != 0 {
		s = append(s, fmt.Sprintf("0x%x", rest))
	}
	return joinComma(s)
}

func joinComma(s []string) string {
	var b bytes.Buffer
	for i, x := range s {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(x)
	}
	return b.String()
}

// pwTypeName is how show commands name a PW type.
func pwTypeName(t uint16) string {
	switch t {
	case pwTypeEth:
		return "Ethernet"
	case pwTypeEthVLAN:
		return "Eth VLAN"
	}
	return fmt.Sprintf("type 0x%04x", t)
}

// pwParams are the interface parameters a PE advertises with its label.
type pwParams struct {
	MTU     uint16 // 0: not sent
	Desc    string
	VLAN    uint16 // requested VLAN ID, 0: none
	HasVCCV bool
	CC, CV  uint8
	Unknown [][]byte // other sub-TLVs, kept as received
}

func (p pwParams) append(b []byte) []byte {
	if p.MTU != 0 {
		b = append(b, pwParamMTU, 4)
		b = binary.BigEndian.AppendUint16(b, p.MTU)
	}
	if p.Desc != "" {
		d := p.Desc
		if len(d) > 80 {
			d = d[:80]
		}
		b = append(b, pwParamDesc, byte(2+len(d)))
		b = append(b, d...)
	}
	if p.VLAN != 0 {
		b = append(b, pwParamVLAN, 4)
		b = binary.BigEndian.AppendUint16(b, p.VLAN)
	}
	if p.HasVCCV {
		b = append(b, pwParamVCCV, 4, p.CC, p.CV)
	}
	return b
}

// parsePWParams decodes interface parameter sub-TLVs. The length octet counts
// the two header octets, as in RFC 4447.
func parsePWParams(b []byte) (pwParams, error) {
	var p pwParams
	for len(b) > 0 {
		if len(b) < 2 {
			return p, errors.New("pw: short interface parameter")
		}
		t, l := b[0], int(b[1])
		if l < 2 || l > len(b) {
			return p, fmt.Errorf("pw: bad interface parameter length %d", l)
		}
		v := b[2:l]
		switch t {
		case pwParamMTU:
			if len(v) != 2 {
				return p, errors.New("pw: bad MTU parameter")
			}
			p.MTU = binary.BigEndian.Uint16(v)
		case pwParamDesc:
			p.Desc = string(v)
		case pwParamVLAN:
			if len(v) != 2 {
				return p, errors.New("pw: bad VLAN parameter")
			}
			p.VLAN = binary.BigEndian.Uint16(v) & 0x0FFF
		case pwParamVCCV:
			if len(v) != 2 {
				return p, errors.New("pw: bad VCCV parameter")
			}
			p.HasVCCV, p.CC, p.CV = true, v[0], v[1]
		default:
			p.Unknown = append(p.Unknown, append([]byte(nil), b[:l]...))
		}
		b = b[l:]
	}
	return p, nil
}

// pwAII is an attachment individual identifier (FEC 129).
type pwAII struct {
	Type  uint8
	Value []byte
}

func (a pwAII) String() string {
	if a.Type == pwAIIType1 && len(a.Value) == 4 {
		return netip.AddrFrom4([4]byte(a.Value)).String()
	}
	return fmt.Sprintf("%d:%x", a.Type, a.Value)
}

func aiiAddr(a netip.Addr) pwAII { return pwAII{Type: pwAIIType1, Value: a.AsSlice()} }

// pwFEC is a PWid (FEC 128) or Generalized PWid (FEC 129) element.
type pwFEC struct {
	Gen   bool   // FEC 129
	CW    bool   // C bit: the sender wants the control word
	Type  uint16 // PW type
	Group uint32 // FEC 128 group ID
	ID    uint32 // FEC 128 PW ID
	HasID bool   // FEC 128: the element carries a PW ID (not a group wildcard)
	// FEC 128 interface parameters; FEC 129 carries them in a separate TLV
	Params pwParams

	AGIType    uint8
	AGI        []byte
	SAII, TAII pwAII
}

func (f *pwFEC) append(b []byte) []byte {
	ct := f.Type & 0x7FFF
	if f.CW {
		ct |= 0x8000
	}
	if f.Gen {
		var info []byte
		info = append(info, f.AGIType, byte(len(f.AGI)))
		info = append(info, f.AGI...)
		info = append(info, f.SAII.Type, byte(len(f.SAII.Value)))
		info = append(info, f.SAII.Value...)
		info = append(info, f.TAII.Type, byte(len(f.TAII.Value)))
		info = append(info, f.TAII.Value...)
		b = append(b, ldpFECGenPW)
		b = binary.BigEndian.AppendUint16(b, ct)
		b = append(b, byte(len(info)))
		return append(b, info...)
	}
	var info []byte
	if f.HasID {
		info = binary.BigEndian.AppendUint32(info, f.ID)
		info = f.Params.append(info)
	}
	b = append(b, ldpFECPWid)
	b = binary.BigEndian.AppendUint16(b, ct)
	b = append(b, byte(len(info)))
	b = binary.BigEndian.AppendUint32(b, f.Group)
	return append(b, info...)
}

// parsePWFEC decodes one PW FEC element at the start of b and returns its length.
func parsePWFEC(b []byte) (*pwFEC, int, error) {
	if len(b) < 4 {
		return nil, 0, errors.New("pw: short FEC element")
	}
	f := &pwFEC{Gen: b[0] == ldpFECGenPW}
	ct := binary.BigEndian.Uint16(b[1:])
	f.CW, f.Type = ct&0x8000 != 0, ct&0x7FFF
	n := int(b[3])
	if f.Gen {
		if 4+n > len(b) {
			return nil, 0, errors.New("pw: truncated generalized PWid FEC")
		}
		v := b[4 : 4+n]
		next := func() (uint8, []byte, error) {
			if len(v) < 2 || 2+int(v[1]) > len(v) {
				return 0, nil, errors.New("pw: truncated AGI/AII")
			}
			t, val := v[0], append([]byte(nil), v[2:2+int(v[1])]...)
			v = v[2+int(v[1]):]
			return t, val, nil
		}
		var err error
		if f.AGIType, f.AGI, err = next(); err != nil {
			return nil, 0, err
		}
		if f.SAII.Type, f.SAII.Value, err = next(); err != nil {
			return nil, 0, err
		}
		if f.TAII.Type, f.TAII.Value, err = next(); err != nil {
			return nil, 0, err
		}
		return f, 4 + n, nil
	}
	if 8+n > len(b) {
		return nil, 0, errors.New("pw: truncated PWid FEC")
	}
	f.Group = binary.BigEndian.Uint32(b[4:])
	if n > 0 {
		if n < 4 {
			return nil, 0, errors.New("pw: PWid FEC without a full PW ID")
		}
		f.ID, f.HasID = binary.BigEndian.Uint32(b[8:]), true
		p, err := parsePWParams(b[12 : 8+n])
		if err != nil {
			return nil, 0, err
		}
		f.Params = p
	}
	return f, 8 + n, nil
}

// key identifies the pseudowire a FEC element names, from our side. For FEC 129
// the remote's source AII is our target and the other way round, so received
// elements are keyed with remote set.
func (f *pwFEC) key(remote bool) string {
	if !f.Gen {
		return fmt.Sprintf("128/%d", f.ID)
	}
	local, peer := f.SAII, f.TAII
	if remote {
		local, peer = peer, local
	}
	return fmt.Sprintf("129/%d:%s/%d:%s/%d:%s", f.AGIType, hex.EncodeToString(f.AGI),
		local.Type, hex.EncodeToString(local.Value), peer.Type, hex.EncodeToString(peer.Value))
}

func (f *pwFEC) String() string {
	cw := ""
	if f.CW {
		cw = " cw"
	}
	if f.Gen {
		return fmt.Sprintf("gen-pwid %s agi %d:%x saii %s taii %s%s", pwTypeName(f.Type), f.AGIType, f.AGI, f.SAII, f.TAII, cw)
	}
	if !f.HasID {
		return fmt.Sprintf("pwid %s group %d (all)", pwTypeName(f.Type), f.Group)
	}
	return fmt.Sprintf("pwid %s id %d group %d%s", pwTypeName(f.Type), f.ID, f.Group, cw)
}

// ldpPWStatusTLV is the PW Status TLV. The U bit is set: an LSR that does not
// understand it ignores it (RFC 4447 section 5.4.3), which is what Cisco sends.
func ldpPWStatusTLV(status uint32) ldpTLV {
	return ldpTLV{Type: ldpTLVPWStat, Unknown: true, Value: binary.BigEndian.AppendUint32(nil, status)}
}

// pwMsgStatus returns the PW status in a message, and whether it had one.
func pwMsgStatus(m *ldpMsg) (uint32, bool) {
	v := m.tlv(ldpTLVPWStat)
	if len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

// ldpPWMapping is a Label Mapping for a pseudowire. status < 0 leaves out the
// PW Status TLV (a peer configured without status signalling).
func ldpPWMapping(id uint32, f *pwFEC, label uint32, status int64, gen pwParams) ldpMsg {
	m := ldpMsg{Type: ldpMsgLabelMapping, ID: id, TLVs: []ldpTLV{
		{Type: ldpTLVFEC, Value: f.append(nil)},
		{Type: ldpTLVGenericLabel, Value: binary.BigEndian.AppendUint32(nil, label)},
	}}
	if f.Gen {
		if v := gen.append(nil); len(v) > 0 {
			m.TLVs = append(m.TLVs, ldpTLV{Type: ldpTLVPWIfP, Unknown: true, Value: v})
		}
	}
	if status >= 0 {
		m.TLVs = append(m.TLVs, ldpPWStatusTLV(uint32(status)))
	}
	return m
}

// ldpPWLabelMsg is a Label Withdraw or Release for a pseudowire, with an LDP
// status code when code is not zero (for example Wrong C-bit).
func ldpPWLabelMsg(typ uint16, id uint32, f *pwFEC, label int64, code uint32) ldpMsg {
	m := ldpMsg{Type: typ, ID: id, TLVs: []ldpTLV{{Type: ldpTLVFEC, Value: f.append(nil)}}}
	if label >= 0 {
		m.TLVs = append(m.TLVs, ldpTLV{Type: ldpTLVGenericLabel, Value: binary.BigEndian.AppendUint32(nil, uint32(label))})
	}
	if code != 0 {
		v := binary.BigEndian.AppendUint32(nil, code)
		v = binary.BigEndian.AppendUint32(v, 0)
		v = binary.BigEndian.AppendUint16(v, 0)
		m.TLVs = append(m.TLVs, ldpTLV{Type: ldpTLVStatus, Value: v})
	}
	return m
}

// ldpPWNotification reports a PW status change (RFC 4447 section 5.4.3): a
// Status TLV with code "PW status", the PW Status TLV and the PW's FEC. The FEC
// 128 element is sent without interface parameters.
func ldpPWNotification(id uint32, f *pwFEC, status uint32) ldpMsg {
	fec := *f
	fec.Params = pwParams{}
	v := binary.BigEndian.AppendUint32(nil, ldpStatusPWStatus)
	v = binary.BigEndian.AppendUint32(v, 0)
	v = binary.BigEndian.AppendUint16(v, 0)
	return ldpMsg{Type: ldpMsgNotification, ID: id, TLVs: []ldpTLV{
		{Type: ldpTLVStatus, Value: v},
		ldpPWStatusTLV(status),
		{Type: ldpTLVFEC, Value: fec.append(nil)},
	}}
}

// ldpMsgStatusCode is the status code of a message's Status TLV (E and F bits
// removed), 0 without one.
func ldpMsgStatusCode(m *ldpMsg) uint32 {
	v := m.tlv(ldpTLVStatus)
	if len(v) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(v) & 0x3FFFFFFF
}

// pwGenParams decodes the Interface Parameters TLV of a FEC 129 message.
func pwGenParams(m *ldpMsg) (pwParams, error) {
	v := m.tlv(ldpTLVPWIfP)
	if v == nil {
		return pwParams{}, nil
	}
	return parsePWParams(v)
}
