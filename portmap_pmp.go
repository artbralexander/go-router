package main

// NAT-PMP (RFC 6886) and PCP (RFC 6887), which share UDP port 5351. Every packet is from a
// host nobody vouches for: the codecs below check each length, answers are never longer
// than a client can expect, and answers to answers are not sent.
//
// What the PCP server leaves out it refuses with the code of the RFC: PEER, the option
// THIRD_PARTY (a host opens ports to itself only), FILTER, protocols other than TCP and
// UDP, and mappings of all ports.

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"time"
)

// NAT-PMP result codes.
const (
	npOK          = 0
	npVersion     = 1
	npRefused     = 2
	npNetwork     = 3
	npNoResources = 4
	npOpcode      = 5
)

// PCP opcodes, options and result codes.
const (
	pcpVersion  = 2
	pcpAnnounce = 0
	pcpMap      = 1

	pcpOptThirdParty    = 1
	pcpOptPreferFailure = 2

	pcpSuccess         = 0
	pcpUnsuppVersion   = 1
	pcpNotAuthorized   = 2
	pcpMalformed       = 3
	pcpUnsuppOpcode    = 4
	pcpUnsuppOption    = 5
	pcpMalformedOption = 6
	pcpNetworkFailure  = 7
	pcpNoResources     = 8
	pcpUnsuppProtocol  = 9
	pcpUserQuota       = 10
	pcpCannotProvide   = 11
	pcpAddressMismatch = 12

	pcpMaxLen = 1100
	pcpHeader = 24
	pcpMapLen = 36
)

// pmpHandler answers the requests of one host.
type pmpHandler struct {
	eng  *pmEngine
	set  *pmSettings
	peer pmPeer
}

// answer handles one datagram; nil means no answer.
func (h *pmpHandler) answer(b []byte) (out []byte) {
	defer recoverInput("port mapping request", nil)
	if len(b) < 2 || len(b) > pcpMaxLen {
		return nil
	}
	if b[0] == 0 && h.peer.Host.Is4() && h.set.conf.speaks("nat-pmp") {
		return h.natpmp(b)
	}
	if b[1]&0x80 != 0 { // an answer
		return nil
	}
	if !h.set.conf.speaks("pcp") {
		if h.peer.Host.Is4() { // tells a PCP client to try NAT-PMP
			return natpmpError(0, npVersion, h.epoch())
		}
		return nil
	}
	return h.pcp(b)
}

func (h *pmpHandler) epoch() uint32 {
	_, sec, _ := h.eng.outside(h.peer.VRF)
	return sec
}

// ---------------------------------------------------------------- NAT-PMP

func natpmpError(op byte, code uint16, epoch uint32) []byte {
	b := []byte{0, op | 0x80}
	b = binary.BigEndian.AppendUint16(b, code)
	return binary.BigEndian.AppendUint32(b, epoch)
}

// natpmpAddress is the answer to an address request, also sent unasked when the
// address changed.
func natpmpAddress(a netip.Addr, epoch uint32) []byte {
	if !a.Is4() {
		return append(natpmpError(0, npNetwork, epoch), 0, 0, 0, 0)
	}
	return append(natpmpError(0, npOK, epoch), a.AsSlice()...)
}

func (h *pmpHandler) natpmp(b []byte) []byte {
	op := b[1]
	if op&0x80 != 0 {
		return nil
	}
	epoch := h.epoch()
	switch {
	case op == 0 && len(b) == 2:
		if !h.set.mayAsk(h.peer.Host) {
			return append(natpmpError(0, npRefused, epoch), 0, 0, 0, 0)
		}
		at, err := h.eng.place(h.peer)
		if !at.Addr.IsValid() && err != nil {
			return append(natpmpError(0, natpmpCode(err), epoch), 0, 0, 0, 0)
		}
		return natpmpAddress(at.Addr, epoch)
	case op > 2:
		return natpmpError(op, npOpcode, epoch)
	case op == 0 || len(b) != 12:
		return nil
	}
	proto := uint8(17)
	if op == 2 {
		proto = 6
	}
	port, want, life := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), binary.BigEndian.Uint32(b[8:])
	reply := func(code, outside uint16, life uint32) []byte {
		r := natpmpError(op, code, epoch)
		r = binary.BigEndian.AppendUint16(r, port)
		r = binary.BigEndian.AppendUint16(r, outside)
		return binary.BigEndian.AppendUint32(r, life)
	}
	if life == 0 {
		// port 0: every mapping of the host for the protocol
		_, err := h.eng.remove(h.peer, "", func(m *pmMapping) bool {
			return !m.v6() && m.Proto == proto && (port == 0 || m.Port == port)
		})
		if err != nil && port != 0 {
			return reply(natpmpCode(err), 0, 0)
		}
		return reply(npOK, 0, 0)
	}
	if port == 0 {
		return reply(npRefused, 0, 0)
	}
	m, err := h.eng.request(h.peer, pmRequest{Proto: proto, Port: port, Outside: want, Lease: time.Duration(life) * time.Second, Source: "nat-pmp"})
	if err != nil {
		return reply(natpmpCode(err), 0, 0)
	}
	return reply(npOK, m.Outside, uint32(m.Lease/time.Second))
}

func natpmpCode(err error) uint16 {
	switch {
	case errors.Is(err, errPMNoAddress), errors.Is(err, errPMShared):
		return npNetwork
	case errors.Is(err, errPMHostLimit), errors.Is(err, errPMFull), errors.Is(err, errPMNoBlock), errors.Is(err, errPMForeign), errors.Is(err, errPMKernel):
		return npNoResources
	}
	return npRefused
}

// ---------------------------------------------------------------- PCP

// pcpMsg is a parsed PCP request.
type pcpMsg struct {
	Op     byte
	Life   uint32
	Client netip.Addr
	// MAP
	Nonce    string
	Proto    uint8
	Port     uint16
	Outside  uint16
	OutAddr  netip.Addr
	Prefer   bool   // PREFER_FAILURE
	optsDone []byte // the options that were understood, which the answer repeats
}

// parsePCP reads a request. code is the error to answer with; ok false means that the
// packet deserves no answer.
func parsePCP(b []byte) (m pcpMsg, code byte, ok bool) {
	if len(b) < 2 || b[1]&0x80 != 0 {
		return m, 0, false
	}
	m.Op = b[1]
	if b[0] != pcpVersion {
		return m, pcpUnsuppVersion, true
	}
	if len(b) > pcpMaxLen || len(b) < pcpHeader || len(b)%4 != 0 {
		return m, pcpMalformed, true
	}
	m.Life = binary.BigEndian.Uint32(b[4:])
	m.Client = netip.AddrFrom16([16]byte(b[8:24])).Unmap()
	rest := b[pcpHeader:]
	switch m.Op {
	case pcpAnnounce:
	case pcpMap:
		if len(rest) < pcpMapLen {
			return m, pcpMalformed, true
		}
		m.Nonce, m.Proto = string(rest[:12]), rest[12]
		m.Port, m.Outside = binary.BigEndian.Uint16(rest[16:]), binary.BigEndian.Uint16(rest[18:])
		m.OutAddr = netip.AddrFrom16([16]byte(rest[20:36])).Unmap()
		rest = rest[pcpMapLen:]
	default:
		return m, pcpUnsuppOpcode, true
	}
	for len(rest) > 0 {
		if len(rest) < 4 {
			return m, pcpMalformedOption, true
		}
		n := int(binary.BigEndian.Uint16(rest[2:]))
		whole := 4 + (n+3)&^3
		if whole > len(rest) {
			return m, pcpMalformedOption, true
		}
		switch opt := rest[0]; {
		case opt == pcpOptPreferFailure && m.Op == pcpMap:
			if n != 0 || m.Prefer {
				return m, pcpMalformedOption, true
			}
			m.Prefer = true
			m.optsDone = append(m.optsDone, rest[:whole]...)
		case opt < 128: // the sender insists that it is understood
			return m, pcpUnsuppOption, true
		}
		rest = rest[whole:]
	}
	return m, pcpSuccess, true
}

// pcpAnswerHeader is the header of an answer.
func pcpAnswerHeader(op, code byte, life, epoch uint32) []byte {
	b := []byte{pcpVersion, op | 0x80, 0, code}
	b = binary.BigEndian.AppendUint32(b, life)
	b = binary.BigEndian.AppendUint32(b, epoch)
	return append(b, make([]byte, 12)...)
}

// pcpError repeats the request with the code (RFC 6887 section 8.2): what the client
// sent, cut to the largest message and padded.
func pcpError(req []byte, op, code byte, epoch uint32) []byte {
	life := uint32(30) // may pass soon
	switch code {
	case pcpUnsuppVersion, pcpNotAuthorized, pcpMalformed, pcpUnsuppOpcode, pcpUnsuppOption, pcpMalformedOption, pcpUnsuppProtocol, pcpAddressMismatch:
		life = 1800
	}
	b := pcpAnswerHeader(op, code, life, epoch)
	if code == pcpUnsuppVersion || len(req) <= pcpHeader {
		return b
	}
	b = append(b, req[pcpHeader:]...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b[:min(len(b), pcpMaxLen)]
}

func (h *pmpHandler) pcp(b []byte) []byte {
	epoch := h.epoch()
	m, code, ok := parsePCP(b)
	if !ok {
		return nil
	}
	fail := func(code byte) []byte { return pcpError(b, m.Op, code, epoch) }
	switch {
	case code != pcpSuccess:
		return fail(code)
	case m.Client != h.peer.Host:
		return fail(pcpAddressMismatch) // another NAT in between, or somebody else's address
	case !h.set.mayAsk(h.peer.Host):
		return fail(pcpNotAuthorized)
	case m.Op == pcpAnnounce:
		return pcpAnswerHeader(pcpAnnounce, pcpSuccess, 0, epoch)
	}
	_, _, on := h.eng.outside(h.peer.VRF)
	if !on || h.peer.Host.Is6() && !h.set.conf.Pinholes {
		return fail(pcpNotAuthorized)
	}
	reply := func(outside uint16, addr netip.Addr, life uint32) []byte {
		r := pcpAnswerHeader(pcpMap, pcpSuccess, life, epoch)
		r = append(r, b[pcpHeader:pcpHeader+18]...) // nonce, protocol, reserved, inside port
		r = binary.BigEndian.AppendUint16(r, outside)
		a := addr.As16()
		return append(append(r, a[:]...), m.optsDone...)
	}
	if m.Life == 0 {
		if m.Proto == 0 && m.Port != 0 {
			return fail(pcpMalformed)
		}
		n, err := h.eng.remove(h.peer, m.Nonce, func(x *pmMapping) bool {
			return x.v6() == h.peer.Host.Is6() && (m.Proto == 0 || x.Proto == m.Proto) && (m.Port == 0 || x.Port == m.Port)
		})
		if errors.Is(err, errPMNonce) && n == 0 && m.Port != 0 {
			return fail(pcpNotAuthorized)
		}
		return reply(m.Outside, pcpZeroAddr(m.OutAddr), 0)
	}
	if m.Proto == 0 && m.Port != 0 {
		return fail(pcpMalformed)
	}
	if m.Proto != 6 && m.Proto != 17 || m.Port == 0 {
		return fail(pcpUnsuppProtocol) // everything to one host, which the policy forbids
	}
	outside := h.eng.hostOutside(h.peer)
	if h.peer.Host.Is6() {
		if m.Prefer && m.Outside != 0 && m.Outside != m.Port {
			return fail(pcpCannotProvide)
		}
	}
	if m.Prefer && outside.IsValid() && m.OutAddr.IsValid() && !m.OutAddr.IsUnspecified() && m.OutAddr != outside {
		return fail(pcpCannotProvide)
	}
	x, err := h.eng.request(h.peer, pmRequest{Proto: m.Proto, Port: m.Port, Outside: m.Outside, Exact: m.Prefer && m.Outside != 0 && !h.peer.Host.Is6(),
		Lease: time.Duration(m.Life) * time.Second, Source: "pcp", Nonce: m.Nonce})
	if err != nil {
		return fail(pcpCode(err, m.Prefer))
	}
	return reply(x.Outside, x.Ext, uint32(x.Lease/time.Second))
}

// pcpZeroAddr is the address of an answer to a deletion.
func pcpZeroAddr(a netip.Addr) netip.Addr {
	if a.IsValid() {
		return a
	}
	return netip.IPv6Unspecified()
}

func pcpCode(err error, prefer bool) byte {
	switch {
	case prefer && slices.Contains([]error{errPMRange, errPMConflict, errPMRouter, errPMForeign}, err):
		return pcpCannotProvide
	case errors.Is(err, errPMNoAddress), errors.Is(err, errPMShared):
		return pcpNetworkFailure
	case errors.Is(err, errPMHostLimit):
		return pcpUserQuota
	case errors.Is(err, errPMFull), errors.Is(err, errPMKernel), errors.Is(err, errPMNoBlock), errors.Is(err, errPMForeign):
		return pcpNoResources
	}
	return pcpNotAuthorized
}
