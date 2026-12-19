package main

// TACACS+ wire format (RFC 8907): the 12-byte header, body obfuscation, and the
// authentication, authorization and accounting bodies a client sends and receives.
// Portable and without I/O: aaa_tacacs.go talks to servers.
//
// The obfuscation pad is MD5(session_id, key, version, seq_no[, previous]) chained, as
// section 4.5 mandates. It hides the body from passive observers only; RFC 8907 says to
// run TACACS+ over a protected network, and docs/aaa.md says the same.

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	tacVersion        = 0xc0 // major 12, minor 0 (ASCII login, authorization, accounting)
	tacVersionOne     = 0xc1 // minor 1: PAP
	tacAuthen         = 1
	tacAuthor         = 2
	tacAcct           = 3
	tacFlagUnencypted = 0x01
	tacHeaderLen      = 12
	tacMaxBody        = 65535

	tacActionLogin    = 1
	tacAuthenASCII    = 1
	tacAuthenPAP      = 2
	tacServiceLogin   = 1
	tacMethodTACACS   = 6
	tacMethodLocal    = 5
	tacMethodNone     = 1
	tacAuthenPass     = 1
	tacAuthenFail     = 2
	tacAuthenGetData  = 3
	tacAuthenGetUser  = 4
	tacAuthenGetPass  = 5
	tacAuthenRestart  = 6
	tacAuthenError    = 7
	tacAuthenFollow   = 0x21
	tacReplyNoEcho    = 0x01
	tacContinueAbort  = 0x01
	tacAuthorPassAdd  = 0x01
	tacAuthorPassRepl = 0x02
	tacAuthorFail     = 0x10
	tacAuthorError    = 0x11
	tacAuthorFollow   = 0x21
	tacAcctStart      = 0x02
	tacAcctStop       = 0x04
	tacAcctWatchdog   = 0x08
	tacAcctSuccess    = 0x01
	tacAcctError      = 0x02
)

// tacHeader is the packet header.
type tacHeader struct {
	Version byte
	Type    byte
	Seq     byte
	Flags   byte
	Session uint32
	Length  uint32
}

func (h tacHeader) marshal() []byte {
	b := []byte{h.Version, h.Type, h.Seq, h.Flags, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[4:8], h.Session)
	binary.BigEndian.PutUint32(b[8:12], h.Length)
	return b
}

func parseTacHeader(b []byte) (tacHeader, error) {
	if len(b) < tacHeaderLen {
		return tacHeader{}, errors.New("tacacs+ header too short")
	}
	h := tacHeader{Version: b[0], Type: b[1], Seq: b[2], Flags: b[3],
		Session: binary.BigEndian.Uint32(b[4:8]), Length: binary.BigEndian.Uint32(b[8:12])}
	if h.Version>>4 != 0xc {
		return h, fmt.Errorf("tacacs+ major version %d is not 12", h.Version>>4)
	}
	if h.Length > tacMaxBody {
		return h, fmt.Errorf("tacacs+ body of %d bytes is too long", h.Length)
	}
	return h, nil
}

// tacObfuscate applies (or removes: it is its own inverse) the body obfuscation.
func tacObfuscate(h tacHeader, key, body []byte) []byte {
	out := make([]byte, len(body))
	if len(key) == 0 {
		copy(out, body)
		return out
	}
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], h.Session)
	var prev []byte
	for i := 0; i < len(body); i += 16 {
		m := md5.New()
		m.Write(sid[:])
		m.Write(key)
		m.Write([]byte{h.Version, h.Seq})
		m.Write(prev)
		prev = m.Sum(nil)
		for j := 0; j < 16 && i+j < len(body); j++ {
			out[i+j] = body[i+j] ^ prev[j]
		}
	}
	return out
}

// tacPacket encodes a whole packet: header and obfuscated body.
func tacPacket(h tacHeader, key, body []byte) []byte {
	h.Length = uint32(len(body))
	if len(key) == 0 {
		h.Flags |= tacFlagUnencypted
	}
	return append(h.marshal(), tacObfuscate(h, key, body)...)
}

func tacStr(s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	return []byte(s)
}

// tacAuthenStart is the body of an authentication START.
func tacAuthenStart(privLvl, authenType byte, user, port, remAddr string, data []byte) []byte {
	u, p, r := tacStr(user), tacStr(port), tacStr(remAddr)
	if len(data) > 255 {
		data = data[:255]
	}
	b := []byte{tacActionLogin, privLvl, authenType, tacServiceLogin, byte(len(u)), byte(len(p)), byte(len(r)), byte(len(data))}
	b = append(append(append(append(b, u...), p...), r...), data...)
	return b
}

// tacAuthenContinue is the body of an authentication CONTINUE.
func tacAuthenContinue(userMsg []byte, flags byte) []byte {
	if len(userMsg) > 65535-5 {
		userMsg = userMsg[:65535-5]
	}
	b := []byte{0, 0, 0, 0, flags}
	binary.BigEndian.PutUint16(b[0:2], uint16(len(userMsg)))
	return append(b, userMsg...)
}

// tacAuthenReply is an authentication REPLY.
type tacAuthenReply struct {
	Status byte
	Flags  byte
	Msg    string
	Data   []byte
}

func parseTacAuthenReply(b []byte) (r tacAuthenReply, err error) {
	defer recoverInput("tacacs+ authen reply", &err)
	if len(b) < 6 {
		return r, errors.New("tacacs+ authentication reply too short")
	}
	ml, dl := int(binary.BigEndian.Uint16(b[2:4])), int(binary.BigEndian.Uint16(b[4:6]))
	if 6+ml+dl > len(b) {
		return r, errors.New("tacacs+ authentication reply fields overrun the body")
	}
	r = tacAuthenReply{Status: b[0], Flags: b[1], Msg: string(b[6 : 6+ml]), Data: append([]byte(nil), b[6+ml:6+ml+dl]...)}
	return r, nil
}

// encodeTacAuthenReply is the server's side (tests and the lab server).
func encodeTacAuthenReply(r tacAuthenReply) []byte {
	b := []byte{r.Status, r.Flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r.Msg)))
	binary.BigEndian.PutUint16(b[4:6], uint16(len(r.Data)))
	return append(append(b, r.Msg...), r.Data...)
}

// tacArgsBody is the common tail of authorization and accounting requests.
func tacArgsBody(head []byte, user, port, remAddr string, args []string) []byte {
	if len(args) > 255 {
		args = args[:255]
	}
	u, p, r := tacStr(user), tacStr(port), tacStr(remAddr)
	b := append(head, byte(len(u)), byte(len(p)), byte(len(r)), byte(len(args)))
	for _, a := range args {
		b = append(b, byte(len(tacStr(a))))
	}
	b = append(append(append(b, u...), p...), r...)
	for _, a := range args {
		b = append(b, tacStr(a)...)
	}
	return b
}

// tacAuthorRequest is the body of an authorization REQUEST.
func tacAuthorRequest(method, privLvl, authenType byte, user, port, remAddr string, args []string) []byte {
	return tacArgsBody([]byte{method, privLvl, authenType, tacServiceLogin}, user, port, remAddr, args)
}

// tacAcctRequest is the body of an accounting REQUEST.
func tacAcctRequest(flags, method, privLvl, authenType byte, user, port, remAddr string, args []string) []byte {
	return tacArgsBody([]byte{flags, method, privLvl, authenType, tacServiceLogin}, user, port, remAddr, args)
}

// tacRequest is a decoded authorization or accounting request (the server's view).
type tacRequest struct {
	Flags         byte // accounting only
	Method, Priv  byte
	Type, Service byte
	User, Port    string
	RemAddr       string
	Args          []string
}

// parseTacRequest decodes an authorization (acct false) or accounting request body.
func parseTacRequest(b []byte, acct bool) (q tacRequest, err error) {
	defer recoverInput("tacacs+ request", &err)
	off := 0
	if acct {
		if len(b) < 1 {
			return q, errors.New("short")
		}
		q.Flags, off = b[0], 1
	}
	if len(b) < off+8 {
		return q, errors.New("tacacs+ request too short")
	}
	q.Method, q.Priv, q.Type, q.Service = b[off], b[off+1], b[off+2], b[off+3]
	ul, pl, rl, n := int(b[off+4]), int(b[off+5]), int(b[off+6]), int(b[off+7])
	p := off + 8
	if p+n > len(b) {
		return q, errors.New("tacacs+ request argument lengths overrun the body")
	}
	lens := b[p : p+n]
	p += n
	take := func(l int) (string, error) {
		if p+l > len(b) {
			return "", errors.New("tacacs+ request fields overrun the body")
		}
		s := string(b[p : p+l])
		p += l
		return s, nil
	}
	if q.User, err = take(ul); err != nil {
		return q, err
	}
	if q.Port, err = take(pl); err != nil {
		return q, err
	}
	if q.RemAddr, err = take(rl); err != nil {
		return q, err
	}
	for _, l := range lens {
		a, err := take(int(l))
		if err != nil {
			return q, err
		}
		q.Args = append(q.Args, a)
	}
	return q, nil
}

// tacAuthorResponse is an authorization RESPONSE.
type tacAuthorResponse struct {
	Status byte
	Msg    string
	Data   string
	Args   []string
}

func parseTacAuthorResponse(b []byte) (r tacAuthorResponse, err error) {
	defer recoverInput("tacacs+ author response", &err)
	if len(b) < 6 {
		return r, errors.New("tacacs+ authorization response too short")
	}
	r.Status = b[0]
	n := int(b[1])
	ml, dl := int(binary.BigEndian.Uint16(b[2:4])), int(binary.BigEndian.Uint16(b[4:6]))
	p := 6
	if p+n > len(b) {
		return r, errors.New("tacacs+ authorization response overruns the body")
	}
	lens := b[p : p+n]
	p += n
	if p+ml+dl > len(b) {
		return r, errors.New("tacacs+ authorization response overruns the body")
	}
	r.Msg, r.Data = string(b[p:p+ml]), string(b[p+ml:p+ml+dl])
	p += ml + dl
	for _, l := range lens {
		if p+int(l) > len(b) {
			return r, errors.New("tacacs+ authorization argument overruns the body")
		}
		r.Args = append(r.Args, string(b[p:p+int(l)]))
		p += int(l)
	}
	return r, nil
}

func encodeTacAuthorResponse(r tacAuthorResponse) []byte {
	b := []byte{r.Status, byte(len(r.Args)), 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r.Msg)))
	binary.BigEndian.PutUint16(b[4:6], uint16(len(r.Data)))
	for _, a := range r.Args {
		b = append(b, byte(len(a)))
	}
	b = append(append(b, r.Msg...), r.Data...)
	for _, a := range r.Args {
		b = append(b, a...)
	}
	return b
}

// tacAcctReply is an accounting REPLY.
type tacAcctReply struct {
	Status byte
	Msg    string
}

func parseTacAcctReply(b []byte) (r tacAcctReply, err error) {
	defer recoverInput("tacacs+ acct reply", &err)
	if len(b) < 5 {
		return r, errors.New("tacacs+ accounting reply too short")
	}
	ml, dl := int(binary.BigEndian.Uint16(b[0:2])), int(binary.BigEndian.Uint16(b[2:4]))
	if 5+ml+dl > len(b) {
		return r, errors.New("tacacs+ accounting reply overruns the body")
	}
	return tacAcctReply{Status: b[4], Msg: string(b[5 : 5+ml])}, nil
}

func encodeTacAcctReply(r tacAcctReply) []byte {
	b := []byte{0, 0, 0, 0, r.Status}
	binary.BigEndian.PutUint16(b[0:2], uint16(len(r.Msg)))
	return append(b, r.Msg...)
}

// parseTacAuthenStart decodes a START (the server's view; tests and the lab server).
func parseTacAuthenStart(b []byte) (q tacRequest, data []byte, err error) {
	defer recoverInput("tacacs+ authen start", &err)
	if len(b) < 8 {
		return q, nil, errors.New("tacacs+ start too short")
	}
	q.Priv, q.Type, q.Service = b[1], b[2], b[3]
	ul, pl, rl, dl := int(b[4]), int(b[5]), int(b[6]), int(b[7])
	if 8+ul+pl+rl+dl > len(b) {
		return q, nil, errors.New("tacacs+ start fields overrun the body")
	}
	p := 8
	q.User = string(b[p : p+ul])
	p += ul
	q.Port = string(b[p : p+pl])
	p += pl
	q.RemAddr = string(b[p : p+rl])
	p += rl
	return q, append([]byte(nil), b[p:p+dl]...), nil
}

// parseTacAuthenContinue decodes a CONTINUE (the server's view).
func parseTacAuthenContinue(b []byte) (msg []byte, flags byte, err error) {
	defer recoverInput("tacacs+ authen continue", &err)
	if len(b) < 5 {
		return nil, 0, errors.New("tacacs+ continue too short")
	}
	ml, dl := int(binary.BigEndian.Uint16(b[0:2])), int(binary.BigEndian.Uint16(b[2:4]))
	if 5+ml+dl > len(b) {
		return nil, 0, errors.New("tacacs+ continue fields overrun the body")
	}
	return append([]byte(nil), b[5:5+ml]...), b[4], nil
}
