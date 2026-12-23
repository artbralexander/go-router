package main

// EAP-MSCHAPv2 as a server (draft-kamath-pppext-eap-mschapv2, RFC 2759, RFC 3079): what
// the VPN clients built into Windows, macOS, iOS and Android speak. The router needs the
// password itself, "username NAME password".
//
// Its cryptography is weak: who sees an exchange can find the password's hash with 2^56
// DES operations. In IKEv2 it runs inside the encrypted IKE SA and after the router has
// proven itself with its certificate, so only somebody whom the client takes for the
// router sees it.

import (
	"context"
	"crypto/des"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

const (
	mschapChallenge = 1
	mschapResponse  = 2
	mschapSuccess   = 3
	mschapFailure   = 4
)

func ntPasswordHash(password string) [16]byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(password)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	defer clear(b)
	return md4Sum(b)
}

// mschapNTResponse is what the peer computes from the password hash (RFC 2759 8.1).
func mschapNTResponse(authChallenge, peerChallenge []byte, user string, hash [16]byte) []byte {
	c := mschapChallengeHash(peerChallenge, authChallenge, user)
	k := make([]byte, 21)
	copy(k, hash[:])
	defer clear(k)
	out := make([]byte, 24)
	for i := range 3 {
		d, err := des.NewCipher(desKey(k[7*i:]))
		if err != nil {
			panic(err) // the key is 8 bytes
		}
		d.Encrypt(out[8*i:], c)
	}
	return out
}

func mschapChallengeHash(peer, auth []byte, user string) []byte {
	return sha1Of(peer, auth, []byte(user))[:8]
}

// desKey spreads 56 bits over 8 bytes; DES ignores the parity bits.
func desKey(b []byte) []byte {
	v := uint64(0)
	for i := range 7 {
		v = v<<8 | uint64(b[i])
	}
	k := make([]byte, 8)
	for i := range 8 {
		k[i] = byte(v>>(49-7*i)) << 1
	}
	return k
}

func sha1Of(parts ...[]byte) []byte {
	h := sha1.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// mschapAuthenticator proves to the peer that the server knows the password (8.7).
func mschapAuthenticator(hash [16]byte, ntResponse, peerChallenge, authChallenge []byte, user string) string {
	hh := md4Sum(hash[:])
	d := sha1Of(hh[:], ntResponse, []byte("Magic server to client signing constant"))
	d = sha1Of(d, mschapChallengeHash(peerChallenge, authChallenge, user), []byte("Pad to make it do more than one iteration"))
	return "S=" + strings.ToUpper(hex.EncodeToString(d))
}

// mschapMSK is the key both ends have after it (RFC 3079 3.4): the server's receive key,
// its send key, and zeros up to 64 bytes.
func mschapMSK(hash [16]byte, ntResponse []byte) secretBytes {
	hh := md4Sum(hash[:])
	master := sha1Of(hh[:], ntResponse, []byte("This is the MPPE Master Key"))[:16]
	key := func(magic string) []byte {
		pad := make([]byte, 40)
		pad2 := make([]byte, 40)
		for i := range pad2 {
			pad2[i] = 0xf2
		}
		return sha1Of(master, pad, []byte(magic), pad2)[:16]
	}
	msk := make(secretBytes, 64)
	copy(msk, key("On the client side, this is the send key; on the server side, it is the receive key."))
	copy(msk[16:], key("On the client side, this is the receive key; on the server side, it is the send key."))
	return msk
}

// eapLocal is the server's side of one exchange.
type eapLocal struct {
	name     string // the router's
	password func(user string) (string, bool)
	rand     io.Reader
	// admits, if set, hears how a user's password was and may refuse him all the same
	admits func(user string, right bool) error

	id        byte
	msid      byte
	challenge []byte
	msk       secretBytes
	user      string
	err       error
	state     int // the opcode an answer to which is awaited, 0: the identity
}

func newEAPLocal(name string, password func(string) (string, bool)) *eapLocal {
	return &eapLocal{name: name, password: password, rand: rand.Reader}
}

func (m *eapLocal) request(op byte, body []byte) eapResult {
	m.id++
	m.state = int(op)
	d := []byte{op, m.msid, 0, 0}
	d = append(d, body...)
	binary.BigEndian.PutUint16(d[2:], uint16(len(d)))
	return eapResult{Packet: eapPacket{Code: eapRequest, ID: m.id, Type: eapMSCHAPv2, Data: d}.encode()}
}

func (m *eapLocal) step(_ context.Context, in eapPacket, _ []byte) (eapResult, error) {
	if m.state == 0 {
		if _, err := eapIdentityOf(in); err != nil {
			return eapResult{}, err
		}
		b := make([]byte, 17)
		if _, err := io.ReadFull(m.rand, b); err != nil {
			return eapResult{}, err
		}
		m.challenge, m.msid, m.id = b[:16], b[16], in.ID
		return m.request(mschapChallenge, append(append([]byte{16}, m.challenge...), m.name...)), nil
	}
	if in.ID != m.id {
		return eapResult{}, errors.New("eap: a response to another request")
	}
	if in.Type == eapNak {
		return eapResult{}, fmt.Errorf("the client refuses EAP-MSCHAPv2 and asks for method %v; others need a RADIUS server", in.Data)
	}
	if in.Type != eapMSCHAPv2 || len(in.Data) < 1 {
		return eapResult{}, errors.New("eap: not an MSCHAPv2 response")
	}
	op := in.Data[0]
	switch {
	case m.state == mschapChallenge && op == mschapResponse:
		return m.verify(in)
	case m.state == mschapSuccess && op == mschapSuccess:
		m.state = -1
		return eapResult{Packet: eapPacket{Code: eapSuccess, ID: in.ID}.encode(), Done: true, OK: true, MSK: m.msk, User: m.user}, nil
	case m.state == mschapFailure:
		return eapFailed(in.ID, m.err), nil
	}
	return eapResult{}, errors.New("eap: an MSCHAPv2 message out of turn")
}

func (m *eapLocal) verify(in eapPacket) (eapResult, error) {
	d := in.Data
	if len(d) < 5+49 || d[1] != m.msid || int(binary.BigEndian.Uint16(d[2:])) != len(d) || d[4] != 49 {
		return eapResult{}, errors.New("eap: malformed MSCHAPv2 response")
	}
	peer, nt, full := d[5:21], d[29:53], string(d[54:])
	// the name is authenticated only here; the domain that Windows puts first is not
	// part of what is hashed
	user := full[strings.LastIndexByte(full, '\\')+1:]
	if _, err := eapIdentityOf(eapPacket{Code: eapResponse, Type: eapIdentity, Data: []byte(user)}); err != nil {
		return eapResult{}, err
	}
	pw, ok := m.password(user)
	if !ok { // the same work and answer as for a wrong password
		pw = hex.EncodeToString(m.challenge)
	}
	hash := ntPasswordHash(pw)
	defer clear(hash[:])
	right := subtle.ConstantTimeCompare(mschapNTResponse(m.challenge, peer, user, hash), nt) == 1 && ok
	m.err = nil
	if ok && m.admits != nil {
		m.err = m.admits(user, right)
	}
	if !right || m.err != nil {
		if m.err == nil {
			m.err = fmt.Errorf("user %q: unknown, or wrong password", user)
		}
		r := m.request(mschapFailure, []byte("E=691 R=0 C="+strings.ToUpper(hex.EncodeToString(m.challenge))+" V=3 M=Authentication failed"))
		r.Err = m.err // and the client has to acknowledge it
		return r, nil
	}
	m.user, m.msk = user, mschapMSK(hash, nt)
	return m.request(mschapSuccess, []byte(mschapAuthenticator(hash, nt, peer, m.challenge, user)+" M=Welcome")), nil
}
