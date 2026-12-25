package main

// EAP as an authenticator (RFC 3748), for the clients of IKEv2 remote access
// (ike_access.go): the packets, and a conversation that runs the methods of an "aaa
// authentication login" list. "local" is EAP-MSCHAPv2 against "username NAME password"
// (eap_mschapv2.go); "group NAME" passes the packets on to RADIUS servers, which choose
// the method (eap_radius.go).
//
// The IKE engine must not wait, so a conversation works beside it: Step hands it the
// peer's packet, Poll asks for the answer.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapIdentity = 1
	eapNak      = 3
	eapMSCHAPv2 = 26

	eapMaxIdentity = 253 // of a RADIUS attribute
)

// eapPacket is one packet; Type and Data are empty in Success and Failure.
type eapPacket struct {
	Code, ID, Type byte
	Data           []byte
}

func (p eapPacket) encode() []byte {
	n := 4
	if p.Code == eapRequest || p.Code == eapResponse {
		n = 5 + len(p.Data)
	}
	b := make([]byte, n)
	b[0], b[1] = p.Code, p.ID
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	if n > 4 {
		b[4] = p.Type
		copy(b[5:], p.Data)
	}
	return b
}

func parseEAP(b []byte) (eapPacket, error) {
	if len(b) < 4 || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
		return eapPacket{}, errors.New("eap: the length does not fit")
	}
	p := eapPacket{Code: b[0], ID: b[1]}
	switch p.Code {
	case eapRequest, eapResponse:
		if len(b) < 5 {
			return p, errors.New("eap: no type")
		}
		p.Type, p.Data = b[4], b[5:]
	case eapSuccess, eapFailure:
		if len(b) != 4 {
			return p, errors.New("eap: data after success or failure")
		}
	default:
		return p, fmt.Errorf("eap: unknown code %d", p.Code)
	}
	return p, nil
}

// eapIdentityOf reads the user name of an identity response.
func eapIdentityOf(p eapPacket) (string, error) {
	if p.Code != eapResponse || p.Type != eapIdentity {
		return "", errors.New("the client did not send its EAP identity")
	}
	s := string(p.Data)
	if s == "" || len(s) > eapMaxIdentity || !utf8.ValidString(s) {
		return "", errors.New("the client's EAP identity is empty or malformed")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return "", errors.New("the client's EAP identity has control characters")
		}
	}
	return s, nil
}

// eapResult is the answer to one packet of the peer.
type eapResult struct {
	Packet []byte // to send
	Done   bool   // the conversation is over
	OK     bool   // and the peer is who it says
	MSK    secretBytes
	User   string
	Limit  time.Duration // of the session, 0: none
	Grant  *vpnGrant     // what the RADIUS server gives the user; nil: a local user
	Err    error         // why not OK
}

func eapFailed(id byte, err error) eapResult {
	return eapResult{Packet: eapPacket{Code: eapFailure, ID: id}.encode(), Done: true, Err: err}
}

// eapMethod handles the packets of one conversation, the identity response first. An
// error that is errAAAUnavailable means that nobody could decide.
type eapMethod interface {
	step(ctx context.Context, in eapPacket, raw []byte) (eapResult, error)
}

// eapPeer is who asks.
type eapPeer struct {
	List          string // aaa authentication login list
	Remote, Local netip.Addr
}

// eapSession is what the IKE engine sees of a conversation.
type eapSession interface {
	Step(in []byte)
	Poll() (eapResult, bool)
	Close()
}

type eapConv struct {
	methods func() ([]eapMethod, error) // found at the first packet
	spawn   func(func())
	wake    func()
	ctx     context.Context
	cancel  context.CancelFunc

	list    []eapMethod
	started bool

	mu   sync.Mutex
	res  *eapResult
	busy bool
}

func newEAPConv(methods func() ([]eapMethod, error), spawn func(func()), wake func()) *eapConv {
	c := &eapConv{methods: methods, spawn: spawn, wake: wake}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *eapConv) Close() { c.cancel() }

// Step takes the peer's packet. One at a time: the next only after the answer.
func (c *eapConv) Step(in []byte) {
	c.mu.Lock()
	if c.busy {
		c.mu.Unlock()
		return
	}
	c.busy, c.res = true, nil
	c.mu.Unlock()
	c.spawn(func() {
		r := c.run(in)
		c.mu.Lock()
		c.res, c.busy = &r, false
		c.mu.Unlock()
		c.wake()
	})
}

func (c *eapConv) Poll() (eapResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.res == nil {
		return eapResult{}, false
	}
	r := *c.res
	c.res = nil
	return r, true
}

func (c *eapConv) run(raw []byte) (r eapResult) {
	id := byte(0)
	err := func() (err error) {
		defer recoverInput("eap", &err)
		in, err := parseEAP(raw)
		if err != nil {
			return err
		}
		if id = in.ID; in.Code != eapResponse {
			return errors.New("eap: the client sent something else than a response")
		}
		if c.methods != nil {
			find := c.methods
			c.methods = nil
			if c.list, err = find(); err != nil {
				return err
			}
		}
		last := errors.New("no authentication method could answer")
		for len(c.list) > 0 {
			r, err = c.list[0].step(c.ctx, in, raw)
			if err == nil {
				c.started = true
				return nil
			}
			// the next method of the list only if this one never answered
			if c.started || !errors.Is(err, errAAAUnavailable) {
				return err
			}
			last, c.list = err, c.list[1:]
		}
		return last
	}()
	if err != nil {
		return eapFailed(id, err)
	}
	return r
}
