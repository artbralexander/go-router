package main

// The client's side of EAP (RFC 3748), for a router that logs in at a switch
// (dot1x_supp.go): EAP-TLS (RFC 5216, with TLS 1.3 RFC 9190) and PEAP version 0 with
// MSCHAPv2 inside. Portable, no I/O.
//
// TLS runs in a goroutine of its own over eapTLSConn, whose Read hands what TLS has
// written so far to the caller and waits for the next message: the two never run at the
// same time. The server's certificate is always checked, before any password is used.

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	eapTLS  = 13
	eapPEAP = 25
	eapTLV  = 33 // PEAP extensions: the result

	eapTLSLength = 0x80 // the length of the whole message follows
	eapTLSMore   = 0x40
	eapTLSStart  = 0x20

	eapTLSFragment = 1000    // bytes of TLS in a response
	eapTLSMax      = 1 << 16 // the longest message of a server
)

// eapClientConf is who the router logs in as, and whom it believes.
type eapClientConf struct {
	User, Password string
	Outer          string // the name outside of the tunnel; "" sends User
	Methods        []byte // eapTLS, eapPEAP; the first is preferred
	ServerName     string // DNS name the server's certificate must have; "" takes any
	Roots          func() (*x509.CertPool, error)
	Cert           func() (tls.Certificate, error)
	Now            func() time.Time
}

type eapEvent int

const (
	eapGoesOn   eapEvent = iota
	eapLoggedIn          // Success after the method was completed
	eapWaved             // Success without a login: the switch let the port in for a reason of its own
	eapRefused           // Failure after an answer of the router
	eapIgnored           // a Success or Failure that belongs to nothing
)

// eapClient is the state of one login; a new identity request starts it again.
type eapClient struct {
	conf eapClientConf

	req, resp []byte // the last request and the answer to it, for a repetition
	method    byte
	unable    []byte // methods this router cannot start: what they need is missing
	answered  bool   // something that a Failure can be about
	tun       *eapTunnel
	err       error // why this login cannot succeed
}

func (c *eapClient) close() {
	if c.tun != nil {
		c.tun.close()
	}
	c.tun, c.method = nil, 0
}

// step takes one packet of the server and returns the answer, nil for none.
func (c *eapClient) step(raw []byte) (out []byte, ev eapEvent) {
	p, raw, err := parsePaddedEAP(raw)
	if err != nil {
		return nil, eapIgnored
	}
	switch p.Code {
	case eapSuccess:
		switch {
		case c.tun != nil && c.tun.done:
			return nil, eapLoggedIn
		case c.tun != nil: // anyone on the wire can send it; the login goes on
			return nil, eapIgnored
		}
		return nil, eapWaved
	case eapFailure:
		if !c.answered {
			return nil, eapIgnored
		}
		if c.tun != nil && c.err == nil {
			c.err = c.tun.err
		}
		return nil, eapRefused
	case eapRequest:
	default:
		return nil, eapIgnored
	}
	if c.resp != nil && p.Type != eapIdentity && bytes.Equal(raw, c.req) {
		return c.resp, eapGoesOn
	}
	r := c.answer(p)
	c.req, c.resp = append([]byte(nil), raw...), r.encode()
	return c.resp, eapGoesOn
}

func (c *eapClient) answer(p eapPacket) eapPacket {
	r := eapPacket{Code: eapResponse, ID: p.ID, Type: p.Type}
	switch {
	case p.Type == eapIdentity:
		c.close()
		c.answered, c.err, c.unable = false, nil, nil
		r.Data = []byte(c.conf.Outer)
		if len(r.Data) == 0 {
			r.Data = []byte(c.conf.User)
		}
		return r
	case p.Type == 2: // notification: a text for the user
		return r
	case slices.Contains(c.unable, p.Type): // c.err says why
		return c.nak(p.ID)
	case !slices.Contains(c.conf.Methods, p.Type) || c.method != 0 && p.Type != c.method:
		c.answered = true
		c.err = fmt.Errorf("the server asks for %s, which the eap profile does not have", eapMethodName(p.Type))
		return c.nak(p.ID)
	}
	c.answered = true
	if c.method == 0 {
		c.method, c.err = p.Type, nil
	}
	if len(p.Data) > 0 && p.Data[0]&eapTLSStart != 0 {
		if c.tun != nil {
			c.tun.close()
		}
		c.tun = c.newTunnel(p.Type)
	}
	if c.tun == nil {
		c.err = errors.New("the server did not start the method")
		r.Data = []byte{0}
		return r
	}
	r.Data = c.tun.step(p.Data)
	if c.tun.err != nil {
		c.err = c.tun.err
	}
	if c.tun.unable { // tell the server now: it may have a method that works
		c.unable = append(c.unable, p.Type)
		c.close()
		return c.nak(p.ID)
	}
	return r
}

// nak refuses the server's method and names those that are left, 0 for none.
func (c *eapClient) nak(id byte) eapPacket {
	r := eapPacket{Code: eapResponse, ID: id, Type: eapNak}
	for _, m := range c.conf.Methods {
		if !slices.Contains(c.unable, m) {
			r.Data = append(r.Data, m)
		}
	}
	if len(r.Data) == 0 {
		r.Data = []byte{0}
	}
	return r
}

func eapMethodName(t byte) string {
	switch t {
	case eapTypeMD5:
		return "EAP-MD5"
	case eapTLS:
		return "EAP-TLS"
	case eapPEAP:
		return "PEAP"
	case eapMSCHAPv2:
		return "EAP-MSCHAPv2"
	case 21:
		return "EAP-TTLS"
	case 43:
		return "EAP-FAST"
	case 55:
		return "TEAP"
	}
	return fmt.Sprintf("EAP method %d", t)
}

// ---------------------------------------------------------------- TLS in EAP

// eapTunnel is one TLS conversation cut into EAP packets.
type eapTunnel struct {
	conn *eapTLSConn
	end  chan error // of the goroutine
	run  func(io.ReadWriter) error

	rx, tx []byte
	first  bool // the next fragment is the first of its message
	total  int
	begun  bool
	over   bool // the goroutine is gone
	done   bool // everything this side has to see was right
	unable bool // it could not even start; set by the goroutine
	err    error
	Server string // subject of the server's certificate
	TLS    string // version
}

type eapTLSConn struct {
	in         chan []byte
	idle, stop chan struct{}
	rbuf, wbuf []byte
}

func (c *eapTLSConn) Read(b []byte) (int, error) {
	for len(c.rbuf) == 0 {
		select {
		case c.idle <- struct{}{}:
		case <-c.stop:
			return 0, io.EOF
		}
		select {
		case c.rbuf = <-c.in:
		case <-c.stop:
			return 0, io.EOF
		}
	}
	n := copy(b, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *eapTLSConn) Write(b []byte) (int, error)      { c.wbuf = append(c.wbuf, b...); return len(b), nil }
func (c *eapTLSConn) Close() error                     { return nil }
func (c *eapTLSConn) LocalAddr() net.Addr              { return &net.UnixAddr{} }
func (c *eapTLSConn) RemoteAddr() net.Addr             { return &net.UnixAddr{} }
func (c *eapTLSConn) SetDeadline(time.Time) error      { return nil }
func (c *eapTLSConn) SetReadDeadline(time.Time) error  { return nil }
func (c *eapTLSConn) SetWriteDeadline(time.Time) error { return nil }

func (c *eapClient) newTunnel(method byte) *eapTunnel {
	t := &eapTunnel{conn: &eapTLSConn{in: make(chan []byte), idle: make(chan struct{}), stop: make(chan struct{})}, end: make(chan error, 1)}
	conf := c.conf
	t.run = func(io.ReadWriter) (err error) {
		defer recoverInput("eap tls", &err)
		tc, err := conf.tls(method, t)
		if err != nil {
			t.unable = true
			return err
		}
		s := tls.Client(t.conn, tc)
		if err := s.Handshake(); err != nil {
			return err
		}
		if method == eapPEAP {
			return peapInner(s, conf)
		}
		if s.ConnectionState().Version >= tls.VersionTLS13 {
			// RFC 9190 section 2.1.1: only this says that the server took the certificate
			var b [1]byte
			if _, err := io.ReadFull(s, b[:]); err != nil {
				return err
			}
			if b[0] != 0 {
				_ = s.Close()
				return errors.New("the server sent something else than its confirmation")
			}
		}
		return nil
	}
	return t
}

func (conf eapClientConf) tls(method byte, t *eapTunnel) (*tls.Config, error) {
	roots, err := conf.Roots()
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true, Time: conf.Now,
		// checked below: there is no name to compare unless one is configured
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server has no certificate")
			}
			leaf := cs.PeerCertificates[0]
			o := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), CurrentTime: conf.Now(), DNSName: conf.ServerName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			for _, x := range cs.PeerCertificates[1:] {
				o.Intermediates.AddCert(x)
			}
			if _, err := leaf.Verify(o); err != nil {
				return fmt.Errorf("the server's certificate (%s) is refused: %w", leaf.Subject, err)
			}
			t.Server, t.TLS = leaf.Subject.String(), tls.VersionName(cs.Version)
			return nil
		}}
	if method == eapPEAP {
		tc.MaxVersion = tls.VersionTLS12 // servers differ in PEAP over TLS 1.3
		return tc, nil
	}
	cert, err := conf.Cert()
	if err != nil {
		return nil, err
	}
	tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
	return tc, nil
}

func (t *eapTunnel) close() {
	select {
	case <-t.conn.stop:
	default:
		close(t.conn.stop)
	}
}

// flight lets TLS work until it needs another message, and takes what it wrote.
func (t *eapTunnel) flight() {
	select {
	case <-t.conn.idle:
	case err := <-t.end:
		t.over = true
		if t.err = err; err == nil {
			t.done = true
		}
	}
	t.tx, t.conn.wbuf = t.conn.wbuf, nil
	t.first, t.total = true, len(t.tx)
}

// step takes the type data of a request and returns that of the response.
func (t *eapTunnel) step(d []byte) []byte {
	fail := func(s string) []byte {
		if t.err == nil {
			t.err = errors.New(s)
		}
		t.done = false
		t.close()
		return []byte{0}
	}
	if len(d) == 0 {
		return fail("a TLS message without flags")
	}
	flags, d := d[0], d[1:]
	if flags&eapTLSLength != 0 {
		if len(d) < 4 {
			return fail("a TLS message shorter than its header")
		}
		if n := binary.BigEndian.Uint32(d); n > eapTLSMax {
			return fail(fmt.Sprintf("a TLS message of %d bytes", n))
		}
		d = d[4:]
	}
	switch {
	case !t.begun:
		t.begun = true
		go func() { t.end <- t.run(nil) }()
		t.flight()
	case len(t.tx) > 0:
		if len(d) > 0 {
			return fail("data in the place of an acknowledgement")
		}
	default:
		if len(t.rx)+len(d) > eapTLSMax {
			return fail("a TLS message without end")
		}
		t.rx = append(t.rx, d...)
		if flags&eapTLSMore != 0 {
			return []byte{0}
		}
		msg := t.rx
		t.rx = nil
		if t.over || len(msg) == 0 {
			return []byte{0}
		}
		select {
		case <-t.conn.stop:
			return []byte{0}
		case t.conn.in <- msg:
		}
		t.flight()
	}
	return t.fragment()
}

func (t *eapTunnel) fragment() []byte {
	out := []byte{0}
	n := min(len(t.tx), eapTLSFragment)
	if n < len(t.tx) {
		out[0] |= eapTLSMore
		if t.first {
			out[0] |= eapTLSLength
			out = binary.BigEndian.AppendUint32(out, uint32(t.total))
		}
	}
	t.first = false
	out = append(out, t.tx[:n]...)
	t.tx = t.tx[n:]
	return out
}

// ---------------------------------------------------------------- inside PEAP

// peapInner is the second phase: EAP packets, one in a TLS record. Version 0 leaves the
// header of most of them out. When this side gives up it closes TLS: an empty answer
// would look like an acknowledgement, and the server would wait for more.
func peapInner(s io.ReadWriter, conf eapClientConf) error {
	giveUp := func(err error) error {
		if c, ok := s.(io.Closer); ok {
			_ = c.Close()
		}
		return err
	}
	m := &mschapPeer{user: conf.User, password: conf.Password, rand: rand.Reader}
	buf := make([]byte, 1<<14)
	for {
		n, err := s.Read(buf)
		if err != nil {
			return err
		}
		p, full := peapRequest(buf[:n])
		if p.Code == eapSuccess || p.Code == eapFailure {
			return giveUp(errors.New("the server ended the login inside the tunnel without its result"))
		}
		r := eapPacket{Code: eapResponse, ID: p.ID, Type: p.Type}
		var end error
		over := false
		switch p.Type {
		case eapIdentity:
			r.Data = []byte(conf.User)
		case eapMSCHAPv2:
			if r.Data, err = m.step(p.Data); err != nil {
				return giveUp(err)
			}
		case eapTLV:
			ok, err := peapResult(p.Data)
			if err != nil {
				return giveUp(err)
			}
			over = true
			status := byte(1)
			if !ok || !m.ok {
				status = 2
				if end = m.err; end == nil {
					end = errors.New("the server refused the login")
				}
			}
			r.Data = []byte{0x80, 3, 0, 2, 0, status}
		default:
			r.Type, r.Data = eapNak, []byte{eapMSCHAPv2}
		}
		b := r.encode()
		if !full || p.Type != eapTLV {
			b = b[4:]
		}
		if _, err := s.Write(b); err != nil {
			return err
		}
		if over {
			return end
		}
	}
}

// peapRequest reads a packet with or without its header; full tells which.
func peapRequest(b []byte) (p eapPacket, full bool) {
	if q, err := parseEAP(b); err == nil && (q.Code != eapRequest || q.Type == eapTLV || q.Type == eapIdentity && len(b) == 5) && q.Code != eapResponse {
		return q, true
	}
	if len(b) == 0 {
		return eapPacket{Code: eapRequest}, false
	}
	return eapPacket{Code: eapRequest, Type: b[0], Data: b[1:]}, false
}

// peapResult reads the Result TLV; others are left alone.
func peapResult(b []byte) (ok bool, err error) {
	seen := false
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b)&0x3fff, int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			break
		}
		if typ == 3 && n == 2 {
			seen, ok = true, binary.BigEndian.Uint16(b[4:]) == 1
		}
		b = b[4+n:]
	}
	if !seen || len(b) > 0 {
		return false, errors.New("malformed result inside the tunnel")
	}
	return ok, nil
}

// mschapPeer is the client of EAP-MSCHAPv2.
type mschapPeer struct {
	user, password string
	rand           io.Reader
	expect         string // the server's proof that it knows the password too
	ok             bool
	err            error
}

func (m *mschapPeer) step(d []byte) ([]byte, error) {
	if len(d) < 4 {
		return nil, errors.New("malformed MSCHAPv2 message")
	}
	switch op := d[0]; op {
	case mschapChallenge:
		if len(d) < 5+16 || d[4] != 16 {
			return nil, errors.New("malformed MSCHAPv2 challenge")
		}
		peer := make([]byte, 16)
		if _, err := io.ReadFull(m.rand, peer); err != nil {
			return nil, err
		}
		m.ok, m.err = false, nil
		challenge, user := d[5:21], m.user[strings.LastIndexByte(m.user, '\\')+1:]
		hash := ntPasswordHash(m.password)
		defer clear(hash[:])
		nt := mschapNTResponse(challenge, peer, user, hash)
		m.expect = mschapAuthenticator(hash, nt, peer, challenge, user)
		r := []byte{mschapResponse, d[1], 0, 0, 49}
		r = append(append(append(append(r, peer...), make([]byte, 8)...), nt...), 0)
		r = append(r, m.user...)
		binary.BigEndian.PutUint16(r[2:], uint16(len(r)))
		return r, nil
	case mschapSuccess:
		got, _, _ := strings.Cut(string(d[4:]), " ")
		if m.expect == "" || subtle.ConstantTimeCompare([]byte(strings.ToUpper(got)), []byte(strings.ToUpper(m.expect))) != 1 {
			return nil, errors.New("the server does not know the password: it is not the one it says")
		}
		m.ok = true
		return []byte{mschapSuccess}, nil
	case mschapFailure:
		m.ok, m.err = false, mschapError(string(d[4:]))
		return []byte{mschapFailure}, nil
	}
	return nil, fmt.Errorf("unknown MSCHAPv2 message %d", d[0])
}

// mschapError explains "E=691 R=1 C=... V=3 M=text" (RFC 2759 section 6).
func mschapError(s string) error {
	code := ""
	for _, w := range strings.Fields(s) {
		if v, ok := strings.CutPrefix(w, "E="); ok {
			code = v
		}
	}
	why := map[string]string{"646": "not allowed to log in at this time", "647": "the account is disabled", "648": "the password has expired",
		"649": "the account may not log in remotely", "691": "unknown user or wrong password"}[code]
	if why == "" {
		why = "error " + hex.EncodeToString([]byte(code))
		if atoi(code) != 0 {
			why = fmt.Sprintf("error %d", atoi(code))
		}
	}
	return errors.New("the server refused the login: " + why)
}
