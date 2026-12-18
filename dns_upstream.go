package main

// Upstream servers of the forwarder: plain DNS over UDP (TCP when the answer is
// truncated), DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484), each with its
// health. Servers are asked in the configured order; one that fails three times in
// a row is skipped for dnsHoldDown, unless every server is down.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

var (
	dnsHoldDown     = 30 * time.Second
	dnsDownAfter    = 3
	dnsTLSIdle      = 20 * time.Second
	dnsTLSMaxIdle   = 4
	errDNSNoAnswer  = errors.New("the answer does not match the question")
	errDNSNoSource  = errors.New("the source interface has no address of this family")
	dnsTLSRootsHook func() *tls.Config // tests: trust their own CA
)

type dnsUpstream struct {
	key     string
	f       DNSForwarder
	addr    netip.AddrPort
	src     string // source interface
	learned bool

	mu        sync.Mutex
	fails     int
	downUntil time.Time
	rtt       time.Duration
	lastErr   string
	lastErrAt time.Time
	queries   uint64
	failures  uint64
	tcp       uint64
	idle      []*dnsTLSConn
	httpc     *http.Client
}

type dnsTLSConn struct {
	c    net.Conn
	used time.Time
}

func upstreamKey(f DNSForwarder, src string) string {
	return fmt.Sprintf("%s|%d|%s|%s|%s|%s", f.Address, f.port(), f.VRF, f.TLS, f.HTTPS, src)
}

func newDNSUpstream(f DNSForwarder, src string) *dnsUpstream {
	a := netip.MustParseAddr(f.Address)
	u := &dnsUpstream{key: upstreamKey(f, src), f: f, addr: netip.AddrPortFrom(a, uint16(f.port())), src: src}
	if f.HTTPS != "" {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return u.dial(ctx, "tcp")
			},
			TLSClientConfig:     u.tlsConfig(""),
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		u.httpc = &http.Client{Transport: tr}
	}
	return u
}

func (u *dnsUpstream) kind() string {
	switch {
	case u.f.TLS != "":
		return "tls"
	case u.f.HTTPS != "":
		return "https"
	}
	return "udp"
}

func (u *dnsUpstream) tlsConfig(name string) *tls.Config {
	var c *tls.Config
	if dnsTLSRootsHook != nil {
		c = dnsTLSRootsHook()
	} else {
		c = &tls.Config{}
	}
	c.ServerName = name // empty for DoH: net/http sets it from the URL
	c.MinVersion = tls.VersionTLS12
	return c
}

// dial opens a socket to the server, in its VRF, from the source interface.
func (u *dnsUpstream) dial(ctx context.Context, network string) (net.Conn, error) {
	d := net.Dialer{Control: nil}
	if u.f.VRF != "" {
		d.Control = bindToDevice(u.f.VRF)
	}
	if u.src != "" {
		a, err := ifaceSource(u.src, u.addr.Addr().Is4())
		if err != nil {
			return nil, err
		}
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: a.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: a.AsSlice()}
		}
	}
	return d.DialContext(ctx, network, u.addr.String())
}

// ifaceSource picks an address of an interface: IPv4, or a global IPv6 address.
var ifaceSource = func(name string, v4 bool) (netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ad := p.Addr()
		if ad.Is4() == v4 && !ad.IsLinkLocalUnicast() {
			return ad, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s: %w", name, errDNSNoSource)
}

// usable reports whether the server is not held down.
func (u *dnsUpstream) usable(now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !now.Before(u.downUntil)
}

func (u *dnsUpstream) result(now time.Time, rtt time.Duration, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.queries++
	if err == nil {
		u.fails = 0
		u.downUntil = time.Time{}
		if u.rtt == 0 {
			u.rtt = rtt
		} else {
			u.rtt = (u.rtt*7 + rtt) / 8
		}
		return
	}
	u.failures++
	u.fails++
	u.lastErr, u.lastErrAt = err.Error(), now
	if u.fails >= dnsDownAfter {
		u.downUntil = now.Add(dnsHoldDown)
	}
}

// exchange asks the server one question and returns its answer, which has passed
// the checks of matchAnswer.
func (u *dnsUpstream) exchange(ctx context.Context, q *dnsMsg, timeout time.Duration) (*dnsMsg, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch u.kind() {
	case "tls":
		return u.exchangeTLS(ctx, q)
	case "https":
		return u.exchangeHTTPS(ctx, q)
	}
	resp, err := u.exchangeStream(ctx, q, "udp")
	if err == nil && resp.flag(dnsFlagTC) {
		u.mu.Lock()
		u.tcp++
		u.mu.Unlock()
		return u.exchangeStream(ctx, q, "tcp")
	}
	return resp, err
}

// matchAnswer accepts only a response with the query's ID (unless zero is
// expected, as for DoH) and the same question.
func matchAnswer(q *dnsMsg, b []byte, id uint16) (*dnsMsg, bool) {
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		return nil, false
	}
	r, err := parseDNSMsg(b)
	if err != nil || !r.HasQ || r.qkey() != q.qkey() || r.QType != q.QType || r.QClass != q.QClass {
		return nil, false
	}
	return r, true
}

func (u *dnsUpstream) exchangeStream(ctx context.Context, q *dnsMsg, network string) (*dnsMsg, error) {
	c, err := u.dial(ctx, network)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	out := q.pack(0)
	if network == "tcp" {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
			return nil, err
		}
		b, err := readTCPMsg(c)
		if err != nil {
			return nil, err
		}
		if r, ok := matchAnswer(q, b, q.ID); ok {
			return r, nil
		}
		return nil, errDNSNoAnswer
	}
	if _, err := c.Write(out); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		// the socket is connected, so only the server's address gets here; anything
		// that does not match is a forgery attempt or a late answer, and is skipped
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if r, ok := matchAnswer(q, buf[:n], q.ID); ok {
			return r, nil
		}
	}
}

func (u *dnsUpstream) getTLS(ctx context.Context) (*dnsTLSConn, bool, error) {
	u.mu.Lock()
	for len(u.idle) > 0 {
		c := u.idle[len(u.idle)-1]
		u.idle = u.idle[:len(u.idle)-1]
		if time.Since(c.used) < dnsTLSIdle {
			u.mu.Unlock()
			return c, true, nil
		}
		c.c.Close()
	}
	u.mu.Unlock()
	raw, err := u.dial(ctx, "tcp")
	if err != nil {
		return nil, false, err
	}
	tc := tls.Client(raw, u.tlsConfig(u.f.TLS))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, false, fmt.Errorf("tls: %w", err)
	}
	return &dnsTLSConn{c: tc}, false, nil
}

func (u *dnsUpstream) putTLS(c *dnsTLSConn) {
	c.used = time.Now()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.idle) >= dnsTLSMaxIdle {
		c.c.Close()
		return
	}
	u.idle = append(u.idle, c)
}

func (u *dnsUpstream) exchangeTLS(ctx context.Context, q *dnsMsg) (*dnsMsg, error) {
	out := q.pack(0)
	msg := append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
	for attempt := 0; attempt < 2; attempt++ {
		c, reused, err := u.getTLS(ctx)
		if err != nil {
			return nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = c.c.SetDeadline(dl)
		}
		stop := context.AfterFunc(ctx, func() { _ = c.c.SetDeadline(time.Now()) })
		var b []byte
		_, err = c.c.Write(msg)
		if err == nil {
			b, err = readTCPMsg(c.c)
		}
		stop()
		if err != nil {
			c.c.Close()
			if reused && ctx.Err() == nil {
				continue // the server closed an idle connection: try a new one
			}
			return nil, err
		}
		r, ok := matchAnswer(q, b, q.ID)
		if !ok {
			c.c.Close()
			return nil, errDNSNoAnswer
		}
		_ = c.c.SetDeadline(time.Time{})
		u.putTLS(c)
		return r, nil
	}
	return nil, errors.New("tls: connection closed")
}

func (u *dnsUpstream) exchangeHTTPS(ctx context.Context, q *dnsMsg) (*dnsMsg, error) {
	z := *q
	z.ID = 0 // RFC 8484 4.1: ID 0 keeps the answers cacheable by HTTP caches
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.f.HTTPS, bytes.NewReader(z.pack(0)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := u.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("https: status %s", resp.Status)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/dns-message" {
		return nil, fmt.Errorf("https: content type %q", ct)
	}
	r, ok := matchAnswer(q, body, 0)
	if !ok {
		return nil, errDNSNoAnswer
	}
	r.ID = q.ID
	return r, nil
}

func (u *dnsUpstream) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.idle {
		c.c.Close()
	}
	u.idle = nil
	if u.httpc != nil {
		u.httpc.CloseIdleConnections()
	}
}

// DNSUpstreamStatus is one upstream server in "show dns".
type DNSUpstreamStatus struct {
	Server    string `json:"server"`
	Transport string `json:"transport"` // udp (TCP on truncation), tls, https
	Name      string `json:"name,omitempty"`
	VRF       string `json:"vrf,omitempty"`
	Source    string `json:"source_interface,omitempty"`
	Learned   bool   `json:"learned,omitempty"` // from the WAN
	State     string `json:"state"`             // up, down (held down after failures)
	Queries   uint64 `json:"queries"`
	Failures  uint64 `json:"failures"`
	TCP       uint64 `json:"tcp_retries,omitempty"`
	RTTms     int    `json:"rtt_ms,omitempty"`
	LastError string `json:"last_error,omitempty"`
	ErrorAge  string `json:"last_error_age,omitempty"`
}

func (u *dnsUpstream) status(now time.Time) DNSUpstreamStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := DNSUpstreamStatus{Server: u.addr.String(), Transport: u.kind(), Name: u.f.TLS + u.f.HTTPS, VRF: u.f.VRF, Source: u.src,
		Learned: u.learned, State: "up", Queries: u.queries, Failures: u.failures, TCP: u.tcp, RTTms: int(u.rtt / time.Millisecond),
		LastError: u.lastErr}
	if now.Before(u.downUntil) {
		s.State = "down " + strconv.Itoa(int(u.downUntil.Sub(now).Round(time.Second)/time.Second)) + "s"
	}
	if !u.lastErrAt.IsZero() {
		s.ErrorAge = now.Sub(u.lastErrAt).Round(time.Second).String()
	}
	return s
}

// newQueryID is a random transaction ID for an upstream query.
func newQueryID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func readTCPMsg(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}
