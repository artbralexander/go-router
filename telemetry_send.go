package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Delivery of telemetry to a receiver: gRPC dial-out as Cisco's collectors expect it, on
// the HTTP/2 client of the standard library, or one HTTP POST per update. A connection that
// fails is tried again with growing pauses; what is queued meanwhile and does not fit is
// dropped (telSink).

var (
	telRetryMin     = time.Second
	telRetryMax     = time.Minute
	telWriteTimeout = 30 * time.Second // for a receiver that does not read
)

const telGRPCPath = "/mdt_dialout.gRPCMdtDialout/MdtDialout"

// telConns are the open connections of one delivery. http.Transport closes only idle ones,
// and an HTTP/2 connection whose stream was just cancelled is not idle yet: without this it
// would stay open after the subscription is gone.
type telConns struct {
	mu   sync.Mutex
	open map[*telConn]bool
	over bool
}

type telConn struct {
	net.Conn
	of *telConns
}

func (c *telConn) Close() error {
	c.of.mu.Lock()
	delete(c.of.open, c)
	c.of.mu.Unlock()
	return c.Conn.Close()
}

// add takes a new connection; one that was dialled too late is closed.
func (t *telConns) add(c net.Conn) (net.Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.over {
		c.Close()
		return nil, net.ErrClosed
	}
	if t.open == nil {
		t.open = map[*telConn]bool{}
	}
	tc := &telConn{c, t}
	t.open[tc] = true
	return tc, nil
}

func (t *telConns) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.over = true
	for c := range t.open {
		c.Conn.Close()
	}
	t.open = nil
}

// telClient is an HTTP client from the subscription's VRF and source address. The caller
// closes conns when it is done.
func telClient(s TelemetrySub, r TelemetryReceiver, conns *telConns) (*http.Client, string, error) {
	addr, err := netip.ParseAddr(r.Address)
	if err != nil {
		return nil, "", err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	if s.SourceVRF != "" && s.SourceVRF != "default" {
		d.Control = bindToDevice(s.SourceVRF)
	}
	if s.SourceAddress != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(s.SourceAddress)}
	}
	to := netip.AddrPortFrom(addr, uint16(r.Port)).String()
	tr := &http.Transport{Protocols: new(http.Protocols), TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 1, IdleConnTimeout: 5 * time.Minute,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := d.DialContext(ctx, "tcp", to)
			if err != nil {
				return nil, err
			}
			return conns.add(c)
		},
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second, WriteByteTimeout: telWriteTimeout}}
	scheme := "http"
	if r.tls() {
		scheme = "https"
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: r.Address}
		if r.Profile != "" {
			if tr.TLSClientConfig, err = pkiSyslogTLS(tr.TLSClientConfig, r.Profile, time.Now()); err != nil {
				return nil, "", err
			}
		}
	}
	switch {
	case !r.grpc():
		tr.Protocols.SetHTTP1(true)
	case r.tls():
		tr.Protocols.SetHTTP2(true)
	default:
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	// a redirect would send the data somewhere else than configured
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, scheme + "://" + to, nil
}

// telDeliver sends a receiver's queue until the subscription ends.
func telDeliver(ctx context.Context, k *telSink, s TelemetrySub, r TelemetryReceiver) {
	pause := telRetryMin
	for ctx.Err() == nil {
		k.set("Connecting", nil)
		began := time.Now()
		conns := &telConns{}
		cl, base, err := telClient(s, r, conns)
		if err == nil {
			if r.grpc() {
				err = telGRPC(ctx, k, cl, base)
			} else {
				err = telHTTP(ctx, k, cl, base+orStr(r.Path, "/"))
			}
			cl.CloseIdleConnections()
			conns.close()
		}
		if ctx.Err() != nil {
			break
		}
		if time.Since(began) > telRetryMax {
			pause = telRetryMin
		}
		slog.Warn("telemetry: receiver lost", "subscription", s.ID, "receiver", r.Address, "port", r.Port, "err", err)
		k.set("Disconnected", err)
		k.resync.Store(true)
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
		pause = min(pause*2, telRetryMax)
	}
	k.set("Terminated", nil)
}

// telHTTP posts each update.
func telHTTP(ctx context.Context, k *telSink, cl *http.Client, to string) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case m := <-k.ch:
			n, err := telPost(ctx, cl, to, m)
			k.done(m, n)
			if err != nil {
				return err
			}
			k.set("Connected", nil)
		}
	}
}

func telPost(ctx context.Context, cl *http.Client, to string, m *telMessage) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, telWriteTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(m.json))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", yangJSON)
	req.Header.Set("User-Agent", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, telScrub(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // lets the connection be used again
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, fmt.Errorf("the receiver answered %s", resp.Status)
	}
	return len(m.json), nil
}

func telScrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// telGRPC is one call of MdtDialout: a stream of messages that lasts as long as the
// connection. The receiver answers with errors only.
func telGRPC(ctx context.Context, k *telSink, cl *http.Client, base string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+telGRPCPath, pr)
	if err != nil {
		return err
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "bgprouter")
	over := make(chan error, 1)
	go func() {
		resp, err := cl.Do(req) // many receivers answer only when the call ends
		if err != nil {
			err = telScrub(err)
		} else {
			err = telAnswer(resp)
			resp.Body.Close()
		}
		over <- err
		pr.CloseWithError(errors.New("the call ended"))
	}()
	id := uint64(0)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-over:
			return err
		case m := <-k.ch:
			n := 0
			// an io.Pipe has no deadline: end the call when the receiver takes nothing
			stuck := time.AfterFunc(telWriteTimeout, cancel)
			for _, g := range m.gpb {
				id++
				w, err := pw.Write(telDialout(id, g))
				if n += w; err != nil {
					stuck.Stop()
					k.done(m, 0)
					select {
					case e := <-over:
						return cmpErr(e, err)
					case <-time.After(time.Second):
						return err
					}
				}
			}
			stuck.Stop()
			k.done(m, n)
			k.set("Connected", nil)
		}
	}
}

func cmpErr(a, b error) error {
	if a != nil && !errors.Is(a, context.Canceled) {
		return a
	}
	if errors.Is(a, context.Canceled) {
		return errors.New("the receiver takes no data")
	}
	return b
}

// telAnswer reads what a receiver sends back until it ends the call.
func telAnswer(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the receiver answered %s", resp.Status)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/grpc") {
		return fmt.Errorf("the receiver does not speak gRPC (content type %.60q)", ct)
	}
	status := func(h http.Header) error {
		if s := h.Get("Grpc-Status"); s != "" && s != "0" {
			msg, _ := url.PathUnescape(h.Get("Grpc-Message"))
			return fmt.Errorf("gRPC status %.10s: %.200s", s, msg)
		}
		return nil
	}
	if err := status(resp.Header); err != nil {
		return err
	}
	head := make([]byte, 5)
	for {
		if _, err := io.ReadFull(resp.Body, head); err != nil {
			if err := status(resp.Trailer); err != nil {
				return err
			}
			if errors.Is(err, io.EOF) {
				return errors.New("the receiver ended the call")
			}
			return err
		}
		n := binary.BigEndian.Uint32(head[1:])
		if head[0] != 0 || n > 64<<10 {
			return errors.New("the receiver's answer cannot be read (" + strconv.Itoa(int(n)) + " bytes)")
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(resp.Body, b); err != nil {
			return err
		}
		if msg, err := telDialoutError(b); err != nil || msg != "" {
			return fmt.Errorf("the receiver reports: %.200s%w", msg, orErr(err))
		}
	}
}

func orErr(err error) error {
	if err == nil {
		return errors.New("")
	}
	return err
}
