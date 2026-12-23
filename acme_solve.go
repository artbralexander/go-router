package main

// Answering ACME challenges (acme.go).
//
// http-01: the CA fetches http://NAME/.well-known/acme-challenge/TOKEN. A listener on
// TCP port 80 answers it, in the trustpoint's VRF, only while a challenge runs, and the
// firewall accepts port 80 for exactly as long. When the web UI has port 80 the web UI
// answers instead: it passes these paths to the same handler, before its login.
//
// dns-01: a TXT record _acme-challenge.NAME, written and removed with the RFC 2136 client
// of dynamic DNS (dns_ddns.go) through an "ip ddns update method".

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	acmeHTTPPath = "/.well-known/acme-challenge/"
	acmeTXTTTL   = 60
	acmeDNSDelay = 15 // seconds between the update and the CA's query, for secondaries
)

// acmeTokens are the http-01 answers of the running challenges.
var acmeTokens sync.Map // token -> key authorization

// acmeHTTPHandler answers challenge requests and leaves the rest to next (nil: 404).
func acmeHTTPHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if tok, ok := strings.CutPrefix(req.URL.Path, acmeHTTPPath); ok && (req.Method == http.MethodGet || req.Method == http.MethodHead) {
			if v, ok := acmeTokens.Load(tok); ok {
				slog.Info("acme challenge answered", "from", req.RemoteAddr)
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write([]byte(v.(string)))
				return
			}
		}
		if next == nil {
			http.NotFound(w, req)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// acmeHTTPPort is replaced by tests.
var acmeHTTPPort = 80

type acmeHTTP01 struct {
	vrf    string
	cfg    *Config
	tokens []string
	close  []func()
}

func (*acmeHTTP01) kind() string { return "http-01" }

func (s *acmeHTTP01) present(_ context.Context, _, token, keyAuth string) error {
	acmeTokens.Store(token, keyAuth)
	s.tokens = append(s.tokens, token)
	return nil
}

// acmeWebHas reports whether the web UI answers plain HTTP on port 80 in a VRF.
func acmeWebHas(c *Config, vrf string) (bool, error) {
	w := c.Web
	if w == nil || w.port() != acmeHTTPPort {
		return false, nil
	}
	switch {
	case w.TLS:
		return false, errors.New("the web UI has port 80 with HTTPS: give it another port, or use authentication dns01")
	case w.AccessClass != "" || w.AccessClass6 != "":
		return false, errors.New("the web UI has port 80 and ip http access-class keeps the CA out: give the web UI another port, or use authentication dns01")
	case !w.bind().has(vrf):
		return false, fmt.Errorf("the web UI has port 80 in another VRF: give it another port, or use authentication dns01")
	}
	return true, nil
}

func (s *acmeHTTP01) ready(context.Context) error {
	web, err := acmeWebHas(s.cfg, s.vrf)
	if err != nil {
		return err
	}
	if !web {
		b := newVRFBinder("acme", svcVRFs{orStr(s.vrf, svcVRFDefault)}, func(dev string, failed func(error)) (func(), error) {
			var lc net.ListenConfig
			if dev != "" {
				lc.Control = bindToDevice(dev)
			}
			l, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", acmeHTTPPort))
			if errors.Is(err, syscall.EADDRINUSE) {
				return nil, fmt.Errorf("port %d is in use on this router", acmeHTTPPort)
			}
			if err != nil {
				return nil, err
			}
			srv := &http.Server{Handler: acmeHTTPHandler(nil), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
			go func() {
				if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
					failed(err)
				}
			}()
			return func() { _ = srv.Close() }, nil
		})
		if err := b.sync(); err != nil {
			b.closeAll()
			return fmt.Errorf("http-01 listener: %w", err)
		}
		for _, l := range b.listeners(svcVRFs{orStr(s.vrf, svcVRFDefault)}) {
			if l.State != "listening" {
				b.closeAll()
				return fmt.Errorf("http-01 listener in vrf %s: %s", l.VRF, l.State)
			}
		}
		s.close = append(s.close, b.closeAll)
	}
	s.close = append(s.close, func() {
		if err := acmeFirewall(s.vrf, false); err != nil {
			slog.Error("acme: the firewall could not be reloaded and may still accept port 80", "err", err)
		}
	})
	if err := acmeFirewall(s.vrf, true); err != nil {
		return fmt.Errorf("opening port 80 in the firewall: %w", err)
	}
	return nil
}

func (s *acmeHTTP01) cleanup() {
	for i := len(s.close) - 1; i >= 0; i-- { // the firewall first
		s.close[i]()
	}
	for _, t := range s.tokens {
		acmeTokens.Delete(t)
	}
	s.close, s.tokens = nil, nil
}

// ---- firewall

// acmeOpen is the VRF ("default" for the global table) whose port 80 is open, or nil.
var acmeOpen atomic.Pointer[string]

// acmeFirewall opens or closes port 80 by loading the ruleset again with or without the
// rule of allowList.acme. It takes the configuration the firewall was last loaded with:
// the running one may be about to change.
var acmeFirewall = func(vrf string, open bool) error {
	fwMu.Lock()
	defer fwMu.Unlock()
	if open {
		v := orStr(vrf, svcVRFDefault)
		acmeOpen.Store(&v)
	} else if acmeOpen.Swap(nil) == nil {
		return nil
	}
	c := fwAccel.current()
	if c == nil || c.Firewall == nil {
		return nil
	}
	return loadFirewall(c)
}

// acme accepts the CA's http-01 requests while a challenge runs, on WAN interfaces too:
// that is where they come from.
func (a *allowList) acme() {
	v := acmeOpen.Load()
	if v == nil {
		return
	}
	in := ""
	if *v != svcVRFDefault {
		in = "iifname " + nftQuote(*v) + " "
	} else if len(a.c.VRFs) > 0 {
		var all []string
		for _, x := range a.c.VRFs {
			all = append(all, x.Name)
		}
		in = "iifname != " + nftNames(all) + " "
	}
	a.add("acme http-01 challenge", "%stcp dport %d", in, acmeHTTPPort)
}

// ---- dns-01

type acmeDNS01 struct {
	update DDNSUpdate
	vrf    string
	delay  time.Duration
	sleep  func(context.Context, time.Duration) error
	// send is ddnsSend; tests replace it
	send  func(ctx context.Context, u *DDNSUpdate, vrf string, id uint16, msg []byte) error
	wrote [][2]string // owner, value
}

func (*acmeDNS01) kind() string { return "dns-01" }

func (s *acmeDNS01) present(ctx context.Context, name, _, keyAuth string) error {
	owner := "_acme-challenge." + strings.Trim(name, ".")
	if !nameUnder(owner, strings.Trim(strings.ToLower(s.update.Zone), ".")) {
		return fmt.Errorf("the name is not in zone %s of the ddns update method", s.update.Zone)
	}
	if _, err := nameWire(owner); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(keyAuth))
	val := acmeB64.EncodeToString(sum[:])
	// noted first: an update whose answer was lost may have been carried out
	s.wrote = append(s.wrote, [2]string{owner, val})
	if err := s.change(ctx, owner, val, true); err != nil {
		return fmt.Errorf("dns update: %w", err)
	}
	return nil
}

// change adds or removes a record. The update is a datagram: lost or answered late, it is
// sent again, which changes nothing if the server had carried it out.
func (s *acmeDNS01) change(ctx context.Context, owner, val string, add bool) (err error) {
	for try := 0; try < 3; try++ {
		id := newQueryID()
		one, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = s.send(one, &s.update, s.vrf, id, ddnsTXTMsg(id, s.update.Zone, owner, val, add))
		cancel()
		if err == nil || errors.Is(err, errDDNSPermanent) || ctx.Err() != nil {
			return err
		}
	}
	return err
}

func (s *acmeDNS01) ready(ctx context.Context) error { return s.sleep(ctx, s.delay) }

func (s *acmeDNS01) cleanup() {
	// the attempt may have ended because its context did
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, w := range s.wrote {
		if err := s.change(ctx, w[0], w[1], false); err != nil {
			slog.Warn("acme: the challenge record could not be removed", "name", w[0], "err", err)
		}
	}
	s.wrote = nil
}

// ddnsTXTMsg adds one TXT record or deletes it. Other TXT records of the name stay: a
// name and its wildcard are validated through the same one.
func ddnsTXTMsg(id uint16, zone, owner, value string, add bool) []byte {
	b := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(b, id)
	binary.BigEndian.PutUint16(b[2:], dnsOpUpdate<<11)
	binary.BigEndian.PutUint16(b[4:], 1) // ZOCOUNT
	binary.BigEndian.PutUint16(b[8:], 1) // UPCOUNT
	b = append(b, mustNameWire(strings.ToLower(zone))...)
	b = binary.BigEndian.AppendUint16(b, dnsTypeSOA)
	b = binary.BigEndian.AppendUint16(b, dnsClassIN)
	b = append(b, mustNameWire(strings.ToLower(owner))...)
	b = binary.BigEndian.AppendUint16(b, dnsTypeTXT)
	class, ttl := uint16(dnsClassIN), uint32(acmeTXTTTL)
	if !add {
		class, ttl = dnsClassNONE, 0 // delete this record (RFC 2136 2.5.4)
	}
	b = binary.BigEndian.AppendUint16(b, class)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)+1))
	return append(append(b, byte(len(value))), value...)
}
