package main

// The transport of configuration synchronisation: TLS 1.3 over TCP on the link between
// the routers. The key both routers have is stretched (PBKDF2) into an Ed25519 key pair,
// which is the certificate key on both ends; each end accepts only a peer that proves it
// has the same one. So the key authenticates both ways, TLS gives fresh encryption keys
// and replay protection for every connection, and no certificate has to be managed or
// renewed. Neither end looks at the certificate's names or dates: the clocks may be wrong.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	csMaxBody    = 4 << 20
	csMaxConns   = 8
	csIterations = 600000
)

var csCerts sync.Map // key -> *tls.Certificate

// csCert is the identity both routers derive from the key.
func csCert(key string) (*tls.Certificate, error) { return pairCert(key, "bgprouter config sync v1") }

// pairCert is an identity for one use of a key; label keeps the uses apart.
func pairCert(key, label string) (*tls.Certificate, error) {
	id := sha256.Sum256([]byte(label + "\x00" + key))
	if c, ok := csCerts.Load(id); ok {
		return c.(*tls.Certificate), nil
	}
	seed, err := pbkdf2.Key(sha256.New, key, []byte(label), csIterations, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bgprouter config sync"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	csCerts.Store(id, c)
	return c, nil
}

// csPeerSays is an answer of the peer that is not a result: it runs, but it is busy.
type csPeerSays string

func (e csPeerSays) Error() string { return "the peer: " + string(e) }

var errCSKey = errors.New("the peer has another \"config sync key\"")

func csTLS(key string) (*tls.Config, error) {
	cert, err := csCert(key)
	if err != nil {
		return nil, err
	}
	return pairTLS(cert), nil
}

// pairTLS accepts only a peer with the same identity.
func pairTLS(cert *tls.Certificate) *tls.Config {
	own := cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{*cert},
		ClientAuth:   tls.RequireAnyClientCert,
		// not the web PKI: VerifyConnection checks the key itself, on every connection
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 {
				return errCSKey
			}
			pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
			if !ok || !pub.Equal(own) {
				return errCSKey
			}
			return nil
		},
	}
}

// csPeerAddr is the peer as an address to dial: a link-local one needs the interface.
func csPeerAddr(cfg *CfgSyncConfig) string {
	a, _ := netip.ParseAddr(cfg.Peer)
	if a.Is6() && a.IsLinkLocalUnicast() {
		a = a.WithZone(cfg.Interface)
	}
	return net.JoinHostPort(a.String(), strconv.Itoa(cfg.port()))
}

// csCaller is the client side: every call is a new connection, bound to the link.
func csCaller(cfg *CfgSyncConfig, addr, dev string) (func(ctx context.Context, path string, in, out any) error, error) {
	tc, err := csTLS(cfg.Key)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	if dev != "" {
		d.Control = bindToDevice(dev)
	}
	cl := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: tc, DialContext: d.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second},
	}
	return func(ctx context.Context, path string, in, out any) error {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if len(b) > csMaxBody {
			return fmt.Errorf("the configuration is too large to synchronise: %d bytes, at most %d", len(b), csMaxBody)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+strings.ReplaceAll(addr, "%", "%25")+"/v1/"+path, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			var alert tls.AlertError
			if errors.Is(err, errCSKey) || errors.As(err, &alert) {
				return errCSKey
			}
			var ue interface{ Unwrap() error }
			if errors.As(err, &ue) && ue.Unwrap() != nil {
				err = ue.Unwrap() // without "Post https://..."
			}
			return fmt.Errorf("the peer %s does not answer: %w", cfg.Peer, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, csMaxBody+1))
		if err != nil {
			return fmt.Errorf("the answer of the peer broke off: %w", err)
		}
		if len(body) > csMaxBody {
			return errors.New("the answer of the peer is too large")
		}
		if resp.StatusCode != http.StatusOK {
			return csPeerSays(csClean(strings.TrimSpace(string(body))))
		}
		return json.Unmarshal(body, out)
	}, nil
}

// handler serves the peer's calls.
func (e *cfgSync) handler() http.Handler {
	mux := http.NewServeMux()
	handle := func(path string, in func() any, f func(ctx context.Context, in any) (any, error)) {
		mux.HandleFunc("POST /v1/"+path, func(w http.ResponseWriter, req *http.Request) {
			v := in()
			err := json.NewDecoder(http.MaxBytesReader(w, req.Body, csMaxBody)).Decode(v)
			if err != nil {
				http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
				return
			}
			var out any
			func() {
				defer recoverInput("config sync", &err)
				out, err = f(req.Context(), v)
			}()
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	handle("state", func() any { return &csHello{} }, func(ctx context.Context, in any) (any, error) { return e.onState(ctx, in.(*csHello)) })
	handle("apply", func() any { return &csApply{} }, func(_ context.Context, in any) (any, error) {
		// not the request's context: a transfer that has started is finished even if the
		// connection breaks
		return e.onApply(context.Background(), in.(*csApply)), nil
	})
	handle("get", func() any { return &csGet{} }, func(ctx context.Context, in any) (any, error) { return e.onGet(ctx, in.(*csGet)) })
	handle("save", func() any { return &csSave{} }, func(_ context.Context, in any) (any, error) { return e.onSave(in.(*csSave)), nil })
	return mux
}

// csListener admits the peer's address only, and few connections at a time.
type csListener struct {
	net.Listener
	peer netip.Addr
	n    atomic.Int32
}

type csConn struct {
	net.Conn
	once sync.Once
	n    *atomic.Int32
}

func (c *csConn) Close() error {
	c.once.Do(func() { c.n.Add(-1) })
	return c.Conn.Close()
}

func (l *csListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, perr := netip.ParseAddrPort(c.RemoteAddr().String())
		if perr != nil || ap.Addr().Unmap().WithZone("") != l.peer || l.n.Load() >= csMaxConns {
			c.Close()
			continue
		}
		l.n.Add(1)
		return &csConn{Conn: c, n: &l.n}, nil
	}
}

// csServerLog counts failed handshakes: the peer has another key, or it is not the peer.
type csServerLog struct {
	e    *cfgSync
	last atomic.Int64
}

func (l *csServerLog) Write(b []byte) (int, error) {
	if s := string(b); strings.Contains(s, "TLS handshake error") && !strings.Contains(s, "EOF") {
		l.e.auth.Add(1)
		now := time.Now().Unix()
		if last := l.last.Load(); now-last >= 60 && l.last.CompareAndSwap(last, now) {
			slog.Warn("config sync: a connection from the peer address failed to authenticate: do both routers have the same \"config sync key\"?", "err", strings.TrimSpace(s))
		}
	}
	return len(b), nil
}

// serve answers the peer on ln until the returned function closes it.
func (e *cfgSync) serve(ln net.Listener, cfg *CfgSyncConfig, failed func(error)) (func(), error) {
	tc, err := csTLS(cfg.Key)
	if err != nil {
		return nil, err
	}
	peer, _ := netip.ParseAddr(cfg.Peer)
	srv := &http.Server{Handler: e.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: log.New(&csServerLog{e: e}, "", 0)}
	go func() {
		err := srv.Serve(tls.NewListener(&csListener{Listener: ln, peer: peer.Unmap()}, tc))
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed(err)
		}
	}()
	// Close, not Shutdown: the transfer being applied may be what stops this server
	return func() { srv.Close() }, nil
}

func csListen(cfg *CfgSyncConfig, dev string) (net.Listener, error) {
	a, _ := netip.ParseAddr(cfg.Peer)
	network := "tcp4"
	if a.Unmap().Is6() {
		network = "tcp6"
	}
	lc := net.ListenConfig{}
	if dev != "" {
		lc.Control = bindToDevice(dev)
	}
	return lc.Listen(context.Background(), network, ":"+strconv.Itoa(cfg.port()))
}
