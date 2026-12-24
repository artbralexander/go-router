package main

// The HTTP side of UPnP: descriptions, control and event subscriptions, one listener for
// each inside interface. What a browser can be talked into sending is refused: a Host
// that is not the address the connection came to (a name that was rebound to it), and
// any Origin or fetch metadata, which no control point sends.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	igdMaxConns     = 64 // on one interface
	igdMaxHostConns = 8
)

// pmListener admits the connections of hosts that may ask, a few for each.
type pmListener struct {
	net.Listener
	admit func(netip.Addr) bool
	mu    sync.Mutex
	open  map[netip.Addr]int
	all   int
}

type pmConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *pmConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

func (l *pmListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a := connAddr(c.RemoteAddr())
		l.mu.Lock()
		ok := l.all < igdMaxConns && l.open[a] < igdMaxHostConns
		if ok {
			l.all++
			l.open[a]++
		}
		l.mu.Unlock()
		done := func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.all--
			if l.open[a]--; l.open[a] <= 0 {
				delete(l.open, a)
			}
		}
		if ok && !l.admit(a) {
			done()
			ok = false
		}
		if ok {
			return &pmConn{Conn: c, done: done}, nil
		}
		c.Close()
	}
}

func connAddr(a net.Addr) netip.Addr {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}

// igdHostOK checks that a request names the router by the address it came to. A web page
// can only reach this port under a name of its own, or with an Origin.
func igdHostOK(r *http.Request, local netip.Addr) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || a.Unmap().WithZone("") != local {
		return false
	}
	for _, h := range []string{"Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		if len(r.Header.Values(h)) > 0 {
			return false
		}
	}
	return true
}

// igdServerFor makes the server of an interface.
func (s *pmServer) igdServerFor(iface string) *http.Server {
	return &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.igdServe(iface, w, r) }),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 10 * time.Second,
		MaxHeaderBytes: 8 << 10,
		ErrorLog:       slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
}

func (s *pmServer) igdServe(iface string, w http.ResponseWriter, r *http.Request) {
	w.Header()["Date"] = []string{time.Now().UTC().Format(http.TimeFormat)}
	w.Header().Set("Server", igdServer)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	refuse := func(code int) { http.Error(w, http.StatusText(code), code) }
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if la == nil {
		refuse(500)
		return
	}
	ra, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		refuse(400)
		return
	}
	host := ra.Addr().Unmap().WithZone("")
	peer, set, ok := s.peerOf(iface, host)
	if !ok || !igdHostOK(r, connAddr(la)) || r.ProtoMajor != 1 {
		s.count(func(c *pmServerStats) { c.HTTPRefused++ })
		refuse(403)
		return
	}
	if !s.limit.allow(host, s.now()) {
		s.count(func(c *pmServerStats) { c.Limited++ })
		refuse(503)
		return
	}
	s.count(func(c *pmServerStats) { c.HTTP++ })
	h := s.hostFor(peer, set)
	path := r.URL.Path
	service := func(prefix, suffix string) *igdService {
		name, ok := strings.CutPrefix(path, prefix)
		if !ok {
			return nil
		}
		for d := igdTree(h.version, set.conf.Pinholes); d != nil; d = d.child {
			for _, x := range d.services {
				if x.path+suffix == name {
					return x
				}
			}
		}
		return nil
	}
	reply := func(code int, body string) {
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if path == "/igd.xml" {
			reply(200, h.describe(set.conf.Pinholes))
		} else if x := service("/", ".xml"); x != nil {
			reply(200, x.scpd(h.version))
		} else {
			refuse(404)
		}
	case http.MethodPost:
		x := service("/ctl/", "")
		if x == nil {
			refuse(404)
			return
		}
		// a form or a script can send text/plain without asking first, but not this
		if ct := strings.ToLower(r.Header.Get("Content-Type")); !strings.HasPrefix(ct, "text/xml") && !strings.HasPrefix(ct, "application/soap+xml") {
			refuse(415)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, soapMaxBody))
		if err != nil {
			var big *http.MaxBytesError
			if errors.As(err, &big) {
				refuse(413)
			} else {
				refuse(400)
			}
			return
		}
		w.Header().Set("Ext", "")
		code, answer := h.soapCall(x, r.Header.Get("SOAPAction"), body)
		reply(code, answer)
	case "SUBSCRIBE", "UNSUBSCRIBE":
		x := service("/evt/", "")
		if x == nil {
			refuse(404)
			return
		}
		if r.Method == "UNSUBSCRIBE" {
			w.WriteHeader(s.gena.unsubscribe(peer, r.Header))
			return
		}
		sub, code := s.gena.subscribe(peer, x, r.Header, s.now())
		if sub == nil {
			refuse(code)
			return
		}
		w.Header().Set("SID", "uuid:"+sub.sid)
		w.Header().Set("TIMEOUT", "Second-"+strconv.Itoa(genaTimeout))
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(200)
		if sub.first {
			_ = http.NewResponseController(w).Flush() // the first event comes after the answer
			s.gena.send(sub, h.events(x))
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, SUBSCRIBE, UNSUBSCRIBE")
		refuse(405)
	}
}

// serveIGD runs the server on a listener until it is closed.
func (s *pmServer) serveIGD(iface string, l net.Listener) (stop func()) {
	srv := s.igdServerFor(iface)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(&pmListener{Listener: l, open: map[netip.Addr]int{}, admit: func(a netip.Addr) bool {
			_, _, ok := s.peerOf(iface, a)
			return ok
		}}); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("port mapping: the upnp server stopped", "interface", iface, "err", err)
			s.lost(iface)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			_ = srv.Close()
		}
		<-done
	}
}
