package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"
)

// gNMI's listeners, unit, status and commands (gnmi.go). The grammar is IOS XE's:
//
//	gnxi
//	gnxi server                     without TLS: 127.0.0.1 and ::1 only
//	gnxi port N                     (50052)
//	gnxi secure-server
//	gnxi secure-port N              (9339)
//	gnxi secure-trustpoint NAME
//	gnxi access-class [ipv6] ACL    (an extension, as "gnxi vrf")
//	gnxi vrf NAME

// ---------------------------------------------------------------- unit

func gnmiAccess(c *Config) *WebConfig {
	return &WebConfig{AccessClass: c.GNMI.AccessClass, AccessClass6: c.GNMI.AccessClass6}
}

// gnmiAllow is the access class as a function (nil: everyone).
func gnmiAllow(c *Config) func(netip.Addr) bool {
	x := *c
	x.Web = gnmiAccess(c)
	return webAllow(&x)
}

func gnmiACLRules(c *Config) ([]string, error) {
	var rules []string
	for _, x := range []struct {
		name string
		v6   bool
	}{{c.GNMI.AccessClass, false}, {c.GNMI.AccessClass6, true}} {
		if x.name == "" {
			continue
		}
		a, err := compileMgmtACL(c, x.name, x.v6)
		if err != nil {
			return nil, err
		}
		rules = append(rules, a.nft("tcp", c.GNMI.tlsPort(), "gnxi access-class "+x.name)...)
	}
	return rules, nil
}

// gnmiSpec is what the unit follows. Who may log in is in it: open calls end when that
// changes.
type gnmiSpec struct {
	Cfg   GNMIConfig
	Host  string
	ACL   []string
	Users *WebConfig
	Roles any
}

func gnmiSpecOf(c *Config) any {
	if !c.GNMI.on() {
		return nil
	}
	acl, _ := gnmiACLRules(c)
	return gnmiSpec{*c.GNMI, c.Hostname, acl, c.loginUsers(), c.Roles}
}

func (r *Router) gnmiUnit() *unit {
	return &unit{name: "gnmi", class: classResource, spec: gnmiSpecOf, start: r.startGNMI,
		restart: func(old, c *Config) string {
			a, b := old.GNMI, c.GNMI
			switch {
			case !a.on() || !b.on():
				return "gNMI turned on or off"
			case a.Server != b.Server || a.Secure != b.Secure || a.port() != b.port() || a.tlsPort() != b.tlsPort():
				return "ports changed"
			case a.TrustPoint != b.TrustPoint, b.Secure && b.TrustPoint == "" && old.Hostname != c.Hostname:
				return "certificate changed"
			}
			return ""
		},
		update: func(old, c *Config) error {
			s := r.gnmi.Load()
			if s == nil {
				return nil
			}
			a, _ := gnmiSpecOf(old).(gnmiSpec)
			b, _ := gnmiSpecOf(c).(gnmiSpec)
			s.setUsers(c)
			if !reflect.DeepEqual(a.Users, b.Users) || !reflect.DeepEqual(a.Roles, b.Roles) || !slices.Equal(a.ACL, b.ACL) {
				s.gen.Add(1)
			}
			if s.bind != nil {
				s.bind.set(c.GNMI.bind())
			}
			return nil
		}}
}

func (s *gnmiServer) setUsers(c *Config) {
	users := c.loginUsers()
	if users == nil {
		users = &WebConfig{}
	}
	s.auth.setConfig(users, gnmiAllow(c))
}

func (r *Router) startGNMI(c *Config) error {
	const unit = "gnmi"
	s := newGNMIServer(r, r.webMux(), c.loginUsers())
	s.setUsers(c)
	var srvs []*http.Server
	r.gnmi.Store(s)
	r.onStop(unit, func() {
		s.stop() // the open subscriptions end
		if r.gnmi.CompareAndSwap(s, nil) {
			slog.Info("gnmi: stopped")
		}
		// the Set that causes this may have come through it: let it finish
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, srv := range srvs {
				if srv.Shutdown(ctx) != nil {
					_ = srv.Close()
				}
			}
		}()
	})
	if c.GNMI.Server {
		srv := s.http(nil)
		srvs = append(srvs, srv)
		port := fmt.Sprint(c.GNMI.port())
		b := newVRFBinder("gnmi (loopback)", nil, func(_ string, failed func(error)) (func(), error) {
			return s.serve(srv, false, "", []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}, failed)
		})
		err := b.sync()
		r.onStop(unit, b.closeAll)
		if err = r.optional(unit, err); err != nil {
			return err
		}
		r.launch(unit, unit+"-loopback", b.run)
	}
	if !c.GNMI.Secure {
		return nil
	}
	srv := s.http(nil)
	srvs = append(srvs, srv)
	addr := fmt.Sprintf(":%d", c.GNMI.tlsPort())
	s.bind = newVRFBinder("gnmi", c.GNMI.bind(), func(dev string, failed func(error)) (func(), error) {
		conf, err := gnmiTLS(c) // here, because a trustpoint may get its certificate later
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		if srv.TLSConfig == nil {
			srv.TLSConfig = conf
		}
		s.mu.Unlock()
		return s.serve(srv, true, dev, []string{addr}, failed)
	})
	return r.startBinder(unit, s.bind)
}

// gnmiTLS uses the trustpoint, or the self-signed certificate that the web UI has too.
func gnmiTLS(c *Config) (*tls.Config, error) {
	if c.GNMI.TrustPoint != "" {
		conf, err := pkiWebTLS(c.GNMI.TrustPoint)
		if err != nil {
			return nil, fmt.Errorf("gnxi secure-trustpoint %s: %w", c.GNMI.TrustPoint, err)
		}
		return conf, nil
	}
	cert, err := webCertificate(fmt.Sprintf(":%d", c.GNMI.tlsPort()), c.Hostname)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// http is a server that speaks HTTP/2 only, with TLS or, on the loopback, without.
func (s *gnmiServer) http(conf *tls.Config) *http.Server {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true) // serve decides: TLS is never left out by accident
	return &http.Server{Handler: s, Protocols: p, TLSConfig: conf, ConnContext: gnmiConnContext,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 16 << 10,
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: gnmiMaxStreams, MaxReadFrameSize: 16 << 10, MaxReceiveBufferPerConnection: 256 << 10,
			MaxReceiveBufferPerStream: 128 << 10, SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second, WriteByteTimeout: gnmiSendTime},
		// what it says is about broken connections and names their addresses
		ErrorLog: log.New(gnmiHTTPLog{}, "", 0)}
}

type gnmiHTTPLog struct{}

func (gnmiHTTPLog) Write(b []byte) (int, error) {
	slog.Debug("gnmi: connection", "msg", strings.TrimSpace(string(b)))
	return len(b), nil
}

// serve listens on the addresses. One that does not exist (no IPv6) is left out as long as
// there is another.
func (s *gnmiServer) serve(srv *http.Server, secure bool, dev string, addrs []string, failed func(error)) (func(), error) {
	var lc net.ListenConfig
	if dev != "" {
		lc.Control = bindToDevice(dev)
	}
	var ls []net.Listener
	var errs []error
	for _, a := range addrs {
		l, err := lc.Listen(context.Background(), "tcp", a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ls = append(ls, &gnmiListener{Listener: l, s: s})
	}
	if len(ls) == 0 {
		return nil, errors.Join(errs...)
	}
	for _, l := range ls {
		go func() {
			var err error
			if secure {
				err = srv.ServeTLS(l, "", "")
			} else {
				err = srv.Serve(l)
			}
			if !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				failed(err)
			}
		}()
	}
	return func() {
		for _, l := range ls {
			_ = l.Close()
		}
	}, nil
}

// ---------------------------------------------------------------- status

// GNMIStatus is GET /api/gnmi.
type GNMIStatus struct {
	Enabled      bool             `json:"enabled"`
	Server       bool             `json:"server"`
	Port         int              `json:"port,omitempty"`
	Secure       bool             `json:"secure_server"`
	SecurePort   int              `json:"secure_port,omitempty"`
	TrustPoint   string           `json:"secure_trustpoint,omitempty"`
	AccessClass  string           `json:"access_class,omitempty"`
	AccessClass6 string           `json:"ipv6_access_class,omitempty"`
	Users        bool             `json:"users"` // somebody can log in
	Listeners    []SvcListener    `json:"listeners"`
	Version      string           `json:"gnmi_version"`
	Connections  int              `json:"connections"`
	Refused      uint64           `json:"refused_connections"`
	Methods      []GNMIMethod     `json:"methods"`
	Subscribers  []GNMISubscriber `json:"subscribers"`
}

type GNMIMethod struct {
	Name   string `json:"name"`
	Calls  uint64 `json:"calls"`
	Errors uint64 `json:"errors"`
}

type GNMISubscriber struct {
	User     string    `json:"user"`
	From     string    `json:"from"`
	Since    time.Time `json:"since"`
	Mode     string    `json:"mode"`
	Encoding string    `json:"encoding"`
	Paths    []string  `json:"paths"` // without keys
	Updates  uint64    `json:"updates"`
	Bytes    uint64    `json:"bytes"`
}

func (r *Router) gnmiStatus() GNMIStatus {
	c := r.config()
	st := GNMIStatus{Version: gnmiVersion, Listeners: []SvcListener{}, Methods: []GNMIMethod{}, Subscribers: []GNMISubscriber{}}
	g := c.GNMI
	if g == nil || !g.Enabled {
		return st
	}
	st.Enabled, st.Server, st.Secure, st.TrustPoint, st.AccessClass, st.AccessClass6 = true, g.Server, g.Secure, g.TrustPoint, g.AccessClass, g.AccessClass6
	if g.Server {
		st.Port = g.port()
	}
	if g.Secure {
		st.SecurePort = g.tlsPort()
	}
	u := c.loginUsers()
	st.Users = u != nil && u.Password != "" || aaaRT.engine() != nil && aaaRT.engine().cfg.HTTP != nil
	s := r.gnmi.Load()
	if s == nil {
		return st
	}
	if s.bind != nil {
		st.Listeners = s.bind.listeners(g.bind())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Connections, st.Refused = s.conns, s.refused
	for name, n := range s.count {
		st.Methods = append(st.Methods, GNMIMethod{name, n.calls, n.errors})
	}
	slices.SortFunc(st.Methods, func(a, b GNMIMethod) int { return strings.Compare(a.Name, b.Name) })
	for c := range s.subs {
		st.Subscribers = append(st.Subscribers, GNMISubscriber{User: c.who.user, From: c.from, Since: c.since, Mode: []string{"STREAM", "ONCE", "POLL"}[c.mode],
			Encoding: map[int]string{gnmiJSON: "JSON", gnmiProto: "PROTO", gnmiIETF: "JSON_IETF"}[c.format], Paths: c.paths, Updates: c.updates, Bytes: c.bytes})
	}
	slices.SortFunc(st.Subscribers, func(a, b GNMISubscriber) int { return a.Since.Compare(b.Since) })
	return st
}

func (r *Router) registerGNMIAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/gnmi", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.gnmiStatus())
	})
}

// ---------------------------------------------------------------- commands

func gnmiShowNode() *cliNode {
	show := func(detail bool) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var st GNMIStatus
			if err := c.get("/api/gnmi", &st); err != nil {
				return err
			}
			c.printGNMI(st, detail)
			return nil
		}
	}
	return kw("gnxi", "gNMI server",
		kw("state", "Whether it answers, and where",
			kw("detail", "Counters and subscriptions too").do(show(true))).do(show(false)))
}

func (c *cliCtx) printGNMI(st GNMIStatus, detail bool) {
	w := c.out
	if !st.Enabled {
		fmt.Fprintln(w, "gNMI is off (gnxi).")
		return
	}
	on := func(b bool) string {
		if b {
			return "enabled"
		}
		return "disabled"
	}
	fmt.Fprintf(w, "gNMI version %s\n", st.Version)
	fmt.Fprintf(w, "  Secure server: %s", on(st.Secure))
	if st.Secure {
		fmt.Fprintf(w, ", port %d, trustpoint %s\n  Listening in: %s", st.SecurePort, orStr(st.TrustPoint, "none (self-signed certificate)"), svcListenText(st.Listeners))
	}
	fmt.Fprintf(w, "\n  Server without TLS: %s", on(st.Server))
	if st.Server {
		fmt.Fprintf(w, ", port %d on 127.0.0.1 and ::1 only", st.Port)
	}
	fmt.Fprintln(w)
	if st.AccessClass != "" || st.AccessClass6 != "" {
		fmt.Fprintf(w, "  Access class: %s, IPv6 %s\n", orStr(st.AccessClass, "none"), orStr(st.AccessClass6, "none"))
	}
	if !st.Server && !st.Secure {
		fmt.Fprintln(w, "% It does not answer: it needs \"gnxi secure-server\"")
	} else if !st.Users {
		fmt.Fprintln(w, "% Nobody can log in: it needs a user (username NAME secret PASSWORD)")
	}
	fmt.Fprintf(w, "  Connections: %d of %d, subscriptions: %d of %d\n", st.Connections, gnmiMaxConns, len(st.Subscribers), gnmiMaxSubs)
	if !detail {
		return
	}
	fmt.Fprintf(w, "  Refused connections: %d\n\n", st.Refused)
	tw := c.tab()
	fmt.Fprintln(tw, "Method\tCalls\tErrors")
	for _, m := range st.Methods {
		fmt.Fprintf(tw, "%s\t%d\t%d\n", m.Name, m.Calls, m.Errors)
	}
	tw.Flush()
	for _, s := range st.Subscribers {
		fmt.Fprintf(w, "\n%s from %s: %s, %s, since %s\n  %d updates, %d bytes\n", s.User, s.From, s.Mode, s.Encoding, s.Since.Local().Format(time.DateTime), s.Updates, s.Bytes)
		for _, p := range s.Paths {
			fmt.Fprintf(w, "  %s\n", p)
		}
	}
}

// ---------------------------------------------------------------- grammar

func addGNMIGrammar(g map[string]*cliNode) {
	set := func(f func(c *GNMIConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			if b.c.GNMI == nil {
				b.c.GNMI = &GNMIConfig{}
			}
			f(b.c.GNMI, t)
			return nil
		}
	}
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("gnxi", "gNMI (gRPC), for the users of the web UI",
			kw("server", "Answer without TLS, on 127.0.0.1 and ::1 only").set(set(func(c *GNMIConfig, _ []string) { c.Server = true })),
			kw("port", "TCP port without TLS (default 50052)",
				param("<1-65535>", "Port").set(set(func(c *GNMIConfig, t []string) { c.Port = atoi(t[2]) }))),
			kw("secure-server", "Answer with TLS").set(set(func(c *GNMIConfig, _ []string) { c.Secure = true })),
			kw("secure-port", "TCP port with TLS (default 9339)",
				param("<1-65535>", "Port").set(set(func(c *GNMIConfig, t []string) { c.SecurePort = atoi(t[2]) }))),
			kw("secure-trustpoint", "Certificate (default: a self-signed one)",
				param("WORD", "Trustpoint").set(set(func(c *GNMIConfig, t []string) { c.TrustPoint = t[2] }))),
			kw("access-class", "Restrict access by source address",
				param("WORD", "Standard access list").set(set(func(c *GNMIConfig, t []string) { c.AccessClass = t[2] })),
				kw("ipv6", "IPv6 access list", param("WORD", "IPv6 access list").set(set(func(c *GNMIConfig, t []string) { c.AccessClass6 = t[3] })))),
			svcVRFNode("Answer only in this VRF (repeat for more)", func(b *iosB, v string) {
				_ = set(func(c *GNMIConfig, _ []string) { c.VRFs = appendUnique(c.bind(), v) })(b, nil)
			})).
			set(set(func(c *GNMIConfig, _ []string) { c.Enabled = true })).many()) // many: typed after its options, it keeps them
}

func renderGNMI(w func(depth int, f string, a ...any), sep func(), c *Config) {
	g := c.GNMI
	if g == nil || reflect.DeepEqual(*g, GNMIConfig{}) {
		return
	}
	word := func(on bool, s string) {
		if on {
			w(0, "%s", s)
		}
	}
	word(g.Enabled, "gnxi")
	word(g.Server, "gnxi server")
	word(g.Port != 0, fmt.Sprintf("gnxi port %d", g.Port))
	word(g.Secure, "gnxi secure-server")
	word(g.SecurePort != 0, fmt.Sprintf("gnxi secure-port %d", g.SecurePort))
	word(g.TrustPoint != "", "gnxi secure-trustpoint "+g.TrustPoint)
	word(g.AccessClass != "", "gnxi access-class "+g.AccessClass)
	word(g.AccessClass6 != "", "gnxi access-class ipv6 "+g.AccessClass6)
	for _, v := range g.bind() {
		w(0, "gnxi vrf %s", v)
	}
	sep()
}
