package main

// The 802.1X supplicant: the router logs in at the switch it is connected to. One state
// machine per port under one lock, driven by the frames of the port and a tick every
// second. EAP is in eap_client.go, the configuration in dot1x_supp_config.go.
//
// Nothing is blocked on this side: the switch is what keeps the port closed. When the
// router stops it does not log off, so that the switch leaves the port open while the
// router starts again.

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	suppLinkDown = "link down"
	suppConnect  = "connecting"
	suppRunning  = "authenticating"
	suppIn       = "authenticated"
	suppHeld     = "held"
	suppNoAuth   = "no authenticator" // nobody asks: a switch without 802.1X

	suppNoAuthRetry = 60 * time.Second
)

// suppBackend is the kernel; tests join it to an authenticator.
type suppBackend interface {
	Index(port string) int
	Link(port string) dot1xLink
	Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error)
	Send(port string, pdu []byte) error
	Close()
}

// lateSupp is a kernel that does not keep the supplicant waiting (late.go): the lock is also
// the one an answer to the switch needs, which gives up on a login after some seconds.
type lateSupp struct {
	suppBackend
	links late[suppDev, dot1xLink]
	socks late[suppDev, suppSock]
}

type suppDev struct { // a port whose device is created again is another one
	port string
	idx  int
}

type suppSock struct {
	c   io.Closer
	err error
}

type suppCloser struct {
	io.Closer
	wait time.Duration
}

func (c suppCloser) Close() error {
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Closer.Close() }()
	lateWaitFor(done, c.wait)
	return nil
}

// Link is not up until the kernel has answered once.
func (k *lateSupp) Link(port string) dot1xLink {
	l, _ := k.links.ask(suppDev{port, k.Index(port)}, func() dot1xLink { return k.suppBackend.Link(port) })
	return l
}

func (k *lateSupp) Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	s, ok := k.socks.take(suppDev{port, k.Index(port)}, func() (s suppSock) {
		s.c, s.err = k.suppBackend.Listen(port, fn)
		return s
	})
	switch {
	case !ok:
		return nil, errNotYet
	case s.err != nil:
		return nil, s.err
	}
	return suppCloser{s.c, k.socks.wait}, nil
}

// keep ends the questions about ports that are not wanted.
func (k *lateSupp) keep(want func(suppDev) bool) {
	k.links.forget(want, func(dot1xLink) {})
	k.socks.forget(want, func(s suppSock) {
		if s.c != nil {
			_ = s.c.Close()
		}
	})
}

func (k *lateSupp) Close() {
	k.keep(nil)
	k.suppBackend.Close()
}

type suppPortRT struct {
	conf    SupplicantPort
	eap     eapClientConf
	set     string // the settings of the login, to see a change
	problem string

	idx    int
	link   dot1xLink
	sock   io.Closer
	client *eapClient

	state   string
	since   time.Time
	next    time.Time // of the state's timer
	starts  int
	in      bool   // the switch let the router in; stays while it asks again
	waved   bool   // without a login
	method  string // of the last login
	server  string
	version string
	err     string
	logins  uint64
	fails   uint64
	rx, tx  uint64
	peer    [6]byte
}

type suppRuntime struct {
	mu         sync.Mutex
	open       func() (suppBackend, error)
	now        func() time.Time
	patience   time.Duration // instead of lateGrace; for tests that have a clock of their own
	be         suppBackend
	ports      map[string]*suppPortRT
	err        string
	stop, done chan struct{}
}

var suppRT = newSuppRuntime(openSuppBackend)

func newSuppRuntime(open func() (suppBackend, error)) *suppRuntime {
	return &suppRuntime{open: open, now: time.Now, ports: map[string]*suppPortRT{}}
}

// suppConf puts together what a port logs in with.
func suppConf(c *Config, p *SupplicantPort, now func() time.Time) (e eapClientConf) {
	cr, pr := c.Supplicant.credentials(p.Credentials), c.Supplicant.profile(p.Profile)
	e.Now = now
	if cr != nil {
		e.User, e.Password, e.Outer = cr.Username, cr.Password, cr.AnonymousID
	}
	if pr != nil {
		for _, m := range pr.Methods {
			if m != "peap" || cr != nil && cr.Password != "" {
				e.Methods = append(e.Methods, eapProfileMethods[m])
			}
		}
		tp := pr.TrustPoint
		e.ServerName = pr.ServerName
		// asked at each login: the certificate may have been renewed
		e.Roots = func() (*x509.CertPool, error) { return pkiRoots(tp) }
		e.Cert = func() (tls.Certificate, error) { return pkiTLSCertificate(tp, now()) }
	}
	return e
}

// configure takes a configuration; ports whose login did not change are left alone.
func (d *suppRuntime) configure(c *Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	want := map[string]bool{}
	for _, n := range suppPorts(c) {
		want[n] = true
	}
	for n, p := range d.ports {
		if !want[n] {
			if p.in || p.state == suppRunning {
				d.send(p, eapolLogoff, nil)
			}
			d.closePort(p)
			delete(d.ports, n)
		}
	}
	for n := range want {
		conf := *suppFind(c.Supplicant.Ports, n, func(x *SupplicantPort) string { return x.Interface })
		p := d.ports[n]
		if p == nil {
			p = &suppPortRT{state: suppLinkDown, since: d.now()}
			d.ports[n] = p
		}
		problem := suppProblem(c, &conf)
		if problem != "" && problem != p.problem {
			slog.Warn("dot1x supplicant: cannot log in", "interface", n, "reason", problem)
		}
		eap := suppConf(c, &conf, d.now)
		tp := ""
		if pr := c.Supplicant.profile(conf.Profile); pr != nil {
			tp = pr.TrustPoint
		}
		set := fmt.Sprintf("%q %q %q %v %q %q %q", eap.User, eap.Password, eap.Outer, eap.Methods, eap.ServerName, tp, problem)
		changed := p.set != "" && p.set != set
		p.conf, p.eap, p.set, p.problem = conf, eap, set, problem
		if changed {
			d.restart(p)
		}
	}
	return d.step()
}

func (d *suppRuntime) closePort(p *suppPortRT) {
	if p.client != nil {
		p.client.close()
		p.client = nil
	}
	if p.sock != nil {
		_ = p.sock.Close()
		p.sock = nil
	}
}

func (d *suppRuntime) to(p *suppPortRT, state string, wait time.Duration) {
	if p.state != state {
		p.since = d.now()
	}
	p.state, p.next = state, d.now().Add(wait)
}

// restart begins the login again at the next step.
func (d *suppRuntime) restart(p *suppPortRT) {
	if p.client != nil {
		p.client.close()
		p.client = nil
	}
	p.starts, p.err = 0, ""
	d.to(p, suppConnect, 0)
}

func orSeconds(n, def int) time.Duration {
	if n == 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

func (d *suppRuntime) send(p *suppPortRT, typ byte, body []byte) {
	if d.be == nil || p.idx == 0 {
		return
	}
	if err := d.be.Send(p.conf.Interface, eapolFrame{eapolVersion, typ, body}.marshal()); err != nil {
		slog.Debug("dot1x supplicant: send", "interface", p.conf.Interface, "err", err)
		return
	}
	p.tx++
}

// step follows links and timers.
func (d *suppRuntime) step() error {
	if len(d.ports) == 0 {
		if d.be != nil {
			d.be.Close()
			d.be = nil
		}
		return nil
	}
	if d.be == nil {
		be, err := d.open()
		if err != nil {
			d.err = err.Error()
			return err
		}
		k := &lateSupp{suppBackend: be}
		k.links.wait, k.socks.wait = d.patience, d.patience
		d.be, d.err = k, ""
	}
	now := d.now()
	if k, ok := d.be.(*lateSupp); ok {
		k.keep(func(x suppDev) bool { p := d.ports[x.port]; return p != nil && (p.idx == 0 || p.idx == x.idx) })
	}
	for name, p := range d.ports {
		if idx := d.be.Index(name); idx != p.idx {
			d.closePort(p)
			p.idx, p.in, p.link = idx, false, dot1xLink{}
			d.to(p, suppLinkDown, 0)
		}
		if p.idx == 0 {
			continue
		}
		if p.sock == nil {
			s, err := d.be.Listen(name, func(dst, src [6]byte, pdu []byte) { d.receive(name, src, pdu) })
			if err != nil {
				p.err = err.Error()
				continue
			}
			p.sock = s
		}
		l := d.be.Link(name)
		if !l.Up || l.Changes != p.link.Changes {
			p.in, p.waved = false, false
			d.restart(p)
		}
		p.link = l
		if !l.Up {
			d.to(p, suppLinkDown, 0)
			continue
		}
		if p.problem != "" || now.Before(p.next) {
			continue
		}
		switch p.state {
		case suppLinkDown, suppConnect, suppNoAuth:
			if p.starts >= cmp.Or(p.conf.MaxStart, 3) {
				if p.state != suppNoAuth {
					slog.Info("dot1x supplicant: nobody asks for a login", "interface", name)
				}
				d.to(p, suppNoAuth, suppNoAuthRetry)
			} else {
				d.to(p, suppConnect, orSeconds(p.conf.StartPeriod, 30))
			}
			p.starts++
			d.send(p, eapolStart, nil)
		case suppRunning:
			d.failed(p, "the switch does not go on with the login")
			fallthrough
		case suppHeld:
			err := p.err
			d.restart(p)
			p.err = err // until the next login says otherwise
		}
	}
	return nil
}

func (d *suppRuntime) failed(p *suppPortRT, why string) {
	p.fails++
	if p.err != why || p.in {
		slog.Warn("dot1x supplicant: login failed", "interface", p.conf.Interface, "user", p.eap.User, "reason", why)
	}
	p.err = why
}

func (d *suppRuntime) receive(name string, src [6]byte, pdu []byte) {
	f, err := parseEAPOL(pdu)
	if err != nil || f.Type != eapolEAP {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.ports[name]
	if p == nil || p.problem != "" || len(f.Body) == 0 || f.Body[0] == eapResponse {
		return
	}
	p.rx++
	p.peer = src
	if p.client == nil {
		p.client = &eapClient{conf: p.eap}
	}
	out, ev := p.client.step(f.Body)
	switch ev {
	case eapGoesOn:
		if out == nil {
			return
		}
		if p.state == suppHeld {
			p.err = ""
		}
		d.to(p, suppRunning, orSeconds(p.conf.AuthPeriod, 30))
		d.send(p, eapolEAP, out)
	case eapLoggedIn, eapWaved:
		p.waved = ev == eapWaved
		p.method, p.server, p.version = "", "", ""
		if t := p.client.tun; t != nil && !p.waved {
			p.method, p.server, p.version = eapMethodName(p.client.method), t.Server, t.TLS
		}
		if !p.in {
			slog.Info("dot1x supplicant: the switch opened the port", "interface", name, "user", p.eap.User, "method", orStr(p.method, "none"), "server", p.server)
		}
		p.in, p.err, p.starts = true, "", 0
		if !p.waved {
			p.logins++
		}
		p.client.close()
		p.client = nil
		d.to(p, suppIn, 0)
	case eapRefused:
		why := "the switch or its server refused the login"
		if p.client.err != nil {
			why = p.client.err.Error()
		}
		d.failed(p, why)
		p.in = false
		p.client.close()
		p.client = nil
		d.to(p, suppHeld, orSeconds(p.conf.HeldPeriod, 60))
	}
}

func (d *suppRuntime) start() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	d.stop, d.done = stop, done
	go func() {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				d.mu.Lock()
				_ = d.step()
				d.mu.Unlock()
			}
		}
	}()
}

// halt ends the runtime; logoff tells the switches, which close their ports.
func (d *suppRuntime) halt(logoff bool) {
	d.mu.Lock()
	stop, done := d.stop, d.done
	d.stop, d.done = nil, nil
	for n, p := range d.ports {
		if logoff && (p.in || p.state == suppRunning) {
			d.send(p, eapolLogoff, nil)
		}
		d.closePort(p)
		delete(d.ports, n)
	}
	if d.be != nil {
		d.be.Close()
		d.be = nil
	}
	d.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}

// ---------------------------------------------------------------- unit, API and show

type suppSpec struct {
	S     *SupplicantConfig
	Ports []string
	Trust []string // trustpoints that exist
}

func (r *Router) supplicantUnit() *unit {
	u := &unit{name: "dot1x-supplicant", class: classUpdate,
		spec: func(c *Config) any {
			ports := suppPorts(c)
			if len(ports) == 0 {
				return nil
			}
			s := suppSpec{S: c.Supplicant, Ports: ports}
			for _, p := range c.Supplicant.Profiles {
				if c.trustPoint(p.TrustPoint) != nil {
					s.Trust = append(s.Trust, p.TrustPoint)
				}
			}
			return s
		},
		start: func(c *Config) error {
			if err := suppRT.configure(c); err != nil {
				slog.Error("dot1x supplicant", "err", err)
			}
			suppRT.start()
			// no target: the router stops, and the switch shall keep the port open
			r.onStop("dot1x-supplicant", func() { suppRT.halt(r.target != nil && !restarting.Load()) })
			return nil
		}}
	u.update = func(_, c *Config) error {
		if err := suppRT.configure(c); err != nil {
			slog.Error("dot1x supplicant", "err", err)
		}
		return nil
	}
	return u
}

// SupplicantStatus is one port in "show dot1x supplicant".
type SupplicantStatus struct {
	Interface string `json:"interface"`
	State     string `json:"state"`
	Open      bool   `json:"open"` // the switch lets the router in, as far as it said
	Since     string `json:"since"`
	Username  string `json:"username,omitempty"`
	Profile   string `json:"eap_profile,omitempty"`
	Method    string `json:"method,omitempty"`
	TLS       string `json:"tls,omitempty"`
	Server    string `json:"server_certificate,omitempty"`
	Switch    string `json:"authenticator,omitempty"`
	Unasked   bool   `json:"without_login,omitempty"`
	Error     string `json:"error,omitempty"`
	Logins    uint64 `json:"logins"`
	Failures  uint64 `json:"failures"`
	RxEAPOL   uint64 `json:"rx_eapol"`
	TxEAPOL   uint64 `json:"tx_eapol"`
}

func (d *suppRuntime) status() []SupplicantStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []SupplicantStatus{}
	for n, p := range d.ports {
		s := SupplicantStatus{Interface: n, State: p.state, Open: p.in, Since: p.since.UTC().Format(time.RFC3339), Username: p.eap.User,
			Profile: p.conf.Profile, Method: p.method, TLS: p.version, Server: p.server, Unasked: p.in && p.waved,
			Logins: p.logins, Failures: p.fails, RxEAPOL: p.rx, TxEAPOL: p.tx}
		if p.peer != ([6]byte{}) {
			s.Switch = guardHWText(p.peer)
		}
		for _, e := range []string{p.problem, d.err, p.err} {
			if e != "" {
				s.Error = e
				break
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b SupplicantStatus) int { return strings.Compare(a.Interface, b.Interface) })
	return out
}

// again starts the login of one port, or of all.
func (d *suppRuntime) again(iface string) (n int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, p := range d.ports {
		if iface == "" || iface == name {
			d.restart(p)
			n++
		}
	}
	if n == 0 && iface != "" {
		return 0, fmt.Errorf("%s: no dot1x pae supplicant", iface)
	}
	return n, d.step()
}

func registerSupplicantAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/dot1x/supplicant", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(suppRT.status())
	})
	mux.Handle("POST /api/dot1x/supplicant/restart", localOnly(func(w http.ResponseWriter, req *http.Request) {
		n, err := suppRT.again(req.URL.Query().Get("interface"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	}))
}

func (c *cliCtx) showSupplicant() error {
	var st []SupplicantStatus
	if err := c.get("/api/dot1x/supplicant", &st); err != nil {
		return err
	}
	if len(st) == 0 {
		fmt.Fprintln(c.out, "No interface with dot1x pae supplicant")
	}
	for _, s := range st {
		fmt.Fprintf(c.out, "Dot1x Supplicant Info for %s\n%s\n", s.Interface, "-----------------------------------")
		line := func(k, v string) {
			if v != "" {
				fmt.Fprintf(c.out, "%-25s = %s\n", k, v)
			}
		}
		state := s.State
		if s.Unasked {
			state += " (the switch did not ask for a login)"
		}
		line("State", state)
		line("Port open at the switch", map[bool]string{true: "yes", false: "no"}[s.Open])
		line("Since", s.Since)
		line("Username", s.Username)
		line("EAP profile", s.Profile)
		line("Method", s.Method)
		line("TLS", s.TLS)
		line("Server certificate", s.Server)
		line("Authenticator", s.Switch)
		line("Problem", s.Error)
		line("Logins / failures", fmt.Sprintf("%d / %d", s.Logins, s.Failures))
		line("EAPOL received / sent", fmt.Sprintf("%d / %d", s.RxEAPOL, s.TxEAPOL))
		fmt.Fprintln(c.out)
	}
	return nil
}
