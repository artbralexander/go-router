package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	mrand "math/rand"
	"strings"
	"testing"
	"time"
)

var suppNow = time.Unix(1_800_000_000, 0)

type suppCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newSuppCA(t testing.TB, name string) *suppCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: suppNow.Add(-time.Hour), NotAfter: suppNow.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := &suppCA{key: key, pool: x509.NewCertPool()}
	ca.cert, _ = x509.ParseCertificate(der)
	ca.pool.AddCert(ca.cert)
	return ca
}

// issue makes a certificate; many names make it long enough for fragments.
func (ca *suppCA) issue(t testing.TB, name string, usage x509.ExtKeyUsage, end time.Time, names ...string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: suppNow.Add(-time.Hour), NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// eapTestServer is a RADIUS server's EAP: the packets it sends are requests.
type eapTestServer struct {
	conf     *tls.Config
	method   byte
	password string
	alice    string // the user it knows
	forge    bool   // it proves nothing in MSCHAPv2
	outer    string
	inner    string
	id       byte
	t        *eapTunnel
	over     bool
}

func (s *eapTestServer) request(typ byte, d []byte) []byte {
	s.id++
	return eapPacket{Code: eapRequest, ID: s.id, Type: typ, Data: d}.encode()
}

func (s *eapTestServer) run(c *eapTLSConn) error {
	x := tls.Server(c, s.conf)
	if err := x.Handshake(); err != nil {
		return err
	}
	if s.method == eapTLS {
		if x.ConnectionState().Version == tls.VersionTLS13 {
			_, err := x.Write([]byte{0})
			return err
		}
		return nil
	}
	c.idle <- struct{}{} // the client confirms the last flight with an empty message
	<-c.in
	local := newEAPLocal("server", func(u string) (string, bool) { return s.password, u == s.alice })
	buf := make([]byte, 1<<14)
	ask := func(b []byte, full bool) (eapPacket, error) {
		if !full {
			b = b[4:]
		}
		if _, err := x.Write(b); err != nil {
			return eapPacket{}, err
		}
		n, err := x.Read(buf)
		if err != nil {
			return eapPacket{}, err
		}
		if full && n > 5 && buf[4] == eapTLV {
			return parseEAP(buf[:n])
		}
		return eapPacket{Code: eapResponse, Type: buf[0], Data: append([]byte(nil), buf[1:n]...)}, nil
	}
	in, err := ask(eapPacket{Code: eapRequest, ID: 1, Type: eapIdentity}.encode(), true) // as FreeRADIUS does
	if err != nil {
		return err
	}
	s.inner = string(in.Data)
	in.ID = local.id
	for {
		r, err := local.step(nil, in, nil)
		if err != nil {
			return err
		}
		if r.Done {
			status := byte(2)
			if r.OK {
				status = 1
			}
			in, err := ask(eapPacket{Code: eapRequest, ID: 9, Type: eapTLV, Data: []byte{0x80, 3, 0, 2, 0, status}}.encode(), true)
			if err != nil {
				return err
			}
			if in.Type != eapTLV || in.Data[5] != 1 {
				return errors.New("the client says that it failed")
			}
			return nil
		}
		p, _ := parseEAP(r.Packet)
		if s.forge && p.Data[0] == mschapSuccess {
			copy(p.Data[4:], "S=0000")
			r.Packet = p.encode()
		}
		if in, err = ask(r.Packet, false); err != nil {
			return err
		}
		in.ID = p.ID
	}
}

// answer takes a response of the client; nil starts the conversation.
func (s *eapTestServer) answer(raw []byte) []byte {
	if raw == nil {
		s.t, s.over = nil, false
		return s.request(eapIdentity, nil)
	}
	end := func(ok bool) []byte {
		s.over = true
		if ok {
			return eapPacket{Code: eapSuccess, ID: s.id}.encode()
		}
		return eapPacket{Code: eapFailure, ID: s.id}.encode()
	}
	p, err := parseEAP(raw)
	if err != nil || p.ID != s.id {
		return nil
	}
	switch {
	case p.Type == eapIdentity:
		s.outer = string(p.Data)
		return s.request(s.method, []byte{eapTLSStart})
	case p.Type != s.method:
		return end(false)
	case s.t == nil:
		c := &eapTLSConn{in: make(chan []byte), idle: make(chan struct{}), stop: make(chan struct{})}
		s.t = &eapTunnel{conn: c, end: make(chan error, 1), begun: true, run: func(io.ReadWriter) error { return s.run(c) }}
		go func() { s.t.end <- s.t.run(nil) }()
		s.t.flight()
	}
	if len(p.Data) == 1 && len(s.t.tx) == 0 && len(s.t.rx) == 0 {
		if s.t.over {
			return end(s.t.done)
		}
		s.t.conn.in <- nil
		s.t.flight()
		return s.request(s.method, s.t.fragment())
	}
	d := s.t.step(p.Data)
	if s.t.over && len(d) == 1 && len(s.t.tx) == 0 {
		return end(s.t.done)
	}
	return s.request(s.method, d)
}

func suppTestConf(ca *suppCA, methods ...byte) eapClientConf {
	return eapClientConf{User: "router1", Password: "s3cret", Methods: methods, Now: func() time.Time { return suppNow },
		Roots: func() (*x509.CertPool, error) { return ca.pool, nil },
		Cert:  func() (tls.Certificate, error) { return tls.Certificate{}, errors.New("no certificate") }}
}

func eapTalk(t *testing.T, c *eapClient, s *eapTestServer) eapEvent {
	t.Helper()
	req := s.answer(nil)
	for i := 0; i < 200; i++ {
		out, ev := c.step(req)
		if ev != eapGoesOn {
			return ev
		}
		if len(out) > eapTLSFragment+20 {
			t.Fatalf("a response of %d bytes", len(out))
		}
		if again, _ := c.step(req); string(again) != string(out) {
			t.Fatal("a repeated request gets another answer")
		}
		if req = s.answer(out); req == nil {
			t.Fatal("the server has nothing to say")
		}
	}
	t.Fatal("no end")
	return 0
}

func TestEAPClient(t *testing.T) {
	ca, other := newSuppCA(t, "CA"), newSuppCA(t, "Other CA")
	var many []string
	for _, c := range "abcdefghijklmnopqrstuvwxyz" {
		many = append(many, strings.Repeat(string(c), 60)+".radius.example.com")
	}
	end := suppNow.Add(time.Hour)
	good := ca.issue(t, "radius", x509.ExtKeyUsageServerAuth, end, append(many, "radius.example.com")...)
	mine := ca.issue(t, "router1", x509.ExtKeyUsageClientAuth, end, many...)
	server := func(cert tls.Certificate, method byte, version uint16) *eapTestServer {
		tc := &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: version, Time: func() time.Time { return suppNow }}
		if method == eapTLS {
			tc.ClientAuth, tc.ClientCAs = tls.RequireAndVerifyClientCert, ca.pool
		}
		return &eapTestServer{conf: tc, method: method, password: "s3cret", alice: "router1"}
	}
	for _, x := range []struct {
		name    string
		conf    func(c *eapClientConf, s *eapTestServer)
		cert    tls.Certificate
		method  byte
		version uint16
		want    eapEvent
		err     string
	}{
		{name: "PEAP", cert: good, method: eapPEAP, want: eapLoggedIn},
		{name: "PEAP with a hidden name", cert: good, method: eapPEAP, want: eapLoggedIn, conf: func(c *eapClientConf, _ *eapTestServer) { c.Outer = "anonymous" }},
		{name: "PEAP with a domain", cert: good, method: eapPEAP, want: eapLoggedIn, conf: func(c *eapClientConf, _ *eapTestServer) { c.User = `EXAMPLE\router1` }},
		{name: "PEAP, the name fits", cert: good, method: eapPEAP, want: eapLoggedIn, conf: func(c *eapClientConf, _ *eapTestServer) { c.ServerName = "radius.example.com" }},
		{name: "PEAP, another name", cert: good, method: eapPEAP, want: eapRefused, err: "refused", conf: func(c *eapClientConf, _ *eapTestServer) { c.ServerName = "other.example.com" }},
		{name: "wrong password", cert: good, method: eapPEAP, want: eapRefused, err: "unknown user or wrong password", conf: func(c *eapClientConf, _ *eapTestServer) { c.Password = "x" }},
		{name: "a server without the password", cert: good, method: eapPEAP, want: eapRefused, err: "does not know the password", conf: func(_ *eapClientConf, s *eapTestServer) { s.forge = true }},
		{name: "EAP-TLS 1.2", cert: good, method: eapTLS, version: tls.VersionTLS12, want: eapLoggedIn},
		{name: "EAP-TLS 1.3", cert: good, method: eapTLS, version: tls.VersionTLS13, want: eapLoggedIn},
		{name: "no certificate of its own", cert: good, method: eapTLS, want: eapRefused, err: "no certificate", conf: func(c *eapClientConf, _ *eapTestServer) {
			c.Cert = func() (tls.Certificate, error) { return tls.Certificate{}, errors.New("no certificate") }
		}},
		{name: "another CA", cert: other.issue(t, "radius", x509.ExtKeyUsageServerAuth, end), method: eapPEAP, want: eapRefused, err: "unknown authority"},
		{name: "a client's certificate as server", cert: mine, method: eapPEAP, want: eapRefused, err: "incompatible key usage"},
		{name: "expired", cert: ca.issue(t, "radius", x509.ExtKeyUsageServerAuth, suppNow.Add(-time.Minute)), method: eapTLS, want: eapRefused, err: "expired"},
		{name: "a method it does not have", cert: good, method: eapTypeMD5, want: eapRefused, err: "asks for EAP-MD5"},
	} {
		t.Run(x.name, func(t *testing.T) {
			conf := suppTestConf(ca, eapTLS, eapPEAP)
			conf.Cert = func() (tls.Certificate, error) { return mine, nil }
			s := server(x.cert, x.method, x.version)
			if x.conf != nil {
				x.conf(&conf, s)
			}
			c := &eapClient{conf: conf}
			defer c.close()
			for range 2 { // the switch asks again later
				if ev := eapTalk(t, c, s); ev != x.want {
					t.Fatalf("event %d, %v", ev, c.err)
				}
				if x.err == "" && c.err != nil || x.err != "" && (c.err == nil || !strings.Contains(c.err.Error(), x.err)) {
					t.Fatalf("error %v", c.err)
				}
			}
			if x.want == eapLoggedIn && x.method == eapPEAP && (s.inner != conf.User || s.outer != conf.Outer && conf.Outer != "") {
				t.Fatalf("names %q %q", s.outer, s.inner)
			}
		})
	}

	// without a certificate the login goes on with the other method, if the server has it
	c0 := &eapClient{conf: suppTestConf(ca, eapTLS, eapPEAP)}
	defer c0.close()
	c0.step(eapPacket{Code: eapRequest, ID: 1, Type: eapIdentity}.encode())
	out0, _ := c0.step(eapPacket{Code: eapRequest, ID: 2, Type: eapTLS, Data: []byte{eapTLSStart}}.encode())
	if p, _ := parseEAP(out0); p.Type != eapNak || string(p.Data) != string([]byte{eapPEAP}) {
		t.Fatalf("% x", out0)
	}
	if ev := eapTalk(t, c0, server(good, eapPEAP, 0)); ev != eapLoggedIn || c0.err != nil {
		t.Fatal(ev, c0.err)
	}

	// what nobody asked for changes nothing, a forged Success ends no login
	c := &eapClient{conf: suppTestConf(ca, eapPEAP)}
	defer c.close()
	if _, ev := c.step(eapPacket{Code: eapFailure, ID: 1}.encode()); ev != eapIgnored {
		t.Fatal(ev)
	}
	if _, ev := c.step(eapPacket{Code: eapSuccess, ID: 1}.encode()); ev != eapWaved {
		t.Fatal(ev)
	}
	s := server(good, eapPEAP, 0)
	out, _ := c.step(s.answer(nil))
	c.step(s.answer(out))
	if _, ev := c.step(eapPacket{Code: eapSuccess, ID: 7}.encode()); ev != eapIgnored {
		t.Fatal(ev)
	}
}

// Whatever a server or somebody on the wire sends: no panic, no login.
func TestEAPClientRandom(t *testing.T) {
	ca := newSuppCA(t, "CA")
	good := ca.issue(t, "radius", x509.ExtKeyUsageServerAuth, suppNow.Add(time.Hour))
	rnd := mrand.New(mrand.NewSource(1))
	for range 300 {
		c := &eapClient{conf: suppTestConf(ca, eapPEAP, eapTLS)}
		s := &eapTestServer{conf: &tls.Config{Certificates: []tls.Certificate{good}, MaxVersion: tls.VersionTLS12, Time: func() time.Time { return suppNow }}, method: eapPEAP, password: "other", alice: "router1"}
		req := s.answer(nil)
		for i := 0; i < 40 && req != nil; i++ {
			sent := append([]byte(nil), req...)
			if rnd.Intn(6) == 0 && len(sent) > 5 {
				sent[4+rnd.Intn(len(sent)-4)] ^= byte(1 + rnd.Intn(255))
			}
			out, ev := c.step(sent)
			if ev == eapLoggedIn {
				t.Fatal("logged in with a wrong password")
			}
			if out == nil {
				break
			}
			req = s.answer(out)
		}
		c.close()
		if s.t != nil {
			s.t.close()
		}
	}
	for range 3000 {
		m := &mschapPeer{user: "u", password: "p", rand: rnd}
		b := make([]byte, rnd.Intn(40))
		rnd.Read(b)
		if len(b) > 0 {
			b[0] &= 7
		}
		_, _ = m.step(b)
		_, _ = peapResult(b)
		peapRequest(b)
	}
}

// ---------------------------------------------------------------- the port

type fakeSupp struct {
	idx     int
	link    dot1xLink
	fn      func(dst, src [6]byte, pdu []byte)
	sent    []eapolFrame
	onFrame func(f eapolFrame)
}

func (f *fakeSupp) Index(string) int      { return f.idx }
func (f *fakeSupp) Link(string) dot1xLink { return f.link }
func (f *fakeSupp) Close()                {}
func (f *fakeSupp) Listen(_ string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	f.fn = fn
	return msCloser(func() { f.fn = nil }), nil
}
func (f *fakeSupp) Send(_ string, pdu []byte) error {
	x, err := parseEAPOL(append([]byte(nil), pdu...))
	f.sent = append(f.sent, x)
	return err
}

const suppText = `router-id 192.0.2.1
crypto pki trustpoint LAB
 enrollment terminal
dot1x credentials UPLINK
 username router1
 password 0 my s3cret
 anonymous-id anonymous
eap profile CORP
 method peap
 method tls
 pki-trustpoint LAB
 server-name radius.example.com
interface eth1
 dot1x pae supplicant
 dot1x credentials UPLINK
 dot1x supplicant eap profile CORP
 dot1x timeout held-period 20
 dot1x max-start 2
`

func TestSupplicantPort(t *testing.T) {
	ca := newSuppCA(t, "CA")
	srv := &eapTestServer{conf: &tls.Config{Certificates: []tls.Certificate{ca.issue(t, "radius", x509.ExtKeyUsageServerAuth, suppNow.Add(time.Hour), "radius.example.com")},
		Time: func() time.Time { return suppNow }}, method: eapPEAP, password: "my s3cret", alice: "router1"}
	f := &fakeSupp{idx: 5, link: dot1xLink{Up: true, Changes: 1}}
	now := suppNow
	d := newSuppRuntime(func() (suppBackend, error) { return f, nil })
	d.now, d.patience = func() time.Time { return now }, time.Minute
	c := mustIOS(t, suppText)
	if err := d.configure(c); err != nil {
		t.Fatal(err)
	}
	trust := func() { d.ports["eth1"].eap.Roots = func() (*x509.CertPool, error) { return ca.pool, nil } }
	trust()
	mute := false
	talk := func() { // the switch answers what the router has sent
		for len(f.sent) > 0 && !mute {
			x := f.sent[0]
			f.sent = f.sent[1:]
			var r []byte
			switch x.Type {
			case eapolStart:
				r = srv.answer(nil)
			case eapolEAP:
				r = srv.answer(x.Body)
			}
			if r != nil {
				f.fn(paeGroup, [6]byte{2, 0, 0, 0, 0, 9}, eapolFrame{eapolVersion, eapolEAP, r}.marshal())
			}
		}
	}
	pass := func(s time.Duration) {
		for ; s > 0; s -= time.Second {
			now = now.Add(time.Second)
			_ = d.step()
			talk()
		}
	}
	want := func(state string, open bool) SupplicantStatus {
		t.Helper()
		s := d.status()[0]
		if s.State != state || s.Open != open {
			t.Fatalf("%+v", s)
		}
		return s
	}
	talk()
	if s := want(suppIn, true); s.Method != "PEAP" || s.TLS != "TLS 1.2" || s.Server != "CN=radius" || s.Logins != 1 || srv.outer != "anonymous" {
		t.Fatalf("%+v", s)
	}
	// the switch asks again: the port is open meanwhile
	f.fn(paeGroup, [6]byte{2}, eapolFrame{eapolVersion, eapolEAP, srv.answer(nil)}.marshal())
	want(suppRunning, true)
	talk()
	want(suppIn, true)

	// the same configuration does not start again; another password does
	if _ = d.configure(c); len(f.sent) != 0 {
		t.Fatal("started again")
	}
	trust()
	srv.password = "changed"
	if _, err := d.again("eth1"); err != nil {
		t.Fatal(err)
	}
	talk()
	if s := want(suppHeld, false); !strings.Contains(s.Error, "wrong password") {
		t.Fatalf("%+v", s)
	}
	pass(19 * time.Second)
	if s := want(suppHeld, false); s.Failures != 1 {
		t.Fatalf("%+v", s)
	}
	srv.password = "my s3cret"
	pass(2 * time.Second)
	if s := want(suppIn, true); s.Error != "" {
		t.Fatalf("%+v", s)
	}

	// the link flaps, faster than the poll
	f.link.Changes += 2
	pass(time.Second)
	if s := want(suppIn, true); s.Logins != 4 {
		t.Fatalf("%+v", s)
	}
	f.link.Up = false
	pass(time.Second)
	want(suppLinkDown, false)

	// nobody answers: two starts, then one a minute
	mute, f.sent, f.link.Up = true, nil, true
	pass(65 * time.Second)
	want(suppNoAuth, false)
	if len(f.sent) != 3 {
		t.Fatalf("%d starts", len(f.sent))
	}
	mute, f.sent = false, nil
	pass(60 * time.Second)
	want(suppIn, true)

	// the server dies in the middle
	mute = true
	f.fn(paeGroup, [6]byte{2}, eapolFrame{eapolVersion, eapolEAP, srv.answer(nil)}.marshal())
	pass(31 * time.Second)
	if s := want(suppConnect, true); !strings.Contains(s.Error, "does not go on") {
		t.Fatalf("%+v", s)
	}

	// without the command the router logs off
	f.sent = nil
	_ = d.configure(mustIOS(t, strings.Replace(suppText, " dot1x pae supplicant\n", "", 1)))
	if len(f.sent) != 1 || f.sent[0].Type != eapolLogoff || f.fn != nil || len(d.ports) != 0 {
		t.Fatalf("%v", f.sent)
	}
}

// stuckSupp does not tell the state of the link while the kernel is busy.
type stuckSupp struct {
	*fakeSupp
	*stall
}

func (f stuckSupp) Link(p string) dot1xLink { f.wait(); return f.fakeSupp.Link(p) }

// The switch asks for a login while the kernel is busy, and gets its answers.
func TestSupplicantAnswersWithStuckKernel(t *testing.T) {
	f := stuckSupp{&fakeSupp{idx: 5, link: dot1xLink{Up: true, Changes: 1}}, newStall(t)}
	d := newSuppRuntime(func() (suppBackend, error) { return f, nil })
	d.patience = time.Minute // the first look
	if err := d.configure(mustIOS(t, suppText)); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	k := d.be.(*lateSupp)
	k.links.mu.Lock()
	k.links.wait = 0
	k.links.mu.Unlock()
	f.fakeSupp.sent = nil
	d.mu.Unlock()
	f.stick()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 5; i++ {
			d.mu.Lock()
			_ = d.step()
			d.mu.Unlock()
		}
		f.fn(paeGroup, [6]byte{2}, eapolFrame{eapolVersion, eapolEAP, eapPacket{Code: eapRequest, ID: 1, Type: eapIdentity}.encode()}.marshal())
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the supplicant waits for the kernel")
	}
	// the first Start may go out with configure or with the step after it
	sent := f.fakeSupp.sent
	if len(sent) == 2 && sent[0].Type == eapolStart {
		sent = sent[1:]
	}
	if len(sent) != 1 || sent[0].Type != eapolEAP {
		t.Errorf("sent %+v", f.fakeSupp.sent)
	}
	if s := d.status()[0]; s.State != suppRunning {
		t.Errorf("state %s", s.State)
	}
}

func TestSupplicantConfig(t *testing.T) {
	c := mustIOS(t, suppText)
	s := c.Supplicant
	if s.Credentials[0].Password != "my s3cret" || len(s.Profiles[0].Methods) != 2 || suppProblem(c, &s.Ports[0]) != "" {
		t.Fatalf("%+v %s", s, suppProblem(c, &s.Ports[0]))
	}
	text := renderIOS(c)
	wantLines(t, text, "dot1x credentials UPLINK", " password my s3cret", "eap profile CORP", " method peap", " method tls",
		" server-name radius.example.com", " dot1x pae supplicant", " dot1x supplicant eap profile CORP", " dot1x max-start 2")
	if d := mustIOS(t, text); renderIOS(d) != text {
		t.Fatalf("round trip:\n%s", renderIOS(d))
	}
	for _, pw := range []string{"0", "0 1", "7 x", "a b"} {
		c.Supplicant.Credentials[0].Password = pw
		if got := mustIOS(t, renderIOS(c)).Supplicant.Credentials[0].Password; got != pw {
			t.Fatalf("password %q comes back as %q", pw, got)
		}
	}
	if r := redactIOS(text); strings.Contains(r, "s3cret") {
		t.Fatalf("the password shows:\n%s", r)
	}
	for _, x := range []struct{ old, new, want string }{
		{" username router1\n", "", "no username"},
		{" pki-trustpoint LAB\n", "", "could not be checked"},
		{" method peap\n method tls\n", "", "no method"},
		{" dot1x credentials UPLINK\n", "", "no \"dot1x credentials NAME\""},
		{" password 0 my s3cret\n", "", ""}, // EAP-TLS is left
		{" password 0 my s3cret\n anonymous-id anonymous\neap profile CORP\n method peap\n method tls\n", "eap profile CORP\n method peap\n", "no password"},
		{"trustpoint LAB\n enrollment terminal\n", "trustpoint OTHER\n enrollment terminal\n", "trustpoint LAB is not defined"},
	} {
		c := mustIOS(t, strings.Replace(suppText, x.old, x.new, 1))
		if got := suppProblem(c, &c.Supplicant.Ports[0]); x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("without %q: %q", x.old, got)
		}
	}
	// a port that controls access itself does not log in
	c = mustIOS(t, suppText+" authentication port-control auto\ndot1x system-auth-control\n")
	if len(suppPorts(c)) != 0 {
		t.Fatal("on both ends")
	}
	for _, bad := range []string{"interface vlan10\n dot1x pae supplicant\n", "eap profile X\n server-name a..b\n"} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil || strings.Contains(err.Error(), "router_id") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
