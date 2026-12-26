package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 2865 section 7.1: user nemo, password arctangent, secret xyzzy5461.
func TestRadiusRFC2865Vector(t *testing.T) {
	req := unhex(t, "01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb 98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d 93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8 01 10 05 06 00 00 00 03")
	p, err := parseRadius(req)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := p.get(radUserPassword)
	secret := []byte("xyzzy5461")
	if got := radiusHidePassword([]byte("arctangent"), secret, p.Auth); !bytes.Equal(got, pw) {
		t.Fatalf("hidden password %x, RFC has %x", got, pw)
	}
	if got := radiusRevealPassword(pw, secret, p.Auth); string(got) != "arctangent" {
		t.Fatalf("revealed %q", got)
	}
	// re-encoding gives the same bytes
	if b, _ := p.marshal(); !bytes.Equal(b, req) {
		t.Fatalf("marshal differs:\n%x\n%x", b, req)
	}
	resp := unhex(t, "02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf 9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00 0e 06 c0 a8 01 03")
	if got := radiusResponseAuth(resp, p.Auth, secret); !bytes.Equal(got, resp[4:20]) {
		t.Fatalf("response authenticator %x, RFC has %x", got, resp[4:20])
	}
	// the RFC's Access-Accept has no Message-Authenticator: refused (BlastRADIUS)
	if _, err := radiusCheckResponse(resp, radAccessRequest, 0, p.Auth, secret); err == nil || !strings.Contains(err.Error(), "Message-Authenticator") {
		t.Fatalf("an answer without Message-Authenticator was accepted: %v", err)
	}
	if _, err := radiusCheckResponse(resp, radAccessRequest, 0, p.Auth, []byte("wrong")); err != errRadiusForged {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestRadiusMessageAuthenticatorAndAccounting(t *testing.T) {
	secret := []byte("s3cret")
	p := &radiusPacket{Code: radAccessRequest, ID: 7}
	copy(p.Auth[:], "0123456789abcdef")
	p.addString(radUserName, "alice")
	b, err := radiusAccessRequest(p, "pw", secret)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := parseRadius(b)
	if q.Attrs[0].Type != radMessageAuth {
		t.Fatal("Message-Authenticator is not the first attribute")
	}
	off := radiusAttrOffset(b, radMessageAuth)
	if !bytes.Equal(radiusMessageAuth(b, secret, p.Auth[:], off), b[off+2:off+18]) {
		t.Fatal("Message-Authenticator does not verify")
	}
	// a server's answer with Message-Authenticator and Cisco-AVPair
	resp := radiusTestReply(t, radAccessAccept, 7, p.Auth, secret, true, radiusAttr{radVendorSpecific, radiusCiscoAVPair("shell:priv-lvl=7")})
	r, err := radiusCheckResponse(resp, radAccessRequest, 7, p.Auth, secret)
	if err != nil {
		t.Fatal(err)
	}
	if lvl, ok := radiusPrivilege(r); !ok || lvl != 7 {
		t.Fatalf("privilege %d %v", lvl, ok)
	}
	resp[len(resp)-1] ^= 1 // tampered after signing
	if _, err := radiusCheckResponse(resp, radAccessRequest, 7, p.Auth, secret); err == nil {
		t.Fatal("tampered answer accepted")
	}
	// accounting authenticator (RFC 2866)
	a := &radiusPacket{Code: radAccountingRequest, ID: 9}
	a.addInt(radAcctStatusType, radAcctStart)
	ab, _ := radiusAccountingRequest(a, secret)
	c := append([]byte(nil), ab...)
	clear(c[4:20])
	if !bytes.Equal(radiusResponseAuth(append(c[:4:4], c[4:]...), [16]byte{}, secret), ab[4:20]) {
		// MD5(code+id+len+zero auth+attrs+secret) is radiusResponseAuth with a zero request authenticator
		t.Fatal("accounting authenticator")
	}
}

// radiusTestReply builds a server's reply to a request.
func radiusTestReply(t *testing.T, code, id byte, reqAuth [16]byte, secret []byte, msgAuth bool, attrs ...radiusAttr) []byte {
	p := &radiusPacket{Code: code, ID: id, Auth: reqAuth}
	if msgAuth {
		p.add(radMessageAuth, make([]byte, 16))
	}
	p.Attrs = append(p.Attrs, attrs...)
	b, err := p.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if msgAuth {
		if err := radiusSetMessageAuth(b, secret, reqAuth[:]); err != nil {
			t.Fatal(err)
		}
	}
	copy(b[4:20], radiusResponseAuth(b, reqAuth, secret))
	return b
}

func TestTacacsObfuscation(t *testing.T) {
	h := tacHeader{Version: tacVersion, Type: tacAuthen, Seq: 1, Session: 0x01020304}
	body := []byte(strings.Repeat("tacacs+ body ", 5))
	ob := tacObfuscate(h, []byte("key"), body)
	if bytes.Equal(ob, body) {
		t.Fatal("not obfuscated")
	}
	if !bytes.Equal(tacObfuscate(h, []byte("key"), ob), body) {
		t.Fatal("obfuscation is not its own inverse")
	}
	// the pad by hand (RFC 8907 4.5): MD5(session_id, key, version, seq_no) then chained
	pad1 := md5Sum([]byte{1, 2, 3, 4}, []byte("key"), []byte{tacVersion, 1})
	pad2 := md5Sum([]byte{1, 2, 3, 4}, []byte("key"), []byte{tacVersion, 1}, pad1)
	for i := range 32 {
		p := pad1
		if i >= 16 {
			p = pad2
		}
		if ob[i] != body[i]^p[i%16] {
			t.Fatalf("pad byte %d differs", i)
		}
	}
	pkt := tacPacket(h, nil, body)
	if pkt[3]&tacFlagUnencypted == 0 || !bytes.Equal(pkt[12:], body) {
		t.Fatal("no key: the body goes unobfuscated with the flag set")
	}
}

func TestTacacsBodies(t *testing.T) {
	q, data, err := parseTacAuthenStart(tacAuthenStart(1, tacAuthenPAP, "alice", "vty0", "10.0.0.1", []byte("pw")))
	if err != nil || q.User != "alice" || q.Port != "vty0" || q.RemAddr != "10.0.0.1" || string(data) != "pw" || q.Type != tacAuthenPAP {
		t.Fatalf("start: %+v %q %v", q, data, err)
	}
	r, err := parseTacAuthenReply(encodeTacAuthenReply(tacAuthenReply{Status: tacAuthenGetPass, Flags: tacReplyNoEcho, Msg: "Password: "}))
	if err != nil || r.Status != tacAuthenGetPass || r.Msg != "Password: " {
		t.Fatalf("reply %+v %v", r, err)
	}
	m, _, err := parseTacAuthenContinue(tacAuthenContinue([]byte("secret"), 0))
	if err != nil || string(m) != "secret" {
		t.Fatalf("continue %q %v", m, err)
	}
	args := tacCommandArgs([]string{"show", "version"})
	aq, err := parseTacRequest(tacAuthorRequest(tacMethodTACACS, 15, tacAuthenASCII, "bob", "vty1", "", args), false)
	if err != nil || aq.User != "bob" || strings.Join(aq.Args, ",") != "service=shell,cmd=show,cmd-arg=version,cmd-arg=<cr>" {
		t.Fatalf("author %+v %v", aq, err)
	}
	ar, err := parseTacAuthorResponse(encodeTacAuthorResponse(tacAuthorResponse{Status: tacAuthorPassAdd, Args: []string{"priv-lvl=15"}}))
	if err != nil || ar.Status != tacAuthorPassAdd || ar.Args[0] != "priv-lvl=15" {
		t.Fatalf("author response %+v %v", ar, err)
	}
	cq, err := parseTacRequest(tacAcctRequest(tacAcctStart, tacMethodTACACS, 15, tacAuthenASCII, "bob", "vty1", "x", []string{"task_id=1"}), true)
	if err != nil || cq.Flags != tacAcctStart || cq.Args[0] != "task_id=1" {
		t.Fatalf("acct %+v %v", cq, err)
	}
	if rep, err := parseTacAcctReply(encodeTacAcctReply(tacAcctReply{Status: tacAcctSuccess})); err != nil || rep.Status != tacAcctSuccess {
		t.Fatal("acct reply")
	}
	for _, b := range [][]byte{nil, {1}, {1, 2, 3, 4, 5, 6, 7, 255}} {
		if _, err := parseTacAuthorResponse(b); err == nil {
			t.Fatalf("short response %x accepted", b)
		}
	}
}

// ---------------------------------------------------------------- fake servers

// aaaFakeServers are a RADIUS and a TACACS+ server on 127.0.0.1 for the tests (and the
// lab's test server, see TestAAALabServer).
type aaaFakeServers struct {
	mu       sync.Mutex
	key      string
	users    map[string]string // user -> password
	priv     map[string]int
	view     map[string]string // user -> cli-view-name
	denyCmd  string            // command authorization refuses lines starting with this
	silent   bool              // answer nothing
	noMsgAut bool              // RADIUS answers without Message-Authenticator
	acct     []string
	authz    []string
	radius   *net.UDPConn
	tacacs   net.Listener
}

func newAAAFakeServers(t testing.TB, bind string) *aaaFakeServers {
	return newAAAFakeServersAt(t, bind, "")
}

// newAAAFakeServersAt binds RADIUS to bind and TACACS+ to tacBind ("": bind's address,
// any port).
func newAAAFakeServersAt(t testing.TB, bind, tacBind string) *aaaFakeServers {
	f := &aaaFakeServers{key: "testing123", users: map[string]string{"alice": "wonderland", "bob": "builder"},
		priv: map[string]int{"alice": 15, "bob": 1}}
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(bind)))
	if err != nil {
		t.Fatal(err)
	}
	if tacBind == "" {
		tacBind = net.JoinHostPort(u.LocalAddr().(*net.UDPAddr).IP.String(), "0")
	}
	l, err := net.Listen("tcp", tacBind)
	if err != nil {
		t.Fatal(err)
	}
	f.radius, f.tacacs = u, l
	go f.serveRadius()
	go f.serveTacacs()
	return f
}

func (f *aaaFakeServers) close() { f.radius.Close(); f.tacacs.Close() }

func (f *aaaFakeServers) records() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acct...)
}

func (f *aaaFakeServers) serveRadius() {
	buf := make([]byte, 4096)
	for {
		n, from, err := f.radius.ReadFromUDP(buf)
		if err != nil {
			return
		}
		f.mu.Lock()
		silent, noMA, key := f.silent, f.noMsgAut, []byte(f.key)
		f.mu.Unlock()
		p, err := parseRadius(buf[:n])
		if err != nil || silent {
			continue
		}
		var reply []byte
		switch p.Code {
		case radAccessRequest:
			user, _ := p.get(radUserName)
			pw, _ := p.get(radUserPassword)
			code := byte(radAccessReject)
			var attrs []radiusAttr
			f.mu.Lock()
			if want, ok := f.users[string(user)]; ok && want == string(radiusRevealPassword(pw, key, p.Auth)) {
				code = radAccessAccept
				attrs = append(attrs, radiusAttr{radVendorSpecific, radiusCiscoAVPair("shell:priv-lvl=" + strconv.Itoa(f.priv[string(user)]))})
				if v := f.view[string(user)]; v != "" {
					attrs = append(attrs, radiusAttr{radVendorSpecific, radiusCiscoAVPair("shell:cli-view-name=" + v)})
				}
			}
			f.mu.Unlock()
			reply = radiusTestReplyRaw(code, p.ID, p.Auth, key, !noMA, attrs...)
		case radAccountingRequest:
			user, _ := p.get(radUserName)
			f.mu.Lock()
			f.acct = append(f.acct, map[bool]string{true: "radius start ", false: "radius stop "}[radiusAttrUint(p, radAcctStatusType) == radAcctStart]+string(user))
			f.mu.Unlock()
			reply = radiusTestReplyRaw(radAccountingResponse, p.ID, p.Auth, key, false)
		}
		_, _ = f.radius.WriteToUDP(reply, from)
	}
}

func radiusTestReplyRaw(code, id byte, reqAuth [16]byte, secret []byte, msgAuth bool, attrs ...radiusAttr) []byte {
	p := &radiusPacket{Code: code, ID: id, Auth: reqAuth}
	if msgAuth {
		p.add(radMessageAuth, make([]byte, 16))
	}
	p.Attrs = append(p.Attrs, attrs...)
	b, _ := p.marshal()
	if msgAuth {
		_ = radiusSetMessageAuth(b, secret, reqAuth[:])
	}
	copy(b[4:20], radiusResponseAuth(b, reqAuth, secret))
	return b
}

func (f *aaaFakeServers) serveTacacs() {
	for {
		c, err := f.tacacs.Accept()
		if err != nil {
			return
		}
		go f.tacacsConn(c)
	}
}

func (f *aaaFakeServers) tacacsConn(c net.Conn) {
	defer c.Close()
	f.mu.Lock()
	silent, key := f.silent, []byte(f.key)
	f.mu.Unlock()
	if silent {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	read := func() (tacHeader, []byte, error) {
		hb := make([]byte, 12)
		if _, err := io.ReadFull(c, hb); err != nil {
			return tacHeader{}, nil, err
		}
		h, err := parseTacHeader(hb)
		if err != nil {
			return h, nil, err
		}
		b := make([]byte, h.Length)
		if _, err := io.ReadFull(c, b); err != nil {
			return h, nil, err
		}
		return h, tacObfuscate(h, key, b), nil
	}
	send := func(h tacHeader, body []byte) {
		h.Seq++
		_, _ = c.Write(tacPacket(h, key, body))
	}
	h, body, err := read()
	if err != nil {
		return
	}
	switch h.Type {
	case tacAuthen:
		q, data, err := parseTacAuthenStart(body)
		if err != nil {
			return
		}
		pass := string(data)
		if q.Type == tacAuthenASCII {
			send(h, encodeTacAuthenReply(tacAuthenReply{Status: tacAuthenGetPass, Flags: tacReplyNoEcho, Msg: "Password: "}))
			h2, b2, err := read()
			if err != nil {
				return
			}
			m, _, _ := parseTacAuthenContinue(b2)
			pass, h = string(m), h2
		}
		f.mu.Lock()
		ok := f.users[q.User] == pass && pass != ""
		f.mu.Unlock()
		st := byte(tacAuthenFail)
		if ok {
			st = tacAuthenPass
		}
		send(h, encodeTacAuthenReply(tacAuthenReply{Status: st}))
	case tacAuthor:
		q, err := parseTacRequest(body, false)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.authz = append(f.authz, q.User+" "+strings.Join(q.Args, " "))
		resp := tacAuthorResponse{Status: tacAuthorPassAdd, Args: []string{"priv-lvl=" + strconv.Itoa(f.priv[q.User])}}
		if v := f.view[q.User]; v != "" {
			resp.Args = append(resp.Args, "cli-view-name="+v)
		}
		if _, known := f.users[q.User]; !known {
			resp = tacAuthorResponse{Status: tacAuthorFail, Msg: "unknown user"}
		}
		if f.denyCmd != "" && slicesContainsPrefix(q.Args, "cmd="+f.denyCmd) {
			resp = tacAuthorResponse{Status: tacAuthorFail, Msg: "not allowed"}
		}
		f.mu.Unlock()
		send(h, encodeTacAuthorResponse(resp))
	case tacAcct:
		q, err := parseTacRequest(body, true)
		if err != nil {
			return
		}
		what := "tacacs stop "
		if q.Flags&tacAcctStart != 0 {
			what = "tacacs start "
		}
		f.mu.Lock()
		f.acct = append(f.acct, what+q.User+" "+strings.Join(q.Args, " "))
		f.mu.Unlock()
		send(h, encodeTacAcctReply(tacAcctReply{Status: tacAcctSuccess}))
	}
}

func slicesContainsPrefix(list []string, p string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- method lists

// aaaTestWait is how many seconds the tests wait for a server that is going to answer. The
// servers are in the test's own process: on a loaded machine that stands still for seconds,
// and with a timeout of one the answer was there and came too late. A test whose server does
// not answer sets a short one.
const aaaTestWait = 600

func aaaTestConfig(f *aaaFakeServers, dead string) *Config {
	ra := f.radius.LocalAddr().(*net.UDPAddr)
	ta := f.tacacs.Addr().(*net.TCPAddr)
	c := &Config{Web: &WebConfig{Username: "admin", Password: "localpw"}, AAA: &AAAConfig{
		NewModel: true,
		Radius: []RadiusServer{{Name: "dead", Address: dead, AuthPort: 9, Key: "testing123", Timeout: 1, Retransmit: -1},
			{Name: "r1", Address: "127.0.0.1", AuthPort: ra.Port, AcctPort: ra.Port, Key: "testing123", Timeout: aaaTestWait, Retransmit: -1}},
		Tacacs: []TacacsServer{{Name: "deadt", Address: dead, Port: 9, Key: "testing123", Timeout: 1},
			{Name: "t1", Address: "127.0.0.1", Port: ta.Port, Key: "testing123", Timeout: aaaTestWait}},
		Groups: []AAAGroup{{Name: "RAD", Type: "radius", Servers: []string{"dead", "r1"}},
			{Name: "TAC", Type: "tacacs+", Servers: []string{"deadt", "t1"}},
			{Name: "DOWN", Type: "tacacs+", Servers: []string{"deadt"}}},
		Authentication: []AAAList{{Name: "default", Methods: []string{"group RAD", "local"}},
			{Name: "TACL", Methods: []string{"group TAC", "local"}},
			{Name: "FALLBACK", Methods: []string{"group DOWN", "local"}}},
		AuthorExec:     []AAAList{{Name: "default", Methods: []string{"group TAC", "if-authenticated"}}},
		AuthorCommands: []AAAList{{Name: "default", Level: 15, Methods: []string{"group TAC", "none"}}, {Name: "DOWN", Level: 15, Methods: []string{"group DOWN"}}},
		AcctExec:       []AAAList{{Name: "default", Mode: "start-stop", Methods: []string{"group RAD"}}, {Name: "TACA", Mode: "start-stop", Methods: []string{"group TAC"}}},
		AcctCommands:   []AAAList{{Name: "default", Level: 15, Mode: "stop-only", Methods: []string{"group TAC"}}},
		MaxFail:        3,
	}}
	return c
}

func TestAAAMethodLists(t *testing.T) {
	t.Parallel()
	f := newAAAFakeServers(t, "127.0.0.1:0")
	defer f.close()
	// a dead server: a port on which nothing listens (TCP refused, UDP no answer)
	c := aaaTestConfig(f, "127.0.0.1")
	if err := c.AAA.validate(c); err != nil {
		t.Fatal(err)
	}
	e := newAAAEngine(c, nil, nil, nil)
	ctx := context.Background()
	login := func(list, u, p string) aaaResult {
		return e.Authenticate(ctx, list, aaaRequest{User: u, Pass: p, Remote: "192.0.2.1"})
	}

	// RADIUS: the dead server is skipped, r1 answers
	if r := login("default", "alice", "wonderland"); !r.OK || r.Priv != 15 || !strings.Contains(r.Method, "r1") {
		t.Fatalf("radius accept: %+v", r)
	}
	// a reject is final: no fallback to local, even for a local user's password
	if r := login("default", "admin", "localpw"); r.OK {
		t.Fatalf("radius reject fell back to local: %+v", r)
	}
	// TACACS+ ASCII login
	if r := login("TACL", "bob", "builder"); !r.OK || !strings.Contains(r.Method, "t1") {
		t.Fatalf("tacacs accept: %+v", r)
	}
	if r := login("TACL", "bob", "nope"); r.OK {
		t.Fatal("tacacs wrong password accepted")
	}
	// PAP
	c.AAA.Tacacs[1].Login = "pap"
	if r := login("TACL", "bob", "builder"); !r.OK {
		t.Fatalf("tacacs pap: %+v", r)
	}
	// every server down: local answers
	if r := login("FALLBACK", "admin", "localpw"); !r.OK || r.Method != "local" {
		t.Fatalf("fallback to local: %+v", r)
	}
	// servers that stop answering: also local
	f.mu.Lock()
	f.silent = true
	f.mu.Unlock()
	c.AAA.Radius[1].Timeout = 1
	if r := login("default", "admin", "localpw"); !r.OK || r.Method != "local" {
		t.Fatalf("silent servers, fallback to local: %+v", r)
	}
	// local lockout after max-fail
	for range 3 {
		login("FALLBACK", "admin", "bad")
	}
	if r := login("FALLBACK", "admin", "localpw"); r.OK || !strings.Contains(r.Msg, "locked") {
		t.Fatalf("lockout: %+v", r)
	}
	f.mu.Lock()
	f.silent = false
	f.noMsgAut = true
	f.mu.Unlock()
	// a RADIUS answer without Message-Authenticator is not an answer (BlastRADIUS):
	// the server counts as unavailable, local (locked) is next
	if r := login("default", "alice", "wonderland"); r.OK {
		t.Fatalf("answer without Message-Authenticator accepted: %+v", r)
	}
	f.mu.Lock()
	f.noMsgAut = false
	f.mu.Unlock()
	c.AAA.Radius[1].Timeout = aaaTestWait

	// exec authorization through TACACS+: privilege from priv-lvl
	q := aaaRequest{User: "bob", Port: "vty0", AuthMethod: "ssh"}
	if r := e.AuthorizeExec(ctx, "default", q, nil); !r.OK || r.Priv != 1 || !r.HasPriv {
		t.Fatalf("exec authorization: %+v", r)
	}
	if r := e.AuthorizeExec(ctx, "default", aaaRequest{User: "mallory"}, nil); r.OK {
		t.Fatal("unknown user authorized")
	}
	// command authorization: deny is final; a dead group with nothing after denies
	f.mu.Lock()
	f.denyCmd = "reload"
	f.mu.Unlock()
	q.Priv = 15
	if r := e.AuthorizeCommand(ctx, "default", 15, q, []string{"reload"}); r.OK {
		t.Fatal("denied command permitted")
	}
	if r := e.AuthorizeCommand(ctx, "default", 15, q, []string{"configure", "terminal"}); !r.OK {
		t.Fatalf("command: %+v", r)
	}
	if r := e.AuthorizeCommand(ctx, "DOWN", 15, q, []string{"configure"}); r.OK {
		t.Fatal("unreachable servers and no fallback must deny")
	}
	// accounting reaches both server types
	e.Account(c.AAA.AcctExec, "default", 0, q, aaaRecord{Start: true, SessionID: "s1", Begin: time.Now()})
	e.Account(c.AAA.AcctExec, "TACA", 0, q, aaaRecord{SessionID: "s1", Task: 4, Begin: time.Now()})
	e.Account(c.AAA.AcctCommands, "default", 15, q, aaaRecord{Cmd: "configure terminal", Level: 15, Begin: time.Now()})
	e.acct.Wait()
	got := strings.Join(f.records(), "\n")
	for _, want := range []string{"radius start bob", "tacacs stop bob task_id=4", "cmd=configure terminal <cr>"} {
		if !strings.Contains(got, want) {
			t.Errorf("accounting records lack %q:\n%s", want, got)
		}
	}
	st := e.stats["radius dead"]
	if st == nil || st.Timeouts+st.Errors == 0 { // Linux reports the ICMP port unreachable: an error, not a timeout
		t.Errorf("dead server's timeouts not counted: %+v", st)
	}
}

func TestAAAValidation(t *testing.T) {
	base := func() *Config {
		return &Config{AAA: &AAAConfig{NewModel: true,
			Radius: []RadiusServer{{Name: "r1", Address: "10.0.0.1", Key: "k"}},
			Tacacs: []TacacsServer{{Name: "t1", Address: "10.0.0.2", Key: "k"}}}}
	}
	for _, tc := range []struct {
		mod  func(a *AAAConfig)
		want string
	}{
		{func(a *AAAConfig) { a.Radius[0].Key = "a b" }, "one word"},
		{func(a *AAAConfig) { a.Radius[0].Address = "host" }, "not an IP"},
		{func(a *AAAConfig) {
			a.Authentication = []AAAList{{Name: "default", Methods: []string{"group nosuch"}}}
		}, "no server group"},
		{func(a *AAAConfig) {
			a.AuthorCommands = []AAAList{{Name: "default", Level: 15, Methods: []string{"group radius"}}}
		}, "only TACACS+"},
		{func(a *AAAConfig) {
			a.Authentication = []AAAList{{Name: "default", Methods: []string{"if-authenticated"}}}
		}, "not allowed"},
		{func(a *AAAConfig) { a.AcctExec = []AAAList{{Name: "default", Methods: []string{"group radius"}}} }, "start-stop"},
		{func(a *AAAConfig) { a.NewModel = false; a.MaxFail = 3 }, "aaa new-model"},
		{func(a *AAAConfig) { a.HTTP = &AAAHTTP{} }, "no \"aaa authentication login default\""},
		{func(a *AAAConfig) { a.Groups = []AAAGroup{{Name: "radius", Type: "radius"}} }, "built-in"},
		{func(a *AAAConfig) { a.Groups = []AAAGroup{{Name: "G", Type: "radius", Servers: []string{"t1"}}} }, "no radius server t1"},
		{func(a *AAAConfig) { a.Groups = []AAAGroup{{Name: "G", Type: "radius", VRF: "mgmt"}} }, "no such vrf"},
		{func(a *AAAConfig) { a.VTY = &AAALine{AuthorExec: "X"} }, "no such list"},
	} {
		c := base()
		tc.mod(c.AAA)
		err := c.AAA.validate(c)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want error with %q, got %v", tc.want, err)
		}
	}
	c := base()
	c.SSH = &SSHConfig{VRF: "mgmt"}
	if err := validateAAA(c); err != nil {
		t.Errorf("ip ssh server vrf with a vrf that does not exist yet is a warning, not an error: %v", err)
	}
}

// A server is typed line by line, in any order: it counts from the line that completes it,
// and is skipped before, like one that is down.
func TestAAAIncompleteServers(t *testing.T) {
	for _, kind := range []string{"radius", "tacacs"} {
		addr, key := " address ipv4 192.0.2.10\n", " key k\n"
		for _, x := range []struct{ lines, lacks string }{
			{"", "no address and no key"}, {addr, "no key"}, {key, "no address"}, {addr + key, ""}, {key + addr, ""},
		} {
			c, err := parseIOS("router-id 192.0.2.1\naaa new-model\n" + kind + " server A\n" + x.lines)
			if err != nil {
				t.Errorf("%s server with %q: %v", kind, x.lines, err)
				continue
			}
			d, err := parseIOS(renderIOS(c))
			if err != nil || !reflect.DeepEqual(c.AAA, d.AAA) {
				t.Errorf("%s server with %q does not come back: %v\n%s", kind, x.lines, err, renderIOS(c))
			}
			e := newAAAEngine(c, nil, nil, nil)
			_, radius := e.radiusServer("A")
			_, tacacs := e.tacacsServer("A")
			if (radius || tacacs) != (x.lacks == "") {
				t.Errorf("%s server with %q is used: %v", kind, x.lines, radius || tacacs)
			}
			if lacks := append(c.AAA.Radius, RadiusServer{})[0].lacks(); kind == "radius" && lacks != x.lacks {
				t.Errorf("%q: %q, want %q", x.lines, lacks, x.lacks)
			}
		}
	}

	// the next server, and the next method
	f := newAAAFakeServers(t, "127.0.0.1:0")
	defer f.close()
	c := aaaTestConfig(f, "127.0.0.1")
	c.AAA.Radius = append([]RadiusServer{{Name: "new", Address: "127.0.0.1"}}, c.AAA.Radius...)
	for i := range c.AAA.Groups {
		if g := &c.AAA.Groups[i]; g.Type == "radius" {
			g.Servers = append([]string{"new"}, g.Servers...)
		}
	}
	if err := c.AAA.validate(c); err != nil {
		t.Fatal(err)
	}
	e := newAAAEngine(c, nil, nil, nil)
	if r := e.Authenticate(context.Background(), "default", aaaRequest{User: "alice", Pass: "wonderland", Remote: "192.0.2.1"}); !r.OK || !strings.Contains(r.Method, "r1") {
		t.Fatalf("%+v", r)
	}
	for i := range c.AAA.Radius {
		c.AAA.Radius[i].Key = ""
	}
	for i := range c.AAA.Tacacs {
		c.AAA.Tacacs[i].Key = ""
	}
	e = newAAAEngine(c, nil, nil, nil)
	if r := e.Authenticate(context.Background(), "FALLBACK", aaaRequest{User: "admin", Pass: "localpw", Remote: "192.0.2.1"}); !r.OK || r.Method != "local" {
		t.Fatalf("no server can be used: %+v", r)
	}
}

const aaaIOSText = `aaa new-model
radius server R1
 address ipv4 192.0.2.10 auth-port 1645 acct-port 1646
 key radkey123
 timeout 3
 retransmit 0
radius server R2
 address ipv6 2001:db8::10
 key otherkey
 retransmit 2
tacacs server T1
 address ipv4 192.0.2.20
 port 4949
 key tackey
 timeout 2
 login-type pap
aaa group server radius RADS
 server name R1
 server name R2
 ip vrf forwarding mgmt
 ip radius source-interface eth1
aaa group server tacacs+ TACS
 server name T1
ip radius source-interface eth0
ip tacacs source-interface eth0
aaa authentication login default group TACS group RADS local
aaa authentication login WEB group radius local
aaa authorization exec default group TACS if-authenticated
aaa authorization commands 15 default group TACS none
aaa accounting exec default start-stop group RADS
aaa accounting commands 15 default stop-only group tacacs+
aaa local authentication attempts max-fail 5
ip http authentication aaa
ip http authentication aaa login-authentication WEB
ip http authentication aaa exec-authorization default
line vty 0 4
 authorization exec default
 accounting commands 15 default
`

func TestAAAIOSRoundTrip(t *testing.T) {
	text := "router-id 1.1.1.1\nvrf definition mgmt\n" + aaaIOSText + "ip ssh server\nip ssh server vrf mgmt\nusername admin ssh secret pw1\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	a := c.AAA
	if a == nil || !a.NewModel || len(a.Radius) != 2 || a.Radius[0].AuthPort != 1645 || a.Radius[0].Retransmit != -1 ||
		a.Tacacs[0].Port != 4949 || a.Tacacs[0].Login != "pap" || a.Groups[0].VRF != "mgmt" || a.Groups[0].Source != "eth1" ||
		len(a.Authentication) != 2 || a.Authentication[0].Methods[1] != "group RADS" || a.AcctCommands[0].Mode != "stop-only" ||
		a.MaxFail != 5 || a.HTTP.Login != "WEB" || a.HTTP.Exec != "default" || a.VTY.AuthorExec != "default" || a.VTY.AcctCommands != "default" || c.SSH.VRF != "mgmt" {
		t.Fatalf("parsed: %+v", a)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(aaaIOSText), "\n") {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("rendered text lacks %q", l)
		}
	}
	c2, err := parseIOS(out)
	if err != nil {
		t.Fatal(err)
	}
	if renderIOS(c2) != out {
		t.Fatalf("round trip differs:\n%s\n----\n%s", out, renderIOS(c2))
	}
	if !strings.Contains(sshdConfig(c2.SSH), "ListenAddress 0.0.0.0 rdomain mgmt\nListenAddress :: rdomain mgmt\n") {
		t.Fatalf("sshd_config: %s", sshdConfig(c2.SSH))
	}
}

func TestAAASecretsRedacted(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\n" + aaaIOSText + "vrf definition mgmt\n")
	if err != nil {
		t.Fatal(err)
	}
	red := redactIOS(renderIOS(c))
	for _, k := range []string{"radkey123", "otherkey", "tackey"} {
		if strings.Contains(red, k) {
			t.Errorf("key %s visible after redaction", k)
		}
	}
	rc := redactedConfig(c)
	if rc.AAA.Radius[0].Key == "radkey123" || rc.AAA.Tacacs[0].Key == "tackey" {
		t.Error("keys visible in the redacted model")
	}
}

func TestAAACommandLevel(t *testing.T) {
	for line, want := range map[string]int{"show ip route": 1, "sh run": 15, "show running-config": 15, "ping 1.1.1.1": 1,
		"reload": 15, "configure terminal": 15, "exit": 1, "clear line vty 1": 15} {
		if got := aaaCommandLevel("exec", line); got != want {
			t.Errorf("%q: level %d, want %d", line, got, want)
		}
	}
	if aaaCommandLevel("config", "hostname x") != 15 {
		t.Error("configuration lines are level 15")
	}
}

func md5Sum(parts ...[]byte) []byte {
	h := md5.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
