package main

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pppAAAConfig has both servers. %d: the port of the RADIUS server.
const pppAAAText = `aaa new-model
radius server A
 address ipv4 127.0.0.1 auth-port 1812 acct-port 1813
 key radius-secret-1
 timeout 1
 retransmit 0
aaa group server radius G
 server name A
aaa authentication ppp default group G local
aaa authentication ppp GUESTS group G none
aaa authorization network default group G local if-authenticated
aaa accounting network ACCT start-stop group G
aaa attribute list ALICE
 attribute type addr 10.8.0.99
!
username alice password 0 Al1ce-secret
username alice aaa attribute list ALICE
username bob password 0 b0b-secret
ip local pool SUBS 10.8.0.10 10.8.0.12
ip local pool STAFF 10.8.1.10 10.8.1.11
ip local pool VPNS 10.8.2.10 10.8.2.12
ipv6 local pool P6 2001:db8:77::/56 64
ipv6 local pool PD6 2001:db8:4000::/40 56
interface Loopback0
 ip address 10.9.0.1 255.255.255.255
interface eth2
 ip address 10.55.0.1 255.255.255.0
interface Virtual-Template2
 ip unnumbered Loopback0
 peer default ip address pool VPNS
 ppp authentication ms-chap-v2 chap default
 ppp authorization default
 ppp accounting ACCT
vpdn enable
vpdn-group REMOTE
 accept-dialin
  protocol l2tp
  virtual-template 2
 l2tp tunnel password 0 tunnel-secret
pppoe server eth1 10.8.0.1 pool SUBS ipv6 2001:db8:42::/56 pd 2001:db8:100::/40 56
pppoe server eth1 ppp authentication pap chap ms-chap-v2
pppoe server eth1 ppp accounting ACCT
pppoe server eth1 ppp timeout idle 600
pppoe server eth3 10.7.0.1 10.7.0.10 2
pppoe server eth3 ppp authentication pap GUESTS
`

func pppAAAParse(t testing.TB, text string) *Config {
	t.Helper()
	c, err := parseIOS("router-id 192.0.2.1\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPPPAAAConfig(t *testing.T) {
	c := pppAAAParse(t, pppAAAText)
	out := renderIOS(c)
	back, err := parseIOS(out)
	if err != nil {
		t.Fatal(out, err)
	}
	if !reflect.DeepEqual(back, c) {
		t.Fatalf("round trip:\n%s", out)
	}
	for _, l := range strings.Split(strings.TrimSpace(pppAAAText), "\n") {
		if l = strings.Replace(strings.TrimSpace(l), "Virtual-Template2", "vtemplate2", 1); l != "!" && !strings.Contains(out, l) {
			t.Errorf("not rendered: %q", l)
		}
	}
	p := planPPP(c)
	if p == nil || len(p.Lines) != 3 {
		t.Fatalf("%+v", p)
	}
	e1, e3, vt := p.Lines["eth1"], p.Lines["eth3"], p.Lines["vtemplate2"]
	if e1.Problem+e3.Problem+vt.Problem != "" || strings.Join(e1.Auth.Methods, ",") != "group G,local" || strings.Join(e3.Auth.Methods, ",") != "group G,none" ||
		e1.Acct != "ACCT" || e3.Acct != "" || vt.Acct != "ACCT" || !vt.L2TP || e1.Idle != 10*time.Minute || e1.PDBits != 56 || len(e3.Pool) != 2 {
		t.Errorf("%+v\n%+v\n%+v", e1, e3, vt)
	}
	if p.Users["alice"] == "" || p.Grants["alice"].Addr4 != ip("10.8.0.99") || !p.Own[" 10.55.0.1"] || !p.Own[" 10.8.0.1"] || p.Pools6["PD6"].Bits != 56 {
		t.Errorf("%+v", p)
	}
	if w := p.warnings(); len(w) != 0 {
		t.Error(w)
	}
	// with method lists one place gives out the addresses: servers may share a pool
	if q := planPPP(pppAAAParse(t, strings.Replace(pppAAAText, "address pool VPNS\n", "address pool SUBS\n", 1))); q.Lines["vtemplate2"] == nil || len(q.Lines["vtemplate2"].Pool) != 3 {
		t.Errorf("%+v", q)
	}
	// pppd's options: nothing that the daemon does itself
	entries, _ := c.pppSessions()
	for _, x := range entries {
		o, a := x.serverOptions(), strings.Join(x.serverArgs("/run/x"), " ")
		switch {
		case !x.aaa, strings.Contains(o, "idle") || strings.Contains(o, "maxconnect"):
			t.Errorf("%s: %s", x.Interface, o)
		case x.Interface == "eth1" && (a != "" || x.maxSessions() != pppPoolMax || !strings.Contains(o, "require-pap\nrequire-chap\nrequire-mschap-v2\n")):
			t.Errorf("%q %s", a, o)
		case x.Interface == "eth3" && (a != "-R 10.7.0.10" || x.maxSessions() != 2):
			t.Errorf("%q", a)
		}
	}
}

// Without a method list for PPP everything is as before, whatever AAA does elsewhere.
func TestPPPWithoutAAA(t *testing.T) {
	aaa := "aaa new-model\naaa authentication login default local\naaa authorization network default if-authenticated\n"
	text := "ip local pool SUBS 10.8.0.10 10.8.0.12\npppoe server eth1 10.8.0.1 pool SUBS\npppoe server eth1 ppp authentication chap\npppoe server eth1 ppp timeout idle 60\n"
	for _, tc := range []struct {
		text string
		aaa  bool
	}{
		{text, false}, {aaa + text, false},
		{aaa + "aaa authentication ppp OTHER local\n" + text, false},
		{aaa + "aaa authentication ppp default local\n" + text, true},
		{text + "pppoe server eth1 ppp authentication chap LIST\n", true},
		{aaa + text + "pppoe server eth1 ppp accounting default\n", true},
	} {
		c := pppAAAParse(t, tc.text)
		es, err := c.pppSessions()
		if err != nil || len(es) != 1 || es[0].aaa != tc.aaa || (planPPP(c) != nil) != tc.aaa {
			t.Fatalf("%v %+v\n%s", err, es, tc.text)
		}
		if !tc.aaa && (!strings.Contains(es[0].serverOptions(), "idle 60") || strings.Join(es[0].serverArgs("o"), " ") != "-p o-pool") {
			t.Error(es[0].serverOptions())
		}
	}
	// a server that needs the daemon never starts without it
	es, _ := pppAAAParse(t, aaa+"aaa authentication ppp default local\n"+text).pppSessions()
	if u := planPPP(pppAAAParse(t, text+"pppoe server eth1 ppp authentication chap LIST\n")).Lines["eth1"]; !strings.Contains(u.Problem, "new-model") {
		t.Errorf("%+v", u)
	}
	if u := planPPP(pppAAAParse(t, aaa+text+"pppoe server eth1 ppp authentication chap LIST\n")).Lines["eth1"]; !strings.Contains(u.Problem, "LIST") {
		t.Errorf("%+v", u)
	}
	_ = es
	if w := planPPP(pppAAAParse(t, strings.Replace(pppAAAText, "group G local if-authenticated", "group G", 1))).warnings(); len(w) != 2 || !strings.Contains(w[0], "local users are refused") {
		t.Error(w)
	}
}

// Under "input-policy drop" subscribers can ask for their delegated prefix, and only where
// there can be one.
func TestPPPFirewallAllowsPD(t *testing.T) {
	const p, v = `iifname "ppp*" ip6 saddr fe80::/10 udp sport 546 udp dport 547`, `iifname "vt2-*" ip6 saddr`
	six := strings.Replace(pppAAAText, "address pool VPNS\n", "address pool VPNS\n peer default ipv6 pool P6\n", 1)
	for _, tc := range []struct {
		text     string
		ppp, vpn bool
	}{
		{pppAAAText, true, false}, {six, true, true},
		{"pppoe server eth1 10.8.0.1 10.8.0.10 4 ipv6 2001:db8:42::/56 pd 2001:db8:100::/40 56\n", true, false},
		{"pppoe server eth1 10.8.0.1 10.8.0.10 4 ipv6 2001:db8:42::/56\n", false, false},
	} {
		c := pppAAAParse(t, tc.text)
		a := &allowList{c: c, seen: map[string]bool{}}
		a.protocols()
		out := strings.Join(a.lines, "\n")
		if strings.Contains(out, p) != tc.ppp || strings.Contains(out, v) != tc.vpn {
			t.Errorf("%v\n%s\n%s", tc, out, tc.text)
		}
	}
}

func TestPPPAAARejects(t *testing.T) {
	for _, tc := range [][2]string{
		{"aaa new-model\naaa authentication ppp default enable\n", ""},
		{"aaa new-model\naaa authentication ppp default group tacacs+\n", ""},
		{"aaa new-model\naaa authentication ppp ch local\n", ""},
		{"interface pppoe0\n source interface eth0\npppoe server eth0 ppp authentication chap chap\n", ""},
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + tc[0]); err == nil {
			t.Errorf("accepted: %s", tc[0])
		}
	}
}

// ---------------------------------------------------------------- the rig

type pppFakeKernel struct {
	mu    sync.Mutex
	pids  map[string]int
	alive map[int]bool
	mtu   map[string]int
	in    map[string]espUsage
	hung  []int
	stuck bool // pppd does not react
	onHup func(pid int)
}

func (k *pppFakeKernel) Listen() (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}
func (k *pppFakeKernel) PID(d string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p := k.pids[d]; k.alive[p] {
		return p
	}
	return 0
}
func (k *pppFakeKernel) Alive(p int) bool { k.mu.Lock(); defer k.mu.Unlock(); return k.alive[p] }
func (k *pppFakeKernel) Hangup(p int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.hung = append(k.hung, p)
	if !k.stuck {
		if k.onHup != nil {
			go k.onHup(p)
		} else {
			delete(k.alive, p)
		}
	}
	return nil
}
func (k *pppFakeKernel) Index(d string) int { k.mu.Lock(); defer k.mu.Unlock(); return k.pids[d] }
func (k *pppFakeKernel) LowerMTU(d string, m int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.mtu[d] = m
	return nil
}
func (k *pppFakeKernel) Counters(d string) (in, out espUsage, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	u, ok := k.in[d]
	return u, espUsage{u.Packets * 2, u.Bytes * 2}, ok
}

// pppRadius is a RADIUS server whose answers a test decides.
type pppRadius struct {
	conn   *net.UDPConn
	mu     sync.Mutex
	users  map[string]pppRadUser
	mute   bool
	logins []*radiusPacket
	books  []*radiusPacket
	bad    []string
}

type pppRadUser struct {
	pw    string
	attrs []radiusAttr
	slow  time.Duration
	code  byte // for something else than yes and no
}

func newPPPRadius(t testing.TB, key string) *pppRadius {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &pppRadius{conn: c, users: map[string]pppRadUser{}}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p, err := parseRadius(slices.Clone(buf[:n]))
			s.mu.Lock()
			if err != nil || s.mute && p.Code == radAccessRequest {
				s.mu.Unlock()
				continue
			}
			if p.Code == radAccountingRequest {
				s.books = append(s.books, p)
				s.mu.Unlock()
				_, _ = c.WriteToUDP(radiusTestReplyRaw(radAccountingResponse, p.ID, p.Auth, []byte(key), false), from)
				continue
			}
			s.logins = append(s.logins, p)
			if off := radiusAttrOffset(buf[:n], radMessageAuth); off < 0 || !bytes.Equal(radiusMessageAuth(buf[:n], []byte(key), p.Auth[:], off), buf[off+2:off+18]) {
				s.bad = append(s.bad, "Message-Authenticator")
			}
			name, _ := p.get(radUserName)
			u, ok := s.users[string(name)]
			s.mu.Unlock()
			code, attrs := byte(radAccessReject), []radiusAttr{{radReplyMessage, []byte("no such luck")}}
			if ok {
				if right, extra := pppRadiusCheck(p, u.pw, []byte(key)); right {
					code, attrs = radAccessAccept, append(extra, u.attrs...)
				}
				if u.code != 0 {
					code = u.code
				}
			}
			go func() {
				time.Sleep(u.slow)
				_, _ = c.WriteToUDP(radiusTestReplyRaw(code, p.ID, p.Auth, []byte(key), true, attrs...), from)
			}()
		}
	}()
	return s
}

func pppRadiusCheck(p *radiusPacket, pw string, key []byte) (bool, []radiusAttr) {
	if v, ok := p.get(radUserPassword); ok {
		return string(radiusRevealPassword(v, key, p.Auth)) == pw, nil
	}
	if v, ok := p.get(radUserAuthCHAP); ok {
		ch, _ := p.get(radCHAPChallenge)
		return string(md5Sum(v[:1], []byte(pw), ch)) == string(v[1:]), nil
	}
	ch, r := radiusMSAttr(p, radMSCHAPChallenge), radiusMSAttr(p, radMSCHAP2Response)
	if len(ch) != 16 || len(r) != 50 {
		return false, nil
	}
	name, _ := p.get(radUserName)
	h := ntPasswordHash(pw)
	if !bytes.Equal(mschapNTResponse(ch, r[2:18], string(name), h), r[26:50]) {
		return false, nil
	}
	ok := mschapAuthenticator(h, r[26:50], r[2:18], ch, string(name))
	return true, []radiusAttr{{radVendorSpecific, radiusMSValue(radMSCHAP2Success, append([]byte{r[0]}, ok...))}}
}

type pppUserRig struct {
	testing.TB
	x    *pppAAA
	k    *pppFakeKernel
	s    *pppRadius
	c    *Config
	ribs map[string]*MainRIB
	mu   sync.Mutex
	t    time.Time
	pid  int
	line map[string]*pppPlug
}

// pppPlug is what pppd's plugin has of a line, read from the files like it does.
type pppPlug struct {
	conn          *pppLineConn
	server        string
	secret, token string
}

func (r *pppUserRig) total(d time.Duration) { r.x.mu.Lock(); r.x.total = d; r.x.mu.Unlock() }
func (r *pppUserRig) add(d time.Duration)   { r.mu.Lock(); r.t = r.t.Add(d); r.mu.Unlock() }

func newPPPUserRig(t testing.TB, text string, users map[string]pppRadUser) *pppUserRig {
	s := newPPPRadius(t, "radius-secret-1")
	s.mu.Lock()
	s.users = users
	s.mu.Unlock()
	port := s.conn.LocalAddr().(*net.UDPAddr).Port
	c := pppAAAParse(t, strings.Replace(text, "auth-port 1812 acct-port 1813", fmt.Sprintf("auth-port %d acct-port %[1]d", port), 1))
	r := &pppUserRig{TB: t, s: s, c: c, t: time.Unix(1700000000, 0), ribs: map[string]*MainRIB{}, line: map[string]*pppPlug{},
		k: &pppFakeKernel{pids: map[string]int{}, alive: map[int]bool{}, mtu: map[string]int{}, in: map[string]espUsage{}}}
	var mu sync.Mutex
	e := newAAAEngine(c, &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
	r.x = newPPPAAA(r.k, func() *aaaEngine { return e }, t.TempDir())
	r.x.now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.t }
	r.x.rib = func(vrf string) *MainRIB {
		if r.ribs[vrf] == nil {
			r.ribs[vrf] = newMainRIB(nil)
		}
		return r.ribs[vrf]
	}
	r.x.configure(planPPP(c))
	for n := range r.x.plan.Lines {
		r.open(n)
	}
	return r
}

func (r *pppUserRig) open(line string) {
	r.Helper()
	lc, err := r.x.open(line)
	if err != nil {
		r.Fatal(err)
	}
	p := &pppPlug{conn: lc}
	file := strings.TrimSpace(strings.TrimPrefix(lc.options, "plugin radius.so\nradius-config-file "))
	conf, err := os.ReadFile(file)
	if err != nil {
		r.Fatal(err)
	}
	v := map[string]string{}
	for _, l := range strings.Split(string(conf), "\n") {
		k, x, _ := strings.Cut(l, " ")
		v[k] = x
	}
	for _, f := range []string{"dictionary", "seqfile", "mapfile", "servers"} {
		if _, err := os.Stat(v[f]); err != nil {
			r.Error(err)
		}
	}
	srv, _ := os.ReadFile(v["servers"])
	p.server, p.token, p.secret = v["authserver"], v["nas_identifier"], strings.Fields(string(srv))[1]
	if v["acctserver"] != p.server || v["radius_retries"] != "1" || len(p.secret) > 48 {
		r.Error(string(conf))
	}
	r.line[line] = p
}

// pppUser is a pppd whose peer logs in.
type pppUser struct {
	r        *pppUserRig
	plug     *pppPlug
	dev      string
	port     int
	pid      int
	name     string
	pw, kind string
	calling  string

	class []byte
	reply *radiusPacket
	attrs []radiusAttr
}

func (r *pppUserRig) user(line, dev, name, pw, kind string) *pppUser {
	r.mu.Lock()
	r.pid++
	pid := r.pid
	r.mu.Unlock()
	r.k.mu.Lock()
	r.k.pids[dev], r.k.alive[pid] = pid, true
	r.k.mu.Unlock()
	u := &pppUser{r: r, plug: r.line[line], dev: dev, pid: pid, name: name, pw: pw, kind: kind, calling: "02:00:00:00:00:0" + dev[len(dev)-1:]}
	if n, err := fmt.Sscanf(dev, "ppp%d", &u.port); n != 1 || err != nil {
		u.port = 0
		u.attrs = []radiusAttr{{radNASPortID, []byte(dev)}}
	}
	return u
}

// send is one exchange of the plugin; nil without an answer.
func (u *pppUser) send(p *radiusPacket, acct bool) *radiusPacket {
	c, err := net.Dial("udp", u.plug.server)
	if err != nil {
		u.r.Error(err)
		return nil
	}
	defer c.Close()
	var b []byte
	if acct {
		b, err = radiusAccountingRequest(p, []byte(u.plug.secret))
	} else {
		b, err = p.marshal()
	}
	if err != nil {
		u.r.Error(err)
		return nil
	}
	req, _ := parseRadius(b)
	_, _ = c.Write(b)
	sent := time.Now()
	_ = c.SetReadDeadline(sent.Add(20 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		// seen once, in a whole race run on a loaded machine, and not explained: say what the
		// router does meanwhile
		b := make([]byte, 1<<20)
		b = b[:runtime.Stack(b, true)]
		for g := range strings.SplitSeq(string(b), "\n\n") {
			if strings.Contains(g, "pppAAA") || strings.Contains(g, "radiusExchange") {
				u.r.Log(g)
			}
		}
		u.r.Logf("no answer for %s after %v: %v", u.name, time.Since(sent), err)
		return nil
	}
	a, err := parseRadius(buf[:n])
	if err != nil || a.ID != req.ID || !bytes.Equal(radiusResponseAuth(buf[:n], req.Auth, []byte(u.plug.secret)), a.Auth[:]) {
		u.r.Errorf("the plugin would drop the answer: %v", err)
	}
	return a
}

func (u *pppUser) request() *radiusPacket {
	p, _ := newRadiusRequest(radAccessRequest)
	p.addInt(radServiceType, radServiceFramed)
	p.addInt(radFramedProtocol, radFramedPPP)
	p.addString(radUserName, u.name)
	ch := make([]byte, 16)
	_, _ = rand.Read(ch)
	switch u.kind {
	case "pap":
		p.add(radUserPassword, radiusHidePassword([]byte(u.pw), []byte(u.plug.secret), p.Auth))
	case "chap":
		p.add(radUserAuthCHAP, append([]byte{7}, md5Sum([]byte{7}, []byte(u.pw), ch)...))
		p.add(radCHAPChallenge, ch)
	default:
		peer := make([]byte, 16)
		_, _ = rand.Read(peer)
		nt := mschapNTResponse(ch, peer, u.name[strings.LastIndexByte(u.name, '\\')+1:], ntPasswordHash(u.pw))
		p.add(radVendorSpecific, radiusMSValue(radMSCHAPChallenge, ch))
		p.add(radVendorSpecific, radiusMSValue(radMSCHAP2Response, slices.Concat([]byte{7, 0}, peer, make([]byte, 8), nt)))
	}
	p.addString(radCallingStation, u.calling)
	p.Attrs = append(p.Attrs, u.attrs...)
	p.addString(radNASIdentifier, u.plug.token)
	p.addInt(radNASPort, uint32(u.port))
	return p
}

func (u *pppUser) login() bool {
	u.reply = u.send(u.request(), false)
	if u.reply == nil {
		return false
	}
	u.class, _ = u.reply.get(radClass)
	return u.reply.Code == radAccessAccept
}

func (u *pppUser) addr() string {
	v, _ := u.reply.get(radFramedIP)
	a, _ := netip.AddrFromSlice(v)
	return a.String()
}

func (u *pppUser) account(status, cause uint32) {
	p := &radiusPacket{Code: radAccountingRequest}
	p.addInt(radAcctStatusType, status)
	p.add(radClass, u.class)
	if status == radAcctStop {
		p.addInt(radAcctTermCause, cause)
		p.addInt(radAcctInputOctets, 1000)
		p.addInt(radAcctInputPackets, 10)
	}
	if u.send(p, true) == nil {
		u.r.Error("no accounting answer")
	}
	// the answer comes before the work
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		s := u.sess()
		if s == nil || s.Up.IsZero() == (status == radAcctStop) || s.why != "" {
			return
		}
	}
}

func (u *pppUser) sess() *pppSess {
	u.r.x.mu.Lock()
	defer u.r.x.mu.Unlock()
	if s := u.r.x.sess[string(u.class)]; s != nil {
		c := *s
		return &c
	}
	return nil
}

func (u *pppUser) up() *pppUser {
	u.r.Helper()
	if !u.login() {
		u.r.Fatalf("%s is refused: %v", u.name, u.r.why())
	}
	u.account(radAcctStart, 0)
	return u
}

func (u *pppUser) hangup(cause uint32) {
	u.account(radAcctStop, cause)
	u.die()
}

func (u *pppUser) die() {
	u.r.k.mu.Lock()
	delete(u.r.k.alive, u.pid)
	u.r.k.mu.Unlock()
}

func (r *pppUserRig) why() string {
	r.x.mu.Lock()
	defer r.x.mu.Unlock()
	if n := len(r.x.failures); n > 0 {
		return r.x.failures[n-1].Reason
	}
	return ""
}

func (r *pppUserRig) refused(u *pppUser, why string) {
	r.Helper()
	if u.login() {
		r.Errorf("%s got in", u.name)
	} else if u.reply == nil || !strings.Contains(r.why(), why) {
		r.Errorf("%s: %q, not %q", u.name, r.why(), why)
	}
}

// record waits for the newest accounting record of a user and status.
func (r *pppUserRig) record(user string, status uint32) *radiusPacket {
	r.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		r.s.mu.Lock()
		for _, p := range slices.Backward(r.s.books) {
			if n, _ := p.get(radUserName); string(n) == user && radiusAttrUint(p, radAcctStatusType) == status {
				r.s.mu.Unlock()
				return p
			}
		}
		r.s.mu.Unlock()
	}
	r.Fatalf("no record %d of %s", status, user)
	return nil
}

func pppInt(t byte, v uint32) radiusAttr { return radiusAttr{t, binary.BigEndian.AppendUint32(nil, v)} }
func pppPfx(t byte, s string) radiusAttr {
	p := netip.MustParsePrefix(s)
	return radiusAttr{t, append([]byte{0, byte(p.Bits())}, p.Addr().AsSlice()...)}
}
func pppAddr(s string) radiusAttr { return radiusAttr{radFramedIP, ip(s).AsSlice()} }

// ---------------------------------------------------------------- tests

func TestPPPLogin(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{
		"dora": {pw: "doras-own-4"}, `CORP\erik`: {pw: "x"}, "ask": {pw: "p", code: radAccessChallenge},
		"tcp": {pw: "p", attrs: []radiusAttr{pppInt(radServiceType, 6)}},
	})
	for i, kind := range []string{"pap", "chap", "ms-chap-v2"} {
		dev := fmt.Sprintf("ppp%d", i)
		u := r.user("eth1", dev, "dora", "doras-own-4", kind)
		if !u.login() {
			t.Fatal(kind, r.why())
		}
		if s := u.sess(); s.Method != "RADIUS server A" || !s.Radius || s.Kind != kind || s.Device != dev || s.PID != u.pid {
			t.Errorf("%+v", s)
		}
		if ok := radiusMSAttr(u.reply, radMSCHAP2Success); kind == "ms-chap-v2" && (len(ok) != 43 || ok[0] != 7 || string(ok[1:3]) != "S=") {
			t.Errorf("%q", ok)
		}
		r.refused(r.user("eth1", dev, "dora", "wrong", kind), "refused by the RADIUS server A")
		m, _ := u.reply.get(radReplyMessage)
		_ = m
	}
	// what the server hears
	r.s.mu.Lock()
	p := r.s.logins[0]
	if len(r.s.bad) > 0 {
		t.Error(r.s.bad)
	}
	r.s.mu.Unlock()
	str := func(p *radiusPacket, a byte) string { v, _ := p.get(a); return string(v) }
	if radiusAttrUint(p, radNASPortType) != radPortPPPoE || str(p, radNASPortID) != "eth1" || str(p, radCallingStation) != "02:00:00:00:00:00" || str(p, radCalledStation) != "10.8.0.1" ||
		str(p, radNASIdentifier) == r.line["eth1"].token || radiusAttrUint(p, radFramedProtocol) != radFramedPPP {
		t.Errorf("%+v", p)
	}
	v := r.user("vtemplate2", "vt2-7", "dora", "doras-own-4", "ms-chap-v2")
	if !v.login() {
		t.Fatal(r.why())
	}
	r.s.mu.Lock()
	p = r.s.logins[len(r.s.logins)-1]
	r.s.mu.Unlock()
	if radiusAttrUint(p, radNASPortType) != radPortVirtual || radiusAttrUint(p, radNASPort) != 7 || v.sess().Device != "vt2-7" {
		t.Errorf("%+v", p)
	}
	// the failure that a Windows client understands
	w := r.user("eth1", "ppp5", "dora", "wrong", "ms-chap-v2")
	r.refused(w, "refused")
	if m := str(w.reply, radReplyMessage); !strings.HasPrefix(m, "E=691 R=0 C=") || len(m) != len("E=691 R=0 C=")+32+len(" V=3 M=Authentication failed") {
		t.Errorf("%q", m)
	}
	w = r.user("eth1", "ppp5", "dora", "wrong", "pap")
	r.refused(w, "refused")
	if m := str(w.reply, radReplyMessage); m != "no such luck" {
		t.Errorf("%q", m)
	}
	r.refused(r.user("eth1", "ppp6", "ask", "p", "pap"), "Access-Challenge")
	r.refused(r.user("eth1", "ppp6", "tcp", "p", "pap"), "not Framed")
	// alice is a local user, but the server said no
	r.refused(r.user("eth1", "ppp6", "alice", "Al1ce-secret", "pap"), "refused by the RADIUS")
	// without a pppd nobody can be hung up
	gone := r.user("eth1", "ppp8", "dora", "doras-own-4", "pap")
	gone.die()
	r.refused(gone, "not found")
	// a stranger on the host
	st := r.user("eth1", "ppp8", "dora", "doras-own-4", "pap")
	st.plug = &pppPlug{server: st.plug.server, secret: st.plug.secret, token: "guess"}
	if st.login() || st.reply == nil {
		t.Error("admitted without the token")
	}
	for _, f := range r.x.status().Failures {
		if strings.Contains(fmt.Sprint(f), "Al1ce") || strings.Contains(fmt.Sprint(f), "doras-own") {
			t.Error("a password is shown")
		}
	}
}

func TestPPPLocalUsers(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, "aaa local authentication attempts max-fail 3\n"+pppAAAText, nil)
	r.s.mu.Lock()
	r.s.mute = true
	r.s.mu.Unlock()
	r.total(1500 * time.Millisecond)
	for i, kind := range []string{"pap", "chap", "ms-chap-v2"} {
		dev := fmt.Sprintf("ppp%d", i)
		u := r.user("eth1", dev, "bob", "b0b-secret", kind).up()
		if s := u.sess(); s.Method != "local" || s.Radius || s.Addr.Own {
			t.Errorf("%+v", s)
		}
		a := r.record("bob", radAcctStart)
		if radiusAttrUint(a, radAcctAuthentic) != radAuthenticLocal {
			t.Errorf("%+v", a)
		}
		u.hangup(1)
		r.refused(r.user("eth1", dev, "bob", "wrong", kind), "wrong password")
		r.refused(r.user("eth1", dev, "nobody", "wrong", kind), "no such local user")
	}
	// a Windows client puts its domain first; the attribute list has the address
	u := r.user("eth1", "ppp3", `HOME\alice`, "Al1ce-secret", "ms-chap-v2").up()
	if u.addr() != "10.8.0.99" {
		t.Error(u.addr())
	}
	// guessing ends in a lockout, for this user only
	for range 5 {
		r.user("eth1", "ppp4", "bob", "guess", "pap").login()
	}
	if w := r.why(); !strings.Contains(w, "locked out") {
		t.Errorf("no lockout: %s", w)
	}
	if !r.user("eth1", "ppp5", "alice", "Al1ce-secret", "pap").login() {
		t.Error("alice is locked out:", r.why())
	}
	// method none: PAP and CHAP only
	if g := r.user("eth3", "ppp6", "whoever", "x", "pap"); !g.login() || g.addr() != "10.7.0.10" {
		t.Error(r.why())
	}
	r.refused(r.user("eth3", "ppp7", "whoever", "x", "ms-chap-v2"), "MS-CHAPv2")
}

// A server that does not answer: a bounded, clear refusal, and nobody else waits for it.
func TestPPPDeadServerAndSlowUser(t *testing.T) {
	t.Parallel()
	text := strings.Replace(pppAAAText, "default group G local\n", "default group G\n", 1)
	text = strings.Replace(text, " timeout 1\n retransmit 0\n", " timeout 5\n retransmit 3\n", 1)
	r := newPPPUserRig(t, text, map[string]pppRadUser{"dora": {pw: "d"}, "slow": {pw: "s", slow: 1500 * time.Millisecond}})
	r.total(3 * time.Second)
	var wg sync.WaitGroup
	slow := make([]*pppUser, 20)
	for i := range slow {
		slow[i] = r.user("eth3", fmt.Sprintf("ppp%d", 100+i), "slow", "wrong", "pap")
		wg.Add(1)
		go func() { defer wg.Done(); slow[i].login() }()
	}
	time.Sleep(100 * time.Millisecond)
	began := time.Now()
	if u := r.user("eth1", "ppp1", "dora", "d", "chap"); !u.login() {
		t.Error(r.why())
	}
	if d := time.Since(began); d > time.Second {
		t.Errorf("dora waited %v for others", d)
	}
	if n := r.x.status().Waiting; n < 15 {
		t.Errorf("%d wait", n)
	}
	wg.Wait()
	r.s.mu.Lock()
	r.s.mute = true
	r.s.mu.Unlock()
	began = time.Now()
	r.refused(r.user("eth1", "ppp2", "dora", "d", "chap"), "no server answers")
	if d := time.Since(began); d > 4*time.Second || d < 2*time.Second {
		t.Errorf("refused after %v", d)
	}
	// "none" after the dead server
	r.total(2 * time.Second)
	if !r.user("eth3", "ppp3", "dora", "?", "pap").login() {
		t.Error(r.why())
	}
	// too many at a time are refused at once
	for len(r.x.asking) > 0 {
		time.Sleep(time.Millisecond)
	}
	for range cap(r.x.asking) {
		r.x.asking <- struct{}{}
	}
	r.refused(r.user("eth1", "ppp4", "dora", "d", "chap"), "too many")
}

func TestPPPGrants(t *testing.T) {
	t.Parallel()
	ms := func(t byte, s string) radiusAttr {
		return radiusAttr{radVendorSpecific, radiusMSValue(t, ip(s).AsSlice())}
	}
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{
		"dora": {pw: "p", attrs: []radiusAttr{pppAddr("10.70.0.5"), ms(radMSPrimaryDNS, "10.70.0.53"), ms(radMSPrimaryDNS+1, "10.70.0.54"),
			pppPfx(radFramedPrefix6, "2001:db8:70::/64"), pppPfx(radDelegatedPrefix, "2001:db8:7000::/48"), {radFramedRoute, []byte("10.71.0.0/16 0.0.0.0 5")},
			{radFramedRoute, []byte("10.72.3.0")}, {radFramedRoute6, []byte("2001:db8:7100::/48 ::")}, pppInt(radFramedMTU, 1400), pppInt(radSessionTimeout, 3600), pppInt(radIdleTimeout, 60),
			pppInt(radInterimEvery, 300), {radClass, []byte("gold")}, {radClass, []byte("two")}, {radVendorSpecific, radiusCiscoAVPair("ip:inacl#1=permit ip any any")}}},
		"pool":  {pw: "p", attrs: []radiusAttr{{radFramedPool, []byte("STAFF")}, {radFramedPool6, []byte("P6")}, {radDelegatedPool, []byte("PD6")}}},
		"nopo":  {pw: "p", attrs: []radiusAttr{{radFramedPool, []byte("NONE")}}},
		"mine":  {pw: "p", attrs: []radiusAttr{pppAddr("10.55.0.1")}},
		"twice": {pw: "p", attrs: []radiusAttr{pppAddr("10.70.0.5")}},
		"deft":  {pw: "p", attrs: []radiusAttr{{radFramedRoute, []byte("0.0.0.0/0")}}},
		"half":  {pw: "p", attrs: []radiusAttr{pppPfx(radFramedPrefix6, "2001:db8:70::/60")}},
	})
	d := r.user("eth1", "ppp71", "dora", "p", "chap").up()
	s := d.sess()
	if d.addr() != "10.70.0.5" || s.Net6.P.String() != "2001:db8:70::/64" || s.PD.P.String() != "2001:db8:7000::/48" || s.MTU != 1400 || r.k.mtu["ppp71"] != 1400 ||
		s.Limit != time.Hour || s.Idle != time.Minute || s.Acct.Every != 5*time.Minute {
		t.Errorf("%+v", s)
	}
	if m := radiusMSAttr(d.reply, radMSPrimaryDNS+1); !bytes.Equal(m, ip("10.70.0.54").AsSlice()) {
		t.Errorf("%v", m)
	}
	for _, p := range []string{"10.71.0.0/16", "10.72.0.0/16", "2001:db8:7100::/48", "2001:db8:7000::/48"} {
		if p == "10.72.0.0/16" {
			p = "10.0.0.0/8" // without a length: class A
		}
		e := r.x.rib("").Lookup
		if x, ok := e(netip.MustParsePrefix(p).Addr().Next()); !ok || x.Proto != protoPPP || x.Ifindex != d.pid {
			t.Errorf("%s: %+v", p, x)
		}
	}
	if v := d.r.line["eth1"].conn.ipv6()["ppp71"]; v.Net6 != s.Net6.P || v.PD != s.PD.P || v.MTU != 1400 {
		t.Errorf("%+v", v)
	}
	if set := r.x.rib("").RedistSet("ospf", []string{"static"}); set[netip.MustParsePrefix("10.71.0.0/16")].Proto != "static" {
		t.Errorf("%+v", set)
	}
	a := r.record("dora", radAcctStart)
	class := 0
	for _, x := range a.Attrs {
		if x.Type == radClass {
			class++
		}
	}
	pd, _ := a.get(radDelegatedPrefix)
	if class != 2 || !bytes.Equal(pd, append([]byte{0, 48}, ip("2001:db8:7000::").AsSlice()[:6]...)) || radiusAttrUint(a, radAcctAuthentic) != radAuthenticRADIUS || radiusAttrUint(a, radNASPort) != 71 {
		t.Errorf("%+v", a)
	}
	if st := r.x.status(); len(st.Sessions) != 1 || !slices.Contains(st.Sessions[0].Ignored, "ip:inacl#1") || st.Sessions[0].State != "up" || st.Sessions[0].Left != 3600 {
		t.Errorf("%+v", st.Sessions)
	}
	r.refused(r.user("eth1", "ppp2", "twice", "p", "pap"), "in use by user dora")
	r.refused(r.user("eth1", "ppp2", "nopo", "p", "pap"), "no ip local pool NONE")
	r.refused(r.user("eth1", "ppp2", "mine", "p", "pap"), "the router's own")
	r.refused(r.user("eth1", "ppp2", "deft", "p", "pap"), "default route")
	r.refused(r.user("eth1", "ppp2", "half", "p", "pap"), "/64")
	p := r.user("eth1", "ppp73", "pool", "p", "pap").up()
	s = p.sess()
	if p.addr() != "10.8.1.10" || s.Net6.P.String() != "2001:db8:77::/64" || s.PD.P.String() != "2001:db8:4000::/56" {
		t.Errorf("%s %+v", p.addr(), s)
	}
	// no IPv6 at a server without: the rest applies
	v := r.user("vtemplate2", "vt2-0", "pool", "p", "chap").up()
	if v.addr() != "10.8.1.11" || v.sess().Net6.P.IsValid() || len(v.sess().Grant.Ignored) == 0 {
		t.Errorf("%+v", v.sess())
	}
	r.refused(r.user("vtemplate2", "vt2-1", "pool", "p", "chap"), "no free address in the pool STAFF")
	// dora hangs up: nothing stays
	d.hangup(1)
	z := r.record("dora", radAcctStop)
	if radiusAttrUint(z, radAcctTermCause) != 1 || radiusAttrUint(z, radAcctInputOctets) != 1000 {
		t.Errorf("%+v", z)
	}
	if _, ok := r.x.rib("").Lookup(ip("10.71.0.1")); ok {
		t.Error("the route stays")
	}
	for range 5 {
		r.x.tick()
	}
	if d.sess() != nil || isPPPUserDevice("ppp71") || !isPPPUserDevice("ppp73") {
		t.Error("the session stays")
	}
	if !r.user("eth1", "ppp2", "twice", "p", "pap").login() {
		t.Error(r.why())
	}
}

// Who comes back on another device gets his address: the old session ends first.
func TestPPPSameUserAgain(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{"dora": {pw: "p", attrs: []radiusAttr{pppAddr("10.8.0.11")}}, "eve": {pw: "p"}})
	e := []*pppUser{r.user("eth1", "ppp1", "eve", "p", "pap").up(), r.user("eth1", "ppp2", "eve", "p", "pap").up()}
	if e[0].addr() != "10.8.0.10" || e[1].addr() != "10.8.0.11" {
		t.Fatal(e[0].addr(), e[1].addr())
	}
	// the pool gave dora's address away: she gets it back
	d := r.user("eth1", "ppp3", "dora", "p", "pap").up()
	if d.addr() != "10.8.0.11" || r.k.Alive(e[1].pid) || !r.k.Alive(e[0].pid) {
		t.Errorf("%s", d.addr())
	}
	r.x.tick() // that pppd went without a word
	if a := r.record("eve", radAcctStop); radiusAttrUint(a, radAcctTermCause) != vpnCause(vpnWhyTaken) || !slices.ContainsFunc(a.Attrs, func(x radiusAttr) bool {
		return x.Type == radFramedIP && bytes.Equal(x.Value, ip("10.8.0.11").AsSlice())
	}) {
		t.Errorf("%+v", a)
	}
	again := r.user("eth1", "ppp4", "dora", "p", "pap").up()
	if again.addr() != "10.8.0.11" || r.k.Alive(d.pid) {
		t.Error("the old session goes on")
	}
	// and the pool keeps it for her now
	again.hangup(1)
	for range 5 {
		r.x.tick()
	}
	for i := range 2 {
		u := r.user("eth1", fmt.Sprintf("ppp%d", 5+i), "eve", "p", "pap")
		if ok := u.login(); ok != (i == 0) || ok && u.addr() != "10.8.0.12" {
			t.Errorf("%d: %v %s", i, ok, r.why())
		}
	}
}

func TestPPPLimitsAndInterim(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{
		"dora": {pw: "p", attrs: []radiusAttr{pppInt(radSessionTimeout, 100), pppInt(radInterimEvery, 60)}},
		"idle": {pw: "p", attrs: []radiusAttr{pppInt(radIdleTimeout, 50)}}, "busy": {pw: "p", attrs: []radiusAttr{pppInt(radIdleTimeout, 50)}}, "late": {pw: "p"}})
	up := func(dev, n string) *pppUser { return r.user("eth1", dev, n, "p", "pap").up() }
	dora, idle, busy := up("ppp1", "dora"), up("ppp2", "idle"), up("ppp3", "busy")
	late := r.user("vtemplate2", "vt2-3", "late", "p", "chap") // logs in and gets no further
	if !late.login() {
		t.Fatal(r.why())
	}
	step := func(secs int) {
		for range secs {
			r.add(time.Second)
			r.k.mu.Lock()
			r.k.in["ppp1"], r.k.in["ppp2"] = espUsage{7, 700}, espUsage{1, 100}
			r.k.in["ppp3"] = espUsage{r.k.in["ppp3"].Packets + 1, 1}
			r.k.mu.Unlock()
			r.x.tick()
		}
	}
	step(70)
	if r.k.Alive(idle.pid) || !r.k.Alive(dora.pid) || !r.k.Alive(busy.pid) {
		t.Fatal("idle timeout")
	}
	if a := r.record("dora", radAcctInterim); radiusAttrUint(a, radAcctInputPackets) != 7 || radiusAttrUint(a, radAcctSessionTime) < 60 {
		t.Errorf("%+v", a)
	}
	step(20)
	if !r.k.Alive(dora.pid) || !r.k.Alive(late.pid) {
		t.Fatal("too early")
	}
	step(30)
	if r.k.Alive(dora.pid) || r.k.Alive(late.pid) || !r.k.Alive(busy.pid) {
		t.Fatal("session timeout")
	}
	if a, b := r.record("dora", radAcctStop), r.record("idle", radAcctStop); radiusAttrUint(a, radAcctTermCause) != radTermSessTimeout || radiusAttrUint(b, radAcctTermCause) != 4 {
		t.Errorf("%+v %+v", a, b)
	}
	// pppd that dies without a word
	busy.die()
	step(5)
	if a := r.record("busy", radAcctStop); radiusAttrUint(a, radAcctTermCause) != radTermLostCarrier {
		t.Errorf("%+v", a)
	}
	if len(r.x.status().Sessions) != 0 {
		t.Errorf("%+v", r.x.status().Sessions)
	}
}

func TestPPPDynRequest(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{"dora": {pw: "p", attrs: []radiusAttr{pppPfx(radDelegatedPrefix, "2001:db8:7000::/48")}}, "eve": {pw: "p"}})
	d := r.user("eth1", "ppp1", "dora", "p", "pap").up()
	e1, e2 := r.user("eth1", "ppp2", "eve", "p", "pap").up(), r.user("vtemplate2", "vt2-0", "eve", "p", "chap").up()
	_ = e2
	ask := func(code byte, attrs ...radiusAttr) (byte, uint32, bool) {
		return r.x.dynRequest(&radiusPacket{Code: code, Attrs: attrs})
	}
	name := func(s string) radiusAttr { return radiusAttr{radUserName, []byte(s)} }
	for i, tc := range []struct {
		code  byte
		attrs []radiusAttr
		want  byte
		cause uint32
		mine  bool
	}{
		{radDisconnectRequest, []radiusAttr{name("nobody")}, 0, 0, false},
		{radDisconnectRequest, []radiusAttr{pppInt(radNASPort, 1)}, 0, 0, false}, // names no user
		{radDisconnectRequest, []radiusAttr{name("eve")}, radDisconnectNAK, radErrMultiple, true},
		{radDisconnectRequest, []radiusAttr{name("dora"), {radFilterID, []byte("x")}}, radDisconnectNAK, radErrUnsupportedAttr, true},
		{radCoARequest, []radiusAttr{name("dora")}, radCoANAK, radErrMissingAttr, true},
		{radCoARequest, []radiusAttr{name("dora"), {radSessionTimeout, []byte{1}}}, radCoANAK, radErrInvalidValue, true},
		{radCoARequest, []radiusAttr{pppPfx(radDelegatedPrefix, "2001:db8:7000::/48"), pppInt(radSessionTimeout, 500), pppInt(radIdleTimeout, 30)}, radCoAACK, 0, true},
		{radDisconnectRequest, []radiusAttr{name("eve"), {radCallingStation, []byte("02-00-00-00-00-02")}}, radDisconnectACK, 0, true},
	} {
		code, cause, mine := ask(tc.code, tc.attrs...)
		if code != tc.want || cause != tc.cause || mine != tc.mine {
			t.Errorf("%d: %d %d %v", i, code, cause, mine)
		}
	}
	if s := d.sess(); s.Limit != 500*time.Second || s.Idle != 30*time.Second || s.Until.Sub(r.x.now()) != 500*time.Second {
		t.Errorf("%+v", s)
	}
	if r.k.Alive(e1.pid) {
		t.Error("eve is still there")
	}
	id, _ := r.record("dora", radAcctStart).get(radAcctSessionID)
	if c, _, _ := ask(radDisconnectRequest, radiusAttr{radAcctSessionID, id}); c != radDisconnectACK || r.k.Alive(d.pid) {
		t.Error("by session ID", c)
	}
}

// The plugin sends a request again when a signal interrupts it. That is one login.
func TestPPPRepeatedRequest(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{"dora": {pw: "p", slow: 200 * time.Millisecond}})
	u := r.user("eth1", "ppp1", "dora", "p", "pap")
	b, err := u.request().marshal()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", u.plug.server)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf, last := make([]byte, 4096), []byte(nil)
	for range 3 {
		_, _ = c.Write(b)
	}
	for i := range 2 {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 && !bytes.Equal(last, buf[:n]) {
			t.Error("another answer")
		}
		last = slices.Clone(buf[:n])
		_, _ = c.Write(b) // after the answer: the same again
	}
	r.x.mu.Lock()
	sessions := len(r.x.sess)
	r.x.mu.Unlock()
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if len(r.s.logins) != 1 || sessions != 1 {
		t.Errorf("%d logins, %d sessions", len(r.s.logins), sessions)
	}
}

func TestPPPLineCloses(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{"dora": {pw: "p"}})
	u := r.user("eth1", "ppp1", "dora", "p", "pap").up()
	v := r.user("vtemplate2", "vt2-1", "dora", "p", "chap").up()
	r.k.onHup = func(pid int) { // pppd tells first, then goes
		if pid == u.pid {
			time.Sleep(50 * time.Millisecond)
			u.hangup(6)
		}
	}
	r.line["eth1"].conn.close()
	if r.k.Alive(u.pid) || !r.k.Alive(v.pid) || u.sess() != nil || v.sess() == nil {
		t.Error("the wrong sessions ended")
	}
	if a := r.record("dora", radAcctStop); radiusAttrUint(a, radAcctInputOctets) != 1000 || radiusAttrUint(a, radAcctTermCause) != radTermAdminReset {
		t.Errorf("%+v", a)
	}
	// one that does not end: the router does not wait for ever
	r.k.mu.Lock()
	r.k.stuck = true
	r.k.mu.Unlock()
	closed := make(chan struct{})
	go func() { r.line["vtemplate2"].conn.close(); close(closed) }()
	eventually(t, 5*time.Second, "the line to close without the session", func() bool {
		select {
		case <-closed:
			return true
		default:
			return false
		}
	})
	r.x.close()
	if len(r.x.sess) != 0 {
		t.Error(r.x.sess)
	}
	if es, _ := os.ReadDir(r.x.dir); len(es) != 1 { // eth3's
		t.Errorf("%v", es)
	}
}

// Whatever happens, no two sessions have one address, and nothing is left at the end.
func TestPPPRandom(t *testing.T) {
	t.Parallel()
	users := map[string]pppRadUser{}
	for i := range 6 {
		u := pppRadUser{pw: "p"}
		if i%2 == 0 {
			u.attrs = []radiusAttr{pppAddr(fmt.Sprintf("10.8.0.%d", 9+i/2+1)), pppPfx(radDelegatedPrefix, fmt.Sprintf("2001:db8:100:%x00::/56", i/3))}
		}
		users[fmt.Sprint("u", i)] = u
	}
	r := newPPPUserRig(t, pppAAAText, users)
	rnd := mrand.New(mrand.NewSource(1))
	on := map[string]*pppUser{}
	for step := range 400 {
		dev := fmt.Sprintf("ppp%d", rnd.Intn(5))
		switch u := on[dev]; {
		case u == nil || !r.k.Alive(u.pid):
			u = r.user("eth1", dev, fmt.Sprint("u", rnd.Intn(6)), "p", "pap")
			delete(on, dev)
			if u.login() {
				on[dev] = u
				if rnd.Intn(4) > 0 {
					u.account(radAcctStart, 0)
				}
			} else {
				u.die()
			}
		case rnd.Intn(3) == 0:
			u.die()
		case rnd.Intn(2) == 0:
			u.hangup(1)
		default:
			r.add(time.Second)
			r.x.tick()
		}
		r.x.mu.Lock()
		var all []netip.Prefix
		for _, s := range r.x.sess {
			for _, c := range s.claims() {
				if !c.P.IsValid() {
					continue
				}
				for _, o := range all {
					if o.Overlaps(c.P) {
						t.Errorf("step %d: %s and %s", step, o, c.P)
					}
				}
				all = append(all, c.P)
			}
		}
		r.x.mu.Unlock()
		if t.Failed() {
			return
		}
	}
	for _, u := range on {
		u.die()
	}
	for range 10 {
		r.x.tick()
	}
	if n := len(r.x.sess); n != 0 || len(r.x.installed) != 0 {
		t.Errorf("%d sessions, %v", n, r.x.installed)
	}
}

func TestPPPReconfigure(t *testing.T) {
	t.Parallel()
	r := newPPPUserRig(t, pppAAAText, map[string]pppRadUser{"dora": {pw: "p"}})
	u := r.user("eth1", "ppp1", "dora", "p", "pap").up()
	// other lists: the session goes on, new users meet the new lists
	c := pppAAAParse(t, strings.Replace(pppAAAText, "pppoe server eth1 ppp authentication pap chap ms-chap-v2", "pppoe server eth1 ppp authentication pap chap ms-chap-v2 GONE", 1))
	r.x.configure(planPPP(c))
	if s := u.sess(); s == nil || s.Up.IsZero() {
		t.Error("the session ended")
	}
	r.refused(r.user("eth1", "ppp2", "dora", "p", "pap"), "GONE")
	r.x.configure(nil)
	r.refused(r.user("eth1", "ppp2", "dora", "p", "pap"), "configuration is gone")
}

func TestPPPFramedRoute(t *testing.T) {
	for _, tc := range []struct {
		s, want string
		v6      bool
	}{
		{"10.1.0.0/16 0.0.0.0 1", "10.1.0.0/16 1", false}, {"192.0.2.0/24", "192.0.2.0/24 0", false}, {"192.0.2.7", "192.0.2.0/24 0", false}, {"172.16.3.0", "172.16.0.0/16 0", false},
		{"192.0.2.7/32 192.0.2.1\x00", "192.0.2.7/32 0", false}, {"2001:db8::/32 2001:db8::1 7", "2001:db8::/32 7", true},
		{"", "", false}, {"0.0.0.0", "", false}, {"0.0.0.0/0", "", false}, {"::/0", "", true}, {"2001:db8::/32", "", false}, {"10.0.0.0/8", "", true}, {"224.0.0.0/8", "", false},
		{"127.0.0.0/8", "", false}, {"fe80::/64", "", true}, {"10.0.0.0/8 x", "", false}, {"10.0.0.0/8 0.0.0.0 -1", "", false}, {"10.0.0.0/33", "", false}, {"::ffff:10.0.0.0/104", "", true},
	} {
		r, err := parseFramedRoute(tc.s, tc.v6)
		if got := fmt.Sprint(r.Prefix, " ", r.Metric); (err != nil) != (tc.want == "") || err == nil && got != tc.want {
			t.Errorf("%q: %s %v", tc.s, got, err)
		}
	}
}

// RFC 2759 section 9.2, through the attributes of RFC 2548.
func TestPPPMSCHAPVector(t *testing.T) {
	x := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	ch, peer := x("5B5D7C7D7B3F2F3E3C2C602132262628"), x("21402324255E262A28295F2B3A337C7E")
	nt := x("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
	p := &radiusPacket{Code: radAccessRequest}
	p.addString(radUserName, `DOM\User`)
	p.addString(radNASIdentifier, "tok")
	p.add(radVendorSpecific, radiusMSValue(radMSCHAPChallenge, ch))
	p.add(radVendorSpecific, radiusMSValue(radMSCHAP2Response, slices.Concat([]byte{1, 0}, peer, make([]byte, 8), nt)))
	q, err := parsePPPAsk(p, "s", "tok")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	e := newAAAEngine(pppAAAParse(t, "aaa new-model\n"), &mu, map[string]*aaaServerStats{}, map[string]*localFail{})
	v, err := (&pppAAA{}).local(e, &pppPlan{Users: map[string]string{"User": "clientPass"}}, q)
	if err != nil || string(v.Success) != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Errorf("%v %s", err, v.Success)
	}
	if _, err := parsePPPAsk(p, "s", "other"); err == nil {
		t.Error("the token does not matter")
	}
}

func TestPPPHosts(t *testing.T) {
	for _, tc := range [][2]string{
		{"127.0.0.1\tlocalhost\n", "127.0.0.1\tlocalhost\n127.0.1.1\tr1\t" + pppHostsMark + "\n"},
		{"127.0.0.1 localhost\n192.0.2.1 r1.example.com r1 # here\n", ""}, {"192.0.2.1 x # r1\n", "192.0.2.1 x # r1\n127.0.1.1\tr1\t" + pppHostsMark + "\n"},
		{"::1 r1\n", "::1 r1\n127.0.1.1\tr1\t" + pppHostsMark + "\n"}, {"", "127.0.1.1\tr1\t" + pppHostsMark + "\n"},
	} {
		want := orStr(tc[1], tc[0])
		got := pppHosts(tc[0], "r1", true)
		if got != want || pppHosts(got, "r1", true) != got || pppHosts(got, "r1", false) != tc[0] {
			t.Errorf("%q: %q", tc[0], got)
		}
	}
}

func TestPPPShow(t *testing.T) {
	st := PPPStatus{Lines: []PPPLineStatus{{Name: "eth1", Kind: "PPPoE", Auth: []string{"group G", "local"}, Acct: "ACCT", Sessions: 1}, {Name: "Virtual-Template2", Kind: "L2TP", Problem: "why"}},
		Sessions: []PPPUserStatus{{User: "dora", Kind: "PPPoE", Line: "eth1", Device: "ppp1", State: "up", Address: "10.8.0.10", Since: "x", Uptime: 61, By: "RADIUS server A", Auth: "chap",
			MTU: 1492, AcctID: "abc", AcctList: "ACCT", AcctInterim: 60, InPackets: 3, Left: 5}},
		Failures: []PPPFailure{{time.Unix(0, 0), "eth1", "eve", "02:00:00:00:00:01", "no server answers"}}}
	var b bytes.Buffer
	showPPPAll(&b, st)
	showPPPUser(&b, st.Sessions[0])
	wantLines(t, b.String(), "eth1 (PPPoE): authentication group G, local; authorization none; accounting ACCT; 1 session(s)", "Virtual-Template2 (L2TP): nobody is admitted: why",
		"1970-01-01 00:00:00Z eth1 user eve from 02:00:00:00:00:01: no server answers", "ppp1: user dora, up")
	for _, s := range []string{"ppp1       dora", "00:01:01", "list ACCT, session abc, a record every 60 s"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("no %q in\n%s", s, b.String())
		}
	}
}

// The LNS with method lists: pppd gets its device's name and no address, and the line
// lives as long as the template.
func TestVPDNRunnerAAA(t *testing.T) {
	t.Parallel()
	text := strings.Replace(vpdnLNSText, " terminate-from hostname lac.example.com\n", "", 1)
	text += "aaa new-model\naaa authentication ppp default local\n"
	n := &vpdnFakeNet{at: map[netip.Addr]*vpdnFake{}}
	f := n.add("192.0.2.2")
	x := newVPDNRunner(t.Context(), f, t.TempDir())
	x.binder.index = func(string) int { return 1 }
	if err := x.apply(planVPDN(vpdnParse(t, text))); err == nil || !strings.Contains(err.Error(), "AAA") {
		t.Fatalf("a template without its daemon: %v", err)
	}
	var mu sync.Mutex
	opened, closed := 0, 0
	x.aaa = func(line string) (*pppLineConn, error) {
		if line != "vtemplate2" {
			return nil, errors.New(line)
		}
		mu.Lock()
		defer mu.Unlock()
		opened++
		return &pppLineConn{options: "X\n", close: func() { mu.Lock(); closed++; mu.Unlock() }}, nil
	}
	if err := errors.Join(x.apply(planVPDN(vpdnParse(t, text))), x.binder.sync()); err != nil {
		t.Fatal(err)
	}
	lac, _ := n.router(t, "192.0.2.1", vpdnParse(t, vpdnLACText))
	for i := range 4 { // the pool has three: a user may have his own
		go lac.forward("ISP", &vpdnCall{Iface: "eth1", SID: uint16(i + 1), MAC: net.HardwareAddr{2, 0, 0, 0, 0, byte(i)}}, nil)
	}
	vpdnWait(t, "four sessions", func() bool { _, p, _ := f.count(); return p == 4 })
	f.mu.Lock()
	line := strings.Join(f.args[0], " ")
	f.mu.Unlock()
	if !strings.HasSuffix(line, " avpair Port-Name=vt2-0 10.9.0.1:") {
		t.Errorf("pppd %s", line)
	}
	// other lists do not end the sessions, and the line stays
	if err := x.apply(planVPDN(vpdnParse(t, text+"aaa accounting network A start-stop group radius\ninterface Virtual-Template2\n ppp authorization OTHER\n"))); err != nil {
		t.Log(err)
	}
	if _, p, _ := f.count(); p != 4 || opened != 1 || closed != 0 {
		t.Errorf("%d sessions, opened %d, closed %d", p, opened, closed)
	}
	x.close()
	if opened != 1 || closed != 1 {
		t.Errorf("opened %d, closed %d", opened, closed)
	}
}

func pppSeedAsk() []byte {
	p := &radiusPacket{Code: radAccessRequest}
	p.addString(radUserName, "dora")
	p.addString(radNASIdentifier, "tok")
	p.addString(radNASPortID, "vt1-0")
	h := md5.Sum([]byte("x"))
	p.add(radUserAuthCHAP, append([]byte{1}, h[:]...))
	p.add(radCHAPChallenge, h[:])
	p.add(radVendorSpecific, radiusMSValue(radMSCHAPChallenge, h[:]))
	b, _ := p.marshal()
	return b
}

func pppSeedAccept() []byte {
	p := &radiusPacket{Code: radAccessAccept, Attrs: []radiusAttr{pppAddr("10.0.0.1"), pppPfx(radFramedPrefix6, "2001:db8::/64"), pppPfx(radDelegatedPrefix, "2001:db8:1::/48"),
		{radFramedRoute, []byte("10.1.0.0/16 0.0.0.0 1")}, {radFramedRoute6, []byte("2001:db8:2::/48 :: 1")}, pppInt(radFramedMTU, 1400), {radFramedPool6, []byte("P")}}}
	b, _ := p.marshal()
	return b
}
