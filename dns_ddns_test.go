package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// tsigServer is an RFC 2136 server written from RFC 8945 independently of the
// client code: it checks the request's MAC, records the update and signs the answer.
type tsigServer struct {
	key    string
	secret []byte
	rcode  int
	sign   bool

	mu      sync.Mutex
	updates [][]dnsRR // update sections received
	errs    []string
}

func tsigTestVars(key string, signed []byte, fudge []byte, rcode uint16) []byte {
	b := mustNameWire(key)
	b = append(b, 0, 255, 0, 0, 0, 0) // class ANY, TTL 0
	b = append(b, mustNameWire("hmac-sha256")...)
	b = append(b, signed...)
	b = append(b, fudge...)
	b = binary.BigEndian.AppendUint16(b, rcode)
	return append(b, 0, 0) // other len
}

func (s *tsigServer) handle(req []byte) []byte {
	fail := func(e string) []byte {
		s.mu.Lock()
		s.errs = append(s.errs, e)
		s.mu.Unlock()
		return nil
	}
	m, err := parseDNSMsg(req)
	if err != nil {
		return fail(err.Error())
	}
	if m.Flags>>11&0xf != dnsOpUpdate {
		return fail("not an update")
	}
	at, err := lastRecord(req)
	if err != nil {
		return fail(err.Error())
	}
	t := m.Extra[len(m.Extra)-1]
	if t.Type != dnsTypeTSIG || nameKey(t.Name) != s.key {
		return fail("not signed with the key")
	}
	_, end, _ := readWireName(t.Data, 0)
	signed, fudge := t.Data[end:end+6], t.Data[end+6:end+8]
	macLen := int(binary.BigEndian.Uint16(t.Data[end+8:]))
	mac := t.Data[end+10 : end+10+macLen]
	body := append([]byte(nil), req[:at]...)
	binary.BigEndian.PutUint16(body[10:], binary.BigEndian.Uint16(body[10:])-1)
	h := hmac.New(sha256.New, s.secret)
	h.Write(body)
	h.Write(tsigTestVars(s.key, signed, fudge, 0))
	if !hmac.Equal(h.Sum(nil), mac) {
		return fail("bad MAC")
	}
	s.mu.Lock()
	// a parsed update: the zone is the question, the update section the authority
	s.updates = append(s.updates, m.Auth)
	s.mu.Unlock()

	s.mu.Lock()
	rcode, sign := s.rcode, s.sign
	s.mu.Unlock()
	resp := append([]byte(nil), req[:12]...)
	resp[2] |= 0x80
	resp[3] = byte(rcode)
	binary.BigEndian.PutUint16(resp[4:], 1)
	binary.BigEndian.PutUint16(resp[6:], 0)
	binary.BigEndian.PutUint16(resp[8:], 0)
	binary.BigEndian.PutUint16(resp[10:], 0)
	resp = append(resp, req[12:12+len(m.QName)+4]...)
	if !sign {
		return resp
	}
	now := uint64(time.Now().Unix())
	ts := []byte{byte(now >> 40), byte(now >> 32), byte(now >> 24), byte(now >> 16), byte(now >> 8), byte(now)}
	h = hmac.New(sha256.New, s.secret)
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(mac))))
	h.Write(mac)
	h.Write(resp)
	h.Write(tsigTestVars(s.key, ts, []byte{1, 44}, 0))
	rmac := h.Sum(nil)
	rd := append(mustNameWire("hmac-sha256"), ts...)
	rd = append(rd, 1, 44)
	rd = binary.BigEndian.AppendUint16(rd, uint16(len(rmac)))
	rd = append(rd, rmac...)
	rd = append(rd, req[0], req[1], 0, 0, 0, 0)
	resp = append(resp, mustNameWire(s.key)...)
	resp = append(resp, 0, byte(dnsTypeTSIG), 0, 255, 0, 0, 0, 0)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rd)))
	resp = append(resp, rd...)
	binary.BigEndian.PutUint16(resp[10:], 1)
	return resp
}

func (s *tsigServer) serve(t *testing.T) netip.AddrPort {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := s.handle(append([]byte(nil), buf[:n]...)); r != nil {
				pc.WriteTo(r, from)
			}
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func TestDDNSRFC2136WithTSIG(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := &tsigServer{key: "home-key", secret: secret, sign: true}
	ap := srv.serve(t)
	u := &DDNSUpdate{Server: ap.Addr().String(), Port: int(ap.Port()), Zone: "dyn.example", KeyName: "home-key", Secret: base64.StdEncoding.EncodeToString(secret)}
	st := &ddnsMethodState{}
	ctx := context.Background()
	v4, v6 := netip.MustParseAddr("198.51.100.4"), netip.MustParseAddr("2001:db8::4")
	if res, err := ddnsRFC2136(ctx, u, "", "gw.dyn.example", v4, v6, st); err != nil || res != "NOERROR" {
		t.Fatalf("%q %v %v", res, err, srv.errs)
	}
	got := func(i int) string {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		var out []string
		for _, rr := range srv.updates[i] {
			data := ""
			if len(rr.Data) > 0 {
				data = rr.rdataString()
			}
			out = append(out, dnsTypeString(rr.Type)+"/"+map[uint16]string{dnsClassIN: "IN", dnsClassANY: "ANY"}[rr.Class]+"/"+data)
		}
		return strings.Join(out, " ")
	}
	if g := got(0); g != "A/ANY/ A/IN/198.51.100.4 AAAA/ANY/ AAAA/IN/2001:db8::4" {
		t.Fatalf("update section %q", g)
	}
	// the IPv6 address went away: its RRset is deleted, the A record replaced
	if _, err := ddnsRFC2136(ctx, u, "", "gw.dyn.example", v4, netip.Addr{}, st); err != nil {
		t.Fatal(err)
	}
	if g := got(1); g != "A/ANY/ A/IN/198.51.100.4 AAAA/ANY/" {
		t.Fatalf("update section %q", g)
	}
	// an unsigned answer is not trusted
	srv.mu.Lock()
	srv.sign = false
	srv.mu.Unlock()
	if _, err := ddnsRFC2136(ctx, u, "", "gw.dyn.example", v4, v6, st); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("unsigned answer: %v", err)
	}
	// a wrong secret: the server drops it, so the request times out; with the
	// right key but a REFUSED answer the error is permanent
	srv.mu.Lock()
	srv.sign, srv.rcode = true, rcodeRefused
	srv.mu.Unlock()
	if _, err := ddnsRFC2136(ctx, u, "", "gw.dyn.example", v4, v6, st); !errors.Is(err, errDDNSPermanent) {
		t.Fatalf("REFUSED: %v", err)
	}
	if _, err := ddnsRFC2136(ctx, u, "", "gw.other.example", v4, v6, st); !errors.Is(err, errDDNSPermanent) {
		t.Fatalf("host outside the zone: %v", err)
	}
}

func TestDDNSHTTP(t *testing.T) {
	var mu sync.Mutex
	var reply string
	var code int
	var got []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u, p, _ := r.BasicAuth()
		got = append(got, u+":"+p+" "+r.URL.RequestURI()+" "+r.UserAgent())
		w.WriteHeader(code)
		w.Write([]byte(reply))
	}))
	defer hs.Close()
	base := strings.Replace(hs.URL, "http://", "http://user:s3cret@", 1) + "/nic/update?hostname=<h>&myip=<a>&myipv6=<a6>"
	ctx := context.Background()
	v4 := netip.MustParseAddr("198.51.100.4")
	for _, tc := range []struct {
		code      int
		body      string
		ok        bool
		permanent bool
	}{
		{200, "good 198.51.100.4", true, false},
		{200, "nochg 198.51.100.4", true, false},
		{200, "badauth", false, true},
		{200, "nohost", false, true},
		{401, "", false, true},
		{500, "oops", false, false},
		{200, "911", false, false},
	} {
		mu.Lock()
		code, reply = tc.code, tc.body
		mu.Unlock()
		res, err := ddnsHTTP(ctx, base, "", "gw.example.net", v4, netip.Addr{})
		if (err == nil) != tc.ok || errors.Is(err, errDDNSPermanent) != tc.permanent {
			t.Errorf("%d %q: %q %v", tc.code, tc.body, res, err)
		}
	}
	if got[0] != "user:s3cret /nic/update?hostname=gw.example.net&myip=198.51.100.4&myipv6= bgprouter-ddns/1" {
		t.Fatalf("request %q", got[0])
	}
	// the password never appears in an error
	_, err := ddnsHTTP(ctx, "http://user:s3cret@127.0.0.1:1/x?h=<h>&a=<a>", "", "h", v4, netip.Addr{})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error %v", err)
	}
}

func TestDDNSClientSchedule(t *testing.T) {
	clk := newClock()
	cfg := &DDNSConfig{Methods: []DDNSMethod{{Name: "dyn", HTTP: []string{"http://x/?h=<h>&a=<a>"}, IntervalMax: 86400}},
		Interfaces: []DDNSInterface{{Interface: "eth0", Hostname: "gw.example.net", Methods: []string{"dyn"}}}}
	c := newDDNSClient(cfg, map[string]string{"eth0": "inet"})
	c.log = discardLogger()
	c.now = clk.now
	var addrs []netip.Prefix
	c.addrs = func(string) ([]netip.Prefix, error) { return addrs, nil }
	var sent []string
	var fail error
	c.send = func(_ context.Context, m *DDNSMethod, vrf, host string, v4, v6 netip.Addr, _ *ddnsMethodState) (string, error) {
		sent = append(sent, vrf+" "+host+" "+ddnsAddrString(v4))
		if fail != nil {
			return "", fail
		}
		return "good", nil
	}
	ctx := context.Background()
	c.poll(ctx)
	if len(sent) != 0 || c.Status()[0].Methods[0].Result != "waiting for an address on eth0" {
		t.Fatalf("sent without an address: %v %+v", sent, c.Status())
	}
	addrs = []netip.Prefix{netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("198.51.100.4/24")}
	c.poll(ctx)
	c.poll(ctx)
	if len(sent) != 1 || sent[0] != "inet gw.example.net 198.51.100.4" {
		t.Fatalf("sent %v", sent)
	}
	// a new address is published, but not sooner than the minimum interval
	addrs = []netip.Prefix{netip.MustParsePrefix("198.51.100.5/24")}
	clk.add(10 * time.Second)
	c.poll(ctx)
	if len(sent) != 1 {
		t.Fatal("updated before the minimum interval")
	}
	clk.add(time.Minute)
	c.poll(ctx)
	if len(sent) != 2 {
		t.Fatal("new address not published")
	}
	// failures back off: 1, 2, 4 minutes
	addrs = []netip.Prefix{netip.MustParsePrefix("198.51.100.6/24")}
	fail = errors.New("timeout")
	for i, wait := range []time.Duration{time.Minute, time.Minute, 2 * time.Minute, 4 * time.Minute} {
		clk.add(wait)
		c.poll(ctx)
		if len(sent) != 3+i {
			t.Fatalf("attempt %d: %d sent", i, len(sent))
		}
		clk.add(wait / 2)
		c.poll(ctx)
		if len(sent) != 3+i && i > 0 {
			t.Fatalf("retried during the back-off")
		}
	}
	// a permanent refusal stops until the configuration changes
	fail = errDDNSPermanent
	clk.add(time.Hour)
	c.poll(ctx)
	n := len(sent)
	clk.add(time.Hour)
	c.poll(ctx)
	if len(sent) != n || !c.Status()[0].Methods[0].Blocked {
		t.Fatal("retried after a permanent refusal")
	}
	fail = nil
	cfg2 := *cfg
	cfg2.Methods = []DDNSMethod{{Name: "dyn", HTTP: []string{"http://y/?h=<h>&a=<a>"}}}
	c.Reconfigure(&cfg2, map[string]string{"eth0": "inet"})
	c.poll(ctx)
	if len(sent) != n+1 {
		t.Fatal("not retried after the configuration changed")
	}
	// unchanged configuration: state kept, no new update
	c.Reconfigure(&cfg2, map[string]string{"eth0": "inet"})
	clk.add(time.Hour)
	c.poll(ctx)
	if len(sent) != n+1 || c.Status()[0].Methods[0].Updates != 1 {
		t.Fatalf("reconfigure lost the state: %v", c.Status())
	}
}

// A configuration change keeps the state of a method that stays as it is. The records of one
// that changes are deleted with the settings they were written with, when their address goes.
func TestDDNSReconfigureRFC2136(t *testing.T) {
	clk := newClock()
	conf := func(server, key string, more ...DDNSMethod) *DDNSConfig {
		return &DDNSConfig{Methods: append([]DDNSMethod{{Name: "ns", DDNS: &DDNSUpdate{Server: server, Zone: "example.net", KeyName: key}}}, more...),
			Interfaces: []DDNSInterface{{Interface: "eth0", Hostname: "gw.example.net", Methods: []string{"ns"}}}}
	}
	vrf := map[string]string{"eth0": "inet"}
	c := newDDNSClient(conf("192.0.2.53", "k1"), vrf)
	c.log, c.now = discardLogger(), clk.now
	p4, p6, p4b := netip.MustParsePrefix("198.51.100.4/24"), netip.MustParsePrefix("2001:db8::4/64"), netip.MustParsePrefix("198.51.100.5/24")
	addrs := []netip.Prefix{p4, p6}
	c.addrs = func(string) ([]netip.Prefix, error) { return addrs, nil }
	var sent []string
	during := func() {}
	c.send = func(_ context.Context, m *DDNSMethod, vrf, host string, v4, v6 netip.Addr, _ *ddnsMethodState) (string, error) {
		during()
		sent = append(sent, fmt.Sprintf("%s/%s %s %s", m.DDNS.Server, m.DDNS.KeyName, ddnsAddrString(v4), ddnsAddrString(v6)))
		return "NOERROR", nil
	}
	var fail error
	c.forget = func(_ context.Context, l *ddnsLeft) error {
		sent = append(sent, fmt.Sprintf("-%s/%s %s %s %s", l.Server, l.KeyName, l.vrf, l.host, l.addr))
		return fail
	}
	poll := func(want ...string) {
		t.Helper()
		clk.add(time.Hour)
		sent = nil
		c.poll(context.Background())
		slices.Sort(sent)
		slices.Sort(want)
		if !slices.Equal(sent, want) {
			t.Fatalf("sent %q\nwant %q", sent, want)
		}
	}
	poll("192.0.2.53/k1 198.51.100.4 2001:db8::4")
	// another method comes: this one has the same values behind another pointer
	c.Reconfigure(conf("192.0.2.53", "k1", DDNSMethod{Name: "other", HTTP: []string{"http://x/?a=<a>"}}), vrf)
	poll()
	// another server, and the IPv6 address goes: only its record is deleted at the old one
	c.Reconfigure(conf("192.0.2.54", "k2"), vrf)
	addrs = []netip.Prefix{p4}
	fail = errors.New("timeout")
	poll("192.0.2.54/k2 198.51.100.4 ", "-192.0.2.53/k1 inet gw.example.net 2001:db8::4")
	fail = nil
	poll("-192.0.2.53/k1 inet gw.example.net 2001:db8::4") // again after the failure
	poll()
	// later the IPv4 address changes: the old server's record is outdated as well
	addrs = []netip.Prefix{p4b}
	poll("192.0.2.54/k2 198.51.100.5 ", "-192.0.2.53/k1 inet gw.example.net 198.51.100.4")
	poll()
	// the same place with another key: replaced by the next update, nothing left to delete
	c.Reconfigure(conf("192.0.2.54", "k3"), vrf)
	poll("192.0.2.54/k3 198.51.100.5 ")
	addrs = []netip.Prefix{p4}
	poll("192.0.2.54/k3 198.51.100.4 ")
	// the settings change while an update is on its way: what it wrote is not forgotten
	addrs = []netip.Prefix{p4b}
	during = func() { during = func() {}; c.Reconfigure(conf("192.0.2.55", "k4"), vrf) }
	poll("192.0.2.54/k3 198.51.100.5 ")
	addrs = nil
	poll("-192.0.2.54/k3 inet gw.example.net 198.51.100.4", "-192.0.2.54/k3 inet gw.example.net 198.51.100.5")
	poll()
}

func TestDDNSForgetMessage(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := &tsigServer{key: "home-key", secret: secret, sign: true}
	ap := srv.serve(t)
	u := DDNSUpdate{Server: ap.Addr().String(), Port: int(ap.Port()), Zone: "dyn.example", KeyName: "home-key", Secret: base64.StdEncoding.EncodeToString(secret)}
	for i, a := range []string{"198.51.100.4", "2001:db8::4"} {
		if err := ddnsForget(context.Background(), &ddnsLeft{ddnsTarget: ddnsTarget{u, "", "gw.dyn.example"}, addr: netip.MustParseAddr(a)}); err != nil {
			t.Fatal(err, srv.errs)
		}
		srv.mu.Lock()
		rrs := srv.updates[i]
		srv.mu.Unlock()
		if len(rrs) != 1 || rrs[0].Class != 254 || rrs[0].TTL != 0 || rrs[0].Type != []uint16{dnsTypeA, dnsTypeAAAA}[i] || rrs[0].rdataString() != a {
			t.Errorf("%+v", rrs)
		}
	}
}

func TestDDNSIOSValidation(t *testing.T) {
	for _, bad := range []string{
		"ip ddns update method m\n HTTP\n  add http://x/\n", // no address placeholder
		"interface eth0\n ip ddns update hostname h.example\n ip ddns update nope\n",
		"ip ddns update method m\n DDNS\n  server 192.0.2.1\n", // no zone
		"ip ddns update method m\n DDNS\n  server 192.0.2.1\n  zone z\n  key k hmac-md5 MTIzNDU2Nzg5MDEyMzQ1Ng==\n",
		"ip ddns update method m\n DDNS\n  server 192.0.2.1\n  zone z\n  key k hmac-sha256 c2hvcnQ=\n",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}
