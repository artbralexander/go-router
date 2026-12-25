package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMD4Vectors(t *testing.T) { // RFC 1320 A.5
	for in, want := range map[string]string{"": "31d6cfe0d16ae931b73c59d7e0c089c0", "abc": "a448017aaf21d8525fc10ae87aa6729d", "message digest": "d9130a8164549fe818874806e1c7014b",
		strings.Repeat("1234567890", 8): "e33b4ddc9c38f2199c3e7b164fcc0536"} {
		if got := md4Sum([]byte(in)); hex.EncodeToString(got[:]) != want {
			t.Errorf("md4(%q) = %x", in, got)
		}
	}
}

func TestMSCHAPv2Vectors(t *testing.T) { // RFC 2759 9.2 and RFC 3079 3.5.3
	auth, peer := ikeHex(t, "5B5D7C7D7B3F2F3E3C2C602132262628"), ikeHex(t, "21402324255E262A28295F2B3A337C7E")
	h := ntPasswordHash("clientPass")
	hh := md4Sum(h[:])
	nt := mschapNTResponse(auth, peer, "User", h)
	msk := mschapMSK(h, nt)
	for _, x := range [][2]string{{hex.EncodeToString(h[:]), "44ebba8d5312b8d611474411f56989ae"}, {hex.EncodeToString(hh[:]), "41c00c584bd2d91c4017a2a12fa59f3f"},
		{hex.EncodeToString(mschapChallengeHash(peer, auth, "User")), "d02e4386bce91226"},
		{hex.EncodeToString(nt), "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"},
		{mschapAuthenticator(h, nt, peer, auth, "User"), "S=407A5589115FD0D6209F510FE9C04566932CDA56"},
		{hex.EncodeToString(msk[16:32]), "8b7cdc149b993a1ba118cb153f56dccb"}} {
		if x[0] != x[1] {
			t.Errorf("got %s, want %s", x[0], x[1])
		}
	}
	if len(msk) != 64 || !bytes.Equal(msk[32:], make([]byte, 32)) {
		t.Errorf("msk %x", []byte(msk))
	}
}

func TestEAPCodec(t *testing.T) {
	p := eapPacket{Code: eapRequest, ID: 7, Type: eapIdentity, Data: []byte("x")}
	if q, err := parseEAP(p.encode()); err != nil || q.ID != 7 || q.Type != eapIdentity || string(q.Data) != "x" {
		t.Errorf("%+v %v", q, err)
	}
	if b := (eapPacket{Code: eapSuccess, ID: 3}).encode(); !bytes.Equal(b, []byte{3, 3, 0, 4}) {
		t.Errorf("%x", b)
	}
	for _, b := range [][]byte{nil, {1, 1, 0, 4}, {1, 1, 0, 9, 1}, {3, 1, 0, 5, 0}, {9, 1, 0, 4}} {
		if _, err := parseEAP(b); err == nil {
			t.Errorf("%x was accepted", b)
		}
	}
}

// radiusHideMPPE is the inverse of radiusMPPEKey.
func radiusHideMPPE(key []byte, auth [16]byte, secret []byte) []byte {
	plain := append([]byte{byte(len(key))}, key...)
	for len(plain)%16 != 0 {
		plain = append(plain, 0)
	}
	out := []byte{0x80 | byte(len(key)), 1}
	prev := append(append([]byte{}, auth[:]...), out...)
	for i := 0; i < len(plain); i += 16 {
		h := md5.Sum(append(append([]byte{}, secret...), prev...))
		c := make([]byte, 16)
		for j := range c {
			c[j] = plain[i+j] ^ h[j]
		}
		out, prev = append(out, c...), c
	}
	return out
}

func msVSA(typ byte, v []byte) radiusAttr {
	b := binary.BigEndian.AppendUint32(nil, radVendorMS)
	return radiusAttr{radVendorSpecific, append(append(b, typ, byte(len(v)+2)), v...)}
}

// eapRadiusServer is a RADIUS server that speaks EAP-MSCHAPv2.
func eapRadiusServer(t *testing.T, secret string, edit func(code byte, attrs []radiusAttr) []radiusAttr) (netip.AddrPort, *atomic.Int32) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	convs, asked := map[string]*eapLocal{}, new(atomic.Int32)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			p, err := parseRadius(buf[:n])
			if err != nil {
				t.Error(err)
				return
			}
			off := radiusAttrOffset(buf[:n], radMessageAuth)
			if off != 20 || !bytes.Equal(radiusMessageAuth(buf[:n], []byte(secret), p.Auth[:], off), buf[off+2:off+18]) {
				t.Error("no valid Message-Authenticator in front")
			}
			var raw []byte
			for _, a := range p.Attrs {
				if a.Type == radEAPMessage {
					raw = append(raw, a.Value...)
				}
			}
			in, err := parseEAP(raw)
			if err != nil {
				t.Error(err)
				return
			}
			state, _ := p.get(radState)
			m := convs[string(state)]
			if m == nil {
				state = []byte(fmt.Sprint("state", len(convs)))
				m = newEAPLocal("radius", func(u string) (string, bool) { return "wonderland", u == "alice" })
				convs[string(state)] = m
				asked.Add(1)
			}
			r, err := m.step(context.Background(), in, raw)
			if err != nil {
				r = eapFailed(in.ID, err)
			}
			code := byte(radAccessChallenge)
			attrs := []radiusAttr{{radState, state}}
			if r.Done {
				code, attrs = radAccessReject, nil
			}
			if r.OK {
				code = radAccessAccept
				attrs = []radiusAttr{msVSA(radMSSendKey, radiusHideMPPE(r.MSK[32:64], p.Auth, []byte(secret))), msVSA(radMSRecvKey, radiusHideMPPE(r.MSK[:32], p.Auth, []byte(secret))),
					{radSessionTimeout, []byte{0, 0, 2, 88}}, {radUserName, []byte("alice@example.com")}}
			}
			for b := r.Packet; len(b) > 0; b = b[min(len(b), 100):] {
				attrs = append(attrs, radiusAttr{radEAPMessage, b[:min(len(b), 100)]})
			}
			if edit != nil {
				attrs = edit(code, attrs)
			}
			_, _ = pc.WriteTo(radiusTestReply(t, code, p.ID, p.Auth, []byte(secret), true, attrs...), from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).AddrPort(), asked
}

// eapAsk is a client that talks to a conversation directly.
func eapAsk(t *testing.T, c *eapConv, user, pass string) (eapResult, secretBytes) {
	t.Helper()
	step := func(p eapPacket) eapResult {
		c.Step(p.encode())
		for range 600 {
			if r, ok := c.Poll(); ok {
				return r
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no answer")
		return eapResult{}
	}
	r := step(eapPacket{Code: eapResponse, ID: 9, Type: eapIdentity, Data: []byte(user)})
	var msk secretBytes
	for range 5 {
		if r.Done {
			return r, msk
		}
		q, err := parseEAP(r.Packet)
		if err != nil {
			t.Fatal(err)
		}
		a := eapPacket{Code: eapResponse, ID: q.ID, Type: q.Type, Data: q.Data[:1]}
		if q.Data[0] == mschapChallenge {
			h, peer := ntPasswordHash(pass), make([]byte, 16)
			nt := mschapNTResponse(q.Data[5:21], peer, user, h)
			msk = mschapMSK(h, nt)
			d := append(append(append(append([]byte{mschapResponse, q.Data[1], 0, 0, 49}, peer...), make([]byte, 8)...), nt...), 0)
			d = append(d, user...)
			binary.BigEndian.PutUint16(d[2:], uint16(len(d)))
			a.Data = d
		}
		r = step(a)
	}
	return r, msk
}

func eapRadiusConv(at netip.AddrPort, methods string) *eapConv {
	c := &Config{Hostname: "vpn", PPPUsers: []PPPUser{{Name: "local", Password: "secret"}}, AAA: &AAAConfig{NewModel: true,
		Radius: []RadiusServer{{Name: "dead", Address: "127.0.0.1", AuthPort: 9, Key: "k", Timeout: 1, Retransmit: -1},
			{Name: "live", Address: "127.0.0.1", AuthPort: int(at.Port()), Key: "testing123", Timeout: 1, Retransmit: -1}},
		Groups:         []AAAGroup{{Name: "G", Type: "radius", Servers: []string{"dead", "live"}}, {Name: "D", Type: "radius", Servers: []string{"dead"}}},
		Authentication: []AAAList{{Name: "L", Methods: strings.Split(methods, ",")}}}}
	e := newAAAEngine(c, nil, nil, nil)
	return newEAPConv(func() ([]eapMethod, error) {
		return eapMethods(c, e, eapPeer{List: "L", Remote: ip("198.51.100.7"), Local: ip("192.0.2.1")})
	}, func(f func()) { go f() }, func() {})
}

func TestEAPRadius(t *testing.T) {
	at, asked := eapRadiusServer(t, "testing123", nil)
	r, msk := eapAsk(t, eapRadiusConv(at, "group G,local"), "alice", "wonderland")
	if !r.OK || !bytes.Equal(r.MSK, msk) || r.User != "alice@example.com" || r.Limit != 600*time.Second {
		t.Fatalf("%+v, the client has %x", r, []byte(msk))
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("%d conversations", n)
	}
	// a refusal is final, also with a further method that would accept
	if r, _ := eapAsk(t, eapRadiusConv(at, "group G,local"), "local", "secret"); r.OK || r.Err == nil {
		t.Errorf("%+v", r)
	}
	// nobody answers: the next method
	if r, _ := eapAsk(t, eapRadiusConv(at, "group D,local"), "local", "secret"); !r.OK || r.User != "local" {
		t.Errorf("%+v", r)
	}
	if r, _ := eapAsk(t, eapRadiusConv(at, "group D"), "alice", "wonderland"); r.OK || !errors.Is(r.Err, errAAAUnavailable) {
		t.Errorf("%+v", r)
	}
}

func TestEAPRadiusRefusesBadAccepts(t *testing.T) {
	drop := func(match func(radiusAttr) bool) func(byte, []radiusAttr) []radiusAttr {
		return func(code byte, in []radiusAttr) (out []radiusAttr) {
			for _, a := range in {
				if code != radAccessAccept || !match(a) {
					out = append(out, a)
				}
			}
			return out
		}
	}
	for name, edit := range map[string]func(byte, []radiusAttr) []radiusAttr{
		"no session key": drop(func(a radiusAttr) bool { return a.Type == radVendorSpecific }),
		"no receive key": drop(func(a radiusAttr) bool { return a.Type == radVendorSpecific && a.Value[4] == radMSRecvKey }),
		"no EAP success": drop(func(a radiusAttr) bool { return a.Type == radEAPMessage }),
		"a damaged key": func(code byte, in []radiusAttr) []radiusAttr {
			for i := range in {
				if code == radAccessAccept && in[i].Type == radVendorSpecific {
					in[i].Value[8] ^= 0xff // the length that is hidden in it
				}
			}
			return in
		},
	} {
		at, _ := eapRadiusServer(t, "testing123", edit)
		if r, _ := eapAsk(t, eapRadiusConv(at, "group G"), "alice", "wonderland"); r.OK || r.Err == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestEAPLockout(t *testing.T) {
	c := &Config{PPPUsers: []PPPUser{{Name: "alice", Password: "wonderland"}}, AAA: &AAAConfig{NewModel: true, MaxFail: 3, Authentication: []AAAList{{Name: "L", Methods: []string{"local"}}}}}
	e := newAAAEngine(c, nil, nil, nil)
	try := func(user, pass string) bool {
		r, _ := eapAsk(t, newEAPConv(func() ([]eapMethod, error) { return eapMethods(c, e, eapPeer{List: "L"}) }, func(f func()) { f() }, func() {}), user, pass)
		return r.OK
	}
	for _, x := range []struct {
		pass string
		ok   bool
	}{{"a", false}, {"b", false}, {"wonderland", true}, {"a", false}, {"b", false}, {"c", false}, {"wonderland", false}} {
		if try("alice", x.pass) != x.ok {
			t.Fatalf("%q: not %v", x.pass, x.ok)
		}
	}
	try("mallory", "x")
	if len(e.fails) != 1 || !e.fails["vpn/alice"].locked {
		t.Errorf("%v", e.fails)
	}
	delete(e.fails, "vpn/alice")
	if !try("alice", "wonderland") {
		t.Error("still locked")
	}
}

func TestEAPConversationSurvivesAnything(t *testing.T) {
	for _, in := range [][]byte{nil, {2}, {2, 1, 0, 5, 1}, {1, 1, 0, 6, 1, 'a'}, {2, 1, 0, 6, 26, 2}, bytes.Repeat([]byte{2}, 300)} {
		c := newEAPConv(func() ([]eapMethod, error) {
			return []eapMethod{newEAPLocal("x", func(string) (string, bool) { return "", false })}, nil
		}, func(f func()) { f() }, func() {})
		c.Step(in)
		if r, ok := c.Poll(); !ok || r.OK || r.Err == nil {
			t.Errorf("%x: %+v", in, r)
		}
	}
}
