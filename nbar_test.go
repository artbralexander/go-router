package main

import (
	"bytes"
	"crypto/aes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- making packets

func nbarUnhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nbarIP builds an IP packet with TCP or UDP.
func nbarIP(src, dst netip.AddrPort, proto uint8, seq uint32, payload []byte) []byte {
	var l4 []byte
	if proto == 6 {
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint32(l4[4:], seq)
		l4[12], l4[13] = 5<<4, 0x18
	} else {
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(payload)))
	}
	binary.BigEndian.PutUint16(l4, src.Port())
	binary.BigEndian.PutUint16(l4[2:], dst.Port())
	l4 = append(l4, payload...)
	if src.Addr().Is4() {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(l4)))
		copy(h[12:], src.Addr().AsSlice())
		copy(h[16:], dst.Addr().AsSlice())
		return append(h, l4...)
	}
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	copy(h[8:], src.Addr().AsSlice())
	copy(h[24:], dst.Addr().AsSlice())
	return append(h, l4...)
}

// nbarTLS is what crypto/tls sends first.
func nbarTLS(t testing.TB, name string, alpn ...string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: name, NextProtos: alpn, InsecureSkipVerify: name == ""}).Handshake()
		a.Close()
	}()
	h := make([]byte, 5)
	if _, err := io.ReadFull(b, h); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(h[3:]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(h, body...)
}

// nbarInitial protects frames as a client's Initial packet of at least size bytes.
func nbarInitial(t testing.TB, version uint32, dcid []byte, pn uint32, frames []byte, size int) []byte {
	t.Helper()
	v := quicVersions[version]
	k, err := quicClientKeys(v, dcid)
	if err != nil {
		t.Fatal(err)
	}
	h := append([]byte{0xc0 | v.initial<<4 | 3}, be32(version)...)
	h = append(append(h, byte(len(dcid))), dcid...)
	h = append(h, 0, 0) // no source connection ID, no token
	if n := size - len(h) - 2 - 4 - 16; len(frames) < n {
		frames = append(slices.Clone(frames), make([]byte, n-len(frames))...)
	}
	h = binary.BigEndian.AppendUint16(h, 0x4000|uint16(4+len(frames)+16))
	at := len(h)
	h = binary.BigEndian.AppendUint32(h, pn)
	nonce := slices.Clone(k.iv)
	for i, c := range be32(pn) {
		nonce[8+i] ^= c
	}
	out := append(slices.Clone(h), k.aead.Seal(nil, nonce, frames, h)...)
	var mask [16]byte
	k.hp.Encrypt(mask[:], out[at+4:at+20])
	out[0] ^= mask[0] & 0x0f
	for i := range 4 {
		out[at+i] ^= mask[1+i]
	}
	return out
}

func quicCrypto(off int, b []byte) []byte {
	f := []byte{6}
	f = binary.BigEndian.AppendUint16(f, 0x4000|uint16(off))
	f = binary.BigEndian.AppendUint16(f, 0x4000|uint16(len(b)))
	return append(f, b...)
}

// nbarFake is the kernel of the engine's tests.
type nbarFake struct {
	apps   map[nbarConn]int
	absent map[nbarConn]int // connections the kernel has only after so many tries
	maps   map[nbarLearnKey]int
	fail   bool
	sets   int
}

func (k *nbarFake) setApp(c nbarConn, app int) (bool, error) {
	if k.absent[c] > 0 {
		k.absent[c]--
		return true, errors.New("no such connection")
	}
	k.apps[c] = app
	return false, nil
}

func (k *nbarFake) learn(flush bool, del []nbarLearnKey, add map[nbarLearnKey]int) error {
	k.sets++
	if k.fail && !flush {
		return errors.New("refused")
	}
	if flush {
		k.maps = map[nbarLearnKey]int{}
	}
	for _, d := range del {
		if _, ok := k.maps[d]; !ok {
			return errors.New("no such element")
		}
		delete(k.maps, d)
	}
	for x, a := range add {
		if old, ok := k.maps[x]; ok && old != a {
			return errors.New("element exists")
		}
		k.maps[x] = a
	}
	return nil
}

// nbarParse reads a configuration that lacks the router ID.
func nbarParse(text string) (*Config, error) {
	return parseIOS("router-id 192.0.2.1\n" + strings.TrimPrefix(text, "router-id 192.0.2.1\n"))
}

type nbarRig struct {
	t   testing.TB
	g   *nbarEngine
	k   *nbarFake
	now time.Time
}

const nbarPBRText = `route-map apps permit 10
 match protocol netflix backup
 set ip next-hop 192.0.2.1
!
ip nbar custom backup composite server-name *.backup.example.com
ip nbar custom backup tcp 9102
!
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip policy route-map apps
`

func newNBARRig(t testing.TB, text string) *nbarRig {
	t.Helper()
	c, err := nbarParse(text)
	if err != nil {
		t.Fatal(err)
	}
	k := &nbarFake{apps: map[nbarConn]int{}, absent: map[nbarConn]int{}, maps: map[nbarLearnKey]int{}}
	r := &nbarRig{t: t, g: newNBAREngine(k), k: k, now: time.Unix(1_700_000_000, 0)}
	r.g.configure(c)
	return r
}

func nbarCT(src, dst netip.AddrPort, proto uint8) *CTEntry {
	return &CTEntry{ProtoNum: int(proto), Original: CTTuple{Src: src.Addr(), Dst: dst.Addr(), SPort: src.Port(), DPort: dst.Port()}}
}

// send gives the engine a packet of the client (or an answer).
func (r *nbarRig) send(src, dst string, proto uint8, seq uint32, payload []byte, answer ...bool) string {
	r.t.Helper()
	s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
	e := nbarCT(s, d, proto)
	b := nbarIP(s, d, proto, seq, payload)
	if len(answer) > 0 {
		b = nbarIP(d, s, proto, seq, payload)
	}
	r.g.packet(b, e, r.now)
	return r.app(src, dst, proto)
}

func (r *nbarRig) app(src, dst string, proto uint8) string {
	a, ok := r.k.apps[nbarConnOf(nbarCT(netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst), proto))]
	if !ok {
		return ""
	}
	return r.g.table.name(a)
}

// ---------------------------------------------------------------- parsers

// The client's Initial packet of RFC 9001 appendix A.2, and the key material of RFC 9369
// appendix A.1.
func TestNBARQUICVectors(t *testing.T) {
	dcid := nbarUnhex(t, "8394c8f03e515708")
	crypto := nbarUnhex(t, `060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
616d706c652e636f6dff01000100000a00080006001d00170018001000070005
04616c706e000500050100000000003300260024001d00209370b2c9caa47fba
baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
0d0010000e0403050306030203080408050806002d00020101001c0002400100
3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
75300901100f088394c8f03e51570806048000ffff`)
	p := nbarInitial(t, 1, dcid, 2, crypto, 1200)
	if len(p) != 1200 || !bytes.HasPrefix(p, nbarUnhex(t, "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11")) ||
		!bytes.HasSuffix(p, nbarUnhex(t, "e221af44860018ab0856972e194cd934")) {
		t.Fatalf("not the packet of RFC 9001: %x ... %x", p[:32], p[len(p)-16:])
	}
	h, v := (&nbarQUIC{}).datagram(p)
	if v != nbarYes || h.Name != "example.com" || len(h.ALPN) != 1 || h.ALPN[0] != "alpn" {
		t.Errorf("%+v %v", h, v)
	}
	k, err := quicClientKeys(quicVersions[0x6b3343cf], dcid)
	if err != nil || !bytes.Equal(k.iv, nbarUnhex(t, "91f73e2351d8fa91660e909f")) {
		t.Fatalf("version 2 iv %x %v", k.iv, err)
	}
	want, _ := aes.NewCipher(nbarUnhex(t, "45b95e15235d6f45a6b19cbcb0294ba9"))
	var a, b [16]byte
	want.Encrypt(a[:], a[:])
	k.hp.Encrypt(b[:], b[:])
	if a != b {
		t.Error("version 2 header protection key")
	}
}

func TestNBARQUICPieces(t *testing.T) {
	hello := nbarTLS(t, "video.example.com", "h3")[5:]
	for _, version := range []uint32{1, 0x6b3343cf} {
		dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		cut := len(hello) / 3
		// pieces out of order over two datagrams, the second to the server's connection ID
		q := &nbarQUIC{}
		first := nbarInitial(t, version, dcid, 0, append(quicCrypto(cut, hello[cut:2*cut]), 1, 0, 0), 1200)
		if _, v := q.datagram(first); v != nbarMore {
			t.Fatalf("version %x: verdict %v after a piece from the middle", version, v)
		}
		second := nbarInitial(t, version, dcid, 1, append(quicCrypto(2*cut, hello[2*cut:]), quicCrypto(0, hello[:cut])...), 1200)
		h, v := q.datagram(second)
		if v != nbarYes || h.Name != "video.example.com" || !slices.Equal(h.ALPN, []string{"h3"}) {
			t.Errorf("version %x: %+v %v", version, h, v)
		}
		bad := slices.Clone(first)
		bad[len(bad)-1] ^= 1
		if _, v := (&nbarQUIC{}).datagram(bad); v != nbarNo {
			t.Errorf("a packet with a wrong tag gave %v", v)
		}
	}
}

func TestNBARClientHello(t *testing.T) {
	rec := nbarTLS(t, "WWW.Example.com", "h2", "http/1.1")
	hs, v := parseTLSRecords(rec)
	h, hv := parseClientHello(hs)
	if v != nbarYes || hv != nbarYes || h.Name != "www.example.com" || !slices.Equal(h.ALPN, []string{"h2", "http/1.1"}) || h.ECH {
		t.Fatalf("%+v %v %v", h, v, hv)
	}
	// two records, as some clients do to get past filters
	two := append([]byte{22, 3, 1, 0, 9}, rec[5:14]...)
	two = append(append(two, 22, 3, 1, byte((len(rec)-14)>>8), byte(len(rec)-14)), rec[14:]...)
	hs, _ = parseTLSRecords(two)
	if h, _ := parseClientHello(hs); h.Name != "www.example.com" {
		t.Errorf("hello in two records: %+v", h)
	}
	// every beginning asks for more or knows the name already: never "something else"
	for n := 1; n < len(rec); n++ {
		hs, v := parseTLSRecords(rec[:n])
		if v == nbarNo {
			t.Fatalf("%d bytes: not TLS", n)
		}
		if v == nbarYes {
			if h, hv := parseClientHello(hs); hv == nbarNo || hv == nbarYes && h.Name != "www.example.com" {
				t.Fatalf("%d bytes: %+v %v", n, h, hv)
			}
		}
	}
	for _, bad := range []string{"", "a b.example", "192.0.2.1", "nodot", "evil\x1b[2J.example", strings.Repeat("a.", 200)} {
		if got := nbarHostName([]byte(bad)); got != "" {
			t.Errorf("host name %q accepted as %q", bad, got)
		}
	}
}

func TestNBARHTTPAndOpenings(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		v    nbarVerdict
	}{
		"GET / HTTP/1.1\r\nAccept: */*\r\nHOST: www.Example.com:8080\r\n\r\n": {"www.example.com", nbarYes},
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n":                       {"", nbarYes},
		"GET / HTTP/1.0\r\n\r\n":                                              {"", nbarYes},
		"GE":                                                                  {"", nbarMore},
		"GET / HTTP/1.1\r\nHost: www.exam":                                    {"", nbarMore},
		"GET me some\r\n":                                                     {"", nbarNo},
		"hello":                                                               {"", nbarNo},
	} {
		if h, v := parseNbarHTTP([]byte(in)); h != want.host || v != want.v {
			t.Errorf("%q: %q %v", in, h, v)
		}
	}
	stun := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	wg := append([]byte{1, 0, 0, 0}, make([]byte, 144)...)
	for want, b := range map[string][]byte{"stun": stun, "wireguard": wg, "bittorrent": []byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaa"),
		"sip": []byte("INVITE sip:a@example.com SIP/2.0\r\n"), "": []byte("anything at all")} {
		if got := nbarUDPOpening(b); got != want {
			t.Errorf("%q recognised as %q", want, got)
		}
	}
	if nbarTCPOpening([]byte("SSH-2.0-OpenSSH_9.9\r\n"), false) != "ssh" || nbarTCPOpening([]byte("220 mail"), false) != "" {
		t.Error("server openings")
	}
}

func TestNBARStreamLimits(t *testing.T) {
	var s nbarStream
	if s.put(-1, []byte("x")) || s.put(nbarMaxHello, []byte("x")) {
		t.Error("a piece outside of the window was taken")
	}
	for i := range 200 {
		s.put(2*i+1, []byte("x"))
	}
	if len(s.pieces) > nbarMaxPieces {
		t.Errorf("%d pieces", len(s.pieces))
	}
	s = nbarStream{}
	s.put(3, []byte("defg"))
	s.put(0, []byte("abcXX"))
	s.put(5, bytes.Repeat([]byte("z"), 2*nbarMaxHello))
	if got := s.head(); len(got) != nbarMaxHello || !bytes.HasPrefix(got, []byte("abcdefgz")) {
		t.Errorf("%d bytes, %q", len(got), got[:8])
	}
}

func TestNBARPacket(t *testing.T) {
	a, b := netip.MustParseAddrPort("[2001:db8::1]:1000"), netip.MustParseAddrPort("[2001:db8::2]:443")
	p := nbarIP(a, b, 17, 0, []byte("abc"))
	// with a destination options header, and padding behind the packet
	x := append(slices.Clone(p[:40]), 17, 0, 1, 4, 0, 0, 0, 0)
	x = append(x, p[40:]...)
	x[6] = 60
	binary.BigEndian.PutUint16(x[4:], uint16(len(x)-40))
	for _, pkt := range [][]byte{p, append(x, 0, 0, 0)} {
		if got, err := parseNbarPacket(pkt); err != nil || string(got.Payload) != "abc" || got.SPort != 1000 || got.Dst != b.Addr() {
			t.Errorf("%+v %v", got, err)
		}
	}
	for n := range len(p) {
		_, _ = parseNbarPacket(p[:n])
	}
}

// ---------------------------------------------------------------- the table

func TestNBARTable(t *testing.T) {
	ids, names, domains := map[int]bool{}, map[string]bool{}, map[string]string{}
	for _, a := range nbarApps {
		if a.ID <= 0 || a.ID >= nbarCustomFirst || ids[a.ID] || names[a.Name] {
			t.Errorf("%s: number %d or name used twice or out of range", a.Name, a.ID)
		}
		ids[a.ID], names[a.Name] = true, true
		if validObjName(a.Name) != nil || !nbarIsApp(a.Name) {
			t.Errorf("name %q", a.Name)
		}
		for _, d := range a.Domains {
			if nbarHostName([]byte(d)) != d {
				t.Errorf("%s: domain %q", a.Name, d)
			}
			if o := domains[d]; o != "" {
				t.Errorf("%s belongs to %s and %s", d, o, a.Name)
			}
			domains[d] = a.Name
		}
	}
	n := &NBARConfig{Custom: []NBARCustom{{Name: "b", ServerNames: []string{"*.example.com"}}, {Name: "a", ServerNames: []string{"x.example.com", "*cdn.example.net"}}, {Name: "c", ServerNames: []string{"*.netflix.com"}}}}
	tb := newNBARTable(n)
	for name, want := range map[string]string{"x.example.com": "a", "y.x.example.com": "b", "example.com": "b", "badexample.com": "", "my-cdn.example.net": "a", "www.netflix.com": "c", "example.org": ""} {
		got := ""
		if id := tb.server(name); id != 0 {
			got = tb.name(id)
		}
		if got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	// numbers do not depend on the order, and stay within the range for the most there can be
	slices.Reverse(n.Custom)
	if !equalMaps(tb.ids, newNBARTable(n).ids) {
		t.Error("the numbers depend on the order")
	}
	var many NBARConfig
	for i := range nbarMaxCustom {
		many.Custom = append(many.Custom, NBARCustom{Name: fmt.Sprintf("app%d", i)})
	}
	used := map[int]bool{}
	for name, id := range many.customIDs() {
		if id < nbarCustomFirst || id > nbarCustomLast || used[id] {
			t.Errorf("%s has %d", name, id)
		}
		used[id] = true
	}
}

func equalMaps(a, b map[string]int) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return len(a) == len(b)
}

// ---------------------------------------------------------------- the engine

func TestNBARRecognises(t *testing.T) {
	r := newNBARRig(t, nbarPBRText)
	hello := nbarTLS(t, "api.netflix.com")
	if got := r.send("10.0.0.9:1001", "192.0.2.80:443", 6, 100, hello); got != "netflix" {
		t.Errorf("TLS in one packet: %q", got)
	}
	// in three segments, the first one last, over the end of the sequence numbers
	base := uint32(0xffffff00)
	c := len(hello) / 3
	r.send("10.0.0.9:1002", "192.0.2.80:443", 6, base+uint32(c), hello[c:2*c])
	r.send("10.0.0.9:1002", "192.0.2.80:443", 6, base+uint32(2*c), hello[2*c:])
	if got := r.send("10.0.0.9:1002", "192.0.2.80:443", 6, base, hello[:c]); got != "netflix" {
		t.Errorf("TLS in three segments: %q", got)
	}
	quic := nbarInitial(t, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, quicCrypto(0, nbarTLS(t, "x.backup.example.com", "h3")[5:]), 1200)
	req := func(h string) []byte { return []byte("GET / HTTP/1.1\r\nHost: " + h + "\r\n\r\n") }
	for i, x := range []struct {
		dst     string
		proto   uint8
		payload []byte
		want    string
	}{
		{"192.0.2.80:443", 17, quic, "backup"},
		{"[2001:db8::80]:443", 17, quic, "backup"},
		{"192.0.2.80:443", 6, nbarTLS(t, "www.example.org"), "ssl"},
		{"192.0.2.80:443", 6, nbarTLS(t, ""), "ssl"},
		{"192.0.2.80:993", 6, nbarTLS(t, "mail.example.org"), "imap"},
		{"192.0.2.80:80", 6, req("a.netflix.com"), "netflix"},
		{"192.0.2.80:81", 6, req("www.example.org"), "http"},
		{"192.0.2.80:2222", 6, []byte("SSH-2.0-x\r\n"), "ssh"},
		{"192.0.2.80:9102", 6, []byte("Hello Director"), "backup"},
		{"192.0.2.53:53", 17, dnsQuery(7, "www.example.org", dnsTypeA), "dns"},
		{"192.0.2.80:51820", 17, append([]byte{1, 0, 0, 0}, make([]byte, 144)...), "wireguard"},
	} {
		src := fmt.Sprintf("10.0.0.9:%d", 2000+i)
		if x.dst[0] == '[' {
			src = fmt.Sprintf("[2001:db8:1::9]:%d", 2000+i)
		}
		if got := r.send(src, x.dst, x.proto, 1, x.payload); got != x.want {
			t.Errorf("%s: %q, want %q", x.dst, got, x.want)
		}
	}
	// the server speaks first
	if got := r.send("10.0.0.9:3000", "192.0.2.80:2022", 6, 1, []byte("SSH-2.0-y\r\n"), true); got != "ssh" {
		t.Errorf("a server's opening: %q", got)
	}
	// something unknown is given up, on a port of HTTPS too
	for _, port := range []string{"4000", "443"} {
		got := ""
		for i := range nbarGiveUpTCP {
			got = r.send("10.0.0.9:3001", "192.0.2.80:"+port, 6, uint32(1+4*i), []byte("blah"))
		}
		if got != nbarUnknownName {
			t.Errorf("nonsense on port %s is %q", port, got)
		}
	}
	// a hello whose rest never comes
	r.send("10.0.0.9:3002", "192.0.2.80:443", 6, 1, hello[:20])
	r.now = r.now.Add(nbarFlowTimeout + time.Second)
	r.g.tick(r.now)
	if got := r.app("10.0.0.9:3002", "192.0.2.80:443", 6); got != nbarUnknownName {
		t.Errorf("an unfinished hello is %q", got)
	}
	if n := r.g.counters(); n.Following != 0 || len(r.g.hosts) != 0 {
		t.Errorf("state is left: %+v, hosts %v", n, r.g.hosts)
	}
}

func TestNBARLabelComesLater(t *testing.T) {
	r := newNBARRig(t, nbarPBRText)
	s, d := "10.0.0.9:1001", "192.0.2.53:53"
	k := nbarConnOf(nbarCT(netip.MustParseAddrPort(s), netip.MustParseAddrPort(d), 17))
	r.k.absent[k] = 2
	if got := r.send(s, d, 17, 0, dnsQuery(7, "www.example.org", dnsTypeA)); got != "" {
		t.Fatal("written at once")
	}
	r.g.again()
	r.g.again()
	if got := r.app(s, d, 17); got != "dns" {
		t.Errorf("after the kernel had the connection: %q", got)
	}
	r.k.absent[k] = 100
	r.send(s, d, 17, 0, dnsQuery(7, "www.example.org", dnsTypeA))
	for range 10 {
		r.g.again()
	}
	if n := r.g.counters(); n.NotWritten != 1 || len(r.g.retry) != 0 {
		t.Errorf("a connection that never comes: %+v, %d waiting", n, len(r.g.retry))
	}
}

func TestNBARLimits(t *testing.T) {
	r := newNBARRig(t, nbarPBRText)
	part := nbarTLS(t, "api.netflix.com")[:30]
	for i := range 3 * nbarFlowsPerHost { // one host with a /64 of addresses
		r.send(fmt.Sprintf("[2001:db8:1::%x]:1000", i+1), "[2001:db8::80]:443", 6, 1, part)
	}
	if n := r.g.counters(); n.Following != nbarFlowsPerHost || n.NoRoom != 2*nbarFlowsPerHost {
		t.Errorf("one host: %+v", n)
	}
	for i := range 2 * nbarMaxFlows {
		r.send(fmt.Sprintf("10.%d.%d.9:1000", i>>8, i&255), "192.0.2.80:443", 6, 1, part)
	}
	if n := r.g.counters(); n.Following != nbarMaxFlows {
		t.Errorf("%d connections are followed", n.Following)
	}
	// with no room left, a complete opening is still recognised
	if got := r.send("10.250.0.1:1000", "192.0.2.80:443", 6, 1, nbarTLS(t, "api.netflix.com")); got != "netflix" {
		t.Errorf("without room: %q", got)
	}
	r.now = r.now.Add(time.Minute)
	r.g.tick(r.now)
	if len(r.g.flows)+len(r.g.hosts) != 0 {
		t.Error("state is left after the time")
	}
	// servers remembered
	for i := range 2 * nbarSeenHost {
		r.g.answered(ip("10.0.0.9"), []string{"api.netflix.com"}, []netip.Addr{netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})}, time.Hour, r.now)
	}
	if n := r.g.seenBy[ip("10.0.0.9")]; n != nbarSeenHost || len(r.k.maps) != len(r.g.seen) || len(r.g.seen) > n+1 {
		t.Errorf("%d servers of one host, %d in the kernel", n, len(r.k.maps))
	}
	r.now = r.now.Add(2 * time.Hour)
	r.g.tick(r.now)
	if len(r.g.seen)+len(r.g.seenBy)+len(r.k.maps) != 0 {
		t.Error("servers are remembered for ever")
	}
}

func TestNBARLearns(t *testing.T) {
	r := newNBARRig(t, nbarPBRText)
	host, srv := ip("10.0.0.9"), ip("192.0.2.80")
	asked, seen := nbarLearnKey{Src: host, Dst: srv}, nbarLearnKey{host, srv, 6, 443}
	netflix := r.g.table.ids["netflix"]
	r.g.answered(host, []string{"www.example.org"}, []netip.Addr{srv}, time.Hour, r.now)
	if len(r.k.maps) != 0 {
		t.Error("a name nobody asks about was written")
	}
	r.g.answered(host, []string{"tv.example.org", "api.netflix.com"}, []netip.Addr{srv, ip("2001:db8::1")}, time.Hour, r.now)
	if len(r.k.maps) != 1 || r.k.maps[asked] != netflix {
		t.Errorf("after the DNS answer: %v", r.k.maps)
	}
	// the connection says something else than the DNS answer: that counts for the port
	r.send("10.0.0.9:1000", "192.0.2.80:443", 6, 1, nbarTLS(t, "www.example.org"))
	if r.k.maps[seen] != r.g.table.ids["ssl"] {
		t.Errorf("a shared server: %v", r.k.maps)
	}
	r.send("10.0.0.9:1001", "192.0.2.80:443", 6, 1, nbarTLS(t, "api.netflix.com"))
	if r.k.maps[seen] != netflix {
		t.Errorf("changed again: %v", r.k.maps)
	}
	// a refusal of the kernel is repaired by writing everything again
	r.k.maps, r.k.fail = map[nbarLearnKey]int{}, true
	r.send("10.0.0.9:1002", "192.0.2.81:443", 6, 1, nbarTLS(t, "api.netflix.com"))
	if len(r.k.maps) != 3 {
		t.Errorf("after a refusal: %v", r.k.maps)
	}
	// without policy routing nothing is remembered
	c, _ := nbarParse("interface eth1\n ip nbar protocol-discovery\n")
	r.g.configure(c)
	if len(r.g.seen) != 0 {
		t.Error("remembered without policy routing")
	}
}

func TestNBARKernelMessages(t *testing.T) {
	c := nbarConn{Src: ip("10.0.0.9"), Dst: ip("192.0.2.80"), SPort: 1000, DPort: 443, Proto: 6, Zone: 7}
	m := encodeNBARLabel(c, nbarLabel(5, 0), nbarLabel(255, 0))
	e, err := parseCTEntry(m)
	if err != nil || nbarConnOf(&e) != c {
		t.Fatalf("%+v %v", e, err)
	}
	a := parseAttrs(m[4:])
	if nbarLabelApp(a[ctaLabels]) != 5 || len(a[ctaLabelsMask]) != 16 || a[ctaLabelsMask][15] != 255 || a[ctaLabelsMask][14] != 0 {
		t.Errorf("labels %x mask %x", a[ctaLabels], a[ctaLabelsMask])
	}
	pkt := nbarIP(netip.AddrPortFrom(c.Src, 1000), netip.AddrPortFrom(c.Dst, 443), 6, 1, []byte("x"))
	log := rtattr(nlNested([]byte{2, 0, 0, 187}, nfulaCT, m[4:]), nfulaPayload, pkt)
	b, e, ok := parseNBARLog(log)
	if !ok || !bytes.Equal(b, pkt) || nbarConnOf(&e) != c {
		t.Errorf("%v %+v", ok, e)
	}
	ops := nbarLearnOps(true, nil, map[nbarLearnKey]int{{ip("10.0.0.9"), ip("192.0.2.80"), 6, 443}: 9, {Src: ip("2001:db8::1"), Dst: ip("2001:db8::2")}: 9})
	if len(ops) != 4 {
		t.Fatalf("%+v", ops)
	}
	for _, o := range ops {
		for _, kv := range o.AddKeys {
			if want := map[string]int{"seen4": 16, "asked6": 32}[o.Set]; len(kv.Key) != want || len(kv.Data) != 16 || kv.Data[14] != 9 {
				t.Errorf("%s: key %x data %x", o.Set, kv.Key, kv.Data)
			}
		}
	}
}

// ---------------------------------------------------------------- configuration

const nbarText = `ip nbar custom backup composite server-name *.backup.example.com
ip nbar custom backup tcp 9102
ip nbar custom backup udp range 7000 7010
ip nbar custom intranet composite server-name intranet.example.com
!
class-map match-any streaming
 match protocol netflix
 match protocol backup
class-map match-all rest
 match not protocol unknown
 match protocol ip
!
policy-map lan-in
 class streaming
  set dscp af41
 class rest
  police cir 8000000 conform-action transmit exceed-action drop
!
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip nbar protocol-discovery
 ip policy route-map apps
!
interface eth2
 ip address 10.0.1.1 255.255.255.0
 service-policy input lan-in
!
route-map apps permit 10
 match protocol netflix intranet
 set ip next-hop 10.0.1.254
!
`

func TestNBARConfig(t *testing.T) {
	c, err := nbarParse(nbarText)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(nbarText, "\n") {
		if l != "" && l != "!" && !strings.Contains(out, l+"\n") {
			t.Errorf("render lacks %q\n%s", l, out)
		}
	}
	c2, err := nbarParse(out)
	if err != nil || renderIOS(c2) != out {
		t.Fatalf("round trip: %v", err)
	}
	if !nbarActive(c) || !slices.Equal(nbarQoSIfaces(c), []string{"eth2"}) || !slices.Equal(nbarPBRApps(c), []string{"intranet", "netflix"}) {
		t.Errorf("%v %v %v", nbarActive(c), nbarQoSIfaces(c), nbarPBRApps(c))
	}
	for _, bad := range []string{
		"class-map match-any x\n match protocol nosuchapp\n",
		"ip nbar custom netflix tcp 1\n", "ip nbar custom ip tcp 1\n", "ip nbar custom unknown tcp 1\n",
		"ip nbar custom x composite server-name *\n", "ip nbar custom x composite server-name *.*.com\n",
		"ip nbar custom x composite server-name 192.0.2.1\n", "ip nbar custom x tcp range 9 8\n", "ip nbar custom x tcp range 1 60000\n",
		"route-map a permit 10\n match protocol nosuchapp\n!\ninterface eth1\n ip policy route-map a\n",
	} {
		if _, err := nbarParse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// What "match protocol" could say before is unchanged and needs no recognition.
func TestNBAROldConfigurations(t *testing.T) {
	c, err := nbarParse("class-map match-any v\n match protocol ipv6\n match protocol ip\n!\npolicy-map p\n class v\n  set dscp ef\n!\ninterface eth1\n service-policy output p\n!\n" +
		"class-map type inspect match-any web\n match protocol http\n match protocol tcp\n")
	if err != nil {
		t.Fatal(err)
	}
	if nbarActive(c) || nbarScript(c) != "" || len(nbarNoOffload(c)) != 0 {
		t.Error("an old configuration turns recognition on")
	}
	if s, err := qosNftScript(c); err != nil || strings.Contains(s, "ct label") || !strings.Contains(s, "nfproto ipv6") {
		t.Errorf("%v\n%s", err, s)
	}
}

func TestNBARScripts(t *testing.T) {
	c, err := nbarParse(nbarText)
	if err != nil {
		t.Fatal(err)
	}
	tb := newNBARTable(c.NBAR)
	s := nbarScript(c)
	for _, want := range []string{"ct label set ", "log group 187 snaplen 4096", "limit rate over 200/second", "limit rate over 3000/second", "add @hosts6 { ct original ip6 saddr and ffff:ffff:ffff:ffff:: limit rate",
		"ct packets 1-12", `iifname "eth1" jump in0`, `oifname "eth1" jump out0`, "map seen4", "map asked6", "chain expect"} {
		if !strings.Contains(s, want) {
			t.Errorf("the table lacks %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "eth2") {
		t.Error("an interface without protocol discovery is counted")
	}
	q, err := qosNftScript(c)
	if err != nil || !strings.Contains(q, nbarExpr([]int{tb.ids["netflix"]}, false, false)) || !strings.Contains(q, nbarExpr([]int{nbarUnknown}, true, false)) {
		t.Errorf("%v\n%s", err, q)
	}
	// without policy routing there is nothing to expect, and nothing is remembered
	c.PBR = nil
	if s := nbarScript(c); strings.Contains(s, "seen4") || strings.Contains(s, "chain first") {
		t.Error("maps without policy routing")
	}
	if got := nbarExpr([]int{nbarUnknown}, false, false); !strings.Contains(got, nbarNft(0, 0)) || !strings.Contains(got, nbarNft(255, 0)) {
		t.Errorf("unknown must be both what was not looked at and what was not recognised: %s", got)
	}
}

func TestNBARFlowtable(t *testing.T) {
	c, err := nbarParse(nbarText)
	if err != nil {
		t.Fatal(err)
	}
	no := nbarNoOffload(c)
	if no["eth1"] == "" || no["eth2"] == "" || len(no) != 2 {
		t.Errorf("%v", no)
	}
	// policy routing alone needs only the first packets
	c.NBAR.Discovery, c.QoS.Interfaces = nil, nil
	if !nbarActive(c) || len(nbarNoOffload(c)) != 0 {
		t.Error("policy routing keeps interfaces from the flowtable")
	}
}

func TestNBARProblems(t *testing.T) {
	c, err := nbarParse(nbarText + "ip local policy route-map apps\ncontrol-plane\n service-policy input lan-in\n")
	if err != nil {
		t.Fatal(err)
	}
	if p := nbarProblems(c); len(p) != 2 {
		t.Errorf("%q", p)
	}
}

// ---------------------------------------------------------------- the runtime

func nbarTestRuntime(t *testing.T, text string) (*nbarRuntime, *Config, *[]string, map[string][2]uint64) {
	t.Helper()
	c, err := nbarParse(text)
	if err != nil {
		t.Fatal(err)
	}
	var loaded []string
	cs := map[string][2]uint64{}
	n := &nbarRuntime{load: func(s string) error { loaded = append(loaded, s); clear(cs); return nil }}
	n.list = func() ([]byte, error) {
		type counter struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		}
		var doc struct {
			N []map[string]counter `json:"nftables"`
		}
		for k, v := range cs {
			doc.N = append(doc.N, map[string]counter{"counter": {k, v[0], v[1]}})
		}
		return json.Marshal(doc)
	}
	n.on, n.k = true, &nbarKern{}
	n.eng = newNBAREngine(&nbarFake{apps: map[nbarConn]int{}, maps: map[nbarLearnKey]int{}})
	if err := n.apply(c); err != nil {
		t.Fatal(err)
	}
	return n, c, &loaded, cs
}

func TestNBARStatistics(t *testing.T) {
	n, c, loaded, cs := nbarTestRuntime(t, nbarText)
	id := newNBARTable(c.NBAR).ids["netflix"]
	cs[nbarCounter("in", 0, id)] = [2]uint64{10, 1000}
	cs[nbarCounter("out", 0, nbarUnknown)] = [2]uint64{1, 100}
	cs["over_host"] = [2]uint64{4, 400}
	n.count()
	// another application changes the table, whose counters start again
	c2, _ := nbarParse(nbarText + "ip nbar custom third tcp 99\n")
	if err := n.apply(c2); err != nil || len(*loaded) != 2 {
		t.Fatal(err, len(*loaded))
	}
	cs[nbarCounter("in", 0, id)] = [2]uint64{1, 50}
	st := n.status()
	if len(st.Interfaces) != 1 || len(st.Interfaces[0].Applications) != 2 {
		t.Fatalf("%+v", st)
	}
	if a := st.Interfaces[0].Applications[0]; a.Application != "netflix" || a.InPackets != 11 || a.InBytes != 1050 {
		t.Errorf("%+v", a)
	}
	if a := st.Interfaces[0].Applications[1]; a.Application != nbarUnknownName || a.OutBytes != 100 {
		t.Errorf("%+v", a)
	}
	n.stats.clear("eth1")
	if st := n.status(); len(st.Interfaces[0].Applications) != 0 {
		t.Errorf("after clear: %+v", st.Interfaces)
	}
	// the same configuration again loads nothing
	if err := n.apply(c2); err != nil || len(*loaded) != 2 {
		t.Error("loaded again without a change")
	}
}

func TestNBARRate(t *testing.T) {
	c, _ := nbarParse("interface eth1\n ip nbar protocol-discovery\n")
	var s nbarStats
	s.loaded(c)
	name, now, sum := nbarCounter("in", 0, 1), time.Unix(1_700_000_000, 0), uint64(0)
	for range 200 {
		s.take(map[string][2]uint64{name: {sum / 100, sum}}, now)
		now, sum = now.Add(nbarRateEvery), sum+uint64(nbarRateEvery/time.Second)*1000
	}
	if a := s.list(newNBARTable(nil))[0].Applications[0]; a.InBps < 7900 || a.InBps > 8100 {
		t.Errorf("%d bit/s, want 8000", a.InBps)
	}
}

// Server names are shown by "monitor ip nbar" while it runs, and nowhere else.
func TestNBARNamesStayPrivate(t *testing.T) {
	var log bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	n, _, _, _ := nbarTestRuntime(t, nbarText)
	const secret = "very-private.example.org"
	hello := nbarTLS(t, secret)
	src, dst := netip.MustParseAddrPort("10.0.0.9:1000"), netip.MustParseAddrPort("192.0.2.80:443")
	n.eng.packet(nbarIP(src, dst, 6, 1, hello), nbarCT(src, dst, 6), time.Now())
	n.eng.answered(src.Addr(), []string{secret}, []netip.Addr{dst.Addr()}, time.Hour, time.Now())
	b, _ := json.Marshal(n.status())
	if strings.Contains(string(b)+log.String()+fmt.Sprintf("%+v", n.eng.seen), "very-private") {
		t.Error("a server name is kept")
	}
	srv := httptest.NewServer(http.HandlerFunc(n.names))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"host":"10.0.0.9","seconds":30}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, s := range []string{"10.0.0.8:1000", "10.0.0.9:1001"} {
		a := netip.MustParseAddrPort(s)
		n.eng.packet(nbarIP(a, dst, 6, 1, hello), nbarCT(a, dst, 6), time.Now())
	}
	var got NBARName
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || got.Name != secret || got.Client != "10.0.0.9" || got.Application != "ssl" {
		t.Errorf("%+v %v", got, err)
	}
	if strings.Contains(log.String(), "very-private") {
		t.Error("a server name is logged")
	}
}

func TestNBARScrub(t *testing.T) {
	in := `table inet bgprouter {
	set a {
		type ipv4_addr
		elements = { 10.0.0.1 }
	}
}
table inet bgprouter_nbar {
	map seen4 {
		size 16384
		elements = { 10.0.0.9 . 192.0.2.80 . tcp . 443 : 0x1,
			     10.0.0.9 . 192.0.2.81 . tcp . 443 : 0x1 }
	}
	set hosts4 {
		elements = { 10.0.0.9 limit rate over 200/second burst 200 packets expires 9s }
	}
}
table inet other {
	set a {
		elements = { 10.0.0.2 }
	}
}
`
	out := nbarScrub(in)
	if strings.Contains(out, "10.0.0.9") || !strings.Contains(out, "10.0.0.1 ") || !strings.Contains(out, "10.0.0.2 ") || !strings.Contains(out, "size 16384\n\t}\n") {
		t.Errorf("%s", out)
	}
}

func TestNBARAnswerOf(t *testing.T) {
	q := &dnsMsg{QName: mustNameWire("tv.example.org"), QType: dnsTypeA}
	res := &dnsMsg{Answer: []dnsRR{{Type: dnsTypeCNAME, Data: mustNameWire("Edge.Example.net"), TTL: 9}, {Type: dnsTypeA, Data: []byte{192, 0, 2, 1}, TTL: 30}}}
	a, ok := nbarAnswerOf(netip.MustParseAddr("::ffff:10.0.0.9"), q, res)
	if !ok || a.client != ip("10.0.0.9") || a.ttl != 30 || !slices.Equal(a.names, []string{"tv.example.org", "edge.example.net"}) || !slices.Equal(a.addrs, []netip.Addr{ip("192.0.2.1")}) {
		t.Errorf("%+v %v", a, ok)
	}
	if _, ok := nbarAnswerOf(ip("10.0.0.9"), q, &dnsMsg{}); ok {
		t.Error("an empty answer")
	}
}

func TestConntrackAccountingOwner(t *testing.T) {
	v := "0"
	a := ctAcctOwner{read: func(string) (string, error) { return v, nil }, write: func(_, x string) error { v = x; return nil }}
	_ = a.hold("flow")
	_ = a.hold("nbar")
	a.release("flow")
	if v != "1" {
		t.Error("turned off while recognition needs it")
	}
	a.release("nbar")
	a.release("nbar")
	if v != "0" {
		t.Error("not restored")
	}
}

// ---------------------------------------------------------------- hostile input

func nbarFuzz(b []byte) {
	_, _ = parseNbarPacket(b)
	hs, _ := parseTLSRecords(b)
	parseClientHello(hs)
	parseClientHello(b)
	parseNbarHTTP(b)
	q := &nbarQUIC{}
	q.datagram(b)
	q.datagram(b)
	q.frames(b)
	nbarTCPOpening(b, true)
	nbarTCPOpening(b, false)
	nbarUDPOpening(b)
	parseNBARLog(b)
	g := newNBAREngine(&nbarFake{apps: map[nbarConn]int{}, maps: map[nbarLearnKey]int{}})
	if p, err := parseNbarPacket(b); err == nil {
		e := nbarCT(netip.AddrPortFrom(p.Src, p.SPort), netip.AddrPortFrom(p.Dst, p.DPort), p.Proto)
		for range 6 {
			g.packet(b, e, time.Unix(1, 0))
		}
	}
}

func nbarSeeds(t testing.TB) [][]byte {
	a, b := netip.MustParseAddrPort("10.0.0.9:1000"), netip.MustParseAddrPort("192.0.2.80:443")
	hello := nbarTLS(t, "www.example.com", "h2")
	quic := nbarInitial(t, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, quicCrypto(0, hello[5:]), 1200)
	return [][]byte{hello, hello[5:], quic, append([]byte{2, 0, 5, 1, 0, 0, 0}, quicCrypto(0, hello[5:])...), []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"),
		nbarIP(a, b, 6, 1, hello), nbarIP(a, b, 17, 0, quic)}
}
