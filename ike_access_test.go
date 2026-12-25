package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// accessRig is a Virtual-Template with clients that are written here, apart from the
// engine: they only share its codecs and key derivation.
type accessRig struct {
	t     testing.TB
	now   time.Time
	rnd   *mrand.Rand
	e     *ikeEngine
	k     *fakeXFRM
	log   *bytes.Buffer
	key   *ecdsa.PrivateKey
	inbox map[netip.AddrPort][]ikePacket
	limit time.Duration
	slow  int // polls until the EAP server has its answer

	// single users (vpn_user_test.go)
	grants  map[string]vpnGrant // of the RADIUS server
	records []vpnRecord
	hosts   []accessRoute
}

type rigCerts struct{ key crypto.Signer }

func (rigCerts) request(string) []byte { return nil }
func (c rigCerts) sign(_, _ string, signed []byte, hashes []uint16) ([][]byte, uint8, []byte, error) {
	m, s, err := ikeSign(c.key, signed, hashes)
	return [][]byte{[]byte("certificate")}, m, s, err
}
func (rigCerts) verify(string, string, ikeID, []ikePayload, uint8, []byte, []byte, time.Time) (func() error, error) {
	return nil, errors.New("no")
}
func (rigCerts) subject(string) (ikeID, error) { return ikeID{}, errors.New("no") }

// slowEAP answers only after a few polls.
type slowEAP struct {
	eapSession
	n, left int
	limit   time.Duration
	grants  map[string]vpnGrant
}

func (s *slowEAP) Step(b []byte) { s.left = s.n; s.eapSession.Step(b) }
func (s *slowEAP) Poll() (eapResult, bool) {
	if s.left > 0 {
		s.left--
		return eapResult{}, false
	}
	r, ok := s.eapSession.Poll()
	r.Limit = s.limit
	if g, is := s.grants[r.User]; is && r.OK {
		r.Grant = &g
	}
	return r, ok
}

var rigUsers = map[string]string{"alice": "wonderland", "bob": "builder", "carol": "p\u00e4ss"}

func accessConf(edit func(*ikeConnConf)) ikeConnConf {
	c := testIKEConf()
	c.Name, c.IfID, c.Dynamic, c.Remote = "vtemplate1", 0x42000007, true, netip.Addr{}
	c.AuthLocal, c.AuthRemote, c.PSKLocal, c.PSKRemote = ikeAuthEC, ikeAuthEAP, nil, nil
	c.LocalID = ikeID{ikeIDFQDN, "vpn.example.com"}
	a := &ikeAccess{EAP: "VPN", Query: true, Pool6: netip.MustParsePrefix("2001:db8:9::/120"),
		Reserve: []netip.Addr{netip.MustParseAddr("10.9.0.11")},
		Nets:    []netip.Prefix{pfx("10.1.0.0/16"), pfx("172.16.0.0/12"), pfx("2001:db8:1::/48")}}
	for i := range 4 {
		a.Pool4 = append(a.Pool4, netip.AddrFrom4([4]byte{10, 9, 0, byte(10 + i)}))
	}
	a.DNS, a.Domain, a.Split = []netip.Addr{ip("10.1.0.53"), ip("2001:db8:1::53")}, "example.com", []string{"corp.example.com"}
	c.Access = a
	if edit != nil {
		edit(&c)
	}
	return c
}

func newAccessRig(t testing.TB, edit func(*ikeConnConf)) *accessRig {
	r := &accessRig{t: t, now: time.Unix(1800000000, 0), rnd: mrand.New(mrand.NewSource(1)), log: &bytes.Buffer{}, inbox: map[netip.AddrPort][]ikePacket{}}
	r.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.k = &fakeXFRM{sas: map[string]espSA{}, use: map[string]*espUsage{}, policies: map[string]ipsecPolicies{}, seen: map[string]bool{}, born: map[string]time.Time{},
		now: func() time.Time { return r.now }, t: t}
	r.e = newIKEEngine(ikeEnv{Now: func() time.Time { return r.now }, Rand: r.rnd, Kernel: r.k,
		Local: func(*ikeConnConf) (netip.Addr, error) { return ikeB, nil },
		Send:  func(p ikePacket) { r.inbox[p.Remote] = append(r.inbox[p.Remote], p) },
		EAP: func(eapPeer) eapSession {
			c := newEAPConv(func() ([]eapMethod, error) {
				m := newEAPLocal("vpn", func(u string) (string, bool) { p, ok := rigUsers[u]; return p, ok })
				return []eapMethod{m}, nil
			}, func(f func()) { f() }, func() {})
			return &slowEAP{eapSession: c, n: r.slow, limit: r.limit, grants: r.grants}
		},
		Account: func(x vpnRecord) { r.records = append(r.records, x) },
		Hosts:   func(l []accessRoute) { r.hosts = l },
		Log:     slog.New(slog.NewTextHandler(r.log, nil))})
	r.e.certs = rigCerts{r.key}
	r.configure(edit)
	return r
}

func (r *accessRig) configure(edit func(*ikeConnConf)) {
	r.e.Configure([]ikeConnConf{accessConf(edit)}, ikeGlobals{CookieAt: 6, Keepalive: 20 * time.Second, FragSize: 1200})
	r.e.Tick()
}

func (r *accessRig) run(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); {
		r.now = r.now.Add(200 * time.Millisecond)
		r.e.Tick()
	}
}

// sessions is how many clients have an address, and it checks what must always hold.
func (r *accessRig) sessions() int {
	r.t.Helper()
	used, reqids, n := map[netip.Addr]string{}, map[uint32]bool{}, 0
	for name, c := range r.e.conns {
		if c.client == nil || len(c.client.Hosts) == 0 { // the latter: being refused
			continue
		}
		n++
		if reqids[c.reqid] {
			r.t.Error("two clients with one reqid")
		}
		reqids[c.reqid] = true
		for _, h := range c.client.Hosts {
			if o := used[h]; o != "" {
				r.t.Errorf("%s and %s have the address %s", o, name, h)
			}
			if used[h] = name; h == ip("10.9.0.11") {
				r.t.Error("the router's own address was given out")
			}
		}
	}
	for _, p := range r.k.policies {
		if !reqids[p.Reqid] {
			r.t.Errorf("policies of nobody: %+v", p)
		}
	}
	return n
}

// vpnClient speaks IKEv2 as a phone or laptop does.
type vpnClient struct {
	r          *accessRig
	at         netip.AddrPort
	id         ikeID
	spiI, spiR ikeSPI
	suite      ikeSuite
	keys       ikeKeys
	out, in    *skCipher
	first      []byte // our IKE_SA_INIT
	answer     []byte // the router's
	ni, nr     []byte
	next       uint32
	served     []uint8 // exchanges the router began
	saidTo     uint32  // the last request of the router
	said       []byte  // and the answer to it

	hosts []netip.Addr
	cfg   ikeCfg
	tsi   []ikeTS
	tsr   []ikeTS
	child childKeysTest

	// how to behave
	want   []uint16 // configuration attributes
	askI   []ikeTS
	askR   []ikeTS
	psk    string
	extra  []ikePayload // in the first IKE_AUTH
	direct bool         // no NAT now, so no UDP
	alter  func(stage string, ps []ikePayload) []ikePayload
	onInfo func(ps []ikePayload) []ikePayload // answers the router's INFORMATIONAL
}

type childKeysTest struct {
	in, out uint32 // SPIs
	keyIn   []byte
	keyOut  []byte
}

func (r *accessRig) client(at, id string) *vpnClient {
	return &vpnClient{r: r, at: netip.MustParseAddrPort(at), id: ikeID{ikeIDFQDN, id}, want: []uint16{ikeCfgIP4, ikeCfgIP4DNS, ikeCfgIP6, ikeCfgDefDomain, ikeCfgDNSDomain},
		askI: anyTS(true, true), askR: anyTS(true, true)}
}

func (v *vpnClient) send(b []byte) {
	port := uint16(ikePort)
	if v.out != nil {
		port = ikeNATTPort
	}
	v.r.e.Input(ikePacket{Local: netip.AddrPortFrom(ikeB, port), Remote: v.at, Data: slices.Clone(b)})
}

// wait takes the next datagram for this client.
func (v *vpnClient) wait() ([]byte, bool) {
	for range 25 {
		if q := v.r.inbox[v.at]; len(q) > 0 {
			v.r.inbox[v.at] = q[1:]
			if q[0].Keepalive {
				continue
			}
			return q[0].Data, true
		}
		v.r.run(200 * time.Millisecond)
	}
	return nil, false
}

func (v *vpnClient) init() error {
	r := v.r
	delete(r.inbox, v.at) // what an earlier client at this address left
	dh, err := newIKEDH(groupX25519, r.rnd)
	if err != nil {
		return err
	}
	copy(v.spiI[:], r.e.random(8))
	v.ni = r.e.random(32)
	offer := ikeOffer(testIKEConf().IKE, ikeProtoIKE, nil, nil)
	h := ikeHeader{SPIi: v.spiI, Exchange: ikeSAInit, Flags: ikeFlagInitiator}
	var cookie []ikePayload
	for range 3 {
		ps := append(slices.Clone(cookie), ikePayload{Type: ikePSA, Body: encodeIKESA(offer)}, ikePayload{Type: ikePKE, Body: encodeIKEKE(dh.Group, dh.Public)},
			ikePayload{Type: ikePNonce, Body: v.ni}, ikeNotify{Type: ikeNNATSource, Data: make([]byte, 20)}.payload(),
			ikeNotify{Type: ikeNNATDest, Data: ikeNATHash(v.spiI, ikeSPI{}, netip.AddrPortFrom(ikeB, ikePort))}.payload(),
			ikeNotify{Type: ikeNSigHashes, Data: ikeSigHashList()}.payload())
		v.first = encodeIKEClear(h, ps)
		v.send(v.first)
		b, ok := v.wait()
		if !ok {
			return errors.New("no answer to IKE_SA_INIT")
		}
		m, err := parseIKE(b)
		if err != nil {
			return err
		}
		ns, _ := parseIKENotifies(m.Payloads)
		if ck, ok := ns.get(ikeNCookie); ok {
			cookie = []ikePayload{ikeNotify{Type: ikeNCookie, Data: ck.Data}.payload()}
			continue
		}
		props, err := parseIKESA(findPayload(m.Payloads, ikePSA))
		if err != nil {
			return err
		}
		v.suite, _ = checkAnswer(offer, props, 0)
		_, pub, err := parseIKEKE(findPayload(m.Payloads, ikePKE))
		if err != nil {
			return err
		}
		shared, err := dh.Shared(pub)
		if err != nil {
			return err
		}
		v.nr, v.answer, v.spiR = slices.Clone(findPayload(m.Payloads, ikePNonce)), slices.Clone(m.Raw), m.SPIr
		v.keys = deriveIKEKeys(v.suite, ikePRF(v.suite.PRF, append(slices.Clone(v.ni), v.nr...), shared), v.ni, v.nr, v.spiI, v.spiR)
		if v.out, err = newSKCipher(v.suite, v.keys.Ei, v.keys.Ai); err != nil {
			return err
		}
		v.in, err = newSKCipher(v.suite, v.keys.Er, v.keys.Ar)
		v.next = 1
		return err
	}
	return errors.New("cookies without end")
}

func (v *vpnClient) seal(exchange, flags uint8, id uint32, ps []ikePayload) []byte {
	d, err := sealIKE(v.out, ikeHeader{SPIi: v.spiI, SPIr: v.spiR, Exchange: exchange, Flags: flags | ikeFlagInitiator, ID: id}, ps, 0, v.r.rnd)
	if err != nil {
		v.r.t.Fatal(err)
	}
	return d[0]
}

// ask sends a request and returns the answer, serving the router's requests meanwhile.
func (v *vpnClient) ask(exchange uint8, ps []ikePayload) ([]ikePayload, bool) {
	id := v.next
	v.next++
	v.send(v.seal(exchange, 0, id, ps))
	for {
		m, ps, ok := v.receive()
		if !ok {
			return nil, false
		}
		if m.response() {
			if m.ID != id {
				v.r.t.Errorf("answer %d to request %d", m.ID, id)
			}
			return ps, true
		}
	}
}

func (v *vpnClient) receive() (*ikeMessage, []ikePayload, bool) {
	b, ok := v.wait()
	if !ok {
		return nil, nil, false
	}
	m, err := parseIKE(b)
	if err != nil {
		v.r.t.Fatal(err)
	}
	plain, err := v.in.open(m.Sealed.AAD, m.Sealed.Body)
	if err != nil {
		v.r.t.Fatal(err)
	}
	ps, err := parseIKEPayloads(m.Sealed.Inner, plain)
	if err != nil {
		v.r.t.Fatal(err)
	}
	if !m.response() {
		if v.said == nil || m.ID != v.saidTo { // not a retransmission
			v.served = append(v.served, m.Exchange)
			v.saidTo, v.said = m.ID, v.seal(m.Exchange, ikeFlagResponse, m.ID, v.serve(m, ps))
		}
		v.send(v.said)
	}
	return m, ps, true
}

// serve answers the router: it agrees to new child SAs and to everything else.
func (v *vpnClient) serve(m *ikeMessage, ps []ikePayload) []ikePayload {
	if v.onInfo != nil && m.Exchange == ikeInfo {
		return v.onInfo(ps)
	}
	if m.Exchange != ikeCreateChild {
		return nil
	}
	offer, err := parseIKESA(findPayload(ps, ikePSA))
	if err != nil || offer[0].Proto != ikeProtoESP {
		return []ikePayload{ikeNotify{Type: ikeNNoProposal}.payload()}
	}
	v.tsr, _ = parseIKETS(findPayload(ps, ikePTSi)) // the router is the initiator here
	v.tsi, _ = parseIKETS(findPayload(ps, ikePTSr))
	prop, suite, ok := chooseProposal(offer, testIKEConf().ESP, ikeProtoESP, 4, dhRule{ignore: true})
	if !ok {
		v.r.t.Fatal("no ESP proposal")
	}
	nr := v.r.e.random(32)
	k := deriveChildKeys(v.suite.PRF, v.keys.D, suite, nil, findPayload(ps, ikePNonce), nr)
	v.child = childKeysTest{in: binary.BigEndian.Uint32(v.r.e.random(4)) | 1<<31, out: binary.BigEndian.Uint32(offer[0].SPI), keyIn: k.EncrI, keyOut: k.EncrR}
	prop.SPI = spiBytes(v.child.in)
	return []ikePayload{{Type: ikePSA, Body: encodeIKESA([]ikeProposal{prop})}, {Type: ikePNonce, Body: nr},
		{Type: ikePTSi, Body: findPayload(ps, ikePTSi)}, {Type: ikePTSr, Body: findPayload(ps, ikePTSr)}}
}

func (v *vpnClient) stage(name string, ps []ikePayload) []ikePayload {
	if v.alter != nil {
		return v.alter(name, ps)
	}
	return ps
}

func (v *vpnClient) childOffer() (uint32, []ikeProposal) {
	spi := binary.BigEndian.Uint32(v.r.e.random(4)) | 1<<31
	return spi, ikeOffer(testIKEConf().ESP, ikeProtoESP, spiBytes(spi), nil)
}

// connect goes through IKE_SA_INIT and IKE_AUTH with EAP-MSCHAPv2, or with v.psk.
func (v *vpnClient) connect(user, password string) error {
	if err := v.init(); err != nil {
		return err
	}
	spi, offer := v.childOffer()
	cp := ikeCfg{Type: ikeCfgRequest}
	for _, a := range v.want {
		cp.add(a, nil)
	}
	ps := []ikePayload{{Type: ikePIDi, Body: v.id.body()}, {Type: ikePSA, Body: encodeIKESA(offer)}, cp.payload(),
		{Type: ikePTSi, Body: encodeIKETS(v.askI)}, {Type: ikePTSr, Body: encodeIKETS(v.askR)}}
	ps = append(ps, v.extra...)
	signed := ikeSignedOctets(v.suite.PRF, v.first, v.nr, v.keys.Pi, v.id)
	if v.psk != "" {
		ps = append(ps, ikePayload{Type: ikePAuth, Body: append([]byte{ikeAuthShared, 0, 0, 0}, ikePSKAuth(v.suite.PRF, []byte(v.psk), signed)...)})
	}
	got, ok := v.ask(ikeAuth, v.stage("first", ps))
	if !ok {
		return errors.New("no answer to IKE_AUTH")
	}
	refused := func(ps []ikePayload) error {
		ns, _ := parseIKENotifies(ps)
		if f, ok := ns.failure(); ok {
			return errors.New(ikeNotifyName(f.Type))
		}
		return nil
	}
	if findPayload(got, ikePAuth) == nil {
		return refused(got)
	}
	idr := findPayload(got, ikePIDr)
	theirs := append(append(slices.Clone(v.answer), v.ni...), ikePRF(v.suite.PRF, v.keys.Pr, idr)...)
	auth := findPayload(got, ikePAuth)
	if err := ikeVerify(v.r.key.Public(), auth[0], theirs, auth[4:]); err != nil {
		return fmt.Errorf("the router's signature: %w", err)
	}
	if v.psk == "" {
		msk, last, err := v.eap(got, user, password)
		if err != nil {
			return err
		}
		if got, ok = v.ask(ikeAuth, v.stage("auth", []ikePayload{{Type: ikePAuth, Body: append([]byte{ikeAuthShared, 0, 0, 0}, ikePSKAuth(v.suite.PRF, msk, signed)...)}})); !ok {
			return errors.New("no answer to AUTH")
		}
		_ = last
		auth := findPayload(got, ikePAuth)
		if auth == nil {
			return refused(got)
		}
		if !bytes.Equal(auth[4:], ikePSKAuth(v.suite.PRF, msk, theirs)) {
			return errors.New("the router's second AUTH is wrong")
		}
	}
	if err := refused(got); err != nil {
		return err
	}
	return v.took(got, spi, offer, v.ni, v.nr)
}

func (v *vpnClient) took(got []ikePayload, spi uint32, offer []ikeProposal, ni, nr []byte) error {
	if b := findPayload(got, ikePCP); b != nil {
		var err error
		if v.cfg, err = parseIKECfg(b); err != nil || v.cfg.Type != ikeCfgReply {
			return fmt.Errorf("bad configuration reply %x", b)
		}
		v.hosts = nil
		for _, a := range v.cfg.Attrs {
			if a.Type == ikeCfgIP4 || a.Type == ikeCfgIP6 {
				h, _ := netip.AddrFromSlice(a.Value[:min(len(a.Value), 16)])
				v.hosts = append(v.hosts, h)
			}
		}
	}
	props, err := parseIKESA(findPayload(got, ikePSA))
	if err != nil {
		return err
	}
	suite, ok := checkAnswer(offer, props, 4)
	if !ok {
		return errors.New("bad ESP answer")
	}
	k := deriveChildKeys(v.suite.PRF, v.keys.D, suite, nil, ni, nr)
	v.child = childKeysTest{in: spi, out: binary.BigEndian.Uint32(props[0].SPI), keyIn: k.EncrR, keyOut: k.EncrI}
	v.tsi, _ = parseIKETS(findPayload(got, ikePTSi))
	v.tsr, _ = parseIKETS(findPayload(got, ikePTSr))
	return nil
}

func (v *vpnClient) eap(got []ikePayload, user, password string) (secretBytes, []ikePayload, error) {
	var msk secretBytes
	for range 10 {
		b := findPayload(got, ikePEAP)
		if b == nil {
			return nil, nil, errors.New("no EAP payload")
		}
		p, err := parseEAP(b)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case p.Code == eapSuccess:
			return msk, got, nil
		case p.Code == eapFailure:
			return nil, nil, errors.New("EAP failure")
		}
		a := eapPacket{Code: eapResponse, ID: p.ID, Type: p.Type}
		if p.Type == eapIdentity {
			a.Data = []byte(user)
		} else {
			switch p.Data[0] {
			case mschapChallenge:
				peer := v.r.e.random(16)
				name := user[strings.LastIndexByte(user, '\\')+1:]
				hash := ntPasswordHash(password)
				nt := mschapNTResponse(p.Data[5:21], peer, name, hash)
				msk = mschapMSK(hash, nt)
				d := append([]byte{mschapResponse, p.Data[1], 0, 0, 49}, peer...)
				d = append(append(append(d, make([]byte, 8)...), nt...), 0)
				d = append(d, user...)
				binary.BigEndian.PutUint16(d[2:], uint16(len(d)))
				a.Data = d
			case mschapSuccess, mschapFailure:
				a.Data = p.Data[:1]
			}
		}
		var ok bool
		if got, ok = v.ask(ikeAuth, v.stage("eap", []ikePayload{{Type: ikePEAP, Body: a.encode()}})); !ok {
			return nil, nil, errors.New("no answer to EAP")
		}
		if findPayload(got, ikePEAP) == nil {
			ns, _ := parseIKENotifies(got)
			if f, ok := ns.failure(); ok {
				return nil, nil, errors.New(ikeNotifyName(f.Type))
			}
		}
	}
	return nil, nil, errors.New("EAP without end")
}

func (v *vpnClient) rekeyChild() error {
	spi, offer := v.childOffer()
	ni := v.r.e.random(32)
	got, ok := v.ask(ikeCreateChild, []ikePayload{ikeNotify{Proto: ikeProtoESP, SPI: spiBytes(v.child.in), Type: ikeNRekeySA}.payload(), {Type: ikePSA, Body: encodeIKESA(offer)},
		{Type: ikePNonce, Body: ni}, {Type: ikePTSi, Body: encodeIKETS(v.tsi)}, {Type: ikePTSr, Body: encodeIKETS(v.tsr)}})
	if !ok {
		return errors.New("no answer")
	}
	old := v.child.in
	if err := v.took(got, spi, offer, ni, findPayload(got, ikePNonce)); err != nil {
		return err
	}
	_, ok = v.ask(ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: []uint32{old}}.payload()})
	if !ok {
		return errors.New("no answer to the delete")
	}
	return nil
}

func (v *vpnClient) bye() { v.ask(ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoIKE}.payload()}) }

// linked says whether the kernel SAs are the client's.
func (v *vpnClient) linked() error {
	in, ok := v.r.k.sas[xkey(ikeB, v.child.out)]
	if !ok || !bytes.Equal(in.Encr, v.child.keyOut) {
		return errors.New("the inbound SA does not fit the client's")
	}
	out, ok := v.r.k.sas[xkey(v.at.Addr(), v.child.in)]
	if !ok || !bytes.Equal(out.Encr, v.child.keyIn) {
		return errors.New("the outbound SA does not fit the client's")
	}
	if in.Reqid == 0 || in.Reqid != out.Reqid || in.IfID != 0x42000007 || in.Encap == v.direct || out.Encap == v.direct || !v.direct && out.DPort != v.at.Port() {
		return fmt.Errorf("SAs %+v %+v", in, out)
	}
	for _, p := range v.r.k.policies {
		if p.Reqid == in.Reqid {
			if !slices.Equal(p.Hosts, v.hosts) || p.Remote != v.at.Addr() {
				return fmt.Errorf("policies %+v, the client has %v", p, v.hosts)
			}
			return nil
		}
	}
	return errors.New("no policies")
}

func (v *vpnClient) mustConnect(user, password string) {
	v.r.t.Helper()
	if err := v.connect(user, password); err != nil {
		v.r.t.Fatalf("%s: %v\n%s", user, err, v.r.log)
	}
	if err := v.linked(); err != nil {
		v.r.t.Fatal(err)
	}
}

func TestIKEAccessEAP(t *testing.T) {
	r := newAccessRig(t, func(c *ikeConnConf) { c.Access.Pool4 = append(c.Access.Pool4, ip("10.9.0.14"), ip("10.9.0.15")) })
	r.slow = 3
	a := r.client("198.51.100.7:40001", "laptop")
	a.mustConnect("alice", "wonderland")
	if !slices.Equal(a.hosts, []netip.Addr{ip("10.9.0.10"), ip("2001:db8:9::1")}) {
		t.Errorf("addresses %v", a.hosts)
	}
	val := func(typ uint16) (out []string) {
		for _, x := range a.cfg.Attrs {
			if x.Type == typ {
				out = append(out, fmt.Sprintf("%x", x.Value))
			}
		}
		return out
	}
	for typ, want := range map[uint16]string{ikeCfgIP4DNS: "[0a010035]", ikeCfgIP6DNS: "[20010db8000100000000000000000053]", ikeCfgIP4Subnet: "[0a010000ffff0000 ac100000fff00000]",
		ikeCfgIP6Subnet: "[20010db800010000000000000000000030]", ikeCfgDefDomain: fmt.Sprintf("[%x]", "example.com"), ikeCfgDNSDomain: fmt.Sprintf("[%x]", "corp.example.com")} {
		if got := fmt.Sprint(val(typ)); got != want {
			t.Errorf("attribute %d: %s, want %s", typ, got, want)
		}
	}
	if len(a.tsi) != 2 || len(a.tsr) != 3 || a.tsi[0] != prefixTS(pfx("10.9.0.10/32")) || a.tsr[1] != prefixTS(pfx("172.16.0.0/12")) {
		t.Errorf("selectors %v %v", a.tsi, a.tsr)
	}

	// a second client behind the same NAT, whose user name has a domain
	b := r.client("198.51.100.7:40002", "laptop")
	b.mustConnect(`EXAMPLE\bob`, "builder")
	if a.linked() != nil || r.sessions() != 2 || slices.Contains(b.hosts, ip("10.9.0.11")) {
		t.Errorf("two clients: %v %v", a.linked(), b.hosts)
	}
	c := r.client("203.0.113.9:4500", "phone")
	c.mustConnect("carol", rigUsers["carol"])

	st, _ := r.e.Status()
	users := map[string]string{}
	for _, s := range st {
		users[s.User] = strings.Join(s.Assigned, " ")
		if s.State != "UP" {
			t.Errorf("%+v", s)
		}
	}
	if users["alice"] != "10.9.0.10 2001:db8:9::1" || users["bob"] == "" || len(users) != 3 {
		t.Errorf("status %v", users)
	}

	// both ends rekey
	for range 3 {
		if err := a.rekeyChild(); err != nil {
			t.Fatal(err)
		}
		if err := a.linked(); err != nil {
			t.Fatal("after the client's rekeying: ", err)
		}
	}
	c.served = nil
	before := c.child
	for range 400 {
		r.run(10 * time.Second)
		for _, v := range []*vpnClient{a, b, c} {
			for len(r.inbox[v.at]) > 0 {
				v.receive()
			}
		}
	}
	if !slices.Contains(c.served, ikeCreateChild) || c.child.in == before.in || c.linked() != nil {
		t.Errorf("the router did not rekey: %v %v\n%s", c.served, c.linked(), r.log)
	}
	if len(c.tsi) != 2 || len(c.tsr) != 3 {
		t.Errorf("selectors of the rekeying: %v %v", c.tsi, c.tsr)
	}

	a.bye()
	r.run(10 * time.Second)
	if r.sessions() != 2 || len(r.k.policies) != 2 {
		t.Errorf("%d sessions, %d policies after one left", r.sessions(), len(r.k.policies))
	}
	// the same client gets the same address again, another one does not
	d := r.client("198.51.100.7:40009", "tablet")
	d.mustConnect("bob", "builder")
	if d.hosts[0] == ip("10.9.0.10") {
		t.Error("the address was given to another client at once")
	}
	a2 := r.client("192.0.2.200:4500", "laptop")
	a2.mustConnect("alice", "wonderland")
	if !slices.Equal(a2.hosts, a.hosts) {
		t.Errorf("%v came back and got %v", a.hosts, a2.hosts)
	}
	if !r.e.ClearUser("alice") || r.e.ClearUser("mallory") {
		t.Error("clear by user name")
	}
	r.e.Shutdown()
	if len(r.k.sas)+len(r.k.policies) != 0 {
		t.Errorf("left: %v %v", r.k.sas, r.k.policies)
	}
}

func TestIKEAccessRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, user, pass string
		edit             func(*vpnClient)
		conf             func(*ikeConnConf)
		want, log        string
	}{
		{name: "wrong password", user: "alice", pass: "nope", want: "EAP failure", log: `user \"alice\": unknown, or wrong password`},
		{name: "unknown user", user: "mallory", pass: "x", want: "EAP failure", log: `user \"mallory\": unknown, or wrong password`},
		{name: "empty password", user: "mallory", pass: "", want: "EAP failure"},
		{name: "no EAP", user: "alice", pass: "wonderland", edit: func(v *vpnClient) { v.psk = "a key" }, want: "AUTHENTICATION_FAILED", log: "does not authenticate with EAP"},
		{name: "identity", user: "alice", pass: "wonderland", conf: func(c *ikeConnConf) { c.RemoteIDs = []ikeIDMatch{{Dom: "example.com"}} }, want: "AUTHENTICATION_FAILED", log: "does not match"},
		{name: "AUTH of another key", user: "alice", pass: "wonderland", edit: func(v *vpnClient) {
			v.alter = func(s string, ps []ikePayload) []ikePayload {
				if s == "auth" {
					ps[0].Body[9] ^= 1
				}
				return ps
			}
		}, want: "AUTHENTICATION_FAILED", log: "does not fit the key of EAP"},
		{name: "AUTH before EAP is over", user: "alice", pass: "wonderland", edit: func(v *vpnClient) {
			v.alter = func(s string, ps []ikePayload) []ikePayload {
				if s == "eap" {
					return []ikePayload{{Type: ikePAuth, Body: make([]byte, 36)}}
				}
				return ps
			}
		}, want: "AUTHENTICATION_FAILED"},
		{name: "old EAP response", user: "alice", pass: "wonderland", edit: func(v *vpnClient) {
			v.alter = func(s string, ps []ikePayload) []ikePayload {
				if s == "eap" {
					ps[0].Body[1]++
				}
				return ps
			}
		}, want: "AUTHENTICATION_FAILED", log: "not a response to the last request"},
		{name: "no address asked for", user: "alice", pass: "wonderland", edit: func(v *vpnClient) {
			v.alter = func(s string, ps []ikePayload) []ikePayload {
				return slices.DeleteFunc(ps, func(p ikePayload) bool { return p.Type == ikePCP })
			}
		}, want: "FAILED_CP_REQUIRED"},
		{name: "no pool for the IP version", user: "alice", pass: "wonderland", edit: func(v *vpnClient) { v.want = []uint16{ikeCfgIP6} },
			conf: func(c *ikeConnConf) { c.Access.Pool6 = netip.Prefix{} }, want: "INTERNAL_ADDRESS_FAILURE"},
		{name: "foreign selectors", user: "alice", pass: "wonderland", edit: func(v *vpnClient) { v.askI = []ikeTS{prefixTS(pfx("192.168.0.0/16"))} }, want: "TS_UNACCEPTABLE"},
		{name: "forbidden network", user: "alice", pass: "wonderland", edit: func(v *vpnClient) { v.askR = []ikeTS{prefixTS(pfx("192.168.0.0/16"))} }, want: "TS_UNACCEPTABLE"},
		{name: "a single port", user: "alice", pass: "wonderland", edit: func(v *vpnClient) {
			v.askR = []ikeTS{{Proto: 6, PortA: 80, PortB: 80, From: ip("10.1.0.0"), To: ip("10.1.255.255")}}
		}, want: "TS_UNACCEPTABLE"},
		{name: "not EAP identity", user: "al\x00ice", pass: "wonderland", want: "EAP failure", log: "control characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAccessRig(t, tc.conf)
			v := r.client("198.51.100.7:40001", "laptop")
			if tc.edit != nil {
				tc.edit(v)
			}
			began := r.now
			err := v.connect(tc.user, tc.pass)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %s\n%s", err, tc.want, r.log)
			}
			if tc.want == "EAP failure" && r.now.Sub(began) < ikeAuthDelay {
				t.Error("a refusal at once lets one try many passwords")
			}
			if !strings.Contains(r.log.String(), tc.log) {
				t.Errorf("no %q in the log:\n%s", tc.log, r.log)
			}
			if n := strings.Count(r.log.String(), "client refused"); n > 1 {
				t.Errorf("logged %d times:\n%s", n, r.log)
			}
			for range 100 {
				r.run(2 * time.Second)
				for len(r.inbox[v.at]) > 0 && v.out != nil {
					v.receive()
				}
			}
			if len(r.k.sas)+len(r.k.policies)+r.sessions() != 0 || len(r.e.conns) != 1 || len(r.e.sas) != 0 {
				t.Errorf("left: %d SAs, %d policies, %d connections, %d IKE SAs", len(r.k.sas), len(r.k.policies), len(r.e.conns), len(r.e.sas))
			}
		})
	}
}

func TestIKEAccessLimits(t *testing.T) {
	r := newAccessRig(t, nil)
	var vs []*vpnClient
	for i := range 3 { // 10, 12, 13: 11 is the router's
		v := r.client(fmt.Sprintf("198.51.100.%d:4500", i+1), fmt.Sprint("c", i))
		v.mustConnect("alice", "wonderland")
		vs = append(vs, v)
	}
	v := r.client("198.51.100.9:4500", "late")
	v.want = []uint16{ikeCfgIP4}
	if err := v.connect("alice", "wonderland"); err == nil || err.Error() != "INTERNAL_ADDRESS_FAILURE" {
		t.Errorf("a full pool: %v", err)
	}
	v = r.client("198.51.100.9:4500", "late6") // IPv6 is not full
	v.mustConnect("alice", "wonderland")
	if len(v.hosts) != 1 || !v.hosts[0].Is6() {
		t.Errorf("addresses %v", v.hosts)
	}
	// the client restarts: INITIAL_CONTACT ends its old session, and only its own
	again := r.client("198.51.100.77:4500", "c1")
	again.extra = []ikePayload{ikeNotify{Type: ikeNInitialContact}.payload()}
	again.mustConnect("alice", "wonderland")
	if again.hosts[0] != vs[1].hosts[0] || r.sessions() != 4 || vs[0].linked() != nil {
		t.Errorf("%v, %d sessions, %v", again.hosts, r.sessions(), vs[0].linked())
	}
	other := r.client("198.51.100.78:4500", "c1") // the IKE identity alone is a claim
	other.want = []uint16{ikeCfgIP6}
	other.extra = again.extra
	other.mustConnect("bob", "builder")
	if again.linked() != nil {
		t.Error("another user ended the session")
	}
	r.e.Shutdown()

	// a session without an IPsec SA, and one with a time limit
	r = newAccessRig(t, nil)
	v = r.client("198.51.100.1:4500", "a")
	v.mustConnect("alice", "wonderland")
	v.ask(ikeInfo, []ikePayload{ikeDelete{Proto: ikeProtoESP, SPIs: []uint32{v.child.in}}.payload()})
	r.limit = 10 * time.Minute
	w := r.client("198.51.100.2:4500", "b")
	w.mustConnect("bob", "builder")
	left := func(d time.Duration) int {
		for end := r.now.Add(d); r.now.Before(end); {
			r.run(time.Second)
			for _, x := range []*vpnClient{v, w} {
				for len(r.inbox[x.at]) > 0 {
					x.receive()
				}
			}
		}
		return r.sessions()
	}
	if n := left(3 * time.Minute); n != 1 {
		t.Errorf("%d sessions, the one without an SA should be gone\n%s", n, r.log)
	}
	if n := left(6 * time.Minute); n != 1 {
		t.Errorf("%d sessions before the limit", n)
	}
	if n := left(2 * time.Minute); n != 0 {
		t.Errorf("%d sessions after the limit", n)
	}
}

func TestIKEAccessHalfOpen(t *testing.T) {
	r := newAccessRig(t, nil)
	for i := range 40 {
		v := r.client(fmt.Sprintf("198.51.100.7:%d", 1000+i), "x")
		err := v.init()
		if (err == nil) != (i < ikeHalfOpenPeer) && r.now.Sub(time.Unix(1800000000, 0)) < 20*time.Second {
			t.Errorf("attempt %d of one address: %v", i, err)
		}
		if i >= ikeHalfOpenPeer {
			break
		}
	}
	v := r.client("198.51.100.8:4500", "y")
	v.mustConnect("alice", "wonderland") // others still get in
	r.run(3 * time.Minute)
	if len(r.e.sas) > 1 {
		t.Errorf("%d IKE SAs left", len(r.e.sas))
	}
	// a client that stops in the middle of EAP
	v = r.client("198.51.100.9:4500", "z")
	v.alter = func(s string, ps []ikePayload) []ikePayload {
		if s == "eap" {
			r.run(ikeEAPTime + time.Second)
		}
		return ps
	}
	if err := v.connect("alice", "wonderland"); err == nil {
		t.Error("a conversation of any length")
	}
	if !strings.Contains(r.log.String(), "did not finish EAP") {
		t.Errorf("%s", r.log)
	}
}

func TestIKEAccessPreSharedKey(t *testing.T) {
	r := newAccessRig(t, func(c *ikeConnConf) {
		c.AuthRemote, c.Access.EAP = ikeAuthPSK, ""
		c.Ring = []ikeRingKey{{Name: "phone", ID: ikeIDMatch{ID: ikeID{ikeIDFQDN, "phone"}}, Remote: secretBytes("the phone's key")},
			{Name: "laptop", ID: ikeIDMatch{ID: ikeID{ikeIDFQDN, "laptop"}}, Remote: secretBytes("the laptop's key")}}
	})
	v := r.client("198.51.100.7:40001", "phone")
	v.psk = "the phone's key"
	v.mustConnect("", "")
	w := r.client("198.51.100.7:40002", "laptop")
	w.psk = "the phone's key"
	if err := w.connect("", ""); err == nil || err.Error() != "AUTHENTICATION_FAILED" {
		t.Errorf("another client's key: %v", err)
	}
	if r.sessions() != 1 || !r.e.ClearUser("phone") {
		t.Error("clear by identity")
	}
}

func TestIKEAccessConfigure(t *testing.T) {
	r := newAccessRig(t, nil)
	v := r.client("198.51.100.7:40001", "a")
	v.mustConnect("alice", "wonderland")
	r.configure(func(c *ikeConnConf) { c.Access.DNS = []netip.Addr{ip("10.1.0.99")} })
	if v.linked() != nil || r.sessions() != 1 {
		t.Error("another DNS server disconnected the clients")
	}
	w := r.client("198.51.100.8:40001", "b")
	w.mustConnect("bob", "builder")
	if !slices.ContainsFunc(w.cfg.Attrs, func(a ikeCfgAttr) bool { return a.Type == ikeCfgIP4DNS && bytes.Equal(a.Value, []byte{10, 1, 0, 99}) }) {
		t.Errorf("the new client did not get it: %v", w.cfg)
	}
	r.configure(func(c *ikeConnConf) { c.Access.Nets = nil })
	if r.sessions() != 0 || len(r.k.policies) != 0 {
		t.Error("clients kept what they may no longer reach")
	}
	x := r.client("198.51.100.8:40001", "b")
	x.mustConnect("bob", "builder")
	if !slices.Equal(x.tsr, anyTS(true, true)) {
		t.Errorf("without route set: %v", x.tsr)
	}
}

// TestIKEAccessRandom has clients come, go, vanish and come back in any order.
func TestIKEAccessRandom(t *testing.T) {
	for seed := range int64(6) {
		r := newAccessRig(t, nil)
		r.rnd = mrand.New(mrand.NewSource(seed))
		r.e.env.Rand = r.rnd
		live := map[int]*vpnClient{}
		for step := range 120 {
			i := r.rnd.Intn(6)
			v := live[i]
			switch op := r.rnd.Intn(8); {
			case v == nil && op < 5:
				v = r.client(fmt.Sprintf("198.51.100.%d:%d", 1+i%3, 2000+step), fmt.Sprint("dev", i))
				if r.rnd.Intn(2) == 0 {
					v.extra = []ikePayload{ikeNotify{Type: ikeNInitialContact}.payload()}
				}
				pw := "wonderland"
				if op == 0 {
					pw = "wrong"
				}
				err := v.connect("alice", pw)
				if err == nil {
					if op == 0 {
						t.Fatal("a wrong password was accepted")
					}
					if err := v.linked(); err != nil {
						t.Fatal(seed, step, err)
					}
					live[i] = v
				}
			case v == nil:
			case op == 0:
				v.bye()
				delete(live, i)
			case op == 1: // gone without a word: the liveness check finds out
				v.at = netip.AddrPortFrom(v.at.Addr(), 1)
				delete(live, i)
			case op == 2:
				if v.linked() == nil {
					if err := v.rekeyChild(); err != nil {
						t.Fatal(seed, step, err)
					}
				}
			}
			for range 1 + r.rnd.Intn(20) {
				r.run(time.Second)
				for _, v := range live {
					for len(r.inbox[v.at]) > 0 {
						v.receive()
					}
				}
			}
			r.sessions()
			for i, v := range live {
				if err := v.linked(); err != nil {
					t.Fatalf("seed %d step %d: client %d: %v\n%s", seed, step, i, err, r.log)
				}
			}
			if t.Failed() {
				t.Fatalf("seed %d step %d", seed, step)
			}
		}
		for _, v := range live {
			v.bye()
		}
		r.run(5 * time.Minute)
		if len(r.k.sas)+len(r.k.policies)+r.sessions() != 0 || len(r.e.conns) != 1 {
			t.Fatalf("seed %d left %d SAs, %d policies, %d connections", seed, len(r.k.sas), len(r.k.policies), len(r.e.conns))
		}
	}
}
