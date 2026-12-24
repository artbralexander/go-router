package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"
)

// RFC 4493 section 4, and the 256-bit examples of NIST SP 800-38B.
func TestCMACVectors(t *testing.T) {
	msg := mustHex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	k128 := "2b7e151628aed2a6abf7158809cf4f3c"
	k256 := "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
	for _, x := range []struct {
		key  string
		n    int
		want string
	}{
		{k128, 0, "bb1d6929e95937287fa37d129b756746"}, {k128, 16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{k128, 40, "dfa66747de9ae63030ca32611497c827"}, {k128, 64, "51f0bebf7e3b9d92fc49741779363cfe"},
		{k256, 0, "028962f61b7bf89efc6b551f4667d983"}, {k256, 64, "e1992190549f6ed5696a2c056c315410"},
	} {
		got, err := cmacAES(mustHex(x.key), msg[:x.n/2], msg[x.n/2:x.n])
		if err != nil || !bytes.Equal(got[:], mustHex(x.want)) {
			t.Errorf("CMAC of %d bytes: %x, %v, want %s", x.n, got, err, x.want)
		}
	}
	if _, err := cmacAES(make([]byte, 5)); err == nil {
		t.Error("a key of 5 bytes is accepted")
	}
}

// RFC 3394 section 4.
func TestAESKeyWrapVectors(t *testing.T) {
	for _, x := range [][3]string{
		{"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"},
		{"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
			"28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"},
	} {
		kek, key, want := mustHex(x[0]), mustHex(x[1]), mustHex(x[2])
		got, err := aesKeyWrap(kek, key)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("wrap: %x, %v", got, err)
		}
		back, err := aesKeyUnwrap(kek, want)
		if err != nil || !bytes.Equal(back, key) {
			t.Errorf("unwrap: %x, %v", back, err)
		}
		want[3] ^= 1
		if _, err := aesKeyUnwrap(kek, want); err == nil {
			t.Error("a changed key is accepted")
		}
	}
}

func mkaTestPDU() *mkaPDU {
	ki := mkaKI{mkaMI{1, 2, 3}, 7}
	return &mkaPDU{Version: 1, Priority: 16, KeyServer: true, MACsecDesired: true, Capability: 2, SCI: macsecSCI{2, 0, 0, 0, 0, 1, 0, 1}, MI: mkaMI{9}, MN: 5,
		CKN: []byte{0xab, 0xcd, 1}, Live: []mkaPeerID{{mkaMI{4}, 8}, {mkaMI{5}, 9}}, Potent: []mkaPeerID{{mkaMI{6}, 1}},
		Use:  &mkaSAKUse{LatestAN: 2, LatestTX: true, LatestRX: true, OldAN: 1, OldRX: true, Latest: ki, LatestLowPN: 3, Old: mkaKI{mkaMI{8}, 1}, OldLowPN: 4},
		Dist: &mkaDistSAK{AN: 2, ConfOffset: 1, KN: 7, Suite: macsecGCM256, Wrapped: make([]byte, 40)}}
}

func TestMKPDURoundTrip(t *testing.T) {
	ick, dst, src := make([]byte, 16), paeGroup, [6]byte{2, 0, 0, 0, 0, 1}
	for i, change := range []func(*mkaPDU){func(*mkaPDU) {}, func(p *mkaPDU) { p.ICVIndicator = true }, func(p *mkaPDU) { p.Dist.Suite, p.Dist.Wrapped = macsecGCM128, make([]byte, 24) },
		func(p *mkaPDU) {
			p.Dist = &mkaDistSAK{Suite: macsecGCM128, Plain: true}
			p.Use = &mkaSAKUse{Empty: true, PlainRX: true}
		},
		func(p *mkaPDU) {
			p.Use, p.Dist, p.Live, p.Potent, p.CKN = nil, nil, nil, nil, bytes.Repeat([]byte{7}, 32)
		}} {
		p := mkaTestPDU()
		change(p)
		b, err := p.marshal(ick, dst, src)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parseEAPOL(append(b, 0, 0, 0)) // with the padding of a short frame
		if err != nil || f.Type != eapolMKA {
			t.Fatal(f.Type, err)
		}
		q, err := parseMKPDU(f.Body)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		if a, b := fmt.Sprintf("%+v %+v %+v", *p, p.Use, p.Dist), fmt.Sprintf("%+v %+v %+v", *q, q.Use, q.Dist); stripPtr(a) != stripPtr(b) {
			t.Errorf("%d:\n%s\n%s", i, a, b)
		}
		if !mkaCheck(ick, append(b, 0, 0), dst, src) || mkaCheck(ick, b, dst, dst) || mkaCheck(make([]byte, 32), b, dst, src) {
			t.Errorf("%d: integrity check", i)
		}
		for j := range b {
			if j != 2 && j != 3 {
				c := bytes.Clone(b)
				if c[j] ^= 0x10; mkaCheck(ick, c, dst, src) {
					t.Errorf("%d: a change of octet %d is not noticed", i, j)
				}
			}
		}
	}
}

func stripPtr(s string) string {
	out := []byte(s)
	for {
		i := bytes.Index(out, []byte("0xc"))
		if i < 0 {
			return string(out)
		}
		j := i + 3
		for j < len(out) && bytes.IndexByte([]byte("0123456789abcdef"), out[j]) >= 0 {
			j++
		}
		out = slices.Delete(out, i, j)
	}
}

// ---------------------------------------------------------------- whole LANs

type simKey struct {
	key string
	ki  mkaKI
	pn  uint64
}

// simSecY is the MACsec device of a port; like the kernel it refuses what does not fit.
type simSecY struct {
	suite  uint64
	peers  map[macsecSCI]map[byte]*simKey
	tx     map[byte]*simKey
	use    byte
	open   bool
	fail   error
	resets int
}

func (s *simSecY) Suite(suite uint64, _ bool) error {
	if s.fail != nil {
		return s.fail
	}
	if s.suite != suite {
		s.resets++
		*s = simSecY{suite: suite, open: s.open, resets: s.resets}
	}
	if s.peers == nil {
		s.peers, s.tx = map[macsecSCI]map[byte]*simKey{}, map[byte]*simKey{}
	}
	return nil
}
func (s *simSecY) AddPeer(sci macsecSCI) error {
	if s.peers[sci] != nil {
		return errors.New("channel exists")
	}
	s.peers[sci] = map[byte]*simKey{}
	return nil
}
func (s *simSecY) DelPeer(sci macsecSCI) error { delete(s.peers, sci); return nil }
func (s *simSecY) AddRx(sci macsecSCI, an byte, ki mkaKI, sak []byte) error {
	if s.peers[sci] == nil || s.peers[sci][an] != nil {
		return fmt.Errorf("receive key %d of %s", an, sci)
	}
	s.peers[sci][an] = &simKey{string(sak), ki, 0}
	return nil
}
func (s *simSecY) DelRx(sci macsecSCI, an byte) error { delete(s.peers[sci], an); return nil }
func (s *simSecY) AddTx(an byte, ki mkaKI, sak []byte) error {
	if s.tx[an] != nil {
		return fmt.Errorf("transmit key %d exists", an)
	}
	s.tx[an] = &simKey{string(sak), ki, 0}
	return nil
}
func (s *simSecY) UseTx(an byte) error { s.use = an; return nil }
func (s *simSecY) DelTx(an byte) error { delete(s.tx, an); return nil }
func (s *simSecY) PN(an byte) (uint64, error) {
	if k := s.tx[an]; k != nil {
		return k.pn, nil
	}
	return 0, nil
}
func (s *simSecY) Open(o bool) error { s.open = o; return nil }

type mkaSim struct {
	t     *testing.T
	now   time.Time
	rng   *rand.Rand
	ports []*mkaPort
	secy  []*simSecY
	queue []func()
	cut   map[int]bool
	loss  float64
	log   []string
}

func newMKASim(t *testing.T, seed int64) *mkaSim {
	return &mkaSim{t: t, now: time.Unix(1e9, 0), rng: rand.New(rand.NewSource(seed)), cut: map[int]bool{}}
}

func (s *mkaSim) add(pol mkaPolicy, cas ...mkaCA) *mkaPort {
	i := len(s.ports)
	if pol.Suite == 0 {
		pol.Suite = macsecGCM128
	}
	dp := &simSecY{}
	mac := [6]byte{2, 0, 0, 0, 0, byte(i + 1)}
	p := newMKAPort(fmt.Sprint("eth", i), mac, pol, dp, func(pdu []byte) error {
		for j := range s.ports {
			if j != i && !s.cut[i] && !s.cut[j] && s.rng.Float64() >= s.loss {
				s.queue = append(s.queue, func() { s.ports[j].receive(pdu, paeGroup, mac, s.now) })
			}
		}
		return nil
	})
	p.random = func(b []byte) { s.rng.Read(b) }
	p.log = func(m string, a ...any) { s.log = append(s.log, fmt.Sprint(s.now.Unix(), " ", m, a)) }
	s.ports, s.secy = append(s.ports, p), append(s.secy, dp)
	p.setKeys(cas, s.now)
	return p
}

func (s *mkaSim) flush() {
	for n := 0; len(s.queue) > 0; n++ {
		if n > 5000 {
			s.t.Fatal("the PDUs never end: every one is answered at once")
		}
		f := s.queue[0]
		s.queue = s.queue[1:]
		f()
	}
}

// run lets time pass; each is called at every step.
func (s *mkaSim) run(d time.Duration, each func()) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(200 * time.Millisecond)
		for _, i := range s.rng.Perm(len(s.ports)) {
			s.ports[i].tick(s.now)
		}
		s.flush()
		if each != nil {
			each()
		}
	}
}

// frame sends data from one port to another as the kernel would.
func (s *mkaSim) frame(from, to int) bool {
	a, b := s.secy[from], s.secy[to]
	k := a.tx[a.use]
	if !a.open || !b.open || k == nil || s.cut[from] || s.cut[to] {
		return false
	}
	k.pn++
	r := b.peers[s.ports[from].sci][a.use]
	return r != nil && r.key == k.key && r.ki == k.ki && a.suite == b.suite
}

func (s *mkaSim) mesh(when string) {
	s.t.Helper()
	for i := range s.ports {
		for j := range s.ports {
			if i != j && !s.frame(i, j) {
				s.t.Fatalf("%s: no data from %d to %d (%s, %s)", when, i, j, s.ports[i].problem, s.ports[j].problem)
			}
		}
	}
}

func mkaTestCA(n byte) mkaCA {
	return mkaCA{CKN: []byte{n}, CAK: bytes.Repeat([]byte{n}, 16), Name: fmt.Sprint(n)}
}

func TestMKASecuresAndRekeys(t *testing.T) {
	for n := 2; n <= 4; n++ {
		s := newMKASim(t, int64(n))
		for i := range n {
			s.add(mkaPolicy{Priority: byte(10 - i), Rekey: 30 * time.Second, Suite: []uint64{macsecGCM128, macsecGCM256}[i%2]}, mkaTestCA(1))
		}
		s.run(8*time.Second, nil)
		s.mesh("start")
		srv := s.ports[n-1]
		if !srv.parts[0].isServer || s.ports[0].parts[0].isServer {
			t.Fatalf("%d members: the lowest priority is not the key server", n)
		}
		if len(srv.stats2()) == 0 || srv.stats.SAKMade == 0 {
			t.Fatal("no SAK")
		}
		made := srv.stats.SAKMade
		s.run(100*time.Second, func() { s.mesh("rekey") }) // no frame is lost while keys change
		if srv.stats.SAKMade < made+3 {
			t.Errorf("%d SAKs in 100 s with a rekey interval of 30 s", srv.stats.SAKMade-made)
		}
		s.secy[0].tx[s.secy[0].use].pn = mkaPNLimit // the others see it when it is theirs
		s.secy[n-1].tx[s.secy[n-1].use].pn = mkaPNLimit
		made = srv.stats.SAKMade
		s.run(12*time.Second, func() { s.mesh("packet numbers") })
		if srv.stats.SAKMade == made {
			t.Error("no new SAK before the packet numbers end")
		}
	}
}

func (p *mkaPort) stats2() []*mkaPeer { return p.parts[0].live() }

func TestMKAMembersComeAndGo(t *testing.T) {
	s := newMKASim(t, 5)
	for i := range 3 {
		s.add(mkaPolicy{Priority: byte(i)}, mkaTestCA(1))
	}
	s.run(20*time.Second, nil)
	s.mesh("start")
	s.cut[0] = true // the key server
	s.run(20*time.Second, nil)
	if s.secy[0].open || !s.frame(1, 2) || !s.frame(2, 1) {
		t.Error("the rest does not go on without its key server, or that one is open alone")
	}
	s.cut[0] = false
	s.run(20*time.Second, nil)
	s.mesh("the key server is back")
	s.ports[1].reset(s.now) // starts again
	s.run(20*time.Second, nil)
	s.mesh("after a restart")
	s.ports[2].setKeys(nil, s.now)
	if s.secy[2].open {
		t.Error("open without a key")
	}
	s.run(20*time.Second, nil)
	if s.secy[2].open || !s.frame(0, 1) {
		t.Error("a member without the key is still in, or the others are out")
	}
}

func TestMKAWrongKey(t *testing.T) {
	s := newMKASim(t, 6)
	s.add(mkaPolicy{}, mkaTestCA(1))
	bad := mkaTestCA(1)
	bad.CAK = bytes.Repeat([]byte{9}, 16)
	s.add(mkaPolicy{}, bad)
	s.add(mkaPolicy{}, mkaTestCA(3))
	s.run(30*time.Second, nil)
	for i, p := range s.ports {
		if s.secy[i].open || len(p.parts[0].peers) > 0 {
			t.Errorf("port %d has a peer without a common key", i)
		}
	}
	if s.ports[0].stats.BadICV == 0 || s.ports[0].stats.UnknownCKN == 0 {
		t.Errorf("not counted: %+v", s.ports[0].stats)
	}
}

// A new key of the chain takes over while data flows, whichever side has it first; the
// fallback key is used only when nothing else works.
func TestMKAKeyRolloverIsHitless(t *testing.T) {
	old, next, fall := mkaTestCA(1), mkaTestCA(2), mkaTestCA(3)
	next.Start = time.Unix(2e9, 0)
	fall.Fallback, fall.Start = true, time.Unix(3e9, 0)
	for order := range 2 {
		s := newMKASim(t, 7)
		a, b := s.add(mkaPolicy{Priority: 1}, old, fall), s.add(mkaPolicy{Priority: 2}, old, fall)
		if order == 1 {
			a, b = b, a
		}
		s.run(20*time.Second, nil)
		s.mesh("start")
		if got := s.ports[0].latest.part.ca.Name; got != "1" {
			t.Errorf("secured with key %s, not with the chain's", got)
		}
		ok := func() { s.mesh("rollover") }
		a.setKeys([]mkaCA{next, old, fall}, s.now)
		s.run(9*time.Second, ok)
		b.setKeys([]mkaCA{next, old, fall}, s.now)
		s.run(20*time.Second, ok)
		if got := s.ports[1].latest.part.ca.Name; got != "2" {
			t.Errorf("secured with key %s, not the new one", got)
		}
		a.setKeys([]mkaCA{next, fall}, s.now)
		s.run(5*time.Second, ok)
		b.setKeys([]mkaCA{next, fall}, s.now)
		s.run(20*time.Second, ok)
		a.setKeys([]mkaCA{mkaTestCA(8), fall}, s.now) // only the fallback key is common
		s.run(20*time.Second, nil)
		s.mesh("fallback")
	}
}

// A member that has this port only as a potential peer of the new key (wpa_supplicant, while
// its old key lives) must not lose the traffic of the old one; one that is sure changes.
func TestMKANewKeyMustWork(t *testing.T) {
	s := newMKASim(t, 9)
	r := s.add(mkaPolicy{Priority: 0}, mkaTestCA(1))
	h := s.add(mkaPolicy{Priority: 10}, mkaTestCA(1))
	s.run(8*time.Second, nil)
	s.mesh("start")
	second := mkaTestCA(2)
	second.Start = s.now
	r.setKeys([]mkaCA{second, mkaTestCA(1)}, s.now)
	_, ick, err := mkaKeys(second.CAK, second.CKN)
	if err != nil {
		t.Fatal(err)
	}
	mn := uint32(0)
	say := func(live bool) { // what the host sends for the new key
		mn++
		x := r.parts[0]
		me := []mkaPeerID{{x.mi, x.mn}}
		m := mkaPDU{Version: mkaVersion, Priority: 10, MACsecDesired: true, Capability: mkaCapability, SCI: h.sci, MI: mkaMI{9}, MN: mn, CKN: second.CKN}
		if live {
			m.Live = me
		} else {
			m.Potent = me
		}
		b, err := m.marshal(ick, paeGroup, h.mac)
		if err != nil {
			t.Fatal(err)
		}
		r.receive(b, paeGroup, h.mac, s.now)
		s.flush()
	}
	for range 10 {
		say(false)
		if len(r.parts[0].live()) != 1 {
			t.Fatal("the test's host is not heard")
		}
		s.run(2*time.Second, func() { s.mesh("the new key does not work yet") })
	}
	if r.latest.part != r.parts[1] {
		t.Error("the port changed to a key that the host cannot use")
	}
	say(true)
	if r.latest.part != r.parts[0] {
		t.Error("the port does not change to the new key")
	}
}

func TestMKANeverServer(t *testing.T) {
	s := newMKASim(t, 8)
	s.add(mkaPolicy{Priority: 255}, mkaTestCA(1))
	s.add(mkaPolicy{Priority: 255}, mkaTestCA(1))
	s.run(20*time.Second, nil)
	if s.secy[0].open {
		t.Error("open although nobody may be the key server")
	}
	s.ports[1].policy.Priority = 200
	s.run(20*time.Second, nil)
	s.mesh("one may")
}

func TestMKAKernelRefuses(t *testing.T) {
	s := newMKASim(t, 9)
	s.add(mkaPolicy{Priority: 1}, mkaTestCA(1))
	s.add(mkaPolicy{Priority: 2}, mkaTestCA(1))
	s.secy[0].fail = errors.New("no such cipher")
	s.run(30*time.Second, nil)
	if p := s.ports[0]; s.secy[0].open || p.problem == "" || p.stats.SAKMade > 6 {
		t.Errorf("open %v, problem %q, %d keys made", s.secy[0].open, p.problem, p.stats.SAKMade)
	}
	s.secy[0].fail = nil
	s.run(20*time.Second, nil)
	s.mesh("the kernel can again")
}

// An old PDU, played back, neither keeps a member alive nor makes one.
func TestMKAReplay(t *testing.T) {
	s := newMKASim(t, 10)
	a := s.add(mkaPolicy{}, mkaTestCA(1))
	b := s.add(mkaPolicy{Priority: 1}, mkaTestCA(1))
	var tape [][]byte
	send := b.send
	b.send = func(p []byte) error { tape = append(tape, bytes.Clone(p)); return send(p) }
	s.run(20*time.Second, nil)
	s.mesh("start")
	s.cut[1] = true
	s.run(20*time.Second, func() {
		for _, p := range tape {
			a.receive(p, paeGroup, b.mac, s.now)
		}
		s.queue = nil
	})
	if s.secy[0].open || len(a.parts[0].live()) != 0 {
		t.Error("a recording keeps the link open")
	}
}

// Random LANs with losses, cuts, restarts and key changes: afterwards everybody who
// shares a key has a secured link, whatever happened before.
func TestMKARandomLANs(t *testing.T) {
	runs := envInt("LAB_ITER", 60)
	for seed := int64(envInt("LAB_SEED", 1)); runs > 0; runs, seed = runs-1, seed+1 {
		s := newMKASim(t, seed)
		n := 2 + s.rng.Intn(3)
		for range n {
			s.add(mkaPolicy{Priority: byte(s.rng.Intn(3)), Rekey: time.Duration(s.rng.Intn(3)) * 10 * time.Second,
				Suite: []uint64{macsecGCM128, macsecGCM256}[s.rng.Intn(2)]}, mkaTestCA(1))
		}
		s.loss = 0.2
		for range 12 {
			i := s.rng.Intn(n)
			switch s.rng.Intn(4) {
			case 0:
				s.cut[i] = !s.cut[i]
			case 1:
				s.ports[i].reset(s.now)
			case 2:
				s.ports[i].setKeys([]mkaCA{mkaTestCA(2), mkaTestCA(1)}[s.rng.Intn(2):], s.now)
			case 3:
				s.ports[i].rekey = true
			}
			s.run(time.Duration(s.rng.Intn(9000))*time.Millisecond, nil)
		}
		s.loss, s.cut = 0, map[int]bool{}
		for _, p := range s.ports {
			p.setKeys([]mkaCA{mkaTestCA(1)}, s.now)
		}
		s.run(30*time.Second, nil)
		s.run(40*time.Second, func() { s.mesh(fmt.Sprint("seed ", seed)) })
	}
}

func TestMKAEAPKeys(t *testing.T) {
	msk := bytes.Repeat([]byte{5}, 64)
	a, b := [6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2}
	cak, ckn, err := mkaEAPKeys(msk, []byte{13, 1, 2}, a, b, 16)
	cak2, ckn2, _ := mkaEAPKeys(msk, []byte{13, 1, 2}, b, a, 16)
	if err != nil || len(cak) != 16 || len(ckn) != 16 || !bytes.Equal(cak, cak2) || !bytes.Equal(ckn, ckn2) {
		t.Errorf("%x %x %v", cak, ckn, err)
	}
	if _, _, err := mkaEAPKeys(nil, []byte{1}, a, b, 16); err == nil {
		t.Error("no MSK, no error")
	}
}

func mkaSeedPDU() []byte {
	b, _ := mkaTestPDU().marshal(make([]byte, 16), paeGroup, [6]byte{2, 0, 0, 0, 0, 1})
	return b[4 : 4+binary.BigEndian.Uint16(b[2:])]
}
