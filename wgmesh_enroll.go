package main

// Enrollment in the WireGuard mesh (docs/wg-mesh-internals.md, "Enrollment").
//
// A site knows an anchor's address and WireGuard key. It sends one UDP datagram with its
// certificate, encrypted to that key; the anchor checks it, installs the site as a peer of
// wg-ctl and answers with its own certificate. Everything else runs inside the tunnel.
//
// The exchange is Noise_IK_25519_AESGCM_SHA256 with the WireGuard keys as static keys. This
// file has no I/O and no clock: time, sending and the state file come from outside
// (wgmesh_enroll_run.go), and the worker of the mesh installs the peers.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"
)

// ---------------------------------------------------------------- messages

const (
	enrollNoise    = "Noise_IK_25519_AESGCM_SHA256"
	enrollPrologue = "bgprouter-wgmesh-enroll-v1\x00"
	enrollMACLabel = "bgprouter-wgmesh-enroll-mac1\x00"

	enrollRequest = 1
	enrollReply   = 2

	// enrollPayload is the size of the padded plaintext in both directions, so a message
	// says nothing about its content and an answer is never larger than its question.
	enrollPayload    = 1068
	enrollRequestLen = 4 + 32 + 48 + enrollPayload + 16 + 16 // 1184 octets
	enrollReplyLen   = 4 + 32 + enrollPayload + 16           // 1120 octets

	enTime  = 1 // milliseconds; the newest of a site wins
	enASN   = 2
	enFlags = 3
	enCert  = 4

	enFlagDiscoveryOnly = 1
	enFlagNext          = 2 // in an answer: the key that was asked is the anchor's next one
	// enFlagKeep in a request: our tunnel to you works, do not make it anew. In the answer:
	// I still have it. Without it the site begins with a new handshake.
	enFlagKeep = 4

	enrollMaxCert = enrollPayload - (3 + 8) - (3 + 4) - (3 + 1) - 3
)

const enrollNoAnswer = `no answer: are the address, the enrollment port and the key of the "anchor" line right? If the anchor has changed its key while this router was away, the line needs the new one`

var errEnroll = errors.New("malformed enrollment")

func enrollHeader(typ byte) []byte { return []byte{'b', 'w', 'e', 1<<4 | typ} }

// enrollInfo is what one side tells the other, encrypted.
type enrollInfo struct {
	Time          uint64 // requests only
	ASN           uint32
	DiscoveryOnly bool
	Next          bool
	Keep          bool
	Join          bool // wgmesh_renew.go
	Cert          []byte
}

func (i enrollInfo) bytes() ([]byte, error) {
	if len(i.Cert) > enrollMaxCert {
		return nil, fmt.Errorf("the certificate has %d octets, more than the %d that fit an enrollment: too many route targets", len(i.Cert), enrollMaxCert)
	}
	flags := byte(0)
	if i.DiscoveryOnly {
		flags = enFlagDiscoveryOnly
	}
	if i.Next {
		flags |= enFlagNext
	}
	if i.Keep {
		flags |= enFlagKeep
	}
	if i.Join {
		flags |= enFlagJoin
	}
	var b []byte
	b = appendInner(b, enTime, binary.BigEndian.AppendUint64(nil, i.Time))
	b = appendInner(b, enASN, binary.BigEndian.AppendUint32(nil, i.ASN))
	b = appendInner(b, enFlags, []byte{flags})
	b = appendInner(b, enCert, i.Cert)
	return append(b, make([]byte, enrollPayload-len(b))...), nil
}

// parseEnrollInfo reads the plaintext of a message. Type 0 starts the padding; unknown types
// below 128 are skipped, those from 128 on are refused, as in certificates.
func parseEnrollInfo(b []byte) (i enrollInfo, err error) {
	defer recoverInput("wg-mesh enrollment", &err)
	seen := map[byte]bool{}
	for len(b) > 0 && b[0] != 0 {
		if len(b) < 3 {
			return i, errEnroll
		}
		typ, l := b[0], int(binary.BigEndian.Uint16(b[1:]))
		if len(b) < 3+l || seen[typ] {
			return i, errEnroll
		}
		seen[typ] = true
		x := b[3 : 3+l]
		if n, ok := map[byte]int{enTime: 8, enASN: 4, enFlags: 1}[typ]; ok && l != n {
			return i, errEnroll
		}
		switch typ {
		case enTime:
			i.Time = binary.BigEndian.Uint64(x)
		case enASN:
			i.ASN = binary.BigEndian.Uint32(x)
		case enFlags:
			i.DiscoveryOnly, i.Next = x[0]&enFlagDiscoveryOnly != 0, x[0]&enFlagNext != 0
			i.Keep, i.Join = x[0]&enFlagKeep != 0, x[0]&enFlagJoin != 0
		case enCert:
			i.Cert = bytes.Clone(x)
		default:
			if typ >= 128 {
				return i, errEnroll
			}
		}
		b = b[3+l:]
	}
	if !seen[enTime] || !seen[enASN] || !seen[enCert] {
		return i, errEnroll
	}
	return i, nil
}

// noiseState is the symmetric state of the Noise protocol framework (revision 34).
type noiseState struct {
	h, ck, k [32]byte
	n        uint64
}

func newNoise(prologue []byte, responder [32]byte) *noiseState {
	s := &noiseState{}
	copy(s.h[:], enrollNoise) // shorter than a hash: padded with zeros
	s.ck = s.h
	s.mixHash(prologue)
	s.mixHash(responder[:])
	return s
}

func (s *noiseState) mixHash(b []byte) { s.h = sha256.Sum256(append(s.h[:], b...)) }

func (s *noiseState) mixKey(ikm []byte) error {
	out, err := hkdf.Key(sha256.New, ikm, s.ck[:], "", 64)
	if err != nil {
		return err
	}
	s.ck, s.k, s.n = [32]byte(out[:32]), [32]byte(out[32:]), 0
	return nil
}

func (s *noiseState) aead() (cipher.AEAD, []byte, error) {
	c, err := aes.NewCipher(s.k[:])
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(c)
	nonce := binary.BigEndian.AppendUint64(make([]byte, 4), s.n)
	s.n++
	return g, nonce, err
}

func (s *noiseState) seal(plain []byte) ([]byte, error) {
	g, nonce, err := s.aead()
	if err != nil {
		return nil, err
	}
	out := g.Seal(nil, nonce, plain, s.h[:])
	s.mixHash(out)
	return out, nil
}

func (s *noiseState) open(box []byte) ([]byte, error) {
	g, nonce, err := s.aead()
	if err != nil {
		return nil, err
	}
	out, err := g.Open(nil, nonce, box, s.h[:])
	if err != nil {
		return nil, errEnroll
	}
	s.mixHash(box)
	return out, nil
}

// mixDH mixes the shared secret of a private and a public key. A public key of small order,
// which would give a secret known to everybody, is an error.
func (s *noiseState) mixDH(priv *ecdh.PrivateKey, pub []byte) error {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return err
	}
	x, err := priv.ECDH(p)
	if err != nil {
		return err
	}
	return s.mixKey(x)
}

func enrollMAC(anchor [32]byte, msg []byte) []byte {
	key := sha256.Sum256(append([]byte(enrollMACLabel), anchor[:]...))
	m := hmac.New(sha256.New, key[:])
	m.Write(msg)
	return m.Sum(nil)[:16]
}

// enrollPending is a request whose answer has not come.
type enrollPending struct {
	typ    byte // of the request; its answer has the next one
	noise  *noiseState
	e, s   *ecdh.PrivateKey
	anchor [32]byte
	keep   bool // it said that the tunnel works
	at     time.Time
}

// sealEnrollRequest makes a request to an anchor. eph is nil but in tests.
func sealEnrollRequest(priv secretKey, anchor [32]byte, info enrollInfo, eph *ecdh.PrivateKey) ([]byte, *enrollPending, error) {
	return sealEnroll(enrollRequest, priv, anchor, info, eph)
}

func sealEnroll(typ byte, priv secretKey, anchor [32]byte, info enrollInfo, eph *ecdh.PrivateKey) ([]byte, *enrollPending, error) {
	plain, err := info.bytes()
	if err != nil {
		return nil, nil, err
	}
	static, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, nil, err
	}
	if eph == nil {
		if eph, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			return nil, nil, err
		}
	}
	msg := enrollHeader(typ)
	s, body, err := noiseInit(append([]byte(enrollPrologue), msg...), static, eph, anchor, plain)
	if err != nil {
		return nil, nil, err
	}
	msg = append(msg, body...)
	return append(msg, enrollMAC(anchor, msg)...), &enrollPending{typ: typ, noise: s, e: eph, s: static, anchor: anchor, keep: info.Keep}, nil
}

// noiseInit writes the first message of the pattern IK: e, es, s, ss.
func noiseInit(prologue []byte, static, eph *ecdh.PrivateKey, responder [32]byte, payload []byte) (*noiseState, []byte, error) {
	s := newNoise(prologue, responder)
	msg := eph.PublicKey().Bytes()
	s.mixHash(msg)
	if err := s.mixDH(eph, responder[:]); err != nil {
		return nil, nil, err
	}
	box, err := s.seal(static.PublicKey().Bytes())
	if err != nil {
		return nil, nil, err
	}
	msg = append(msg, box...)
	if err := s.mixDH(static, responder[:]); err != nil {
		return nil, nil, err
	}
	if box, err = s.seal(payload); err != nil {
		return nil, nil, err
	}
	return s, append(msg, box...), nil
}

// noiseRespond writes the second message: e, ee, se.
func (s *noiseState) noiseRespond(eph *ecdh.PrivateKey, e, static, payload []byte) ([]byte, error) {
	msg := eph.PublicKey().Bytes()
	s.mixHash(msg)
	if err := s.mixDH(eph, e); err != nil {
		return nil, err
	}
	if err := s.mixDH(eph, static); err != nil {
		return nil, err
	}
	box, err := s.seal(payload)
	return append(msg, box...), err
}

// enrollCheap is the check that costs one hash: the size, the header and the code that only
// somebody who knows the anchor's public key can make.
func enrollCheap(typ byte, pub [32]byte, msg []byte) bool {
	return len(msg) == enrollRequestLen && bytes.Equal(msg[:4], enrollHeader(typ)) &&
		hmac.Equal(enrollMAC(pub, msg[:len(msg)-16]), msg[len(msg)-16:])
}

// enrollOpened is a request that was decrypted: the sender holds the key Static.
type enrollOpened struct {
	typ    byte
	Static [32]byte
	Info   enrollInfo
	noise  *noiseState
	e      []byte
	next   bool // it was sealed to our next key
}

func openEnrollRequest(priv secretKey, pub [32]byte, msg []byte) (*enrollOpened, error) {
	return openEnroll(enrollRequest, priv, pub, msg)
}

func openEnroll(typ byte, priv secretKey, pub [32]byte, msg []byte) (*enrollOpened, error) {
	if !enrollCheap(typ, pub, msg) {
		return nil, errEnroll
	}
	static, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, err
	}
	o := &enrollOpened{typ: typ, e: bytes.Clone(msg[4:36])}
	s := newNoise(append([]byte(enrollPrologue), msg[:4]...), pub)
	s.mixHash(o.e)
	if err := s.mixDH(static, o.e); err != nil {
		return nil, err
	}
	who, err := s.open(msg[36:84])
	if err != nil {
		return nil, err
	}
	if err := s.mixDH(static, who); err != nil {
		return nil, err
	}
	plain, err := s.open(msg[84 : len(msg)-16])
	if err != nil {
		return nil, err
	}
	o.Static, o.noise = [32]byte(who), s
	o.Info, err = parseEnrollInfo(plain)
	return o, err
}

// reply answers the request it belongs to: the key depends on both ephemeral and both static
// keys and on every octet of the request.
func (o *enrollOpened) reply(info enrollInfo) ([]byte, error) {
	plain, err := info.bytes()
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s := *o.noise
	msg := enrollHeader(o.typ + 1)
	s.mixHash(msg)
	body, err := s.noiseRespond(eph, o.e, o.Static[:], plain)
	return append(msg, body...), err
}

func (p *enrollPending) open(msg []byte) (enrollInfo, error) {
	if len(msg) != enrollReplyLen || !bytes.Equal(msg[:4], enrollHeader(p.typ+1)) {
		return enrollInfo{}, errEnroll
	}
	s := *p.noise // a forged answer must not spoil the state for the real one
	s.mixHash(msg[:4])
	s.mixHash(msg[4:36])
	if err := s.mixDH(p.e, msg[4:36]); err != nil {
		return enrollInfo{}, err
	}
	if err := s.mixDH(p.s, msg[4:36]); err != nil {
		return enrollInfo{}, err
	}
	plain, err := s.open(msg[36:])
	if err != nil {
		return enrollInfo{}, err
	}
	return parseEnrollInfo(plain)
}

// ---------------------------------------------------------------- limits

type enrollBucket struct {
	tokens float64
	at     time.Time
}

func (b *enrollBucket) take(now time.Time, rate, burst float64) bool {
	if b.at.IsZero() {
		b.tokens = burst
	} else if d := now.Sub(b.at).Seconds(); d > 0 {
		b.tokens = min(burst, b.tokens+d*rate)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

const (
	enrollSources     = 4096 // addresses whose rate is kept apart
	enrollSourceRate  = 2    // requests a second from one address, and at once
	enrollSourceBurst = 20
	enrollRate        = 100 // from all others together
	enrollBurst       = 200
)

// enrollSource is what a rate limit counts by: an address, or an IPv6 /64.
func enrollSource(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

// ---------------------------------------------------------------- engine

const (
	enrollFirstRetry = time.Second
	enrollMaxRetry   = 30 * time.Second
	enrollCalm       = 5 * time.Second   // a new doubt starts the retries over at most this often
	enrollTunnelDead = 180 * time.Second // WireGuard drops its keys then
	enrollStall      = 90 * time.Second  // nothing received: the other end may have forgotten us
	enrollSession    = 10 * time.Second  // a tunnel without a BGP session for longer: the other end may not know us
	enrollSessionMax = 5 * time.Minute   // between requests when it does know us, and there is still no session
	enrollStable     = 15 * time.Second  // a session that lasted: its end is news
	enrollIdle       = 24 * time.Hour    // a site gone for longer gives way when the table is full
	enrollReserve    = 10 * time.Minute  // clock written to disk ahead of its use
	// enrollClockSlack: each restart puts the time of a site's requests up to enrollReserve ahead
	// of its clock, so they may be past the end of a certificate that has not ended.
	enrollClockSlack  = 24 * time.Hour
	enrollOutstanding = 4
	enrollRetired     = 30 * 24 * time.Hour // how long an anchor answers with its key of before
)

// enrollAnchorConf is one anchor as configured: one key, one or more addresses.
type enrollAnchorConf struct {
	Key    [32]byte
	Asks   []netip.AddrPort // where it takes enrollments
	Tunnel []netip.AddrPort // its wg-ctl, in the same order
}

// enrollIdentity is a key that an anchor answers with beside its own: the next one while it
// rotates, and for a time the one before. The answer always has the certificate of the key in
// use, so a site that knows only the other key learns it.
type enrollIdentity struct {
	Priv secretKey
	Pub  [32]byte
	Next bool
}

// enrollConf is what the worker gives the engine every time it runs. Without one, or while
// the mesh is idle, the engine is silent.
type enrollConf struct {
	ID            netip.Addr
	ASN           uint32
	Cert          []byte
	Priv          secretKey
	Pub           [32]byte
	Also          []enrollIdentity
	Trust         meshTrust
	DiscoveryOnly bool
	Issuer        *wgIssuer // it prolongs certificates and takes join tokens; nil: no
	Server        bool
	MaxSites      int
	Anchors       []enrollAnchorConf
}

// enrollRecord is a site whose certificate was accepted.
type enrollRecord struct {
	ID    netip.Addr
	Key   [32]byte
	ASN   uint32
	Cert  []byte
	Time  uint64    // of the newest request
	At    time.Time // when it was accepted
	Alive time.Time // last WireGuard handshake seen

	// Source is the address it enrolled from: after a restart, too, a flood from elsewhere
	// must not crowd it out.
	Source netip.Addr

	cert  *wgCert
	renew uint64 // changes when the peer must be made anew in the kernel
}

// enrollAnchor is the client's side of one anchor.
type enrollAnchor struct {
	Pin  [32]byte  // the configured key
	Key  [32]byte  // the key in use: the configured one, or the one it rotated to
	Next *[32]byte // the key it announced
	// Prev is the key before, until a handshake proves the one in use. Left: the configured
	// key was given up by the anchor. It is not asked any more, since a thief of an old key
	// must not get us back to it.
	Prev *[32]byte `json:",omitempty"`
	Left bool      `json:",omitempty"`
	// Heard: Key, ASN and Only come from an answer that was sealed with another key of the
	// anchor. Whoever has only that one may have sent it, so the holder of Key is asked, too.
	Heard bool       `json:",omitempty"`
	Was   netip.Addr // the site ID that the holder of its key has proved
	ID    netip.Addr // the rest is known once it has answered
	ASN   uint32
	Cert  []byte
	Only  bool // discovery-only: it passes no VPN routes on

	cert      *wgCert
	conf      enrollAnchorConf
	addr      int // of conf.Asks, the one to ask; and of the last answer
	pending   []*enrollPending
	next      time.Time
	backoff   time.Duration
	calm      time.Time
	tries     int
	answered  time.Time
	doubt     time.Time
	handshake time.Time
	rx        uint64
	rxAt      time.Time
	session   bool
	sessionAt time.Time     // when it came up
	quiet     time.Time     // before that a missing session is no reason to ask
	wait      time.Duration // how long quiet was at the last answer
	since     time.Time     // when Key and Cert were learned
	renew     uint64
	reason    string
	told      string // the last lineText in the log
}

// enrollFile is the state on disk. Certificates are checked again when it is read.
type enrollFile struct {
	Clock   uint64            `json:"clock"`         // no request with a later time was sent
	Now     uint64            `json:"now,omitempty"` // what our clock said then
	Sites   []enrollRecord    `json:"sites,omitempty"`
	Seen    map[string]uint64 `json:"seen,omitempty"` // newest request of sites that lost their place
	Anchors []enrollAnchor    `json:"anchors,omitempty"`
}

type enrollAnswer struct {
	to    enrollFrom
	req   *enrollOpened
	renew uint64
}

// enrollFrom is where a datagram came from. Via is the socket's own form of the address, for
// an answer from the address that was asked.
type enrollFrom struct {
	Addr netip.AddrPort
	Via  any
}

type wgEnroll struct {
	mu      sync.Mutex
	conf    *enrollConf
	checked *enrollConf // the settings that the certificates in the tables were checked with
	sites   map[netip.Addr]*enrollRecord
	seen    map[netip.Addr]uint64
	anchors []*enrollAnchor
	answers map[netip.Addr]enrollAnswer
	clock   uint64 // time of the last request
	ceiling uint64 // written to disk
	real    uint64 // the latest time that our clock had at a request
	renews  uint64
	dirty   bool

	sources map[netip.Addr]*enrollBucket
	rest    enrollBucket // sources beyond the table
	all     enrollBucket
	known   enrollBucket // addresses of enrolled sites, which a flood must not crowd out
	members map[netip.Addr]int
	counts  map[string]uint64
	refused string     // the last request that was refused, for the operator
	cert    certClient // wgmesh_renew.go
	issuing certIssuing

	refusals wgRefusals // the last ones of each site (wgmesh_doctor.go)

	send    func(to enrollFrom, msg []byte) // answers
	ask     func(to netip.AddrPort, msg []byte) error
	reserve func(*enrollFile) error // writes the ceiling before a time above the old one is used
	wake    func()                  // a peer has to be installed
	rnd     func() float64
}

func newWGEnroll() *wgEnroll {
	return &wgEnroll{sites: map[netip.Addr]*enrollRecord{}, seen: map[netip.Addr]uint64{}, answers: map[netip.Addr]enrollAnswer{},
		sources: map[netip.Addr]*enrollBucket{}, members: map[netip.Addr]int{}, counts: map[string]uint64{}, wake: func() {}, rnd: mrand.Float64}
}

// configure takes the settings of now. Sites and anchors that they do not allow any more
// (certificate expired or revoked, another root, no anchor line) are forgotten at once.
func (e *wgEnroll) configure(c *enrollConf, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if c == nil {
		for _, a := range e.anchors { // the devices are gone, and with them tunnels and sessions
			if a.session || a.handshake.After(a.doubt) {
				a.session, a.pending = false, nil
				a.doubted(now)
			}
		}
		e.conf = nil
		clear(e.answers)
		return
	}
	if e.conf != nil && e.conf.Pub != c.Pub {
		clear(e.answers) // sealed for the key of before
		for _, a := range e.anchors {
			a.pending = nil
			a.doubted(now)
		}
	}
	// The signatures are checked again only when something they were checked against changed.
	same := e.checked != nil && e.checked.ID == c.ID && e.checked.ASN == c.ASN && reflect.DeepEqual(e.checked.Trust.Roots, c.Trust.Roots)
	e.conf, e.checked = c, c
	check := func(cert *wgCert, raw []byte, key [32]byte, asn uint32, role uint8) (*wgCert, string) {
		if same && c.Trust.current(cert, now) == nil {
			return cert, ""
		}
		return e.accept(raw, key, asn, role, now)
	}
	for id, r := range e.sites {
		if _, why := check(r.cert, r.Cert, r.Key, r.ASN, 0); why != "" || !c.Server {
			slog.Info("wireguard mesh: enrolled site removed", "site", id, "reason", orStr(why, "not an anchor any more"))
			e.drop(id)
			e.wake()
		}
	}
	old := map[[32]byte]*enrollAnchor{}
	for _, a := range e.anchors {
		old[a.Pin] = a
	}
	for _, ac := range c.Anchors {
		if old[ac.Key] != nil {
			continue
		}
		for _, a := range e.anchors {
			// the operator has written the key that we follow, or its next one
			kept := slices.ContainsFunc(c.Anchors, func(x enrollAnchorConf) bool { return x.Key == a.Pin })
			if !kept && (a.Key == ac.Key || a.Next != nil && *a.Next == ac.Key) {
				delete(old, a.Pin)
				a.Pin, a.Left, e.dirty = ac.Key, false, true
				old[ac.Key] = a
				break
			}
		}
	}
	was := len(e.anchors)
	e.anchors = nil
	for _, ac := range c.Anchors {
		a := old[ac.Key]
		if a == nil {
			a = &enrollAnchor{Pin: ac.Key, Key: ac.Key, next: now, backoff: enrollFirstRetry, doubt: now}
			e.dirty = true
		}
		a.conf = ac
		if a.addr >= len(ac.Asks) {
			a.addr = 0
		}
		if a.Cert != nil {
			cert, why := check(a.cert, a.Cert, a.Key, a.ASN, certRoleAnchor)
			if why != "" {
				a.forget(why, now)
				e.dirty = true
				e.wake()
			}
			a.cert = cert
		}
		e.anchors = append(e.anchors, a)
	}
	e.dirty = e.dirty || was != len(e.anchors)
}

func (a *enrollAnchor) forget(why string, now time.Time) {
	a.ID, a.ASN, a.Cert, a.cert, a.Only, a.Heard, a.reason = netip.Addr{}, 0, nil, nil, false, false, why
	a.doubted(now)
}

// doubted makes the client ask again soon. Doubts in a row do not make it ask faster.
func (a *enrollAnchor) doubted(now time.Time) {
	a.doubt = now
	a.hurry(now)
}

func (a *enrollAnchor) hurry(now time.Time) {
	if now.Sub(a.calm) >= enrollCalm {
		a.calm, a.backoff, a.next = now, enrollFirstRetry, now
	}
}

// accept checks a certificate and who presents it: the holder of key, in AS asn.
func (e *wgEnroll) accept(raw []byte, key [32]byte, asn uint32, role uint8, now time.Time) (*wgCert, string) {
	c, err := e.conf.Trust.verifyCert(raw, now)
	switch {
	case err != nil:
		return nil, err.Error()
	case c.WGKey != key:
		return nil, "certificate is for another WireGuard key"
	case !c.SiteID.IsGlobalUnicast() || c.SiteID.Is4In6() || c.SiteID.Is4() != e.conf.ID.Is4():
		return nil, "site ID is not a unicast address of our family"
	case c.SiteID == e.conf.ID:
		return nil, "our own site ID"
	case asn == 0 || c.ASN != 0 && c.ASN != asn:
		return nil, fmt.Sprintf("the AS %d is not the certificate's", asn)
	case asn == e.conf.ASN:
		return nil, "it has our own AS: every site needs one of its own"
	case role != 0 && c.Role != role:
		return nil, "certificate is not an anchor's"
	}
	return c, ""
}

// drop forgets a site but not the time of its newest request, so that a recorded one does not
// bring it back.
func (e *wgEnroll) drop(id netip.Addr) {
	if r := e.sites[id]; r != nil {
		e.remember(id, r.Time)
		e.unlist(r)
		delete(e.sites, id)
		delete(e.answers, id)
		e.dirty = true
	}
}

func (e *wgEnroll) unlist(r *enrollRecord) {
	if e.members[r.Source]--; e.members[r.Source] <= 0 {
		delete(e.members, r.Source)
	}
}

func (e *wgEnroll) remember(id netip.Addr, t uint64) {
	if len(e.seen) >= 4*max(1, e.conf.MaxSites) {
		var oldest netip.Addr
		for k, v := range e.seen {
			if !oldest.IsValid() || v < e.seen[oldest] {
				oldest = k
			}
		}
		delete(e.seen, oldest)
	}
	e.seen[id] = t
}

func (e *wgEnroll) allowed(src netip.Addr, now time.Time) bool {
	src = enrollSource(src)
	b := e.sources[src]
	if b == nil {
		if len(e.sources) >= enrollSources {
			for k, o := range e.sources {
				if now.Sub(o.at) > enrollSourceBurst/enrollSourceRate*time.Second {
					delete(e.sources, k) // full again: nothing to remember
				}
			}
		}
		if len(e.sources) >= enrollSources && e.members[src] == 0 {
			b = &e.rest
		} else {
			b = &enrollBucket{}
			e.sources[src] = b
		}
	}
	if !b.take(now, enrollSourceRate, enrollSourceBurst) {
		return false
	}
	if e.members[src] > 0 {
		return e.known.take(now, enrollRate, enrollBurst)
	}
	return e.all.take(now, enrollRate, enrollBurst)
}

// request takes a datagram on the enrollment port. It returns the result for the counters.
// Nothing invalid is answered. A valid request is answered once its peer is installed.
func (e *wgEnroll) request(from enrollFrom, msg []byte, now time.Time) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	res, why := e.requestLocked(from, msg, now)
	e.counts[res]++
	if res != "accepted" && res != "renewed" && res != "joined" && res != "malformed" {
		// rate-limited ones would hide the reason that matters
		if res != "rate-limited" || e.refused == "" {
			e.refused = fmt.Sprintf("%s from %s, %s: %s", now.UTC().Format(time.RFC3339), from.Addr, res, why)
		}
		e.refusals.add(enrollRefusal(from.Addr, res, why, now))
		slog.Debug("wireguard mesh: enrollment refused", "from", from.Addr, "result", res, "reason", why)
	}
	return res
}

func (e *wgEnroll) requestLocked(from enrollFrom, msg []byte, now time.Time) (string, string) {
	if len(msg) == enrollRequestLen && bytes.Equal(msg[:4], enrollHeader(wgCertRequest)) {
		return e.certAsk(from, msg, now)
	}
	c := e.conf
	if c == nil || !c.Server {
		return "idle", "the mesh is idle"
	}
	id := enrollIdentity{Priv: c.Priv, Pub: c.Pub}
	if !enrollCheap(enrollRequest, c.Pub, msg) {
		i := slices.IndexFunc(c.Also, func(x enrollIdentity) bool { return enrollCheap(enrollRequest, x.Pub, msg) })
		if i < 0 {
			if len(msg) == enrollRequestLen && bytes.Equal(msg[:4], enrollHeader(enrollRequest)) { // for the operator's test
				e.refusals.add(enrollRefusal(from.Addr, "other-key", "the request is sealed to another key than this anchor's", now))
			}
			return "malformed", ""
		}
		id = c.Also[i]
	}
	if !e.allowed(from.Addr.Addr(), now) {
		return "rate-limited", "too many requests"
	}
	o, err := openEnrollRequest(id.Priv, id.Pub, msg)
	if err != nil {
		return "undecryptable", err.Error()
	}
	o.next = id.Next
	cert, why := e.accept(o.Info.Cert, o.Static, o.Info.ASN, 0, now)
	if why != "" {
		return "certificate", enrollClaim(o.Info.Cert) + why
	}
	return e.admit(from, o, cert, now)
}

// admit takes a site whose certificate is good.
func (e *wgEnroll) admit(from enrollFrom, o *enrollOpened, cert *wgCert, now time.Time) (string, string) {
	c, id := e.conf, cert.SiteID
	old := e.sites[id]
	last := e.seen[id]
	if old != nil {
		last = old.Time
	}
	if o.Info.Time <= last {
		return "replayed", fmt.Sprintf("site %s: not newer than its last request (recorded and sent again, or its clock went back)", id)
	}
	if o.Info.Time > uint64(cert.NotAfter.Add(enrollClockSlack).UnixMilli()) {
		return "clock", fmt.Sprintf("site %s: its clock is more than a day past the end of its certificate", id)
	}
	for other, r := range e.sites {
		if r.Key == o.Static && other != id {
			return "duplicate-key", fmt.Sprintf("site %s: site %s has the same WireGuard key", id, other)
		}
	}
	for _, a := range e.anchors {
		if a.ID.IsValid() && (a.ID == id) != (a.Key == o.Static) {
			return "duplicate-key", fmt.Sprintf("site %s: its site ID or key is that of the anchor %s", id, a.ID)
		}
	}
	if old == nil && len(e.sites) >= c.MaxSites && !e.makeRoom(now) {
		return "full", fmt.Sprintf("site %s: %d sites are enrolled, the maximum", id, len(e.sites))
	}
	// A site whose tunnel works keeps it, whether we knew the site or have only its peer (from
	// the site cache, after wg-enroll.json was lost). The answer says whether the kernel had one.
	renew := uint64(0)
	if !o.Info.Keep || old != nil && old.Key != o.Static {
		e.renews++
		renew = e.renews
	} else if old != nil {
		renew = old.renew
	}
	r := &enrollRecord{ID: id, Key: o.Static, ASN: o.Info.ASN, Cert: o.Info.Cert, Time: o.Info.Time, At: now, Alive: now,
		cert: cert, Source: enrollSource(from.Addr.Addr()), renew: renew}
	if old != nil {
		e.unlist(old)
	}
	if old == nil || old.Key != r.Key {
		slog.Info("wireguard mesh: site enrolled", "site", id, "remote_as", r.ASN, "role", certRoleName(cert.Role), "from", from.Addr, "fingerprint", keyFingerprint(r.Key[:]))
	}
	e.sites[id] = r
	e.members[r.Source]++
	delete(e.seen, id)
	e.answers[id] = enrollAnswer{to: from, req: o, renew: r.renew}
	e.dirty = true
	e.refusals.taken("enrollment", id.String(), "")
	e.wake()
	return "accepted", ""
}

// makeRoom gives up the site that has been gone for the longest, if one has for a day.
func (e *wgEnroll) makeRoom(now time.Time) bool {
	var gone *enrollRecord
	for _, r := range e.sites {
		if now.Sub(r.Alive) > enrollIdle && (gone == nil || r.Alive.Before(gone.Alive)) {
			gone = r
		}
	}
	if gone == nil {
		return false
	}
	slog.Info("wireguard mesh: enrolled site gives way to a new one", "site", gone.ID, "last_seen", gone.Alive)
	e.drop(gone.ID)
	return true
}

// installed tells the engine that the kernel has the peer as of renew: now the site may call,
// and gets its answer. kept: the peer was there, with a handshake that is still good.
func (e *wgEnroll) installed(id netip.Addr, renew uint64, kept bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.answers[id]
	if !ok || renew < a.renew || e.conf == nil { // more when we enrolled with it, too
		return
	}
	delete(e.answers, id)
	msg, err := a.req.reply(enrollInfo{ASN: e.conf.ASN, DiscoveryOnly: e.conf.DiscoveryOnly, Next: a.req.next, Keep: kept && a.req.Info.Keep, Cert: e.conf.Cert})
	if err != nil {
		slog.Warn("wireguard mesh: cannot answer an enrollment", "site", id, "err", err)
		return
	}
	if e.send != nil {
		e.send(a.to, msg)
	}
}

// answer takes a datagram that arrived at the client's socket.
func (e *wgEnroll) answer(from netip.AddrPort, msg []byte, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(msg) == enrollReplyLen && bytes.Equal(msg[:4], enrollHeader(wgCertReply)) {
		return e.certAnswer(msg, now)
	}
	if e.conf == nil || len(msg) != enrollReplyLen {
		return false
	}
	for _, a := range e.anchors {
		at := slices.Index(a.conf.Asks, from)
		if at < 0 {
			continue
		}
		for _, p := range a.pending {
			info, err := p.open(msg)
			if err != nil {
				continue
			}
			e.enrolled(a, at, p, info, now)
			return true
		}
	}
	return false
}

// enrolled takes an answer that was sealed with the key asked. The certificate in it names the
// key that the anchor uses now: the one asked, or, when the anchor has rotated or is about to,
// another one that the root has certified for the same anchor.
func (e *wgEnroll) enrolled(a *enrollAnchor, at int, p *enrollPending, info enrollInfo, now time.Time) {
	asked := p.anchor
	key := asked
	if c, _, _, err := parseCert(info.Cert); err == nil {
		key = c.WGKey
	}
	cert, why := e.accept(info.Cert, key, info.ASN, certRoleAnchor, now)
	if why == "" && key != asked && a.Was.IsValid() && a.Was != cert.SiteID {
		why = fmt.Sprintf("it was the anchor %s, and names the key of the anchor %s as its new one", a.Was, cert.SiteID)
	}
	for _, o := range e.anchors {
		if why == "" && o != a && o.ID == cert.SiteID && o.Heard && asked == key {
			o.back(now) // only hearsay had put it there
			continue
		}
		if why == "" && o != a && o.ID == cert.SiteID {
			why = fmt.Sprintf("the anchor with the key %s has the same site ID %s", keyFingerprint(o.Key[:]), o.ID)
		}
	}
	if r := e.sites[certSite(cert)]; why == "" && r != nil && r.Key != key {
		why = "a site enrolled here has the same site ID and another key"
	}
	if why != "" {
		if a.reason != why {
			slog.Warn("wireguard mesh: the anchor's answer is refused", "anchor", a.conf.Asks[at], "reason", why)
		}
		a.reason = why
		return
	}
	if asked != key && a.cert != nil && a.Key == key && !a.Heard {
		info.ASN, info.DiscoveryOnly = a.ASN, a.Only // the holder of the key has said it himself
	} else {
		a.Heard = asked != key
	}
	if a.ID != cert.SiteID || a.Key != key {
		slog.Info("wireguard mesh: enrolled", "anchor", cert.SiteID, "address", a.conf.Asks[at], "remote_as", info.ASN, "discovery_only", info.DiscoveryOnly)
	}
	if a.Key != key {
		a.doubt = now // the handshake that we have was with another key
	} else if p.keep && !info.Keep && a.doubt.Before(p.at) {
		a.doubt = p.at // and of no use, unless WireGuard has made a new one meanwhile
	}
	if a.down(now) {
		e.renews++
		a.renew = e.renews // a new handshake at once, not when the old keys have run out
	} else if p.keep && info.Keep {
		// It knows us and our tunnel: what stops the session is something else, and asking does
		// not help. It may still forget us later.
		a.wait = min(enrollSessionMax, max(enrollSession, 2*a.wait))
		a.quiet = now.Add(e.jitter(a.wait))
	}
	if a.Key != key {
		if a.Prev == nil && !(info.Next && a.Key == asked) {
			k := a.Key
			a.Prev = &k
		}
		if key == a.Pin {
			a.Left = false
		}
	}
	if info.Next && asked != key {
		a.Next = &asked
	} else if a.Next != nil && *a.Next == key {
		a.Next = nil
	}
	a.ID, a.ASN, a.Cert, a.cert, a.Only, a.Key = cert.SiteID, info.ASN, info.Cert, cert, info.DiscoveryOnly, key
	if !a.Heard {
		a.Was = a.ID
	}
	a.tellLine()
	a.addr, a.answered, a.since, a.reason, a.pending = at, now, now, "", nil
	a.next = now.Add(max(a.backoff, enrollCalm)) // the time a handshake may take
	e.dirty = true
	e.wake()
}

// back returns to the key before the one that was only hearsay.
func (a *enrollAnchor) back(now time.Time) {
	if a.Prev != nil {
		a.Key = *a.Prev
	}
	a.Prev = nil
	a.forget("", now)
}

func certSite(c *wgCert) netip.Addr {
	if c == nil {
		return netip.Addr{}
	}
	return c.SiteID
}

// needs reports whether the client has to ask an anchor: it never answered, its tunnel is
// dead, something says that it may have forgotten us and no handshake has come since, what we
// know about it is hearsay, or there is no BGP session in the tunnel.
func (a *enrollAnchor) needs(now time.Time) bool {
	return a.Heard || a.down(now) || a.lonely(now)
}

// lonely: the tunnel is up and has no session for longer than one needs to start. A handshake
// does not prove that the anchor knows us: it makes peers from its site cache, too.
func (a *enrollAnchor) lonely(now time.Time) bool {
	return !a.session && !a.down(now) && !now.Before(a.quiet)
}

// jitter: many sites must not ask at the same time.
func (e *wgEnroll) jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (.75 + .5*e.rnd()))
}

// down: there is no tunnel, or none that we may rely on.
func (a *enrollAnchor) down(now time.Time) bool {
	return a.Cert == nil || a.handshake.Before(a.doubt) || now.Sub(a.handshake) > enrollTunnelDead
}

// tick sends the requests that are due and returns when it wants to run again.
func (e *wgEnroll) tick(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.certTick(now)
	if e.conf == nil {
		return
	}
	for _, a := range e.anchors {
		if !a.needs(now) {
			a.pending, a.backoff, a.tries, a.next, a.reason = nil, enrollFirstRetry, 0, now, ""
			continue
		}
		if now.Before(a.next) || len(a.conf.Asks) == 0 {
			continue
		}
		if a.tries > 0 && a.reason == "" {
			a.reason = enrollNoAnswer
			if !a.down(now) {
				a.reason = "the tunnel is up without a BGP session, and the anchor does not answer on its enrollment port"
			} else if !a.answered.Before(a.doubt) {
				a.reason = "it answered, but the tunnel does not come up: is its WireGuard port open?"
			}
		}
		if a.tries > 0 && a.down(now) { // the address of a tunnel that works stays
			a.addr = (a.addr + 1) % len(a.conf.Asks)
		}
		a.next = now.Add(e.jitter(a.backoff))
		a.backoff = min(enrollMaxRetry, 2*a.backoff)
		key := a.Key
		// the key it rotated to, or went back from: tried in turn
		if alt := a.keys(); len(alt) > 1 && a.down(now) {
			key = alt[(a.tries/max(1, len(a.conf.Asks)))%len(alt)]
		}
		a.tries++
		if err := e.askLocked(a, key, now); err != nil {
			a.reason = err.Error()
			slog.Debug("wireguard mesh: enrollment not sent", "anchor", a.conf.Asks[a.addr], "err", err)
		}
	}
}

// tellLine logs once that the anchor line needs another key.
func (a *enrollAnchor) tellLine() {
	if text := a.lineText(); text != a.told {
		if a.told = text; text != "" {
			slog.Warn("wireguard mesh: "+text, "anchor", a.ID)
		}
	}
}

func (a *enrollAnchor) keys() [][32]byte {
	out := [][32]byte{a.Key}
	if a.Next != nil && *a.Next != a.Key {
		out = append(out, *a.Next)
	}
	if a.Prev != nil && !slices.Contains(out, *a.Prev) {
		out = append(out, *a.Prev)
	}
	if !a.Left && !slices.Contains(out, a.Pin) {
		out = append(out, a.Pin)
	}
	return out
}

// stampLocked gives a request a time that is later than that of any before, also of those that
// this router sent before it was restarted.
func (e *wgEnroll) stampLocked(now time.Time) (uint64, error) {
	e.real = max(e.real, uint64(max(0, now.UnixMilli())))
	t := max(e.clock+1, uint64(max(0, now.UnixMilli())))
	if t > e.ceiling {
		c := t + uint64(enrollReserve/time.Millisecond)
		if e.reserve != nil {
			f := e.fileLocked()
			f.Clock = c
			if err := e.reserve(f); err != nil {
				return 0, fmt.Errorf("cannot save the enrollment clock: %w", err)
			}
			e.dirty = false
		}
		e.ceiling = c
	}
	e.clock = t
	return t, nil
}

func (e *wgEnroll) askLocked(a *enrollAnchor, key [32]byte, now time.Time) error {
	t, err := e.stampLocked(now)
	if err != nil {
		return err
	}
	msg, p, err := sealEnrollRequest(e.conf.Priv, key, enrollInfo{Time: t, ASN: e.conf.ASN, DiscoveryOnly: e.conf.DiscoveryOnly, Keep: key == a.Key && !a.down(now), Cert: e.conf.Cert}, nil)
	if err != nil {
		return err
	}
	p.at = now
	a.pending = append(a.pending, p)
	if len(a.pending) > enrollOutstanding {
		a.pending = slices.Delete(a.pending, 0, len(a.pending)-enrollOutstanding)
	}
	if e.ask == nil {
		return nil
	}
	return e.ask(a.conf.Asks[a.addr], msg)
}

// enrolledPeer is a peer that wg-ctl gets from an enrollment.
type enrolledPeer struct {
	Key      [32]byte
	Cert     *wgCert
	Raw      []byte         // the certificate as received
	Asked    netip.AddrPort // of an anchor: the address that answered
	ASN      uint32
	Role     uint8
	Endpoint netip.AddrPort // an anchor's; a site calls us, from wherever it is
	Client   bool           // we enrolled with it: we call, and it is an anchor
	Only     bool           // discovery-only
	Renew    uint64
	Since    time.Time // what the peer said before is older than this
}

// peers are the peers of now, for the worker: enrolled sites, and the anchors that we
// enrolled with. wake is called when one comes, goes or changes. An anchor that we enrolled with stays one when it enrolls here.
func (e *wgEnroll) peers() map[netip.Addr]enrolledPeer {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[netip.Addr]enrolledPeer{}
	if e.conf == nil {
		return out
	}
	for id, r := range e.sites {
		out[id] = enrolledPeer{Key: r.Key, Cert: r.cert, Raw: r.Cert, ASN: r.ASN, Role: r.cert.Role, Renew: r.renew, Since: r.At}
	}
	for _, a := range e.anchors {
		if a.cert != nil && a.addr < len(a.conf.Tunnel) {
			p := enrolledPeer{Key: a.Key, Cert: a.cert, Raw: a.Cert, Asked: a.conf.Asks[a.addr], ASN: a.ASN, Role: a.cert.Role, Endpoint: a.conf.Tunnel[a.addr], Client: true, Only: a.Only, Since: a.since, Renew: max(a.renew, out[a.ID].Renew)}
			out[a.ID] = p
		}
	}
	return out
}

// tunnel tells the engine what the kernel and BGP say about an enrolled peer.
func (e *wgEnroll) tunnel(id netip.Addr, key [32]byte, handshake time.Time, rx uint64, session bool, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r := e.sites[id]; r != nil && r.Key == key && handshake.After(r.Alive) {
		r.Alive = handshake
	}
	for _, a := range e.anchors {
		if a.ID != id || a.Key != key {
			continue // of the key before: it proves nothing about this one
		}
		was := a.down(now)
		if handshake.After(a.handshake) {
			a.handshake = handshake
			if !session {
				a.hurry(now) // it is there
			}
			if a.Prev != nil && !handshake.Before(a.since) {
				// it holds the key that it named: the one before has no say any more
				a.Left, a.Prev, e.dirty = a.Left || *a.Prev == a.Pin, nil, true
			}
		}
		if rx != a.rx || a.rxAt.IsZero() {
			a.rx, a.rxAt = rx, now
		} else if now.Sub(a.rxAt) > enrollStall && !a.down(now) {
			a.rxAt = now
			a.doubted(now)
		}
		later := func(t time.Time) {
			if t.After(a.quiet) {
				a.quiet = t
			}
		}
		switch {
		case session && !a.session:
			a.sessionAt = now
		case a.session && !session:
			if now.Sub(a.sessionAt) >= enrollStable {
				a.wait = 0
			}
			if a.wait != 0 { // it flaps, and the anchor has said that it knows us
				later(now.Add(enrollSession))
				break
			}
			// Has it forgotten us? It says so, and whether the tunnel is of use.
			a.quiet = now
			a.hurry(now)
		}
		a.session = session
		if was && !a.down(now) {
			later(now.Add(enrollSession))
		}
	}
}

// follow takes the key a site or an anchor has rotated to: learned from its signed
// advertisement, with the certificate for the new key.
func (e *wgEnroll) follow(id netip.Addr, key [32]byte, raw []byte, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.conf == nil {
		return
	}
	if r := e.sites[id]; r != nil && (r.Key != key || !bytes.Equal(r.Cert, raw)) {
		if cert, why := e.accept(raw, key, r.ASN, 0, now); why == "" && cert.SiteID == id {
			r.Key, r.Cert, r.cert, r.At = key, bytes.Clone(raw), cert, now
			e.dirty = true
			e.wake()
		}
	}
	for _, a := range e.anchors {
		if a.ID == id && (a.Key != key || !bytes.Equal(a.Cert, raw)) {
			if cert, why := e.accept(raw, key, a.ASN, certRoleAnchor, now); why == "" && cert.SiteID == id {
				if a.Key != key {
					a.Left, a.Prev = key != a.Pin && (a.Left || a.Key == a.Pin), nil
				}
				a.Key, a.Cert, a.cert, a.Next, a.since = key, bytes.Clone(raw), cert, nil, now
				a.tellLine()
				e.dirty = true
				e.wake()
			}
		}
	}
}

// announced notes the key an anchor will rotate to, so that the client can ask with it when
// the switch happened while this router was away.
func (e *wgEnroll) announced(id netip.Addr, next *[32]byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.anchors {
		if a.ID == id && next != nil && (a.Next == nil || *a.Next != *next) && *next != a.Key {
			k := *next
			a.Next, e.dirty = &k, true
		}
	}
}

// pins are the keys that an anchor's advertisement may have.
func (e *wgEnroll) pins() map[netip.Addr][][32]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[netip.Addr][][32]byte{}
	for _, a := range e.anchors {
		if a.ID.IsValid() {
			out[a.ID] = a.keys()
		}
	}
	return out
}

// forgetSite removes a site and the time of its last request: for one whose clock was wrong
// and that lost its state ("clear wireguard mesh enrollment").
func (e *wgEnroll) forgetSite(id netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, had := e.seen[id]
	if r := e.sites[id]; r != nil { // also while the mesh is idle
		had = true
		e.unlist(r)
		delete(e.sites, id)
		delete(e.answers, id)
	}
	delete(e.seen, id)
	e.dirty = e.dirty || had
	return had
}

// file returns the state to write when it changed.
func (e *wgEnroll) file(always bool) *enrollFile {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.dirty && !always {
		return nil
	}
	e.dirty = false
	return e.fileLocked()
}

func (e *wgEnroll) fileLocked() *enrollFile {
	f := &enrollFile{Clock: e.ceiling, Now: e.real, Seen: map[string]uint64{}}
	for _, r := range e.sites {
		f.Sites = append(f.Sites, *r)
	}
	slices.SortFunc(f.Sites, func(a, b enrollRecord) int { return a.ID.Compare(b.ID) })
	for id, t := range e.seen {
		f.Seen[id.String()] = t
	}
	for _, a := range e.anchors {
		f.Anchors = append(f.Anchors, enrollAnchor{Pin: a.Pin, Key: a.Key, Next: a.Next, ID: a.ID, ASN: a.ASN, Cert: a.Cert, Only: a.Only, Prev: a.Prev, Left: a.Left, Heard: a.Heard, Was: a.Was})
	}
	return f
}

// load takes the state of the process before. It is called before the first configure, which
// checks every certificate in it again.
func (e *wgEnroll) load(f *enrollFile, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.clock, e.ceiling, e.real = f.Clock, f.Clock, f.Now
	for i := range f.Sites {
		r := f.Sites[i]
		c, _, _, err := parseCert(r.Cert)
		if err != nil || c.SiteID != r.ID {
			continue
		}
		r.cert = c // renew 0: the kernel may still have its tunnel, which must live on
		e.sites[r.ID] = &r
		e.members[r.Source]++
	}
	for s, t := range f.Seen {
		if id, err := netip.ParseAddr(s); err == nil {
			e.seen[id] = t
		}
	}
	for i := range f.Anchors {
		a := f.Anchors[i]
		if c, _, _, err := parseCert(a.Cert); err != nil || c.SiteID != a.ID {
			a.ID, a.Cert = netip.Addr{}, nil
		} else {
			a.cert = c
		}
		a.next, a.backoff, a.doubt = now, enrollFirstRetry, now
		e.anchors = append(e.anchors, &a)
	}
}
