package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- PDUs of a cache

func rtrPDU(ver, typ byte, field uint16, body ...any) []byte {
	b := []byte{ver, typ}
	b = binary.BigEndian.AppendUint16(b, field)
	b = append(b, 0, 0, 0, 0)
	for _, x := range body {
		switch x := x.(type) {
		case []byte:
			b = append(b, x...)
		case uint32:
			b = binary.BigEndian.AppendUint32(b, x)
		case int:
			b = binary.BigEndian.AppendUint32(b, uint32(x))
		}
	}
	binary.BigEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

func rtrASPAPDU(announce bool, customer uint32, providers ...uint32) []byte {
	f := uint16(0)
	if announce {
		f = 1 << 8
	}
	b := rtrPDU(2, rtrASPA, f, customer)
	for _, p := range providers {
		b = binary.BigEndian.AppendUint32(b, p)
	}
	binary.BigEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

func rtrVRPPDU(ver byte, announce bool, p netip.Prefix, asn uint32) []byte {
	f := byte(0)
	if announce {
		f = 1
	}
	typ := byte(rtrIPv4)
	if p.Addr().Is6() {
		typ = rtrIPv6
	}
	return rtrPDU(ver, typ, 0, []byte{f, byte(p.Bits()), byte(p.Bits()), 0}, p.Addr().AsSlice(), asn)
}

func rtrEnd(ver byte, session uint16, serial uint32) []byte {
	if ver == 0 {
		return rtrPDU(0, rtrEndOfData, session, serial)
	}
	return rtrPDU(ver, rtrEndOfData, session, serial, 3600, 600, 7200)
}

// answer runs one query of s against a cache that answers with these PDUs, and returns
// what the cache got.
func rtrAnswer(t *testing.T, s *rtrState, ver byte, reset bool, pdus ...[]byte) (q []byte, err error) {
	t.Helper()
	c, d := net.Pipe()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer d.Close()
		q, _ = readRTR(d)
		for _, p := range pdus {
			if _, e := d.Write(p); e != nil {
				return
			}
		}
	}()
	err = s.query(c, ver, reset)
	c.Close()
	<-done
	return q, err
}

func TestRTRASPARecords(t *testing.T) {
	var s rtrState
	resp := rtrPDU(2, rtrCacheResponse, 5)
	q, err := rtrAnswer(t, &s, 2, true, resp, rtrVRPPDU(2, true, pfx("192.0.2.0/24"), 10), rtrVRPPDU(2, true, pfx("2001:db8::/32"), 10),
		rtrASPAPDU(true, 100, 1, 2, 3), rtrASPAPDU(true, 200, 0), rtrPDU(2, rtrRouterKey, 0, make([]byte, 40)), rtrEnd(2, 5, 1))
	if err != nil || q[0] != 2 || q[1] != rtrResetQuery || len(q) != 8 {
		t.Fatal(q, err)
	}
	if !reflect.DeepEqual(s.aspa, aspaTable{100: {1, 2, 3}, 200: {0}}) || s.count != 2 || s.providers != 4 || s.ver != 2 || s.serial != 1 {
		t.Fatalf("%+v", s)
	}
	first, gen := s.aspa, s.gen

	// an announcement replaces the record, a withdrawal removes it
	q, err = rtrAnswer(t, &s, 2, false, resp, rtrASPAPDU(true, 100, 7), rtrASPAPDU(false, 200), rtrASPAPDU(true, 300, 4, 5), rtrEnd(2, 5, 2))
	if err != nil || q[1] != rtrSerialQuery || binary.BigEndian.Uint16(q[2:]) != 5 || binary.BigEndian.Uint32(q[8:]) != 1 {
		t.Fatal(q, err)
	}
	if !reflect.DeepEqual(s.aspa, aspaTable{100: {7}, 300: {4, 5}}) || s.providers != 3 || s.count != 2 || s.gen == gen {
		t.Fatalf("%+v", s)
	}
	if !reflect.DeepEqual(first, aspaTable{100: {1, 2, 3}, 200: {0}}) {
		t.Fatal("the table BGP was using changed", first)
	}
	// RTRTR repeats the providers in a withdrawal: the whole record goes, whatever they are
	r := s
	if _, err = rtrAnswer(t, &r, 2, false, resp, rtrASPAPDU(false, 300, 4, 9), rtrEnd(2, 5, 3)); err != nil || !reflect.DeepEqual(r.aspa, aspaTable{100: {7}}) || r.providers != 1 {
		t.Fatalf("withdrawal with providers: %v %+v", err, r)
	}
	if len(s.aspa) != 2 {
		t.Fatal("the table BGP was using changed", s.aspa)
	}
	// nothing new: the same data, which BGP need not look at
	gen = s.gen
	if _, err = rtrAnswer(t, &s, 2, false, resp, rtrEnd(2, 5, 3)); err != nil || s.gen != gen || s.serial != 3 {
		t.Fatal(err, s.serial)
	}
	// Cache Reset: everything again
	c, d := net.Pipe()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		readRTR(d)
		d.Write(rtrPDU(2, rtrCacheReset, 0))
		if q, _ := readRTR(d); q != nil && q[1] == rtrResetQuery {
			d.Write(rtrPDU(2, rtrCacheResponse, 9))
			d.Write(rtrASPAPDU(true, 1, 2))
			d.Write(rtrEnd(2, 9, 1))
		}
	}()
	if err := s.query(c, 2, false); err != nil || len(s.aspa) != 1 || s.count != 0 || s.session != 9 {
		t.Fatal(err, s)
	}
	c.Close()
	d.Close()
}

func TestRTRAnswerErrors(t *testing.T) {
	resp, end := rtrPDU(2, rtrCacheResponse, 5), rtrEnd(2, 5, 1)
	have := func() rtrState {
		return rtrState{table: roaTable{}, aspa: aspaTable{100: {1}}, providers: 1, session: 5, serial: 1, ver: 2}
	}
	for name, c := range map[string]struct {
		pdus [][]byte
		code uint16
	}{
		"providers out of order":     {[][]byte{resp, rtrASPAPDU(true, 9, 3, 2), end}, rtrASPAProviderList},
		"provider twice":             {[][]byte{resp, rtrASPAPDU(true, 9, 3, 3), end}, rtrASPAProviderList},
		"AS 0 with others":           {[][]byte{resp, rtrASPAPDU(true, 9, 0, 3), end}, rtrASPAProviderList},
		"no provider":                {[][]byte{resp, rtrASPAPDU(true, 9), end}, rtrASPAProviderList},
		"withdrawal of nothing":      {[][]byte{resp, rtrASPAPDU(false, 9), end}, rtrUnknownRecord},
		"no customer":                {[][]byte{resp, rtrPDU(2, rtrASPA, 1<<8), end}, rtrCorrupt},
		"half a provider":            {[][]byte{resp, rtrPDU(2, rtrASPA, 1<<8, 9, []byte{0, 1}), end}, rtrCorrupt},
		"before the cache response":  {[][]byte{rtrASPAPDU(true, 9, 1), end}, rtrCorrupt},
		"end of data without timers": {[][]byte{resp, rtrPDU(2, rtrEndOfData, 5, 1)}, rtrCorrupt},
		"unknown type":               {[][]byte{resp, rtrPDU(2, 77, 0)}, rtrBadType},
		"another version":            {[][]byte{resp, rtrVRPPDU(1, true, pfx("192.0.2.0/24"), 1), end}, rtrUnexpectedVer},
		"VRP twice":                  {[][]byte{resp, rtrVRPPDU(2, true, pfx("192.0.2.0/24"), 1), rtrVRPPDU(2, true, pfx("192.0.2.0/24"), 1), end}, rtrDuplicate},
	} {
		s, want := have(), have()
		_, err := rtrAnswer(t, &s, 2, false, c.pdus...)
		var e *rtrError
		if !errors.As(err, &e) || e.code != c.code || !rtrFatal(err) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(s, want) {
			t.Errorf("%s changed the data: %+v", name, s)
		}
		// what we send back is a valid Error Report about that PDU
		b := encodeRTRError(2, e)
		rep, err := parseRTRError(b)
		if err != nil || rep.code != c.code || rep.text != e.text || int(binary.BigEndian.Uint32(b[4:])) != len(b) {
			t.Errorf("%s: report %x: %v", name, b, err)
		}
	}
	// ASPA below version 2
	s := rtrState{}
	p := rtrASPAPDU(true, 9, 1)
	p[0] = 1
	_, err := rtrAnswer(t, &s, 1, true, rtrPDU(1, rtrCacheResponse, 5), p)
	if e := (*rtrError)(nil); !errors.As(err, &e) || e.code != rtrBadType {
		t.Error(err)
	}
	// a lost connection is not a protocol error: the data is kept
	s = have()
	if _, err := rtrAnswer(t, &s, 2, false, resp, rtrASPAPDU(true, 9, 1)); err != io.EOF || rtrFatal(err) || len(s.aspa) != 1 {
		t.Error(err, s)
	}
	for code, fatal := range map[uint16]bool{rtrCorrupt: true, rtrNoData: false, rtrBadVersion: false, 3: true, rtrRestart: false} {
		_, err := rtrAnswer(t, &s, 2, false, encodeRTRError(2, &rtrError{code, "text", nil}))
		var rep *rtrReported
		if !errors.As(err, &rep) || rep.code != code || rep.text != "text" || rtrFatal(err) != fatal {
			t.Errorf("code %d: %v fatal %v", code, err, rtrFatal(err))
		}
	}
	if rep, err := parseRTRError(encodeRTRError(1, &rtrError{rtrNoData, "No data available\x00", nil})); err != nil || rep.text != "No data available" {
		t.Errorf("a text that ends as in C: %+v %v", rep, err)
	}
	for _, bad := range [][]byte{{}, make([]byte, 15), rtrPDU(2, rtrErrorReport, 0, 9, 0), rtrPDU(2, rtrErrorReport, 0, 0, 5), rtrPDU(2, rtrErrorReport, 0, 0xffffffff, 0)} {
		if _, err := parseRTRError(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

// ---------------------------------------------------------------- live caches

// rtrCache is a cache that speaks RTR up to a version and answers newer routers the way
// the caches in use do.
type rtrCache struct {
	ln   net.Listener
	max  byte
	deny string // to a query above max: "error" (code 4), "close" or "answer" (in its own version)

	mu      sync.Mutex
	serial  uint32
	vrps    map[netip.Prefix]uint32
	aspas   aspaTable
	conns   map[net.Conn]byte
	queries []byte // the version of each query
	errors  []uint16
	broken  bool // answers with a malformed record
	forgets bool // refuses a serial query as one of another session, as StayRTR does after a restart
}

func newRTRCache(t *testing.T, max byte, deny string) *rtrCache {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &rtrCache{ln: ln, max: max, deny: deny, serial: 1, vrps: map[netip.Prefix]uint32{pfx("10.1.0.0/16"): 100},
		aspas: aspaTable{100: {aspaFrom}}, conns: map[net.Conn]byte{}}
	t.Cleanup(func() { ln.Close(); f.drop() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *rtrCache) drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		c.Close()
	}
}

func (f *rtrCache) serve(c net.Conn) {
	defer func() {
		c.Close()
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
	}()
	for {
		q, err := readRTR(c)
		if err != nil {
			return
		}
		f.mu.Lock()
		if q[1] == rtrErrorReport {
			f.errors = append(f.errors, binary.BigEndian.Uint16(q[2:]))
			f.mu.Unlock()
			return
		}
		f.queries = append(f.queries, q[0])
		v := q[0]
		var out []byte
		if v > f.max {
			switch f.deny {
			case "error":
				out = encodeRTRError(f.max, &rtrError{rtrBadVersion, "", q})
				c.Write(out)
				fallthrough
			case "close":
				f.mu.Unlock()
				return
			}
			v = f.max
		}
		f.conns[c] = v
		// every query gets the whole table: a new session number makes a serial query start over
		if q[1] == rtrSerialQuery && f.forgets {
			c.Write(encodeRTRError(v, &rtrError{rtrCorrupt, "Session ID mismatch", q}))
			f.mu.Unlock()
			return
		}
		if q[1] == rtrSerialQuery {
			out = rtrPDU(v, rtrCacheReset, 0)
		} else {
			out = rtrPDU(v, rtrCacheResponse, 1)
			for p, as := range f.vrps {
				out = append(out, rtrVRPPDU(v, true, p, as)...)
			}
			if v >= 2 {
				for cu, ps := range f.aspas {
					out = append(out, rtrASPAPDU(true, cu, ps...)...)
				}
			}
			if f.broken {
				out = append(out, rtrPDU(v, 77, 0)...)
			}
			out = append(out, rtrEnd(v, 1, f.serial)...)
		}
		f.mu.Unlock()
		c.Write(out)
	}
}

// set changes the records and tells the routers.
func (f *rtrCache) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
	f.serial++
	for c, v := range f.conns {
		c.Write(rtrPDU(v, rtrSerialNotify, 1, f.serial))
	}
}

func (f *rtrCache) seen() (queries string, errs []uint16) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, v := range f.queries {
		b.WriteByte('0' + v)
	}
	return b.String(), append([]uint16(nil), f.errors...)
}

func (f *rtrCache) server(pref int) RPKIServer {
	a := netip.MustParseAddrPort(f.ln.Addr().String())
	return RPKIServer{Address: a.Addr().String(), Port: int(a.Port()), Preference: pref}
}

// rtrSpeaker is a BGP speaker with these caches and one route, 10.1.0.0/16 by way of 65002
// from AS 100, received on a session where we are the provider.
func rtrSpeaker(t *testing.T, aspa bool, servers ...RPKIServer) (*BGP, func(cfg *BGPConfig)) {
	b, se, _ := softBGP(t, &PolicyConfig{}, NeighborConfig{LocalRole: roleProvider})
	b.rpki = &rpkiMgr{caches: map[string]*rpkiCacheRun{}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	apply := func(cfg *BGPConfig) {
		b.mu.Lock()
		c := *b.cfg
		c.RPKIServers, c.ASPAValidate = cfg.RPKIServers, cfg.ASPAValidate
		b.cfg = &c
		b.mu.Unlock()
		b.syncRPKI(ctx, cfg)
	}
	apply(&BGPConfig{RPKIServers: servers, ASPAValidate: aspa})
	b.handleUpdate(se, &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	return b, apply
}

func rpkiStates(b *BGP) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.dests[prefixNLRI(pfx("10.1.0.0/16"))]
	if d == nil {
		return "-"
	}
	return d.best.validation + "/" + d.best.aspa
}

func TestRTRVersionFallback(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		max           byte
		deny          string
		aspa          bool
		queries, want string
	}{
		{2, "", true, "2", "valid/valid"},
		{2, "", false, "1", "valid/"}, // as before: ASPA off asks for version 1
		{1, "error", true, "21", "valid/unknown"},
		{1, "close", true, "21", "valid/unknown"},
		{1, "answer", true, "21", "valid/unknown"},
		{0, "error", true, "20", "valid/unknown"},
		{0, "close", true, "210", "valid/unknown"},
		{0, "answer", false, "10", "valid/"},
	} {
		f := newRTRCache(t, c.max, c.deny)
		b, _ := rtrSpeaker(t, c.aspa, f.server(1))
		waitFor(t, 5*time.Second, "state "+c.want, func() bool { return rpkiStates(b) == c.want })
		q, errs := f.seen()
		if q != c.queries {
			t.Errorf("%+v: queries in versions %s", c, q)
		}
		if c.deny == "answer" && (len(errs) != 1 || errs[0] != rtrUnexpectedVer) {
			t.Errorf("%+v: errors reported to the cache %v", c, errs)
		}
		st := b.RPKIStatus()
		if s := st.Servers[0]; s.Version != int(q[len(q)-1]-'0') || s.State != "synchronized" || st.VRPs != 1 || st.ASPAEnabled != c.aspa {
			t.Errorf("%+v: %+v", c, st)
		}
	}
}

func TestRTRASPALive(t *testing.T) {
	t.Parallel()
	f := newRTRCache(t, 2, "")
	b, apply := rtrSpeaker(t, false, f.server(1))
	wait := func(want string) {
		t.Helper()
		waitFor(t, 5*time.Second, "state "+want+", now "+rpkiStates(b), func() bool { return rpkiStates(b) == want })
	}
	wait("valid/")
	// ASPA is turned on: the same cache is asked again in version 2, and origin validation
	// never stops meanwhile
	stop, gap := make(chan struct{}), make(chan string, 1)
	go func() {
		defer close(gap)
		for {
			select {
			case <-stop:
				return
			default:
				b.mu.Lock()
				v := b.rov(prefixNLRI(pfx("10.1.0.0/16")), pathAttrsOf(aspaFrom, 100))
				b.mu.Unlock()
				if v != "valid" {
					gap <- v
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()
	on := &BGPConfig{RPKIServers: []RPKIServer{f.server(1)}, ASPAValidate: true}
	apply(on)
	b.reimport() // reconfigure does this
	b.handleUpdate(sessionOf(b, "10.0.0.2"), &bgpUpdateMsg{Attrs: pathAttrsOf(aspaFrom, 100), NLRI: []netip.Prefix{pfx("10.1.0.0/16")}})
	wait("valid/valid")
	close(stop)
	if v, bad := <-gap; bad {
		t.Errorf("origin validation was %q while the version changed", v)
	}
	f.set(func() { f.aspas = aspaTable{100: {7}} })
	wait("valid/invalid")

	// a second cache of the same preference: the union of the providers
	g := newRTRCache(t, 2, "")
	on.RPKIServers = append(on.RPKIServers, g.server(1))
	apply(on)
	wait("valid/valid")
	if st, _ := b.ASPAStatus(map[string][]string{"customer": {"100"}}); len(st.Records) != 1 || !reflect.DeepEqual(st.Records[0].Providers, []uint32{7, aspaFrom}) {
		t.Fatalf("%+v", st)
	}
	// it goes away for good: only the first counts again
	on.RPKIServers = on.RPKIServers[:1]
	apply(on)
	wait("valid/invalid")

	// a fatal protocol error ends the use of its data, and the cache is told
	f.set(func() { f.broken = true })
	wait("not-found/unknown")
	waitFor(t, 5*time.Second, "error report", func() bool { _, e := f.seen(); return len(e) == 1 && e[0] == rtrBadType })
}

func sessionOf(b *BGP, addr string) *session {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.sessions {
		if s.peer.addr == ip(addr) {
			return s
		}
	}
	return nil
}

// A cache that restarts is used again in seconds: its Retry Interval, 600 s with StayRTR,
// is not for a lost connection. After an error report it counts.
func TestRTRReconnectsAfterRestart(t *testing.T) {
	t.Parallel()
	f := newRTRCache(t, 1, "error")
	b, _ := rtrSpeaker(t, false, f.server(1))
	wait := func(want string) {
		t.Helper()
		waitFor(t, 10*time.Second, "state "+want+", now "+rpkiStates(b), func() bool { return rpkiStates(b) == want })
	}
	wait("valid/")
	f.mu.Lock()
	f.vrps = map[netip.Prefix]uint32{pfx("10.1.0.0/16"): 7} // nobody is told
	f.mu.Unlock()
	f.drop()
	wait("invalid/")
	f.mu.Lock()
	f.vrps, f.forgets = map[netip.Prefix]uint32{pfx("10.1.0.0/16"): 100}, true
	f.mu.Unlock()
	f.drop()
	wait("valid/")
	for err, want := range map[error]bool{io.EOF: false, &rtrReported{code: rtrNoData}: true, &rtrError{rtrCorrupt, "", nil}: true,
		fmt.Errorf("dial: %w", net.ErrClosed): false} {
		if rtrAnswered(err) != want {
			t.Errorf("%v: %v", err, !want)
		}
	}
}

// A cache that was restarted several times and is back must not be left waiting for the time
// the earlier restarts added up to: meanwhile a less preferred cache, or none, is in use.
func TestRTRBackoff(t *testing.T) {
	const retry, ms = 10 * time.Minute, time.Millisecond
	var w rtrBackoff
	want := func(what string, got, exp time.Duration) {
		t.Helper()
		if got != exp {
			t.Fatalf("%s: waits %v, want %v", what, got, exp)
		}
	}
	for _, exp := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		want("unreachable", w.next(ms, retry, false, false, false), exp*time.Second)
	}
	want("back, with a new session", w.next(ms, retry, false, true, true), time.Second)
	want("ends right after each answer", w.next(ms, retry, true, false, false), time.Minute)
	want("again a new session: once a second at most", w.next(ms, retry, false, true, true), time.Second)
	want("sends records, then something malformed", w.next(ms, retry, true, true, true), time.Minute)
	want("refuses us", w.next(ms, retry, false, true, false), retry)
	want("worked longer than the last wait", w.next(61*time.Second, retry, true, false, false), time.Second)
	want("then lost", w.next(ms, retry, false, false, false), 2*time.Second)
	want("worked for five seconds", w.next(5*time.Second, retry, true, false, false), time.Second)
	want("hung without an answer for ten", w.next(10*time.Second, retry, false, false, false), 2*time.Second)
	want("a short retry interval of the cache", w.next(ms, 2*time.Second, false, false, false), 2*time.Second)
}
