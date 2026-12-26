package main

// The RPKI-to-Router protocol, router side: version 2 (draft-ietf-sidrops-8210bis-31,
// which adds ASPA records), version 1 (RFC 8210) and version 0 (RFC 6810).
//
// Version 2 is asked for only when BGP uses ASPA ("bgp rpki aspa ..."); otherwise the
// session starts with version 1, as it always did. A cache that does not speak the
// version asked for either says so (Error Report 4, with its own version, or an answer in
// it), which steps down at once, or it just closes the connection. A cache that restarts
// does that too, so a close is believed only as far as rtrVersions says. Every connection
// starts from the top again. Records become visible to BGP only at End of Data.
//
// A connection starts with a Reset Query (RFC 8210, section 8.1): after a Serial Query a
// cache that restarted would report another Session ID, and then its data must be flushed
// at once (section 5.1). This way the old data is in use, until it expires, while the new
// data arrives.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net"
	"strings"
	"time"
)

const rtrMaxVersion = 2

// PDU types.
const (
	rtrSerialNotify  = 0
	rtrSerialQuery   = 1
	rtrResetQuery    = 2
	rtrCacheResponse = 3
	rtrIPv4          = 4
	rtrIPv6          = 6
	rtrEndOfData     = 7
	rtrCacheReset    = 8
	rtrRouterKey     = 9
	rtrErrorReport   = 10
	rtrASPA          = 11
)

// Error codes.
const (
	rtrCorrupt          = 0
	rtrInternal         = 1
	rtrNoData           = 2
	rtrBadVersion       = 4
	rtrBadType          = 5
	rtrUnknownRecord    = 6
	rtrDuplicate        = 7
	rtrUnexpectedVer    = 8
	rtrASPAProviderList = 9
	rtrRestart          = 12
	rtrShutdown         = 13
)

var rtrErrorText = map[uint16]string{rtrCorrupt: "corrupt data", rtrInternal: "internal error", rtrNoData: "no data available",
	3: "invalid request", rtrBadVersion: "unsupported protocol version", rtrBadType: "unsupported PDU type",
	rtrUnknownRecord: "withdrawal of unknown record", rtrDuplicate: "duplicate announcement", rtrUnexpectedVer: "unexpected protocol version",
	rtrASPAProviderList: "ASPA provider list error", 10: "transport failure", 11: "ordering error", rtrRestart: "cache restart", rtrShutdown: "cache shutdown"}

// rtrError is an error in what the cache sent, which it is told about.
type rtrError struct {
	code uint16
	text string
	pdu  []byte // the erroneous PDU, nil when none is to blame
}

func (e *rtrError) Error() string { return e.text }

// rtrReported is an Error Report from the cache.
type rtrReported struct {
	code uint16
	ver  byte
	text string
}

func (e *rtrReported) Error() string {
	s := "the cache reports: " + orStr(rtrErrorText[e.code], fmt.Sprintf("error %d", e.code))
	if e.text != "" {
		s += fmt.Sprintf(" (%q)", e.text)
	}
	return s
}

// rtrFatal says whether err ends the use of the cache's data (section 12): a fatal error
// either side reported. A lost connection does not: the data stays until it expires.
func rtrFatal(err error) bool {
	var mine *rtrError
	var theirs *rtrReported
	switch {
	case errors.As(err, &mine):
		return mine.code != rtrInternal // our own limits: keep the last complete data
	case errors.As(err, &theirs):
		return theirs.code != rtrNoData && theirs.code != rtrBadVersion && theirs.code != rtrRestart
	}
	return false
}

// errRTRStepDown: the cache did not accept this version, but perhaps a lower one.
type errRTRStepDown struct {
	to    byte
	guess bool // it only closed the connection, or was silent
	err   error
}

func (e *errRTRStepDown) Error() string { return e.err.Error() }
func (e *errRTRStepDown) Unwrap() error { return e.err }

// errRTRProbe ends a connection whose version was a guess: it is time to ask from the top.
var errRTRProbe = errors.New("asking for a newer RTR version again")

const (
	rtrProbeAfter  = 10 * time.Minute // when the first guess is checked
	rtrSilentLimit = 10 * time.Minute // when a cache that closes every connection counts as replaced
)

// rtrVersions decides which version the next connection asks for. A closed connection is
// what caches older than the protocol's version negotiation do, and also what a cache does
// that is starting. So a guess never goes below a version the cache has served, unless it
// has closed everything for a long time and none of its data is left; from a cache not known
// yet it takes two closes in a row; and the version it leads to is checked once, later.
type rtrVersions struct {
	max, ask byte
	worked   int           // the version of the last synchronization, -1 before
	closes   int           // in a row, at version ask
	silent   time.Time     // since when it has closed every connection
	guessed  bool          // ask is lower than max only because of closes
	checked  bool          // a guess was checked, with the same result
	after    time.Duration // rtrProbeAfter
}

func newRTRVersions(max byte, worked int) *rtrVersions {
	return &rtrVersions{max: max, ask: max, worked: min(worked, int(max)), after: rtrProbeAfter}
}

// probe is how long a session may last before the version is checked, 0 for ever.
func (v *rtrVersions) probe() time.Duration {
	if v.guessed && !v.checked {
		return v.after
	}
	return 0
}

// synced notes that the cache serves version ask. lost: it served a higher one before.
func (v *rtrVersions) synced() (lost bool) {
	lost = v.worked > int(v.ask)
	v.worked, v.closes, v.silent = int(v.ask), 0, time.Time{}
	return lost
}

// ended takes the end of a connection and reports whether the next one, with a lower version
// or as a probe, may follow at once. data: records of the cache are still in use.
func (v *rtrVersions) ended(err error, data bool, now time.Time) (again bool) {
	if errors.Is(err, errRTRProbe) {
		v.ask, v.guessed, v.checked, v.closes = v.max, false, true, 0
		return true
	}
	var down *errRTRStepDown
	if !errors.As(err, &down) {
		v.ask, v.guessed, v.closes, v.silent = v.max, false, 0, time.Time{}
		return false
	}
	if !down.guess {
		v.ask, v.guessed, v.closes, v.silent = down.to, false, 0, time.Time{}
		return true
	}
	if v.silent.IsZero() {
		v.silent = now
	}
	v.closes++
	switch {
	case v.worked >= 0 && int(down.to) >= v.worked: // the version it served before
	case v.worked >= 0 && (data || now.Sub(v.silent) < rtrSilentLimit):
		v.ask, v.guessed, v.closes = v.max, false, 0
		return false
	case v.worked < 0 && v.closes < 2:
		return false // once more
	}
	v.ask, v.guessed, v.closes = down.to, true, 0
	return true
}

// parseRTRError decodes an Error Report PDU.
func parseRTRError(p []byte) (*rtrReported, error) {
	bad := errors.New("malformed RTR error report")
	if len(p) < 16 {
		return nil, bad
	}
	n := uint64(binary.BigEndian.Uint32(p[8:]))
	if n > uint64(len(p)-16) {
		return nil, bad
	}
	rest := p[12+n:]
	if t := uint64(binary.BigEndian.Uint32(rest)); t != uint64(len(rest)-4) {
		return nil, bad
	}
	text := strings.ToValidUTF8(string(rest[4:min(len(rest), 4+256)]), "?")
	text = strings.TrimRight(text, "\x00") // StayRTR ends its texts as in C
	return &rtrReported{code: binary.BigEndian.Uint16(p[2:]), ver: p[0], text: text}, nil
}

func encodeRTRError(ver byte, e *rtrError) []byte {
	pdu := e.pdu[:min(len(e.pdu), 1024)]
	b := []byte{ver, rtrErrorReport}
	b = binary.BigEndian.AppendUint16(b, e.code)
	b = binary.BigEndian.AppendUint32(b, uint32(16+len(pdu)+len(e.text)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(pdu)))
	b = append(b, pdu...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(e.text)))
	return append(b, e.text...)
}

// maxASPAProviders bounds the provider entries of one cache, far above what every AS of
// the Internet registering its providers would need.
const maxASPAProviders = 5000000

// changeASPA applies an ASPA PDU (section 5.12): an announcement replaces the customer's
// record, a withdrawal removes it.
func (s *rtrState) changeASPA(p []byte) error {
	if len(p) < 12 || len(p)%4 != 0 {
		return &rtrError{rtrCorrupt, "bad ASPA PDU", p}
	}
	if !s.ownASPA {
		if s.aspa = maps.Clone(s.aspa); s.aspa == nil {
			s.aspa = aspaTable{}
		}
		s.ownASPA = true
	}
	customer := binary.BigEndian.Uint32(p[8:])
	if p[2]&1 == 0 {
		// A withdrawal has no provider list (section 5.12), but RTRTR 0.3.3 repeats the
		// record's. It means the same, so it is no reason to lose the cache's data.
		old, ok := s.aspa[customer]
		if !ok {
			return &rtrError{rtrUnknownRecord, "withdrawal of an unknown ASPA record", p}
		}
		s.providers -= len(old)
		delete(s.aspa, customer)
		return nil
	}
	provs := make([]uint32, 0, (len(p)-12)/4)
	for b := p[12:]; len(b) > 0; b = b[4:] {
		v := binary.BigEndian.Uint32(b)
		if n := len(provs); n > 0 && (v <= provs[n-1] || provs[0] == 0) {
			return &rtrError{rtrASPAProviderList, "ASPA providers out of order, repeated, or AS 0 with others", p}
		}
		provs = append(provs, v)
	}
	if len(provs) == 0 {
		return &rtrError{rtrASPAProviderList, "ASPA without providers", p}
	}
	if s.providers += len(provs) - len(s.aspa[customer]); s.providers > maxASPAProviders {
		return &rtrError{rtrInternal, "ASPA table limit", nil}
	}
	s.aspa[customer] = provs
	return nil
}

// query asks for the changes since the last serial (or for everything) and applies the
// answer. Nothing of s changes unless the answer is complete.
func (s *rtrState) query(c net.Conn, ver byte, reset bool) error {
	q := []byte{ver, rtrResetQuery, 0, 0, 0, 0, 0, 8}
	if !reset {
		q[1], q[7] = rtrSerialQuery, 12
		binary.BigEndian.PutUint16(q[2:], s.session)
		q = binary.BigEndian.AppendUint32(q, s.serial)
	}
	if _, e := c.Write(q); e != nil {
		return e
	}
	var next *rtrState // set by the Cache Response
	for {
		p, e := readRTR(c)
		if e != nil {
			return e
		}
		id := binary.BigEndian.Uint16(p[2:])
		if p[1] == rtrSerialNotify {
			if len(p) != 12 {
				return &rtrError{rtrCorrupt, "bad serial notify", p}
			}
			continue // of any version while the version is being agreed on (section 7)
		}
		if p[1] == rtrErrorReport {
			rep, e := parseRTRError(p)
			if e != nil {
				return e
			}
			return rep
		}
		if p[0] != ver {
			return &rtrError{rtrUnexpectedVer, fmt.Sprintf("RTR version %d in a version %d session", p[0], ver), p}
		}
		switch p[1] {
		case rtrCacheReset:
			if reset || next != nil || len(p) != 8 {
				return &rtrError{rtrCorrupt, "unexpected cache reset", p}
			}
			return s.query(c, ver, true)
		case rtrCacheResponse:
			if len(p) != 8 || next != nil || !reset && id != s.session {
				return &rtrError{rtrCorrupt, "bad cache response", p}
			}
			if reset {
				next = &rtrState{table: roaTable{}, ownTable: true, gen: rand.Uint64()}
				if ver >= 2 {
					next.aspa, next.ownASPA = aspaTable{}, true
				}
			} else {
				cp := *s
				next = &cp
				next.ownTable, next.ownASPA = false, false
			}
			next.session, next.ver = id, ver
		case rtrIPv4, rtrIPv6:
			if next == nil {
				return &rtrError{rtrCorrupt, "missing cache response", p}
			}
			if err := next.change(p); err != nil {
				return err
			}
		case rtrASPA:
			if ver < 2 {
				return &rtrError{rtrBadType, "ASPA record in an RTR session below version 2", p}
			}
			if next == nil {
				return &rtrError{rtrCorrupt, "missing cache response", p}
			}
			if err := next.changeASPA(p); err != nil {
				return err
			}
		case rtrRouterKey: // BGPsec router keys are not used
			if next == nil || ver == 0 || len(p) < 33 {
				return &rtrError{rtrCorrupt, "bad router key", p}
			}
		case rtrEndOfData:
			want := 24
			if ver == 0 {
				want = 12
			}
			if next == nil || len(p) != want || next.session != id {
				return &rtrError{rtrCorrupt, "bad end of data", p}
			}
			u := binary.BigEndian.Uint32
			// version 0 has no timers: the defaults of the later versions
			refresh, retry, expire := uint32(3600), uint32(600), uint32(7200)
			if ver > 0 {
				refresh, retry, expire = u(p[12:]), u(p[16:]), u(p[20:])
			}
			if refresh < 1 || refresh > 86400 || retry < 1 || retry > 7200 || expire < 600 || expire > 172800 || expire <= refresh || expire <= retry {
				return &rtrError{rtrCorrupt, "invalid RTR timers", p}
			}
			next.serial = u(p[8:])
			next.refresh = time.Second * time.Duration(refresh)
			next.retry = time.Second * time.Duration(retry)
			next.expires = time.Now().Add(time.Second * time.Duration(expire))
			if !reset && (next.ownTable || next.ownASPA) {
				next.gen = rand.Uint64()
			}
			*s = *next
			return nil
		default:
			return &rtrError{rtrBadType, fmt.Sprintf("unexpected RTR type %d", p[1]), p}
		}
	}
}

// rtrSession runs one connection to a cache, asking for the version v says.
func (b *BGP) rtrSession(ctx context.Context, addr string, s *rtrState, v *rtrVersions) (err error) {
	ver := v.ask
	d := net.Dialer{Deadline: s.deadline(10 * time.Second)}
	c, e := d.DialContext(ctx, "tcp", addr)
	if e != nil {
		return e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer func() {
		var mine *rtrError
		if errors.As(err, &mine) {
			c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			c.Write(encodeRTRError(ver, mine))
			// Closing with unread data would reset the connection, and the cache would lose
			// the report: read what it still sends, until it closes or for a second.
			if t, ok := c.(*net.TCPConn); ok {
				t.CloseWrite()
				t.SetReadDeadline(time.Now().Add(time.Second))
				io.Copy(io.Discard, t)
			}
		}
	}()
	cr := newRTRConn(c)
	var probe time.Time
	if d := v.probe(); d > 0 {
		probe = time.Now().Add(d)
	}
	for open := false; ; open = true {
		c.SetDeadline(s.deadline(rtrQueryTimeout))
		cr.n, cr.wait = 0, func() time.Time { return s.deadline(rtrQueryTimeout) }
		if e := s.query(cr, ver, !open || s.table == nil || s.ver != ver); e != nil {
			var rep *rtrReported
			var mine *rtrError
			switch reported := errors.As(e, &rep); {
			case open || ver == 0 || ctx.Err() != nil:
			case reported && rep.code == rtrBadVersion && rep.ver < ver:
				return &errRTRStepDown{rep.ver, false, e}
			case errors.As(e, &mine) && mine.code == rtrUnexpectedVer && mine.pdu[0] < ver:
				return &errRTRStepDown{mine.pdu[0], false, e} // it answered in the version it speaks
			case !reported && cr.n == 0: // closed or silent
				return &errRTRStepDown{ver - 1, true, e}
			}
			return e
		}
		if v.synced() {
			b.log.Warn("RPKI cache serves an older RTR version than before", "cache", addr, "version", ver, "aspa", len(s.aspa))
		}
		b.rpkiSynced(addr, s, nil) // bgp_rpki_multi.go
		b.log.Info("RPKI cache synchronized", "cache", addr, "version", ver, "serial", s.serial, "records", s.count, "aspa", len(s.aspa))
		// Wait for a serial notification or the regular refresh timer.
		until := s.deadline(s.refresh)
		if !probe.IsZero() && probe.Before(until) {
			until = probe
		}
		cr.wait = nil
		c.SetReadDeadline(until)
		if _, e := cr.r.Peek(1); e == nil {
			c.SetReadDeadline(s.deadline(10 * time.Second))
			p, e := readRTR(cr)
			switch {
			case e != nil:
				return e
			case p[1] == rtrErrorReport:
				rep, e := parseRTRError(p)
				if e != nil {
					return e
				}
				return rep
			case p[0] != ver:
				return &rtrError{rtrUnexpectedVer, "RTR version changed", p}
			case p[1] != rtrSerialNotify || len(p) != 12:
				return &rtrError{rtrCorrupt, "bad serial notify", p}
			}
		} else if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
			return e
		} else if !probe.IsZero() && !time.Now().Before(probe) {
			return errRTRProbe
		}
	}
}

const rtrQueryTimeout = 3 * time.Minute // without a byte of an answer

// rtrConn is a connection to a cache, read through a buffer: a table has hundreds of
// thousands of records of 20 octets.
type rtrConn struct {
	net.Conn
	r    *bufio.Reader
	n    int              // octets read
	wait func() time.Time // the read deadline, moved while data arrives; nil: as it is
}

func newRTRConn(c net.Conn) *rtrConn {
	cr := &rtrConn{Conn: c}
	cr.r = bufio.NewReaderSize(rtrRaw{cr}, 1<<16)
	return cr
}

func (c *rtrConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type rtrRaw struct{ c *rtrConn }

func (r rtrRaw) Read(p []byte) (int, error) {
	if r.c.wait != nil {
		r.c.Conn.SetReadDeadline(r.c.wait())
	}
	n, err := r.c.Conn.Read(p)
	r.c.n += n
	return n, err
}

// How long to wait after a connection that failed or was lost, doubled each time.
const (
	rtrReconnectMin = time.Second
	rtrReconnectMax = time.Minute
)

// rtrBackoff decides how long to wait before the next connection to a cache.
type rtrBackoff struct{ lost time.Duration } // the wait after the next lost connection

// next returns the wait after a connection that was held for some time and ended. synced: it
// brought records; refused: the cache is there and will not serve us.
func (w *rtrBackoff) next(held, retry time.Duration, synced, refused bool) time.Duration {
	// It worked in between, unless it ends right after each answer: then the waits still grow.
	if held > rtrReconnectMax || synced && held > w.lost {
		w.lost = rtrReconnectMin
	}
	if refused {
		return retry
	}
	d := min(retry, max(w.lost, rtrReconnectMin))
	w.lost = min(2*max(w.lost, rtrReconnectMin), rtrReconnectMax)
	return d
}

// rtrRefused tells the errors after which the cache's Retry Interval counts, often ten
// minutes. A cache that restarts is back in seconds: it closes the connection, says so, has
// no data yet, or finds that our session is not its own.
func rtrRefused(err error) bool {
	var rep *rtrReported
	var mine *rtrError
	switch {
	case errors.As(err, &mine):
		return mine.code != rtrCorrupt
	case errors.As(err, &rep):
		switch rep.code {
		case rtrCorrupt, rtrNoData, rtrRestart, rtrShutdown:
			return false
		}
		return true
	}
	return false
}

// runRTR keeps a session to one cache. s holds data an earlier session of the same cache
// left behind, or nothing.
func (b *BGP) runRTR(ctx context.Context, addr string, s rtrState, maxVer byte) {
	if s.retry == 0 {
		s.retry = 30 * time.Second
	}
	worked := -1
	if s.table != nil {
		worked = int(s.ver)
	}
	v := newRTRVersions(maxVer, worked)
	var back rtrBackoff
	for ctx.Err() == nil {
		start, before, asked := time.Now(), s.expires, v.ask
		err := b.rtrSession(ctx, addr, &s, v)
		held, synced := time.Since(start), s.expires != before
		if ctx.Err() != nil {
			return
		}
		if v.ended(err, s.table != nil, time.Now()) {
			b.log.Info("RPKI cache: trying another RTR version", "cache", addr, "version", asked, "next", v.ask, "reason", err)
			continue
		}
		b.log.Warn("RPKI cache unavailable", "cache", addr, "error", err)
		if rtrFatal(err) && s.table != nil {
			b.log.Warn("RPKI data dropped after a fatal protocol error", "cache", addr)
			s = rtrState{retry: s.retry}
		}
		b.rpkiSynced(addr, &s, err)
		wait := back.next(held, s.retry, synced, rtrRefused(err))
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(s.deadline(wait))):
		}
		if s.table != nil && !time.Now().Before(s.expires) {
			b.log.Warn("RPKI data expired", "cache", addr)
			s = rtrState{retry: 30 * time.Second}
			b.rpkiSynced(addr, &s, fmt.Errorf("data expired"))
		}
	}
}
