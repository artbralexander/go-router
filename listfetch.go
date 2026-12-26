package main

// ============================================================================
// Lists that the router fetches from a URL on a schedule: address lists for the
// firewall (addrlist.go) and, with the same engine, any other list of lines.
//
// The engine knows nothing of the contents. A listJob brings a parser and a function
// that puts a good list into use. The engine fetches (listGet), decides whether the new
// document may replace the list in use, keeps the last good document on disk, and
// schedules the next fetch.
//
// What may replace the list in use. A document is refused, and the list in use stays,
// when it cannot be fetched whole, is larger than max-size, does not parse, is empty, or
// has fewer than shrink-limit percent of the entries in use. A refused document is
// remembered by its ETag, so that asking again costs nothing.
//
// The copy on disk (listCopyDir) is the document as it was fetched, compressed, after a line
// of JSON with its origin. It is read before the network is up, and again when the way
// the list is read changes. A copy fetched from another URL is not used at boot.
//
// Schedule: every refresh seconds, 10 % more or less; after a failure 10 s, 20 s, 40 s...
// up to an hour or the refresh time, each shortened by a random part, so that the
// routers of a network that comes back do not all ask at once. Retry-After is obeyed.
// ============================================================================

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ListSource is where a list comes from and how it is fetched.
type ListSource struct {
	URL         string    `json:"url,omitempty"`
	Refresh     int       `json:"refresh,omitempty"`      // seconds between fetches (default 21600)
	MaxSize     int       `json:"max_size,omitempty"`     // megabytes, uncompressed (default 32)
	ShrinkLimit *int      `json:"shrink_limit,omitempty"` // percent of the entries in use a new list must have (default 50, 0: any)
	Auth        *ListAuth `json:"auth,omitempty"`
	TrustPoint  string    `json:"trustpoint,omitempty"` // CA certificates that verify the server
	VRF         string    `json:"vrf,omitempty"`
	SourceIface string    `json:"source_interface,omitempty"`
}

// ListAuth is what the server asks for. Type bearer: Secret is the token; basic: Name is
// the user; header and query: Name is the header or the URL parameter.
type ListAuth struct {
	Type   string `json:"type"`
	Name   string `json:"name,omitempty"`
	Secret string `json:"secret"`
}

const (
	listDefRefresh = 21600
	listMinRefresh = 300
	listMaxRefresh = 2592000
	listDefMaxSize = 32
	listMaxMaxSize = 256
	listDefShrink  = 50
	// a list this small may shrink freely: a few entries come and go
	listShrinkMin = 20

	listBackoffMin = 10 * time.Second
	listBackoffMax = time.Hour
	// a document that was refused is not asked for again before this
	listRefusedWait = 5 * time.Minute
)

// listCopyDir holds the last good copies; tests replace it.
var listCopyDir = "/var/lib/bgprouter/lists"

func (s *ListSource) refresh() time.Duration {
	if s.Refresh == 0 {
		return listDefRefresh * time.Second
	}
	return time.Duration(s.Refresh) * time.Second
}

func (s *ListSource) maxBytes() int64 {
	if s.MaxSize == 0 {
		return listDefMaxSize << 20
	}
	return int64(s.MaxSize) << 20
}

func (s *ListSource) shrink() int {
	if s.ShrinkLimit == nil {
		return listDefShrink
	}
	return *s.ShrinkLimit
}

func validHTTPToken(s string) bool {
	return s != "" && len(s) <= 100 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r))
	})
}

func (s *ListSource) validate(c *Config) error {
	if s.URL != "" {
		u, err := url.Parse(s.URL)
		switch {
		case err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.Hostname() == "":
			return fmt.Errorf("url %q: must be http:// or https:// with a host", listURLText(s.URL))
		case u.User != nil:
			return fmt.Errorf("url: no user or password in the URL; use \"authentication basic\"")
		case strings.ContainsFunc(s.URL, func(r rune) bool { return r <= ' ' || r == 0x7f }) || len(s.URL) > 2000:
			return fmt.Errorf("url: spaces or control characters, or longer than 2000")
		}
	}
	if s.Refresh != 0 && (s.Refresh < listMinRefresh || s.Refresh > listMaxRefresh) {
		return fmt.Errorf("refresh %d: %d-%d seconds", s.Refresh, listMinRefresh, listMaxRefresh)
	}
	if s.MaxSize < 0 || s.MaxSize > listMaxMaxSize {
		return fmt.Errorf("max-size %d: 1-%d megabytes", s.MaxSize, listMaxMaxSize)
	}
	if n := s.shrink(); n < 0 || n > 100 {
		return fmt.Errorf("shrink-limit %d: 0-100 percent", n)
	}
	if a := s.Auth; a != nil {
		switch a.Type {
		case "bearer":
			if a.Name != "" {
				return fmt.Errorf("authentication bearer has no name")
			}
		case "basic":
			if a.Name == "" || strings.ContainsAny(a.Name, ": \t") {
				return fmt.Errorf("authentication basic: bad user name %q", a.Name)
			}
		case "header", "query":
			if !validHTTPToken(a.Name) {
				return fmt.Errorf("authentication %s: bad name %q", a.Type, a.Name)
			}
		default:
			return fmt.Errorf("authentication %q: bearer, basic, header or query", a.Type)
		}
		if a.Secret == "" || len(a.Secret) > 4096 || strings.ContainsFunc(a.Secret, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return fmt.Errorf("authentication %s: bad secret", a.Type)
		}
	}
	if s.TrustPoint != "" && c.trustPoint(s.TrustPoint) == nil {
		return fmt.Errorf("trustpoint %s is not configured", s.TrustPoint)
	}
	if s.VRF != "" && validName(s.VRF) != nil {
		return fmt.Errorf("vrf %q: bad VRF name", s.VRF)
	}
	if s.SourceIface != "" {
		return validIfname(s.SourceIface)
	}
	return nil
}

// listURLText is a URL for logs and status: a query may hold a key.
func listURLText(raw string) string {
	base, _, cut := strings.Cut(raw, "?")
	if cut {
		return base + "?..."
	}
	return base
}

// ---------------------------------------------------------------------------
// fetching

// listDoc is a server's answer.
type listDoc struct {
	NotModified  bool
	Body         []byte
	ETag         string
	LastModified string
}

// listHTTPError is an answer other than a list. RetryAfter is what the server asks for.
type listHTTPError struct {
	Status     string
	RetryAfter time.Duration
}

func (e *listHTTPError) Error() string { return "HTTP " + e.Status }

var errListTooLarge = errors.New("larger than max-size")

// listFetchTimeout bounds one fetch, slow links included.
var listFetchTimeout = 5 * time.Minute

// listGet fetches a list. etag and modified, when not empty, make the request
// conditional. vrf is the VRF the connection leaves through.
func listGet(ctx context.Context, src ListSource, vrf, etag, modified string) (*listDoc, error) {
	u, err := url.Parse(src.URL)
	if err != nil {
		return nil, errors.New("bad URL")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if src.TrustPoint != "" {
		if tc.RootCAs, err = pkiRoots(src.TrustPoint); err != nil {
			return nil, err
		}
	}
	tr := &http.Transport{DialContext: listDialer(vrf, src.SourceIface), TLSClientConfig: tc, TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second, Proxy: nil, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	host := u.Host
	cl := &http.Client{Transport: tr, Timeout: listFetchTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// the referring URL may hold a key
		req.Header.Del("Referer")
		switch {
		case len(via) >= 5:
			return errors.New("more than 5 redirects")
		case via[0].URL.Scheme == "https" && req.URL.Scheme != "https":
			return errors.New("redirect from https to " + req.URL.Scheme)
		}
		if a := src.Auth; a != nil && req.URL.Host != host {
			req.Header.Del("Authorization")
			if a.Type == "header" {
				req.Header.Del(a.Name)
			}
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, errors.New("bad URL")
	}
	req.Header.Set("User-Agent", "bgprouter")
	req.Header.Set("Accept", "*/*")
	if a := src.Auth; a != nil {
		switch a.Type {
		case "bearer":
			req.Header.Set("Authorization", "Bearer "+a.Secret)
		case "basic":
			req.SetBasicAuth(a.Name, a.Secret)
		case "header":
			req.Header.Set(a.Name, a.Secret)
		case "query":
			q := req.URL.Query()
			q.Set(a.Name, a.Secret)
			req.URL.RawQuery = q.Encode()
		}
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := cl.Do(req)
	if err != nil {
		// url.Error repeats the URL, which may hold a key
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, io.EOF) {
			err = errors.New("the server closed the connection without an answer")
		}
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && (etag != "" || modified != ""):
		return &listDoc{NotModified: true}, nil
	case resp.StatusCode != http.StatusOK:
		return nil, &listHTTPError{Status: resp.Status, RetryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	body, err := readLimited(resp.Body, src.maxBytes())
	if err != nil {
		return nil, fmt.Errorf("reading the list: %w", err)
	}
	if gz := bytes.HasPrefix(body, []byte{0x1f, 0x8b}); !gz && !resp.Uncompressed && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 &&
		resp.ProtoMajor == 1 && len(body) > 0 && !strings.ContainsRune("\n}]", rune(body[len(body)-1])) {
		// nothing but the closed connection says that this is the end
		return nil, errors.New("the connection was closed in the middle of a line")
	}
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b { // a .gz file
		if body, err = gunzipLimited(body, src.maxBytes()); err != nil {
			return nil, fmt.Errorf("reading the compressed list: %w", err)
		}
	}
	return &listDoc{Body: body, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errListTooLarge
	}
	return b, nil
}

func gunzipLimited(b []byte, limit int64) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return readLimited(z, limit)
}

// retryAfter reads the header: seconds or a date. At most a day is obeyed.
func retryAfter(s string, now time.Time) time.Duration {
	var d time.Duration
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		d = time.Duration(min(max(n, 0), 86400)) * time.Second
	} else if t, err := http.ParseTime(s); err == nil {
		d = t.Sub(now)
	}
	return min(max(d, 0), 24*time.Hour)
}

// listDialer connects from a VRF and with an interface's address. Names are resolved in
// the VRF, or, when that fails, with the router's own resolver.
func listDialer(vrf, iface string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a}
		} else if addrs, err = diagLookup(ctx, vrf, host); err != nil {
			if vrf != "" {
				addrs, err = diagLookup(ctx, "", host)
			}
			if err != nil {
				return nil, fmt.Errorf("cannot resolve %s", host)
			}
		}
		var last error
		for _, a := range addrs {
			a = a.Unmap()
			d := net.Dialer{Timeout: 10 * time.Second}
			if vrf != "" {
				d.Control = bindToDevice(vrf)
			}
			if iface != "" {
				src, err := sourceAddr(iface, a)
				if err != nil {
					last = fmt.Errorf("source-interface: %w", err)
					continue
				}
				d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
			}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}

// ---------------------------------------------------------------------------
// the copy on disk

// listMeta is the first line of a copy.
type listMeta struct {
	URL          string    `json:"url_sha256"` // of the URL, which may hold a key
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Fetched      time.Time `json:"fetched"`
	Sum          string    `json:"sha256"` // of the document
	// Moved: the URL was changed since, and the new one has not given a list yet
	Moved bool `json:"url_changed,omitempty"`
}

func listHash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func listFile(kind, name string) string { return filepath.Join(listCopyDir, kind+"-"+name+".list") }

func writeListFile(kind, name string, m listMeta, body []byte) error {
	var b bytes.Buffer
	head, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b.Write(append(head, '\n'))
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	z.Write(body)
	if err := z.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(listCopyDir, 0o700); err != nil {
		return err
	}
	return atomicWriteFile(listFile(kind, name), b.Bytes(), 0o600)
}

// readListFile returns a copy, its origin and when the server last confirmed it (the
// file's time).
func readListFile(kind, name string) (m listMeta, body []byte, checked time.Time, err error) {
	f, err := os.Open(listFile(kind, name))
	if err != nil {
		return m, nil, checked, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil {
		checked = st.ModTime()
	}
	r := bufio.NewReader(f)
	line, err := r.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &m)
	}
	if err == nil {
		var z *gzip.Reader
		if z, err = gzip.NewReader(r); err == nil {
			body, err = readLimited(z, listMaxMaxSize<<20)
		}
	}
	if err == nil && listHash(body) != m.Sum {
		err = errors.New("checksum mismatch")
	}
	if err != nil {
		return m, nil, checked, fmt.Errorf("the saved copy is damaged: %w", err)
	}
	return m, body, checked, nil
}

// cleanListFiles removes the copies of lists that are not configured.
func cleanListFiles(kind string, names []string) {
	files, _ := filepath.Glob(filepath.Join(listCopyDir, kind+"-*.list"))
	for _, f := range files {
		n := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), kind+"-"), ".list")
		if !slices.Contains(names, n) {
			_ = os.Remove(f)
		}
	}
}

// ---------------------------------------------------------------------------
// the engine

// listContent is a parsed document.
type listContent struct {
	Entries  int      // entries read
	Skipped  int      // lines that are no entry
	BadLine  string   // the first of them
	Warnings []string // what the operator should know
	Mixed    bool     // the format holds much that is no entry: skipped lines are normal
	Data     any
}

// check refuses a document that does not look like a list of the kind expected: an error
// page or another format.
func (c *listContent) check() error {
	if c.Skipped > 0 && c.Entries == 0 || !c.Mixed && c.Skipped > 10 && c.Skipped*10 > c.Entries+c.Skipped {
		return fmt.Errorf("%d of %d lines are no entries (first: %q): another format, or not a list", c.Skipped, c.Entries+c.Skipped, c.BadLine)
	}
	return nil
}

// badEntry counts a line that is no entry.
func (c *listContent) badEntry(s string) {
	if c.Skipped++; c.Skipped == 1 {
		c.BadLine = strings.ToValidUTF8(s[:min(len(s), 60)], "?")
	}
}

// listJob is one configured list.
type listJob struct {
	Name  string
	Src   ListSource
	VRF   string // the VRF to connect from
	Key   string // how the document is read: another key reads the saved copy again
	parse func(body []byte) (listContent, error)
	apply func(name string, c listContent) // puts a list into use; must not call the engine
}

type listState struct {
	job  listJob
	gen  int // counts the changes of job
	busy bool
	// the list in use, and the listJob.Key it was read with
	loaded  bool
	key     string
	content listContent // without Data
	meta    listMeta
	bytes   int
	from    string // "server" or "saved copy"
	// the last document seen, in use or refused
	etag, modified string
	refused        string
	// the schedule
	next       time.Time
	force      bool
	asked      int // counts refresh calls
	fails      int
	lastTry    time.Time
	lastOK     time.Time // the server gave or confirmed the list in use
	lastChange time.Time
	err        string
	ok, failed uint64
}

// listEngine runs the lists of one kind.
type listEngine struct {
	kind string // names the files and the log lines: "address"
	what string // "address list"
	// use serialises what changes the list in use (taken before mu): a fetch that ends
	// while the configuration changes must not put a list read the old way into use
	use  sync.Mutex
	mu   sync.Mutex
	st   map[string]*listState
	wake chan struct{}
	seq  int
	sem  chan struct{}
	// every minute, without locks
	tick func()

	get func(ctx context.Context, src ListSource, vrf, etag, modified string) (*listDoc, error)
	now func() time.Time
}

func newListEngine(kind, what string) *listEngine {
	return &listEngine{kind: kind, what: what, st: map[string]*listState{}, wake: make(chan struct{}, 1), sem: make(chan struct{}, 2),
		get: listGet, now: time.Now}
}

func (e *listEngine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

// configure takes the configured lists. New ones are read from disk before it returns, so
// that the ruleset loaded next has them.
func (e *listEngine) configure(jobs []listJob) {
	type load struct {
		s    *listState
		job  listJob
		gen  int
		boot bool
	}
	var loads []load
	e.use.Lock()
	e.mu.Lock()
	names := map[string]bool{}
	for _, j := range jobs {
		names[j.Name] = true
		s := e.st[j.Name]
		if s == nil {
			s = &listState{job: j}
			e.seq++
			s.gen = e.seq
			e.st[j.Name] = s
			loads = append(loads, load{s, j, s.gen, true})
			continue
		}
		old := s.job
		s.job = j
		fetchChanged := jsonOf(old.Src) != jsonOf(j.Src) || old.VRF != j.VRF
		if !fetchChanged && old.Key == j.Key {
			continue
		}
		e.seq++
		s.gen = e.seq
		if old.Src.URL != j.Src.URL {
			// the old list stays in use until the new server has given one
			s.etag, s.modified, s.refused = "", "", ""
			if s.loaded && s.meta.URL != "" {
				s.meta.URL, s.meta.ETag, s.meta.LastModified, s.meta.Moved = listHash([]byte(j.Src.URL)), "", "", true
				if m, body, _, err := readListFile(e.kind, j.Name); err == nil && m.Sum == s.meta.Sum {
					if err := writeListFile(e.kind, j.Name, s.meta, body); err != nil {
						slog.Warn(e.what+": cannot save the copy", "name", j.Name, "err", err)
					}
				}
			}
			s.next, s.fails, s.lastOK = e.now(), 0, time.Time{}
		} else if old.Src.Refresh != j.Src.Refresh && s.fails == 0 && !s.lastOK.IsZero() {
			s.next = s.lastOK.Add(j.Src.refresh())
		}
		if jsonOf(old.Src.Auth) != jsonOf(j.Src.Auth) || old.Src.TrustPoint != j.Src.TrustPoint || old.VRF != j.VRF ||
			old.Src.SourceIface != j.Src.SourceIface || old.Src.shrink() != j.Src.shrink() || old.Src.MaxSize != j.Src.MaxSize {
			if s.err != "" || s.refused != "" { // the change may have cured it
				s.etag, s.modified, s.refused = s.meta.ETag, s.meta.LastModified, ""
				s.next, s.fails = e.now(), 0
			}
		}
		if old.Key != j.Key {
			if s.refused != "" || !s.loaded {
				s.etag, s.modified, s.refused = "", "", ""
				s.next, s.fails = e.now(), 0
			}
			loads = append(loads, load{s, j, s.gen, false})
		}
	}
	for n := range e.st {
		if !names[n] {
			// its saved copy goes at the next start: a rollback may bring the list back
			delete(e.st, n)
		}
	}
	e.mu.Unlock()
	e.use.Unlock()
	for _, l := range loads {
		e.load(l.s, l.job, l.gen, l.boot)
	}
	e.poke()
}

// load reads a list's saved copy.
func (e *listEngine) load(s *listState, j listJob, gen int, boot bool) {
	m, body, checked, err := readListFile(e.kind, j.Name)
	if err == nil && m.URL != listHash([]byte(j.Src.URL)) {
		err = os.ErrNotExist // of another list
	}
	var c listContent
	if err == nil {
		c, err = parseList(j, body)
	}
	e.use.Lock()
	defer e.use.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.gen != gen || e.st[j.Name] != s {
		return
	}
	now := e.now()
	if err == nil {
		e.mu.Unlock()
		j.apply(j.Name, c)
		e.mu.Lock()
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn(e.what+": cannot use the saved copy", "name", j.Name, "err", err)
			s.err = err.Error()
		}
		s.etag, s.modified, s.next = "", "", now
		return
	}
	c.Data = nil
	s.loaded, s.key, s.content, s.meta, s.bytes = true, j.Key, c, m, len(body)
	if !boot {
		return
	}
	s.from, s.lastOK, s.lastChange, s.etag, s.modified = "saved copy", checked, m.Fetched, m.ETag, m.LastModified
	s.next = checked.Add(j.Src.refresh())
	if s.next.Before(now) || checked.After(now.Add(time.Minute)) { // due, or the clock was wrong: soon, but not all routers at once
		s.next = now.Add(time.Duration(rand.Int64N(int64(20 * time.Second))))
	}
	slog.Info(e.what+": using the saved copy", "name", j.Name, "entries", c.Entries, "fetched", m.Fetched.Format(time.RFC3339))
}

// parseList runs the job's parser; a panic is an error.
func parseList(j listJob, body []byte) (c listContent, err error) {
	defer recoverInput("list "+j.Name, &err)
	if c, err = j.parse(body); err == nil {
		err = c.check()
	}
	return c, err
}

// run fetches the lists that are due until ctx ends.
func (e *listEngine) run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	lastTick := e.now()
	for {
		now := e.now()
		next := now.Add(time.Minute)
		e.mu.Lock()
		for _, s := range e.st {
			switch {
			case s.busy || s.job.Src.URL == "":
			case !s.next.After(now):
				s.busy = true
				wg.Add(1)
				go func() {
					defer wg.Done()
					select {
					case e.sem <- struct{}{}: // a few at a time: each holds a document in memory
						e.fetch(ctx, s)
						<-e.sem
					case <-ctx.Done():
					}
					e.mu.Lock()
					s.busy = false
					e.mu.Unlock()
					e.poke()
				}()
			case s.next.Before(next):
				next = s.next
			}
		}
		e.mu.Unlock()
		if e.tick != nil && now.Sub(lastTick) >= time.Minute {
			lastTick = now
			e.tick()
		}
		t := time.NewTimer(max(next.Sub(now), 10*time.Millisecond))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-e.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// backoff is the wait after the nth failure in a row.
func listBackoff(n int, src ListSource) time.Duration {
	d := min(listBackoffMax, src.refresh())
	if n < 12 {
		d = min(d, listBackoffMin<<(n-1))
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// fetch gets one list and puts it into use if it may replace the one there.
func (e *listEngine) fetch(ctx context.Context, s *listState) {
	e.mu.Lock()
	j, gen, force, asked := s.job, s.gen, s.force, s.asked
	s.force = false
	etag, modified := s.etag, s.modified
	s.lastTry = e.now()
	e.mu.Unlock()
	if force {
		etag, modified = "", ""
	}
	doc, err := e.get(ctx, j.Src, j.VRF, etag, modified)
	if ctx.Err() != nil {
		return
	}
	var c listContent
	sum := ""
	refused := ""
	if err == nil && !doc.NotModified {
		sum = listHash(doc.Body)
		if c, err = parseList(j, doc.Body); err != nil {
			refused = err.Error()
		}
	}

	e.use.Lock()
	defer e.use.Unlock()
	e.mu.Lock()
	if s.gen != gen || e.st[j.Name] != s { // changed meanwhile: configure has planned the next fetch
		s.force = s.force || force
		e.mu.Unlock()
		return
	}
	now := e.now()
	// somebody asked for the list while this fetch was running: its document may be from
	// before what they want to have, and it was not forced if they force. Once more at once.
	again := func() {
		if s.asked != asked {
			s.next = now
		}
	}
	if refused == "" && err == nil && !doc.NotModified && !force {
		refused = shrinkCheck(s, c, j.Src.shrink(), s.loaded && !s.meta.Moved)
	}
	if err != nil && refused == "" { // not fetched
		wait := listBackoff(s.fails+1, j.Src)
		var he *listHTTPError
		if errors.As(err, &he) {
			wait = max(wait, he.RetryAfter)
		}
		e.failed(s, err.Error(), now.Add(wait))
		again()
		e.mu.Unlock()
		return
	}
	if refused == "" && doc.NotModified {
		refused = s.refused // still the document refused before
	}
	if refused != "" {
		if doc != nil && !doc.NotModified {
			s.etag, s.modified = doc.ETag, doc.LastModified
		}
		s.refused = refused
		e.failed(s, "refused: "+refused, now.Add(max(listRefusedWait, listBackoff(s.fails+1, j.Src))))
		again()
		e.mu.Unlock()
		return
	}
	recovered := s.err != ""
	s.ok++
	s.refused, s.err, s.fails, s.lastOK, s.from = "", "", 0, now, "server"
	d := j.Src.refresh()
	s.next = now.Add(d - d/10 + time.Duration(rand.Int64N(int64(d/5)+1)))
	again()
	if doc.NotModified || s.loaded && sum == s.meta.Sum && s.key == j.Key && !s.meta.Moved {
		if !doc.NotModified {
			s.etag, s.modified = doc.ETag, doc.LastModified
		}
		_ = os.Chtimes(listFile(e.kind, j.Name), now, now)
		if recovered {
			slog.Info(e.what+": the server answers again; the list has not changed", "name", j.Name)
		}
		e.mu.Unlock()
		return
	}
	// in use first, then in the status, then on disk: a large copy takes seconds to write.
	// e.use keeps configure away meanwhile
	e.mu.Unlock()
	j.apply(j.Name, c)
	e.mu.Lock()
	before := s.content.Entries
	s.meta = listMeta{URL: listHash([]byte(j.Src.URL)), ETag: doc.ETag, LastModified: doc.LastModified, Fetched: now, Sum: sum}
	s.etag, s.modified = doc.ETag, doc.LastModified
	newWarn := !slices.Equal(s.content.Warnings, c.Warnings)
	s.loaded, s.key, s.bytes, s.lastChange, s.content = true, j.Key, len(doc.Body), now, c
	s.content.Data = nil
	meta := s.meta
	e.mu.Unlock()

	if err := writeListFile(e.kind, j.Name, meta, doc.Body); err != nil {
		slog.Warn(e.what+": cannot save a copy; a restart would start without the list", "name", j.Name, "err", err)
	}
	slog.Info(e.what+" updated", "name", j.Name, "entries", c.Entries, "before", before, "skipped", c.Skipped)
	if newWarn {
		for _, w := range c.Warnings {
			slog.Warn(e.what+": "+w, "name", j.Name)
		}
	}
}

// shrinkCheck says why a parsed document may not replace the list in use.
func shrinkCheck(s *listState, c listContent, limit int, same bool) string {
	switch {
	case limit == 0:
	case c.Entries == 0:
		return "the list is empty (shrink-limit 0 accepts it)"
	case same && s.content.Entries >= listShrinkMin && c.Entries*100 < s.content.Entries*limit:
		return fmt.Sprintf("only %d entries instead of %d (less than shrink-limit %d %%)", c.Entries, s.content.Entries, limit)
	}
	return ""
}

// failed records a failure. The first of a kind is logged as a warning.
func (e *listEngine) failed(s *listState, why string, next time.Time) {
	log := slog.Debug
	if why != s.err {
		log = slog.Warn
	}
	use := "the list in use stays"
	if !s.loaded {
		use = "no list was ever loaded: it matches nothing"
	}
	log(e.what+": fetch failed; "+use, "name", s.job.Name, "url", listURLText(s.job.Src.URL), "err", why, "next", next.Sub(e.now()).Round(time.Second))
	s.fails++
	s.failed++
	s.err, s.next = why, next
}

// refresh asks for a list now ("" every one). force takes any list that parses, however
// small, and fetches it whole.
func (e *listEngine) refresh(name string, force bool) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for k, s := range e.st {
		if name != "" && k != name || s.job.Src.URL == "" {
			continue
		}
		s.next, s.force, s.fails = e.now(), s.force || force, 0
		s.asked++
		n++
	}
	if n == 0 {
		return 0, fmt.Errorf("no %s %s with a url", e.what, name)
	}
	e.poke()
	return n, nil
}

func (e *listEngine) stop() {
	e.mu.Lock()
	e.st = map[string]*listState{}
	e.mu.Unlock()
}

// ListStatus is a list's state for the show commands and the API.
type ListStatus struct {
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	State      string   `json:"state"` // ok, stale, never loaded, fetching, no url
	Entries    int      `json:"entries"`
	Skipped    int      `json:"skipped,omitempty"`
	BadLine    string   `json:"first_skipped,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
	Bytes      int      `json:"bytes,omitempty"`
	From       string   `json:"from,omitempty"`
	LastTry    string   `json:"last_try,omitempty"`
	LastOK     string   `json:"last_success,omitempty"`
	LastChange string   `json:"last_change,omitempty"`
	NextIn     int      `json:"next_in_seconds"`
	Error      string   `json:"error,omitempty"`
	Fetches    uint64   `json:"fetches"`
	Failures   uint64   `json:"failures"`
}

func (e *listEngine) status(name string) ListStatus {
	st := ListStatus{Name: name, State: "never loaded"}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.st[name]
	if s == nil {
		return st
	}
	ts := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Format(time.RFC3339)
	}
	st.URL, st.Entries, st.Skipped, st.BadLine, st.Warnings = listURLText(s.job.Src.URL), s.content.Entries, s.content.Skipped, s.content.BadLine, s.content.Warnings
	st.Bytes, st.From, st.Error, st.Fetches, st.Failures = s.bytes, s.from, s.err, s.ok, s.failed
	st.LastTry, st.LastOK, st.LastChange = ts(s.lastTry), ts(s.lastOK), ts(s.lastChange)
	switch {
	case s.job.Src.URL == "":
		st.State = "no url"
	case s.busy:
		st.State = "fetching"
	case s.loaded && s.err != "":
		st.State = "stale"
	case s.loaded:
		st.State = "ok"
	}
	if st.State != "no url" {
		st.NextIn = max(0, int(s.next.Sub(e.now()).Seconds()))
	}
	return st
}
