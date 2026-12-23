package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Model-driven telemetry ("telemetry ietf subscription N"), see docs/telemetry.md: the
// router sends what a filter selects of its YANG data (yang_lib.go), at a period or when it
// changes, to receivers it connects to (telemetry_send.go) and to clients of the RESTCONF
// event stream (server-sent events, RFC 8040 section 6).
//
// One goroutine per subscription builds the data. It never waits for a receiver: every
// receiver and stream has a short queue, and a message that does not fit is dropped and
// counted. After a drop, an on-change receiver is sent everything again instead of a
// difference it could not apply.
//
// On-change works by looking once a second and comparing. A value that changes and changes
// back in between is not seen.
// ============================================================================

const (
	telMaxSubs      = 32
	telMaxReceivers = 4 // per subscription
	telMaxStreams   = 8 // all together
	telQueue        = 16
	telQueueBytes   = 16 << 20
	telMaxMessage   = 8 << 20
	telWatchEvery   = time.Second
)

// TelemetrySub is "telemetry ietf subscription N".
type TelemetrySub struct {
	ID       int    `json:"id"`
	Encoding string `json:"encoding,omitempty"` // encode-kvgpb or encode-json
	Filter   string `json:"filter_xpath,omitempty"`
	Stream   string `json:"stream,omitempty"` // yang-push
	// Period is "update-policy periodic N" in hundredths of a second; OnChange is
	// "update-policy on-change".
	Period        int                 `json:"period,omitempty"`
	OnChange      bool                `json:"on_change,omitempty"`
	SourceAddress string              `json:"source_address,omitempty"`
	SourceVRF     string              `json:"source_vrf,omitempty"`
	Receivers     []TelemetryReceiver `json:"receivers,omitempty"`
}

// TelemetryReceiver is "receiver ip address A PORT protocol P [profile TRUSTPOINT] [path /P]".
type TelemetryReceiver struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`          // grpc-tcp, grpc-tls, http or https
	Profile  string `json:"profile,omitempty"` // trustpoint whose CA signed the receiver's certificate
	Path     string `json:"path,omitempty"`    // http and https (default /)
}

var telProtocols = []string{"grpc-tcp", "grpc-tls", "http", "https"}

func (s *TelemetrySub) streamName() string { return fmt.Sprintf("subscription-%d", s.ID) }

func (r TelemetryReceiver) grpc() bool { return strings.HasPrefix(r.Protocol, "grpc") }
func (r TelemetryReceiver) tls() bool  { return r.Protocol == "grpc-tls" || r.Protocol == "https" }

// validateTelemetry refuses what cannot be written as commands. A subscription that lacks
// something, or whose filter this version does not know, loads and is shown as invalid.
func (c *Config) validateTelemetry() error {
	if len(c.Telemetry) > telMaxSubs {
		return fmt.Errorf("telemetry: at most %d subscriptions", telMaxSubs)
	}
	seen := map[int]bool{}
	for _, s := range c.Telemetry {
		what := fmt.Sprintf("telemetry ietf subscription %d", s.ID)
		switch {
		case s.ID < 1 || s.ID > 2147483647:
			return fmt.Errorf("%s: the number must be 1 to 2147483647", what)
		case seen[s.ID]:
			return fmt.Errorf("%s: there twice", what)
		case s.Encoding != "" && s.Encoding != "encode-kvgpb" && s.Encoding != "encode-json":
			return fmt.Errorf("%s: encoding must be encode-kvgpb or encode-json", what)
		case s.Stream != "" && s.Stream != "yang-push":
			return fmt.Errorf("%s: the only stream is yang-push", what)
		case s.Period != 0 && (s.Period < 100 || s.Period > 360_000_00):
			return fmt.Errorf("%s: the period must be 100 to 36000000 hundredths of a second", what)
		case s.Period != 0 && s.OnChange:
			return fmt.Errorf("%s: periodic or on-change, not both", what)
		case strings.ContainsAny(s.Filter, "\r\n") || strings.TrimSpace(s.Filter) != s.Filter:
			return fmt.Errorf("%s: the filter must be one line", what)
		case len(s.Receivers) > telMaxReceivers:
			return fmt.Errorf("%s: at most %d receivers", what, telMaxReceivers)
		case strings.ContainsAny(s.SourceVRF, " \t\r\n"):
			return fmt.Errorf("%s: source-vrf %q", what, s.SourceVRF)
		}
		seen[s.ID] = true
		if s.SourceAddress != "" {
			if a, err := netip.ParseAddr(s.SourceAddress); err != nil || a.Zone() != "" {
				return fmt.Errorf("%s: source-address %q is not an address", what, s.SourceAddress)
			}
		}
		for i, r := range s.Receivers {
			a, err := netip.ParseAddr(r.Address)
			switch {
			case err != nil || a.Zone() != "":
				return fmt.Errorf("%s: receiver %q is not an address", what, r.Address)
			case r.Port < 1 || r.Port > 65535:
				return fmt.Errorf("%s: receiver port %d", what, r.Port)
			case !slices.Contains(telProtocols, r.Protocol):
				return fmt.Errorf("%s: receiver protocol must be one of %s", what, strings.Join(telProtocols, ", "))
			case r.Profile != "" && (!r.tls() || strings.ContainsAny(r.Profile, " \t\r\n")):
				return fmt.Errorf("%s: profile names the trustpoint of a TLS receiver", what)
			case r.Path != "" && (r.grpc() || !strings.HasPrefix(r.Path, "/") || strings.ContainsFunc(r.Path, func(c rune) bool { return c <= ' ' || c > '~' }) || strings.HasSuffix(r.Path, "?")):
				return fmt.Errorf("%s: path is the URL path of an http or https receiver, such as /telemetry", what)
			}
			for _, o := range s.Receivers[:i] {
				if o.Address == r.Address && o.Port == r.Port {
					return fmt.Errorf("%s: receiver %s port %d is there twice", what, r.Address, r.Port)
				}
			}
		}
	}
	return nil
}

// usesTelemetryProfile reports whether a receiver uses a trustpoint.
func (c *Config) usesTelemetryProfile(name string) bool {
	return slices.ContainsFunc(c.Telemetry, func(s TelemetrySub) bool {
		return slices.ContainsFunc(s.Receivers, func(r TelemetryReceiver) bool { return r.Profile == name })
	})
}

// ---------------------------------------------------------------- engine

// telMessage is one update in one encoding.
type telMessage struct {
	json []byte
	gpb  [][]byte
	full bool // everything, not a difference
}

func (m *telMessage) size() int {
	n := len(m.json)
	for _, g := range m.gpb {
		n += len(g)
	}
	return n
}

// telSink is a receiver or an event stream with its queue.
type telSink struct {
	gpb   bool
	ch    chan *telMessage
	bytes atomic.Int64
	lost  bool // an update was dropped: the next one must be whole (the worker's own)
	// resync is the same from the delivery: what was sent may not have arrived
	resync atomic.Bool
	st     telSinkState
}

type telSinkState struct {
	mu        sync.Mutex
	State     string
	Since     time.Time
	LastError string
	Sent      uint64
	SentBytes uint64
	Dropped   uint64
}

func newTelSink(gpb bool) *telSink {
	return &telSink{gpb: gpb, ch: make(chan *telMessage, telQueue), lost: true, st: telSinkState{State: "Connecting", Since: time.Now()}}
}

func (k *telSink) set(state string, err error) {
	k.st.mu.Lock()
	defer k.st.mu.Unlock()
	if k.st.State != state {
		k.st.State, k.st.Since = state, time.Now()
	}
	if err != nil {
		k.st.LastError = err.Error()
	}
}

// offer queues a message or drops it; it never waits.
func (k *telSink) offer(m *telMessage) bool {
	n := int64(m.size())
	if k.bytes.Load()+n > telQueueBytes {
		k.drop()
		return false
	}
	k.bytes.Add(n)
	select {
	case k.ch <- m:
		return true
	default:
		k.bytes.Add(-n)
		k.drop()
		return false
	}
}

func (k *telSink) drop() {
	k.st.mu.Lock()
	k.st.Dropped++
	k.st.mu.Unlock()
}

// done accounts for a message taken out of the queue.
func (k *telSink) done(m *telMessage, sent int) {
	k.bytes.Add(-int64(m.size()))
	k.st.mu.Lock()
	if sent > 0 {
		k.st.Sent++
		k.st.SentBytes += uint64(sent)
	} else {
		k.st.Dropped++
	}
	k.st.mu.Unlock()
}

// telWorker runs one subscription.
type telWorker struct {
	cfg    TelemetrySub
	node   string
	filter *telFilter
	bad    string // why it cannot run
	recv   []*telSink
	wake   chan struct{} // a new stream wants its first update
	stop   context.CancelFunc

	mu      sync.Mutex
	streams map[*telSink]bool
	updates uint64
	skipped uint64
	took    time.Duration
	lastErr string
}

type telEngine struct {
	mu      sync.Mutex
	subs    map[int]*telWorker
	data    *yangData
	streams int
	coll    atomic.Uint64
}

var telemetry = &telEngine{subs: map[int]*telWorker{}}

// configure starts, stops and replaces subscriptions; one that did not change goes on.
func (e *telEngine) configure(ctx context.Context, c *Config, data func() *yangData) {
	e.mu.Lock()
	defer e.mu.Unlock()
	want := map[int]TelemetrySub{}
	for _, s := range c.Telemetry {
		want[s.ID] = s
	}
	node := chHostname(c)
	for id, w := range e.subs {
		if s, ok := want[id]; !ok || !reflect.DeepEqual(s, w.cfg) || w.node != node {
			w.stop()
			delete(e.subs, id)
		}
	}
	if len(want) == 0 {
		e.data = nil
		return
	}
	if e.data == nil {
		e.data = data()
	}
	for id, s := range want {
		if e.subs[id] == nil {
			e.subs[id] = e.start(ctx, s, node, e.data)
		}
	}
}

func (e *telEngine) start(ctx context.Context, s TelemetrySub, node string, data *yangData) *telWorker {
	ctx, cancel := context.WithCancel(ctx)
	w := &telWorker{cfg: s, node: node, stop: cancel, wake: make(chan struct{}, 1), streams: map[*telSink]bool{}}
	f, err := parseTelFilter(s.Filter)
	switch {
	case s.Filter == "":
		w.bad = "no filter xpath"
	case err != nil:
		w.bad = "filter xpath: " + err.Error()
	case s.Period == 0 && !s.OnChange:
		w.bad = "no update-policy"
	}
	for _, r := range s.Receivers {
		k := newTelSink(r.grpc())
		w.recv = append(w.recv, k)
		if r.grpc() && s.Encoding == "encode-json" || !r.grpc() && s.Encoding == "encode-kvgpb" {
			k.set("Invalid", fmt.Errorf("%s does not carry %s", r.Protocol, s.Encoding))
			k.ch = nil
		}
	}
	if w.bad != "" {
		for _, k := range w.recv {
			k.set("Invalid", nil)
		}
		return w
	}
	w.filter = f
	for i, r := range s.Receivers {
		if w.recv[i].ch != nil {
			go telDeliver(ctx, w.recv[i], s, r)
		}
	}
	go w.run(ctx, e, data)
	return w
}

// sinks are the receivers and streams in use.
func (w *telWorker) sinks() []*telSink {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*telSink
	for _, k := range w.recv {
		if k.ch != nil {
			out = append(out, k)
		}
	}
	for k := range w.streams {
		out = append(out, k)
	}
	return out
}

func (w *telWorker) run(ctx context.Context, e *telEngine, data *yangData) {
	every := telWatchEvery
	if !w.cfg.OnChange {
		every = time.Duration(w.cfg.Period) * 10 * time.Millisecond
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var last *yData // what the receivers have, on change
	joined := false // only a new stream waits, not the period's receivers
	for {
		last = w.update(e, data, last, joined)
		joined = false
		select {
		case <-ctx.Done():
			w.mu.Lock()
			for k := range w.streams {
				close(k.ch) // ends the client's request
			}
			clear(w.streams)
			w.bad = "stopped"
			w.mu.Unlock()
			return
		case <-t.C:
		case <-w.wake:
			joined = true
		}
	}
}

// update builds the data once and offers it to everybody, or only to who has nothing yet.
func (w *telWorker) update(e *telEngine, data *yangData, last *yData, joined bool) (now *yData) {
	sinks := w.sinks()
	if len(sinks) == 0 {
		return nil
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("telemetry: update failed", "subscription", w.cfg.ID, "panic", p)
			now = last
		}
	}()
	start := time.Now()
	fail := func(err error) *yData {
		w.mu.Lock()
		w.lastErr, w.skipped = err.Error(), w.skipped+1
		w.mu.Unlock()
		return last
	}
	root, err := data.build(data.r.config(), true, yMasked15, w.filter.want(), "")
	if err != nil {
		return fail(err)
	}
	at := time.Now()
	now = w.filter.pick(root)
	if now == nil {
		now = &yData{N: yangSchemaOf().root}
	}
	var edits []telEdit
	if w.cfg.OnChange && last != nil {
		edits = telDiff(last, now)
	}
	// one message for each encoding: once queued, it is read by the receivers' goroutines
	// and never changed
	type kind struct{ full, gpb bool }
	ready := map[kind]*telMessage{}
	message := func(full, gpb bool) *telMessage {
		if m := ready[kind{full, gpb}]; m != nil {
			return m
		}
		m := &telMessage{full: full}
		switch {
		case gpb:
			var rows []telRow
			if full {
				rows = telRows(now, "", nil)
			}
			for _, ed := range edits {
				if !full && ed.op != "delete" { // the format has no way to say that something is gone
					rows = append(rows, telPathRows(ed.path)...)
				}
			}
			m.gpb = telGPB(w.node, w.cfg.ID, e.coll.Add(1), start, at, rows)
		case full:
			m.json = telPush(w.cfg.ID, at, now)
		default:
			m.json = telChange(w.cfg.ID, e.coll.Add(1), at, edits)
		}
		ready[kind{full, gpb}] = m
		return m
	}
	sent := false
	for _, k := range sinks {
		full := !w.cfg.OnChange || k.resync.Swap(false) || k.lost || last == nil
		if !full && len(edits) == 0 || joined && !w.cfg.OnChange && !k.lost {
			continue
		}
		m := message(full, k.gpb)
		if k.gpb && len(m.gpb) == 0 { // nothing selected, or only removals
			k.lost = false
			continue
		}
		if m.size() > telMaxMessage {
			fail(fmt.Errorf("the update is larger than %d MB: narrow the filter", telMaxMessage>>20))
			k.lost = true
			continue
		}
		k.lost, sent = !k.offer(m), true
	}
	w.mu.Lock()
	w.took = time.Since(start)
	if sent {
		w.updates++
	}
	w.mu.Unlock()
	return now
}

// telPathRows are the rows of a changed element, with the keys above it.
func telPathRows(path []*yData) []telRow {
	var keys []*yData
	name := ""
	for i, d := range path[1 : len(path)-1] {
		if i == 0 {
			name = d.N.Mod + ":" + d.N.Name
		} else {
			name += "/" + d.N.Name
		}
		for _, k := range d.Kids {
			if d.N.isKey(k.N) {
				keys = append(keys, k)
			}
		}
	}
	return telRows(path[len(path)-1], name, keys)
}

// ---------------------------------------------------------------- event streams

// serveStream is GET /restconf/streams/subscription-N: the subscription's updates as
// server-sent events, until the client goes, falls behind for good or loses its login.
func (e *telEngine) serveStream(w http.ResponseWriter, req *http.Request, name string) error {
	e.mu.Lock()
	var sub *telWorker
	for _, s := range e.subs {
		if s.cfg.streamName() == name {
			sub = s
		}
	}
	e.mu.Unlock()
	if sub == nil {
		return yErr(404, "invalid-value", "", "no such stream: a \"telemetry ietf subscription N\" is the stream subscription-N")
	}
	if req.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		return nil
	}
	k := newTelSink(false)
	e.mu.Lock()
	sub.mu.Lock()
	var refuse *yError
	switch {
	case sub.bad != "":
		refuse = yErr(409, "operation-failed", "", "the subscription does not run: %s", sub.bad)
	case e.streams >= telMaxStreams:
		refuse = yErr(503, "resource-denied", "", "%d event streams are open, which is the most", telMaxStreams)
	default:
		e.streams++
		sub.streams[k] = true
	}
	sub.mu.Unlock()
	e.mu.Unlock()
	if refuse != nil {
		return refuse
	}
	defer func() {
		e.mu.Lock()
		e.streams--
		e.mu.Unlock()
		sub.mu.Lock()
		delete(sub.streams, k)
		sub.mu.Unlock()
	}()
	select {
	case sub.wake <- struct{}{}:
	default:
	}
	sess, _ := req.Context().Value(aaaSessKey{}).(*aaaSession)
	login := telemetryLogins.Load()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{}) // it lasts as long as the client wants
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	write := func(s string) error {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.WriteString(w, s); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}
	if write(": "+name+"\n\n") != nil {
		return nil
	}
	alive := time.NewTicker(20 * time.Second)
	defer alive.Stop()
	for {
		text := ": alive\n\n"
		select {
		case <-req.Context().Done():
			return nil
		case <-alive.C:
		case m, ok := <-k.ch:
			if !ok {
				return nil // the subscription changed or went
			}
			text = "data: " + strings.ReplaceAll(string(m.json), "\n", "\ndata: ") + "\n\n"
			k.done(m, len(m.json))
		}
		// a login that was ended ("clear line"), or users that changed: log in again
		if telemetryLogins.Load() != login || sess != nil && aaaRT.ended(sess) {
			return nil
		}
		if write(text) != nil {
			return nil
		}
	}
}

// telemetryLogins changes when users or access classes do, and ends the event streams.
var telemetryLogins atomic.Uint64

// ended reports whether a session was closed.
func (rt *aaaRuntime) ended(s *aaaSession) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !s.closed {
		s.Last = rt.now() // an open stream is a session in use
	}
	return s.closed
}

// ---------------------------------------------------------------- status

type TelemetryReceiverStatus struct {
	Address   string    `json:"address"`
	Port      int       `json:"port"`
	Protocol  string    `json:"protocol"`
	Profile   string    `json:"profile,omitempty"`
	State     string    `json:"state"`
	Since     time.Time `json:"since"`
	Sent      uint64    `json:"messages_sent"`
	SentBytes uint64    `json:"bytes_sent"`
	Dropped   uint64    `json:"messages_dropped"`
	LastError string    `json:"last_error,omitempty"`
}

type TelemetryStatus struct {
	ID            int                       `json:"id"`
	State         string                    `json:"state"` // Valid or Invalid
	Reason        string                    `json:"reason,omitempty"`
	Encoding      string                    `json:"encoding,omitempty"`
	Filter        string                    `json:"filter_xpath,omitempty"`
	Period        int                       `json:"period,omitempty"`
	OnChange      bool                      `json:"on_change,omitempty"`
	SourceAddress string                    `json:"source_address,omitempty"`
	SourceVRF     string                    `json:"source_vrf,omitempty"`
	StreamClients int                       `json:"stream_clients"`
	Updates       uint64                    `json:"updates"`
	Failed        uint64                    `json:"updates_failed"`
	BuildMS       int64                     `json:"last_build_ms"`
	LastError     string                    `json:"last_error,omitempty"`
	Receivers     []TelemetryReceiverStatus `json:"receivers"`
}

func (e *telEngine) status() []TelemetryStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []TelemetryStatus{}
	for _, w := range e.subs {
		w.mu.Lock()
		s := TelemetryStatus{ID: w.cfg.ID, State: "Valid", Reason: w.bad, Encoding: w.cfg.Encoding, Filter: w.cfg.Filter, Period: w.cfg.Period, OnChange: w.cfg.OnChange,
			SourceAddress: w.cfg.SourceAddress, SourceVRF: w.cfg.SourceVRF, StreamClients: len(w.streams), Updates: w.updates, Failed: w.skipped,
			BuildMS: w.took.Milliseconds(), LastError: w.lastErr, Receivers: []TelemetryReceiverStatus{}}
		w.mu.Unlock()
		if s.Reason != "" {
			s.State = "Invalid"
		}
		for i, r := range w.cfg.Receivers {
			k := w.recv[i]
			k.st.mu.Lock()
			s.Receivers = append(s.Receivers, TelemetryReceiverStatus{Address: r.Address, Port: r.Port, Protocol: r.Protocol, Profile: r.Profile, State: k.st.State, Since: k.st.Since,
				Sent: k.st.Sent, SentBytes: k.st.SentBytes, Dropped: k.st.Dropped, LastError: k.st.LastError})
			k.st.mu.Unlock()
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b TelemetryStatus) int { return a.ID - b.ID })
	return out
}
