package main

// Logging (docs/system.md#logging): one slog handler feeds every destination, each
// with its own severity: the console (the daemon's standard error, which the
// service manager writes to /var/log/bgprouter.log), the buffer "show logging"
// reads, remote syslog servers (RFC 5424 over UDP, or TCP with octet counting,
// RFC 6587; from a VRF and a source interface), and a persistent file with rotation.
// "logging level SUBSYSTEM LEVEL" generates more (or less) for one part of the router.

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LoggingConfig is "logging ...".
type LoggingConfig struct {
	Hosts         []SyslogHost      `json:"hosts,omitempty"`
	Trap          string            `json:"trap,omitempty"`           // severity sent to hosts (default informational)
	BufferedSize  int               `json:"buffered_size,omitempty"`  // bytes kept for "show logging" (default 262144)
	BufferedLevel string            `json:"buffered_level,omitempty"` // default debugging
	Console       string            `json:"console,omitempty"`        // severity on standard error (default informational)
	Source        string            `json:"source_interface,omitempty"`
	Facility      string            `json:"facility,omitempty"` // local0-local7 (default local7)
	Persistent    *LogPersistent    `json:"persistent,omitempty"`
	Levels        map[string]string `json:"levels,omitempty"` // subsystem (bgp, ospf, dhcp, ...) -> severity generated
}

// SyslogHost is "logging host ADDRESS|NAME [vrf V] [transport udp|tcp [port N]]".
type SyslogHost struct {
	Host      string `json:"host"`
	VRF       string `json:"vrf,omitempty"`
	Transport string `json:"transport,omitempty"` // udp (default), tcp or tls (RFC 5425)
	Port      int    `json:"port,omitempty"`      // default 514, 6514 for tls
	// CAFile verifies a TLS server instead of the system roots (PEM, on the router)
	CAFile string `json:"ca_file,omitempty"`
	// TrustPoint verifies the server with a trustpoint's CA certificates and presents
	// its certificate as a client certificate (pki.go)
	TrustPoint string `json:"trustpoint,omitempty"`
}

// defaultPort is the server's port when none is configured.
func (h SyslogHost) defaultPort() int {
	if h.Transport == "tls" {
		return 6514
	}
	return 514
}

// LogPersistent is "logging persistent [url PATH] [size BYTES] [filesize BYTES]".
type LogPersistent struct {
	Path     string `json:"path,omitempty"`     // directory (default /var/log/bgprouter)
	Size     int    `json:"size,omitempty"`     // all files together (default 10 MB)
	FileSize int    `json:"filesize,omitempty"` // one file before it rotates (default 1 MB)
}

const (
	defaultLogBuffer   = 256 << 10
	defaultPersistDir  = "/var/log/bgprouter"
	defaultPersistSize = 10 << 20
	defaultPersistFile = 1 << 20
)

// logLevels are the IOS severities. The router logs at four of them: errors (3),
// warnings (4), informational (6) and debugging (7).
var logLevels = []string{"emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging"}

// parseLogLevel accepts a severity name or number and returns the lowest slog level
// that reaches it.
func parseLogLevel(s string) (slog.Level, error) {
	n := slices.Index(logLevels, s)
	if n < 0 {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || v > 7 {
			return 0, fmt.Errorf("unknown severity %q (0-7 or %s)", s, strings.Join(logLevels, ", "))
		}
		n = v
	}
	switch {
	case n >= 7:
		return slog.LevelDebug, nil
	case n == 6:
		return slog.LevelInfo, nil
	case n >= 4:
		return slog.LevelWarn, nil
	case n == 3:
		return slog.LevelError, nil
	}
	return slog.LevelError + 4, nil // emergencies..critical: the router logs none
}

// severityOf maps a slog level to a syslog severity.
func severityOf(l slog.Level) int {
	switch {
	case l >= slog.LevelError+4:
		return 2
	case l >= slog.LevelError:
		return 3
	case l >= slog.LevelWarn:
		return 4
	case l >= slog.LevelInfo:
		return 6
	}
	return 7
}

func sevName(l slog.Level) string { return logLevels[severityOf(l)] }

var subsystemRE = func(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func (l *LoggingConfig) validate(c *Config) error {
	if l == nil {
		return nil
	}
	for _, s := range []string{l.Trap, l.BufferedLevel, l.Console} {
		if s != "" {
			if _, err := parseLogLevel(s); err != nil {
				return err
			}
		}
	}
	for k, v := range l.Levels {
		if !subsystemRE(k) {
			return fmt.Errorf("level: bad subsystem name %q", k)
		}
		if _, err := parseLogLevel(v); err != nil {
			return err
		}
	}
	if l.BufferedSize != 0 && (l.BufferedSize < 4096 || l.BufferedSize > 64<<20) {
		return fmt.Errorf("buffered: size must be 4096-67108864 bytes")
	}
	if l.Facility != "" && !regexpLocal(l.Facility) {
		return fmt.Errorf("facility must be local0 to local7")
	}
	if l.Source != "" {
		if err := validIfname(l.Source); err != nil {
			return fmt.Errorf("source-interface: %w", err)
		}
	}
	seen := map[string]bool{}
	for i := range l.Hosts {
		h := &l.Hosts[i]
		if err := checkNTPHost(h.Host); err != nil {
			return fmt.Errorf("host %q is neither an address nor a host name", h.Host)
		}
		if h.Transport == "udp" {
			h.Transport = ""
		}
		if h.Transport != "" && h.Transport != "tcp" && h.Transport != "tls" {
			return fmt.Errorf("host %s: transport must be udp, tcp or tls", h.Host)
		}
		if h.CAFile != "" && (h.Transport != "tls" || !strings.HasPrefix(h.CAFile, "/") || strings.ContainsAny(h.CAFile, " \t\"")) {
			return fmt.Errorf("host %s: ca-file needs transport tls and an absolute path", h.Host)
		}
		if h.Port == h.defaultPort() {
			h.Port = 0
		}
		if h.Port < 0 || h.Port > 65535 {
			return fmt.Errorf("host %s: bad port", h.Host)
		}
		if h.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == h.VRF }) {
			return fmt.Errorf("host %s: vrf %s is not defined", h.Host, h.VRF)
		}
		k := h.VRF + "|" + h.Host
		if seen[k] {
			return fmt.Errorf("host %s is configured twice", h.Host)
		}
		seen[k] = true
	}
	if p := l.Persistent; p != nil {
		if p.Path != "" && (!strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, " \t\n") || path.Clean(p.Path) != p.Path || p.Path == "/") {
			return fmt.Errorf("persistent: url must be an absolute directory path")
		}
		if p.FileSize != 0 && (p.FileSize < 4096 || p.FileSize > 1<<30) {
			return fmt.Errorf("persistent: filesize must be 4096-1073741824 bytes")
		}
		if p.Size != 0 && (p.Size < max(p.FileSize, 4096)*2 || p.Size > 4<<30) {
			return fmt.Errorf("persistent: size must hold at least two files and at most 4 GB")
		}
	}
	return nil
}

func regexpLocal(s string) bool {
	return len(s) == 6 && strings.HasPrefix(s, "local") && s[5] >= '0' && s[5] <= '7'
}

// ---------------------------------------------------------------- the handler

// logSettings is what the handler needs, swapped atomically on a change.
type logSettings struct {
	gen      slog.Level // generated, unless the subsystem has its own
	perSub   map[string]slog.Level
	min      slog.Level // lowest of gen and perSub
	console  slog.Level
	buffered slog.Level
	trap     slog.Level
	persist  slog.Level
	facility int
	hostname string
}

// logHub fans records out to the destinations.
type logHub struct {
	set     atomic.Pointer[logSettings]
	base    slog.Level // from the command line (-debug)
	console io.Writer
	conq    lateLog // to the console
	ring    *logRing

	mu       sync.Mutex // one record at a time through the text handler
	curLevel slog.Level
	remotes  []*syslogSender
	file     *rotFile
	counts   struct{ console, buffered, trap, persist uint64 }
}

var logs = newLogHub(os.Stderr, logBuffer)

func newLogHub(console io.Writer, ring *logRing) *logHub {
	h := &logHub{console: console, ring: ring, base: slog.LevelInfo}
	h.configure(nil, "")
	return h
}

// handler returns the slog handler of the hub, with the level from the command line.
func (h *logHub) handler(base slog.Level) slog.Handler {
	h.base = base
	h.configure(nil, "")
	inner := slog.NewTextHandler(h, &slog.HandlerOptions{Level: slog.LevelDebug - 4, ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey && len(groups) == 0 {
			if t, ok := a.Value.Any().(time.Time); ok {
				return logTimeAttr(t, h.curLevel < slog.LevelInfo) // service timestamps (log_timestamps.go)
			}
		}
		return a
	}})
	return &logHandler{hub: h, inner: inner}
}

// configure applies a logging configuration (nil: the defaults) and returns the
// remote senders it no longer needs, already stopped.
func (h *logHub) configure(l *LoggingConfig, hostname string) {
	s := &logSettings{gen: h.base, console: h.base, buffered: slog.LevelDebug - 4, trap: slog.LevelInfo, persist: slog.LevelInfo,
		facility: 23, hostname: hostname, perSub: map[string]slog.Level{}}
	if l != nil {
		lv := func(v string, d slog.Level) slog.Level {
			if v == "" {
				return d
			}
			x, _ := parseLogLevel(v)
			return x
		}
		s.console = lv(l.Console, s.console)
		s.buffered = lv(l.BufferedLevel, s.buffered)
		s.trap = lv(l.Trap, s.trap)
		s.persist = s.trap
		for k, v := range l.Levels {
			s.perSub[k] = lv(v, s.gen)
		}
		if l.Facility != "" {
			s.facility = 16 + int(l.Facility[5]-'0')
		}
	}
	s.min = s.gen
	for _, v := range s.perSub {
		s.min = min(s.min, v)
	}
	h.set.Store(s)
	size := defaultLogBuffer
	if l != nil && l.BufferedSize != 0 {
		size = l.BufferedSize
	}
	h.ring.resize(size)
}

// Write takes one formatted line from the text handler (with h.mu held).
func (h *logHub) Write(p []byte) (int, error) {
	s := h.set.Load()
	lvl := h.curLevel
	if lvl >= s.console {
		h.counts.console++
		h.conq.write(p, func(p []byte) { _, _ = h.console.Write(p) })
	}
	if lvl >= s.buffered {
		h.counts.buffered++
		_, _ = h.ring.Write(p)
	}
	line := strings.TrimRight(string(p), "\n")
	if f := eemTap.Load(); f != nil && lvl >= slog.LevelInfo { // event manager applets (eem.go)
		(*f)(line)
	}
	callHome.tapLog(lvl, line) // alerts about log lines (callhome_engine.go)
	if lvl >= s.trap && len(h.remotes) > 0 {
		h.counts.trap++
		msg := syslogMessage(s.facility*8+severityOf(lvl), time.Now().In(sysLocation()), s.hostname, line)
		for _, r := range h.remotes {
			r.enqueue(msg)
		}
	}
	if h.file != nil && lvl >= s.persist {
		h.counts.persist++
		h.file.q.write(p, h.file.write)
	}
	return len(p), nil
}

// lateLog writes log lines to something that may stop taking them: a terminal on which
// somebody pressed Ctrl-S, a pipe nobody reads, a disk that hangs. Every part of the router
// logs, most with their lock held, so nobody waits for that (late.go).
type lateLog struct {
	w    lateWriter[struct{}]
	lost int // lines there was no room for since the last one written. The hub's mu
}

const logQueue = 1000 // lines

func (l *lateLog) write(p []byte, to func([]byte)) {
	if l.w.behind(struct{}{}) >= logQueue {
		l.lost++
		return
	}
	var line []byte
	if l.lost > 0 {
		line = fmt.Appendf(nil, "level=WARN msg=\"log lines lost, the output was blocked\" lines=%d\n", l.lost)
		l.lost = 0
	}
	line = append(line, p...)
	_ = l.w.do(struct{}{}, false, func() error { to(line); return nil })
}

// logExitWait is how long the process stays for log lines on their way when it ends.
const logExitWait = time.Second

// flush waits until the console and the file have the lines written so far, or for limit: a
// console that takes nothing must not keep the router from ending.
func (h *logHub) flush(limit time.Duration) {
	t := time.NewTimer(limit)
	defer t.Stop()
	qs := []<-chan struct{}{h.conq.w.flushed()}
	if f := h.persistent(); f != nil {
		qs = append(qs, f.q.w.flushed())
	}
	for _, q := range qs {
		select {
		case <-q:
		case <-t.C:
			return
		}
	}
}

// exit is os.Exit with the last lines, which say why.
func (h *logHub) exit(code int) {
	h.flush(logExitWait)
	os.Exit(code)
}

type logHandler struct {
	hub   *logHub
	inner slog.Handler
	sub   string // subsystem from WithAttrs
}

func (l *logHandler) Enabled(_ context.Context, lv slog.Level) bool {
	return lv >= l.hub.set.Load().min || debugWanted(lv) // "debug ..." (diag_debug.go)
}

func subsystemOf(a slog.Attr) (string, bool) {
	if a.Key == "proto" || a.Key == "svc" {
		return a.Value.String(), true
	}
	return "", false
}

func (l *logHandler) Handle(ctx context.Context, r slog.Record) error {
	s := l.hub.set.Load()
	sub := l.sub
	r.Attrs(func(a slog.Attr) bool {
		if v, ok := subsystemOf(a); ok {
			sub = v
			return false
		}
		return true
	})
	gen := s.gen
	if v, ok := s.perSub[sub]; ok && sub != "" {
		gen = v
	}
	if debugging(sub) { // "debug ..." (diag_debug.go)
		gen = min(gen, slog.LevelDebug)
	}
	if r.Level < gen {
		return nil
	}
	l.hub.mu.Lock()
	defer l.hub.mu.Unlock()
	l.hub.curLevel = r.Level
	return l.inner.Handle(ctx, r)
}

func (l *logHandler) WithAttrs(as []slog.Attr) slog.Handler {
	sub := l.sub
	for _, a := range as {
		if v, ok := subsystemOf(a); ok {
			sub = v
		}
	}
	return &logHandler{hub: l.hub, inner: l.inner.WithAttrs(as), sub: sub}
}

func (l *logHandler) WithGroup(n string) slog.Handler {
	return &logHandler{hub: l.hub, inner: l.inner.WithGroup(n), sub: l.sub}
}

// syslogMessage is an RFC 5424 message. The text handler's line becomes MSG, without
// its time (the header carries it).
func syslogMessage(pri int, t time.Time, host, line string) []byte {
	if strings.HasPrefix(line, "time=") {
		if i := strings.IndexByte(line, ' '); i > 0 {
			line = line[i+1:]
		}
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	if host == "" {
		host = "-"
	}
	return fmt.Appendf(nil, "<%d>1 %s %s bgprouter %d - - %s", pri, t.Format("2006-01-02T15:04:05.000000Z07:00"), host, os.Getpid(), line)
}

// ---------------------------------------------------------------- remote syslog

// syslogSender delivers messages to one server from its own goroutine; a full queue
// drops the oldest message and counts it.
type syslogSender struct {
	cfg    SyslogHost
	source string
	q      chan []byte
	stop   context.CancelFunc
	done   chan struct{}

	sent, dropped, errors atomic.Uint64
	lastErr               atomic.Value // string
	connected             atomic.Bool
	addr                  atomic.Value // string
}

const syslogQueue = 1000

func (s *syslogSender) enqueue(m []byte) {
	for {
		select {
		case s.q <- m:
			return
		default:
		}
		select { // full: make room
		case <-s.q:
			s.dropped.Add(1)
		default:
		}
	}
}

// syslogDial opens the connection to a server; tests replace it.
var syslogDial = func(ctx context.Context, h SyslogHost, source string) (net.Conn, error) {
	addr, err := resolveIn(ctx, h.VRF, h.Host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	if h.VRF != "" {
		d.Control = bindToDevice(h.VRF)
	}
	if source != "" {
		la, err := ifaceSourceAddr(source, addr.Is6())
		if err != nil {
			return nil, err
		}
		if h.Transport == "tcp" || h.Transport == "tls" {
			d.LocalAddr = &net.TCPAddr{IP: la.AsSlice()}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: la.AsSlice()}
		}
	}
	to := netip.AddrPortFrom(addr, uint16(orInt(h.Port, h.defaultPort()))).String()
	switch h.Transport {
	case "tls":
		cfg, err := syslogTLSConfig(h)
		if err != nil {
			return nil, err
		}
		return (&tls.Dialer{NetDialer: &d, Config: cfg}).DialContext(ctx, "tcp", to)
	case "tcp":
		return d.DialContext(ctx, "tcp", to)
	}
	return d.DialContext(ctx, "udp", to)
}

func (s *syslogSender) run(ctx context.Context) {
	defer close(s.done)
	var conn net.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	backoff := time.Second
	fail := func(err error) {
		s.errors.Add(1)
		s.lastErr.Store(err.Error())
		s.connected.Store(false)
		if conn != nil {
			conn.Close()
			conn = nil
		}
	}
	for {
		var m []byte
		select {
		case <-ctx.Done():
			return
		case m = <-s.q:
		}
		for conn == nil {
			c, err := syslogDial(ctx, s.cfg, s.source)
			if err == nil {
				conn, backoff = c, time.Second
				s.connected.Store(true)
				s.addr.Store(c.RemoteAddr().String())
				break
			}
			fail(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, 30*time.Second)
		}
		out := m
		if s.cfg.Transport == "tcp" || s.cfg.Transport == "tls" {
			out = append(fmt.Appendf(nil, "%d ", len(m)), m...) // octet counting, RFC 6587 and RFC 5425
		} else if len(out) > 2048 {
			out = out[:2048]
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(out); err != nil {
			fail(err)
			s.enqueue(m) // try again on a new connection
			continue
		}
		s.sent.Add(1)
	}
}

// setRemotes replaces the senders: one that is configured the same is kept.
func (h *logHub) setRemotes(ctx context.Context, hosts []SyslogHost, source string) {
	h.mu.Lock()
	old := h.remotes
	var keep, stop []*syslogSender
	for _, r := range old {
		if slices.Contains(hosts, r.cfg) && r.source == source {
			keep = append(keep, r)
		} else {
			stop = append(stop, r)
		}
	}
	for _, hc := range hosts {
		if slices.ContainsFunc(keep, func(r *syslogSender) bool { return r.cfg == hc }) {
			continue
		}
		cctx, cancel := context.WithCancel(ctx)
		s := &syslogSender{cfg: hc, source: source, q: make(chan []byte, syslogQueue), stop: cancel, done: make(chan struct{})}
		keep = append(keep, s)
		go s.run(cctx)
	}
	h.remotes = keep
	h.mu.Unlock()
	for _, s := range stop {
		s.stop()
		<-s.done
	}
}

// ---------------------------------------------------------------- persistent file

// rotFile is a log file that rotates at a size and keeps at most total bytes.
type rotFile struct {
	q              lateLog
	mu             sync.Mutex // for what follows
	dir            string
	fileSize, size int
	f              *os.File
	n              int
	err            string
}

const persistName = "bgprouter.log"

func openRotFile(p *LogPersistent) (*rotFile, error) {
	r := &rotFile{dir: orStr(p.Path, defaultPersistDir), fileSize: orInt(p.FileSize, defaultPersistFile), size: orInt(p.Size, defaultPersistSize)}
	if err := os.MkdirAll(r.dir, 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(r.dir, persistName), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return nil, err
	}
	fi, _ := f.Stat()
	r.f = f
	if fi != nil {
		r.n = int(fi.Size())
	}
	r.catchCrash()
	return r, nil
}

// catchCrash makes the Go runtime write a panic that ends the process to the file too, after
// the lines before it. The console gets it in any case.
func (r *rotFile) catchCrash() {
	if err := debug.SetCrashOutput(r.f, debug.CrashOptions{}); err != nil {
		r.err = err.Error()
	}
}

func (r *rotFile) keep() int { return max(r.size/r.fileSize-1, 1) }

func (r *rotFile) write(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return
	}
	if r.n+len(p) > r.fileSize && r.n > 0 {
		r.rotate()
	}
	n, err := r.f.Write(p)
	r.n += n
	if err != nil {
		r.err = err.Error()
	}
}

func (r *rotFile) rotate() {
	r.f.Close()
	base := filepath.Join(r.dir, persistName)
	keep := r.keep()
	os.Remove(fmt.Sprintf("%s.%d", base, keep))
	for i := keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d", base, i+1))
	}
	os.Rename(base, base+".1")
	f, err := os.OpenFile(base, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		r.f, r.err = nil, err.Error()
		return
	}
	r.f, r.n = f, 0
	r.catchCrash()
	// files beyond what is kept now (the size was lowered)
	for i := keep + 1; ; i++ {
		if os.Remove(fmt.Sprintf("%s.%d", base, i)) != nil {
			break
		}
	}
}

func (r *rotFile) close() {
	r.q.w.flush()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		r.f.Sync()
		r.f.Close()
		r.f = nil
	}
}

// files lists the persistent files, newest first, with their sizes. Caller holds r.mu.
func (r *rotFile) files() []LogFileStatus {
	base := filepath.Join(r.dir, persistName)
	var out []LogFileStatus
	for i := 0; i <= r.keep()+1; i++ {
		p := base
		if i > 0 {
			p = fmt.Sprintf("%s.%d", base, i)
		}
		if fi, err := os.Stat(p); err == nil {
			out = append(out, LogFileStatus{Path: p, Size: fi.Size()})
		}
	}
	return out
}

// persistent is the file in use. What is done with it must not hold the hub's lock.
func (h *logHub) persistent() *rotFile {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.file
}

func (h *logHub) setFile(f *rotFile) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.file = f
}

func (h *logHub) setPersistent(p *LogPersistent) error {
	old := h.persistent()
	if old != nil && p != nil && old.dir == orStr(p.Path, defaultPersistDir) {
		old.mu.Lock()
		defer old.mu.Unlock()
		old.fileSize, old.size = orInt(p.FileSize, defaultPersistFile), orInt(p.Size, defaultPersistSize)
		return nil
	}
	if old != nil {
		h.setFile(nil)
		old.close()
	}
	if p == nil {
		return nil
	}
	f, err := openRotFile(p)
	if err != nil {
		return err
	}
	h.setFile(f)
	return nil
}

// ---------------------------------------------------------------- status

type LoggingStatus struct {
	Console        string             `json:"console"`
	ConsoleLogged  uint64             `json:"console_logged"`
	Buffered       string             `json:"buffered"`
	BufferSize     int                `json:"buffer_size"`
	BufferedLogged uint64             `json:"buffered_logged"`
	BufferBytes    int                `json:"buffer_bytes"`
	Trap           string             `json:"trap"`
	TrapLogged     uint64             `json:"trap_logged"`
	Facility       string             `json:"facility"`
	Generated      string             `json:"generated"`
	Subsystems     map[string]string  `json:"subsystems,omitempty"`
	Hosts          []SyslogHostStatus `json:"hosts"`
	Persistent     *PersistentStatus  `json:"persistent,omitempty"`
}

type SyslogHostStatus struct {
	SyslogHost
	Address   string `json:"address,omitempty"`
	Source    string `json:"source,omitempty"`
	Sent      uint64 `json:"sent"`
	Dropped   uint64 `json:"dropped"`
	Errors    uint64 `json:"errors"`
	Connected bool   `json:"connected"`
	LastError string `json:"last_error,omitempty"`
}

type PersistentStatus struct {
	Directory string          `json:"directory"`
	Size      int             `json:"size"`
	FileSize  int             `json:"filesize"`
	Logged    uint64          `json:"logged"`
	Error     string          `json:"error,omitempty"`
	Files     []LogFileStatus `json:"files"`
}

type LogFileStatus struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func (h *logHub) status() LoggingStatus {
	st, f := h.statusLocked()
	if f != nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := st.Persistent
		p.Directory, p.Size, p.FileSize, p.Error, p.Files = f.dir, f.size, f.fileSize, f.err, f.files()
	}
	return st
}

func (h *logHub) statusLocked() (LoggingStatus, *rotFile) {
	s := h.set.Load()
	h.mu.Lock()
	defer h.mu.Unlock()
	st := LoggingStatus{Console: sevName(s.console), ConsoleLogged: h.counts.console, Buffered: sevName(max(s.buffered, slog.LevelDebug)),
		BufferedLogged: h.counts.buffered, Trap: sevName(s.trap), TrapLogged: h.counts.trap, Generated: sevName(s.gen),
		Facility: fmt.Sprintf("local%d", s.facility-16), Hosts: []SyslogHostStatus{}}
	st.BufferSize, st.BufferBytes = h.ring.size()
	if len(s.perSub) > 0 {
		st.Subsystems = map[string]string{}
		for k, v := range s.perSub {
			st.Subsystems[k] = sevName(v)
		}
	}
	for _, r := range h.remotes {
		hs := SyslogHostStatus{SyslogHost: r.cfg, Source: r.source, Sent: r.sent.Load(), Dropped: r.dropped.Load(),
			Errors: r.errors.Load(), Connected: r.connected.Load()}
		if hs.Transport == "" {
			hs.Transport = "udp"
		}
		hs.Port = orInt(hs.Port, r.cfg.defaultPort())
		hs.LastError, _ = r.lastErr.Load().(string)
		hs.Address, _ = r.addr.Load().(string)
		st.Hosts = append(st.Hosts, hs)
	}
	if h.file != nil {
		st.Persistent = &PersistentStatus{Logged: h.counts.persist}
	}
	return st, h.file
}

// clear empties the buffer ("clear logging").
func (h *logHub) clear() { h.ring.clear() }

var errNoPersistent = errors.New("persistent logging is not configured")

// persistentLines returns the last n lines of the persistent files (all: n <= 0).
func (h *logHub) persistentLines(n int) ([]string, error) {
	f := h.persistent()
	if f == nil {
		return nil, errNoPersistent
	}
	f.mu.Lock()
	files := f.files()
	f.mu.Unlock()
	var lines []string
	for i := len(files) - 1; i >= 0; i-- { // oldest first
		b, err := os.ReadFile(files[i].Path)
		if err != nil {
			continue
		}
		for _, l := range bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n")) {
			if len(l) > 0 {
				lines = append(lines, string(l))
			}
		}
	}
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}
