package main

// Delivery of alerts (callhome.go): what a message says, HTTP POST to a webhook and
// e-mail over SMTP (net/smtp of the standard library for the protocol; the connection,
// VRF, source address, TLS and message format are here). Error texts end up in the log
// and in "show call-home", so they never carry a webhook's path, header or token.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// chSendTimeout bounds one attempt, name lookup included.
const chSendTimeout = 60 * time.Second

// chMessage is one message to one destination.
type chMessage struct {
	Cfg     *CallHomeConfig
	Profile CHProfile
	Kind    string // http or email
	Host    string
	Alerts  []AlertEvent
	Lost    int // alerts dropped before these
	Now     time.Time
	Test    bool
}

// worst is the most severe alert of the message.
func (m *chMessage) worst() AlertEvent {
	return slices.MinFunc(m.Alerts, func(a, b AlertEvent) int { return a.sev - b.sev })
}

// status sums the alerts up: "problem" if any is one, "recovered" if all are, else "event".
func (m *chMessage) status() string {
	all := true
	for _, a := range m.Alerts {
		if a.Status == chProblem {
			return chProblem
		}
		all = all && a.Status == chRecovered
	}
	if all {
		return chRecovered
	}
	return chEvent
}

func (m *chMessage) subject() string {
	s := m.Alerts[0].Text
	if n := len(m.Alerts); n > 1 {
		s = fmt.Sprintf("%d alerts: %s", n, m.worst().Text)
	}
	if r := []rune(s); len(r) > 120 {
		s = string(r[:117]) + "..."
	}
	return fmt.Sprintf("[%s] %s: %s", m.Host, strings.ToUpper(m.status()), s)
}

// line is an alert in a text message. The time is that of the event; how late the
// message is shows only when it is.
func (a AlertEvent) line() string {
	return fmt.Sprintf("%s %s %s: %s", a.Time.In(sysLocation()).Format("2006-01-02 15:04:05 MST"), strings.ToUpper(a.Status), a.Severity, a.Text)
}

func (m *chMessage) text() string {
	var b strings.Builder
	for _, a := range m.Alerts {
		b.WriteString(a.line())
		b.WriteByte('\n')
	}
	if m.Lost > 0 {
		fmt.Fprintf(&b, "%d earlier alerts were dropped because this destination could not be reached.\n", m.Lost)
	}
	if late := m.Now.Sub(m.Alerts[0].Time); late > 5*time.Minute && !m.Test {
		fmt.Fprintf(&b, "Sent %s, %s after the first event.\n", m.Now.In(sysLocation()).Format("2006-01-02 15:04:05 MST"), chDuration(late))
	}
	return b.String()
}

// chDocument is the JSON a webhook gets without a body template.
type chDocument struct {
	Router   string       `json:"router"`
	Time     time.Time    `json:"time"`
	Profile  string       `json:"profile"`
	Status   string       `json:"status"`
	Severity string       `json:"severity"`
	Subject  string       `json:"subject"`
	Text     string       `json:"text"`
	Dropped  int          `json:"dropped,omitempty"`
	Test     bool         `json:"test,omitempty"`
	Alerts   []AlertEvent `json:"alerts"`
}

func (m *chMessage) body() []byte {
	w := m.worst()
	if m.Profile.Body == "" {
		b, _ := json.Marshal(chDocument{Router: m.Host, Time: m.Now.UTC().Truncate(time.Second), Profile: m.Profile.Name, Status: m.status(), Severity: logLevels[w.sev],
			Subject: m.subject(), Text: m.text(), Dropped: m.Lost, Test: m.Test, Alerts: m.Alerts})
		return b
	}
	alerts, _ := json.Marshal(m.Alerts)
	return []byte(m.Profile.expandBody(map[string]string{"alerts": string(alerts), "count": strconv.Itoa(len(m.Alerts)), "group": w.Group,
		"hostname": m.Host, "object": w.Object, "severity": logLevels[w.sev], "status": m.status(), "subject": m.subject(),
		"text": strings.TrimSuffix(m.text(), "\n"), "time": m.Now.UTC().Format(time.RFC3339), "token": m.Profile.HTTP.Token}))
}

// chRefused is a server's refusal: trying again without a change does not help much.
type chRefused struct {
	err   error
	retry time.Duration // Retry-After
	final bool
}

func (r *chRefused) Error() string { return r.err.Error() }
func (r *chRefused) Unwrap() error { return r.err }

func chRefusal(err error) (final bool, retry time.Duration) {
	var r *chRefused
	if errors.As(err, &r) {
		return r.final, r.retry
	}
	return false, 0
}

func chSend(ctx context.Context, m chMessage) error {
	if m.Kind == "email" {
		return m.sendMail(ctx)
	}
	return m.scrub(m.post(ctx))
}

// hide removes the webhook's secrets, whole or a part a server would quote, from a text.
func (h *CHHTTP) hide(s string) string {
	secrets := []string{h.Path, h.Token}
	secrets = append(secrets, strings.FieldsFunc(h.Path, func(r rune) bool { return strings.ContainsRune("/?&=", r) })...)
	for _, x := range h.Headers {
		secrets = append(append(secrets, x.Value), strings.Fields(x.Value)...)
	}
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, v := range secrets {
		if len(v) > 3 {
			s = strings.ReplaceAll(s, v, redacted)
		}
	}
	return s
}

// scrub does so for an error.
func (m *chMessage) scrub(err error) error {
	if err == nil || m.Profile.HTTP == nil {
		return err
	}
	s := m.Profile.HTTP.hide(err.Error())
	if s == err.Error() {
		return err
	}
	final, retry := chRefusal(err)
	return &chRefused{err: errors.New(s), final: final, retry: retry}
}

// chDial connects to HOST:PORT from the configured VRF and source interface.
func chDial(ctx context.Context, k *CallHomeConfig, host string, port int) (net.Conn, error) {
	addr, err := resolveIn(ctx, k.VRF, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	if k.VRF != "" {
		d.Control = bindToDevice(k.VRF)
	}
	if k.Source != "" {
		la, err := ifaceSourceAddr(k.Source, addr.Is6())
		if err != nil {
			return nil, err
		}
		d.LocalAddr = &net.TCPAddr{IP: la.AsSlice()}
	}
	return d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
}

// chTestCAs is a CA the tests trust.
var chTestCAs *x509.Certificate

// chTLS verifies a server against the system's CAs and, if set, a trustpoint's.
func chTLS(k *CallHomeConfig, host string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if chTestCAs != nil {
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(chTestCAs)
	}
	if k.TrustPoint == "" {
		return cfg, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	cas, err := pkiCAs(k.TrustPoint)
	if err != nil {
		return nil, err
	}
	for _, c := range cas {
		pool.AddCert(c)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

func (m *chMessage) post(ctx context.Context) error {
	h := m.Profile.HTTP
	u, err := url.Parse(h.url())
	if err != nil {
		return errors.New("bad URL")
	}
	tc, err := chTLS(m.Cfg, u.Hostname())
	if err != nil {
		return err
	}
	tr := &http.Transport{TLSClientConfig: tc, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return chDial(ctx, m.Cfg, u.Hostname(), atoi(port))
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(m.body()))
	if err != nil {
		return errors.New("bad URL")
	}
	req.Header.Set("Content-Type", orStr(m.Profile.ContentType, "application/json"))
	req.Header.Set("User-Agent", "bgprouter")
	for _, x := range h.Headers {
		req.Header.Set(x.Name, x.Value)
	}
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		var ue *url.Error // its text has the whole URL
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	r := &chRefused{err: fmt.Errorf("HTTP %s", resp.Status), final: resp.StatusCode/100 != 5 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusRequestTimeout}
	if s := chPrintable(h.hide(string(answer))); s != "" {
		r.err = fmt.Errorf("HTTP %s: %s", resp.Status, s)
	}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
		r.retry = time.Duration(min(n, 3600)) * time.Second
	}
	return r
}

// chPrintable makes a server's answer fit for a log line.
func chPrintable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0xfffd {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160])
	}
	return s
}

// ---------------------------------------------------------------- e-mail

func (k *CallHomeConfig) serversByPriority() []CHMailServer {
	out := slices.Clone(k.MailServers)
	slices.SortStableFunc(out, func(a, b CHMailServer) int { return a.Priority - b.Priority })
	return out
}

// chSender is the From address: the configured one, or router@HOSTNAME.
func chSender(k *CallHomeConfig, host string) string {
	if k.Sender != "" {
		return k.Sender
	}
	if a := "router@" + host; chAddr(a) == nil {
		return a
	}
	return "router@localhost"
}

func (m *chMessage) sendMail(ctx context.Context) error {
	servers := m.Cfg.serversByPriority()
	if len(servers) == 0 {
		return errors.New("no mail-server is configured")
	}
	var errs []string
	final := true
	for _, s := range servers {
		// each server gets its share of the time, so that a silent one does not use it up
		sctx, cancel := context.WithTimeout(ctx, max(chSendTimeout/time.Duration(len(servers)), 10*time.Second))
		err := m.smtp(sctx, s)
		cancel()
		if err == nil {
			return nil
		}
		errs = append(errs, s.Address+": "+chClip(err.Error()))
		f, _ := chRefusal(err)
		final = final && f
	}
	return &chRefused{err: errors.New(strings.Join(errs, "; ")), final: final}
}

// chSMTPErr tells a refusal (5xx) from a failure that may pass.
func chSMTPErr(what string, err error) error {
	if err == nil {
		return nil
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return &chRefused{err: fmt.Errorf("%s: %d %s", what, te.Code, chPrintable(te.Msg)), final: te.Code/100 == 5}
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (m *chMessage) smtp(ctx context.Context, s CHMailServer) error {
	conn, err := chDial(ctx, m.Cfg, s.Address, s.port())
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	tc, err := chTLS(m.Cfg, s.Address)
	if err != nil {
		return err
	}
	if s.Secure == "tls" {
		t := tls.Client(conn, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("TLS: %w", err)
		}
		conn = t
	}
	c, err := smtp.NewClient(conn, s.Address)
	if err != nil {
		return chSMTPErr("greeting", err)
	}
	defer c.Close()
	name := m.Host
	if checkHostName(name) != nil {
		name = "localhost"
	}
	if err := c.Hello(name); err != nil {
		return chSMTPErr("EHLO", err)
	}
	if s.Secure == "" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the server does not offer STARTTLS (secure tls or none)")
		}
		if err := c.StartTLS(tc); err != nil {
			return chSMTPErr("STARTTLS", err)
		}
	}
	if s.Username != "" {
		_, mechs := c.Extension("AUTH")
		var a smtp.Auth = chLogin{s.Username, s.Password}
		if fs := strings.Fields(strings.ToUpper(mechs)); slices.Contains(fs, "PLAIN") || !slices.Contains(fs, "LOGIN") {
			a = chPlain{s.Username, s.Password}
		}
		if err := c.Auth(a); err != nil {
			return chSMTPErr("login", err)
		}
	}
	from := chSender(m.Cfg, m.Host)
	if err := c.Mail(from); err != nil {
		return chSMTPErr("sender "+from, err)
	}
	accepted := 0
	var refused error
	for _, to := range m.Profile.Email {
		if err := c.Rcpt(to); err != nil {
			refused = chSMTPErr("recipient "+to, err)
			continue
		}
		accepted++
	}
	if accepted == 0 { // some of several refused: the others still get it
		return refused
	}
	w, err := c.Data()
	if err != nil {
		return chSMTPErr("DATA", err)
	}
	if _, err := w.Write(m.mail(from)); err != nil {
		return chSMTPErr("DATA", err)
	}
	if err := w.Close(); err != nil {
		return chSMTPErr("message", err)
	}
	_ = c.Quit()
	if refused != nil {
		slog.Warn(chSelf+" a recipient was refused, the others got the message", "profile", m.Profile.Name, "err", refused)
	}
	return nil
}

// chPlain and chLogin authenticate (RFC 4616, and LOGIN for servers that have nothing
// else). They refuse a connection without TLS; validation already does.
type chPlain struct{ user, pass string }

func (a chPlain) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("no password without encryption")
	}
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a chPlain) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected challenge")
	}
	return nil, nil
}

type chLogin struct{ user, pass string }

func (a chLogin) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("no password without encryption")
	}
	return "LOGIN", nil, nil
}

func (a chLogin) Next(challenge []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(string(challenge)), "user") {
		return []byte(a.user), nil
	}
	return []byte(a.pass), nil
}

// mail is the message with its headers.
func (m *chMessage) mail(from string) []byte {
	var b bytes.Buffer
	h := func(k, v string) {
		fmt.Fprintf(&b, "%s: %s\r\n", k, strings.NewReplacer("\r", " ", "\n", " ").Replace(v))
	}
	h("From", from)
	h("To", strings.Join(m.Profile.Email, ",\t"))
	if m.Cfg.ReplyTo != "" {
		h("Reply-To", m.Cfg.ReplyTo)
	}
	h("Subject", mime.QEncoding.Encode("utf-8", m.subject()))
	h("Date", m.Now.Format(time.RFC1123Z))
	_, domain, _ := strings.Cut(from, "@")
	h("Message-ID", fmt.Sprintf("<%s.%d@%s>", orStr(m.Alerts[0].ID, "test"), m.Now.UnixNano(), domain))
	h("Auto-Submitted", "auto-generated") // RFC 3834: no vacation replies
	if m.worst().sev <= sevCritical && m.status() == chProblem {
		h("Importance", "high")
	}
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "base64")
	b.WriteString("\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(m.text()+"\n-- \nSent by "+m.Host+" (bgprouter call-home, profile "+m.Profile.Name+")\n", "\n", "\r\n")))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.Bytes()
}

// ---------------------------------------------------------------- test

// AlertTestResult is one destination's result of "call-home test".
type AlertTestResult struct {
	Profile     string `json:"profile"`
	Type        string `json:"type"`
	Destination string `json:"destination"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	Millis      int64  `json:"milliseconds"`
}

// test sends a message to a profile (all active ones: "") at once, past the queue and the
// rate limit, and reports what each destination said.
func (e *chEngine) test(ctx context.Context, profile, text string) ([]AlertTestResult, error) {
	e.mu.Lock()
	k, host, send := e.cfg, e.host, e.send
	e.mu.Unlock()
	if k == nil {
		return nil, errors.New("call-home is not configured")
	}
	now := e.now()
	ev := AlertEvent{ID: "test", Group: "system", Object: "test", sev: sevNotice, Severity: logLevels[sevNotice], Status: chEvent, Time: now,
		Text: orStr(chPrintable(text), "Test message of the router's alerts")}
	out := []AlertTestResult{}
	var msgs []chMessage
	found := false
	for _, p := range k.Profiles {
		if profile != "" && p.Name != profile || profile == "" && p.Inactive {
			continue
		}
		found = true
		for _, kind := range []string{"http", "email"} {
			res := AlertTestResult{Profile: p.Name, Type: kind}
			switch {
			case kind == "http" && p.webhook():
				res.Destination = p.HTTP.Server
			case kind == "email" && len(p.Email) > 0:
				res.Destination = strings.Join(p.Email, ", ")
			default:
				continue
			}
			out = append(out, res)
			msgs = append(msgs, chMessage{Cfg: k, Profile: p, Kind: kind, Host: host, Alerts: []AlertEvent{ev}, Now: now, Test: true})
		}
	}
	if profile != "" && !found {
		return nil, fmt.Errorf("profile %s is not configured", profile)
	}
	if len(out) == 0 {
		return nil, errors.New("no profile has a destination address")
	}
	// all at once, and within the time the CLI waits
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range msgs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			began := time.Now()
			err := send(ctx, msgs[i])
			out[i].OK, out[i].Millis = err == nil, time.Since(began).Milliseconds()
			if err != nil {
				out[i].Error = chClip(err.Error())
			}
		}()
	}
	wg.Wait()
	return out, nil
}
