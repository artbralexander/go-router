package main

// Dynamic DNS client, configured as on IOS: "ip ddns update method NAME" says how
// (HTTP: a dyndns2-style URL; DDNS: an RFC 2136 update signed with TSIG), and the
// interface's "ip ddns update hostname H" and "ip ddns update NAME" say which
// address to publish under which name. The client follows the interface's IPv4
// and IPv6 addresses: an update is sent when one changes, at least every
// "interval maximum" if set, never more often than "interval minimum", with a
// growing delay after failures and none after a permanent refusal (bad
// credentials, unknown host) until the configuration changes.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ddnsPoll        = 30 * time.Second
	ddnsMinInterval = 60 * time.Second
	ddnsMaxBackoff  = 30 * time.Minute
	ddnsHTTPTimeout = 30 * time.Second
)

// dyndns2 answers that mean "stop until someone fixes the configuration".
var ddnsPermanent = []string{"badauth", "nohost", "notfqdn", "badagent", "abuse", "!donator", "!yours", "numhost"}

type ddnsMethodState struct {
	method    string
	v4, v6    netip.Addr // last published
	setV4     bool       // the RFC 2136 records this client wrote
	setV6     bool
	lastTry   time.Time
	lastOK    time.Time
	nextTry   time.Time
	failures  int
	updates   uint64
	errors    uint64
	result    string
	blocked   string // a permanent refusal: no retry until the configuration changes
	configSig string
	// by is where and how the last successful RFC 2136 update was made: v4 and v6 stand there
	by *ddnsTarget
	// left are records written with earlier settings, to be deleted once their address is gone
	left []*ddnsLeft
	succ *ddnsMethodState // took over at a configuration change
}

type ddnsTarget struct {
	DDNSUpdate
	vrf, host string
}

// ddnsLeft is one record that the settings of now do not reach any more.
type ddnsLeft struct {
	ddnsTarget
	addr  netip.Addr
	next  time.Time
	tries int
}

const (
	ddnsLeftMax   = 16 // records per method; the oldest are given up
	ddnsLeftTries = 20 // about 8 hours: an old server may be gone for good
)

// leave adds the records of a target to those to be deleted later.
func (st *ddnsMethodState) leave(t ddnsTarget, addrs ...netip.Addr) {
	for _, a := range addrs {
		if a.IsValid() && !slices.ContainsFunc(st.left, func(l *ddnsLeft) bool { return l.ddnsTarget == t && l.addr == a }) {
			st.left = append(st.left, &ddnsLeft{ddnsTarget: t, addr: a})
		}
	}
	st.left = st.left[max(0, len(st.left)-ddnsLeftMax):]
}

// drop forgets left records, also in the states that have taken over meanwhile.
func (st *ddnsMethodState) drop(which func(*ddnsLeft) bool) {
	for ; st != nil; st = st.succ {
		st.left = slices.DeleteFunc(st.left, which)
	}
}

type ddnsBinding struct {
	b       DDNSInterface
	vrf     string
	v4, v6  netip.Addr // current
	methods map[string]*ddnsMethodState
}

type DDNSClient struct {
	log   *slog.Logger
	now   func() time.Time
	addrs func(string) ([]netip.Prefix, error)
	kick  chan struct{}

	mu       sync.Mutex
	cfg      *DDNSConfig
	bindings map[string]*ddnsBinding
	// send performs one update; tests replace it
	send func(ctx context.Context, m *DDNSMethod, vrf, host string, v4, v6 netip.Addr, st *ddnsMethodState) (string, error)
	// forget deletes one record; tests replace it
	forget func(ctx context.Context, l *ddnsLeft) error
}

// errDDNSPermanent wraps refusals that must not be retried.
var errDDNSPermanent = errors.New("permanent")

func newDDNSClient(cfg *DDNSConfig, ifVRF map[string]string) *DDNSClient {
	c := &DDNSClient{log: slog.With("svc", "ddns"), now: time.Now, addrs: runtimeIfAddrs, kick: make(chan struct{}, 1),
		bindings: map[string]*ddnsBinding{}}
	c.send, c.forget = c.sendUpdate, ddnsForget
	c.Reconfigure(cfg, ifVRF)
	return c
}

// Reconfigure takes a new configuration, keeping what is known about bindings and
// methods that did not change. The records a changed method has written are remembered with
// the settings they were written with.
func (c *DDNSClient) Reconfigure(cfg *DDNSConfig, ifVRF map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = cfg
	keep := map[string]bool{}
	for _, b := range cfg.Interfaces {
		keep[b.Interface] = true
		old := c.bindings[b.Interface]
		nb := &ddnsBinding{b: b, vrf: ifVRF[b.Interface], methods: map[string]*ddnsMethodState{}}
		for _, m := range b.Methods {
			sig := b.Hostname + "|" + jsonOf(c.method(m)) // by value: the method holds a pointer
			if old != nil && old.b.Hostname == b.Hostname && old.methods[m] != nil && old.methods[m].configSig == sig {
				nb.methods[m] = old.methods[m]
				continue
			}
			st := &ddnsMethodState{method: m, configSig: sig}
			if old != nil && old.methods[m] != nil {
				was := old.methods[m]
				was.succ, st.left = st, slices.Clone(was.left)
				if was.by != nil {
					st.leave(*was.by, was.v4, was.v6)
				}
			}
			nb.methods[m] = st
		}
		c.bindings[b.Interface] = nb
	}
	for k := range c.bindings {
		if !keep[k] {
			delete(c.bindings, k)
		}
	}
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *DDNSClient) method(name string) *DDNSMethod {
	for i := range c.cfg.Methods {
		if c.cfg.Methods[i].Name == name {
			return &c.cfg.Methods[i]
		}
	}
	return nil
}

func (c *DDNSClient) Run(ctx context.Context) error {
	t := time.NewTicker(ddnsPoll)
	defer t.Stop()
	for {
		c.poll(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-c.kick:
		}
	}
}

// pickAddrs chooses the addresses to publish: the first IPv4 address, and the
// first global IPv6 address (not link-local, not unique local).
func pickAddrs(ps []netip.Prefix) (v4, v6 netip.Addr) {
	for _, p := range ps {
		a := p.Addr()
		switch {
		case a.Is4() && !v4.IsValid() && !a.IsLinkLocalUnicast() && !a.IsLoopback():
			v4 = a
		case a.Is6() && !v6.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate():
			v6 = a
		}
	}
	return
}

type ddnsJob struct {
	m    DDNSMethod
	b    *ddnsBinding
	st   *ddnsMethodState
	v4   netip.Addr
	v6   netip.Addr
	host string
	vrf  string
}

// poll sends the updates that are due.
func (c *DDNSClient) poll(ctx context.Context) {
	now := c.now()
	var jobs []ddnsJob
	type gone struct {
		st *ddnsMethodState
		l  *ddnsLeft
	}
	var clear []gone
	c.mu.Lock()
	for name, b := range c.bindings {
		ps, err := c.addrs(name)
		if err != nil {
			ps = nil
		}
		b.v4, b.v6 = pickAddrs(ps)
		for mn, st := range b.methods {
			for _, l := range st.left {
				if l.addr != b.v4 && l.addr != b.v6 && !now.Before(l.next) {
					clear = append(clear, gone{st, l})
				}
			}
			m := c.method(mn)
			if m == nil || st.blocked != "" {
				continue
			}
			v4, v6 := b.v4, b.v6
			if len(m.HTTP) > 0 {
				need4, need6 := false, false
				for _, u := range m.HTTP {
					need4 = need4 || strings.Contains(u, "<a>")
					need6 = need6 || strings.Contains(u, "<a6>")
				}
				if need4 && !v4.IsValid() || need6 && !v6.IsValid() {
					st.result = "waiting for an address on " + name
					continue
				}
				if !need4 {
					v4 = netip.Addr{}
				}
				if !need6 {
					v6 = netip.Addr{}
				}
			} else if !v4.IsValid() && !v6.IsValid() && !st.setV4 && !st.setV6 {
				st.result = "waiting for an address on " + name
				continue
			}
			changed := v4 != st.v4 || v6 != st.v6 || st.lastOK.IsZero()
			refresh := m.IntervalMax > 0 && now.Sub(st.lastOK) >= time.Duration(m.IntervalMax)*time.Second
			if !changed && !refresh {
				continue
			}
			minGap := ddnsMinInterval
			if m.IntervalMin > 0 {
				minGap = time.Duration(m.IntervalMin) * time.Second
			}
			if now.Before(st.nextTry) || !st.lastTry.IsZero() && now.Sub(st.lastTry) < minGap {
				continue
			}
			st.lastTry = now
			jobs = append(jobs, ddnsJob{m: *m, b: b, st: st, v4: v4, v6: v6, host: b.b.Hostname, vrf: b.vrf})
		}
	}
	c.mu.Unlock()
	for _, g := range clear {
		err := c.forget(ctx, g.l)
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		if g.l.tries++; err != nil && !errors.Is(err, errDDNSPermanent) && g.l.tries < ddnsLeftTries {
			g.l.next = c.now().Add(min(time.Minute<<min(g.l.tries-1, 10), ddnsMaxBackoff))
		} else {
			g.st.drop(func(l *ddnsLeft) bool { return l == g.l })
		}
		c.mu.Unlock()
		if err != nil {
			c.log.Warn("dynamic DNS: a record written with the earlier settings is not deleted", "host", g.l.host, "address", g.l.addr,
				"server", g.l.Server, "err", err, "tries", g.l.tries)
		} else {
			c.log.Info("dynamic DNS: record written with the earlier settings deleted", "host", g.l.host, "address", g.l.addr, "server", g.l.Server)
		}
	}
	for _, j := range jobs {
		res, err := c.send(ctx, &j.m, j.vrf, j.host, j.v4, j.v6, j.st)
		c.mu.Lock()
		st := j.st
		if err != nil {
			st.errors++
			st.failures++
			st.result = "failed: " + err.Error()
			if errors.Is(err, errDDNSPermanent) {
				st.blocked = err.Error()
				c.log.Warn("dynamic DNS update refused; not retried until the configuration changes", "host", j.host, "method", j.m.Name, "err", err)
			} else {
				backoff := min(time.Minute<<min(st.failures-1, 10), ddnsMaxBackoff)
				st.nextTry = c.now().Add(backoff)
				c.log.Warn("dynamic DNS update failed", "host", j.host, "method", j.m.Name, "err", err, "retry_in", backoff)
			}
		} else {
			st.failures = 0
			st.nextTry = time.Time{}
			st.v4, st.v6 = j.v4, j.v6
			st.lastOK = c.now()
			st.updates++
			st.result = res
			if j.m.DDNS != nil {
				t := ddnsTarget{*j.m.DDNS, j.vrf, j.host}
				st.by = &t
				last := st
				for last.succ != nil { // the settings changed while the update was on its way
					last = last.succ
				}
				if last != st {
					last.leave(t, j.v4, j.v6)
				} else {
					// the update has replaced what earlier settings wrote in the same place
					st.drop(func(l *ddnsLeft) bool {
						return l.Server == t.Server && l.Port == t.Port && strings.EqualFold(l.Zone, t.Zone) && l.vrf == t.vrf && strings.EqualFold(l.host, t.host) &&
							(l.addr.Is4() && j.v4.IsValid() || l.addr.Is6() && j.v6.IsValid())
					})
				}
			}
			c.log.Info("dynamic DNS updated", "host", j.host, "method", j.m.Name, "ipv4", j.v4, "ipv6", j.v6, "result", res)
		}
		c.mu.Unlock()
	}
}

func (c *DDNSClient) sendUpdate(ctx context.Context, m *DDNSMethod, vrf, host string, v4, v6 netip.Addr, st *ddnsMethodState) (string, error) {
	if len(m.HTTP) > 0 {
		var results []string
		for _, raw := range m.HTTP {
			r, err := ddnsHTTP(ctx, raw, vrf, host, v4, v6)
			if err != nil {
				return "", err
			}
			results = append(results, r)
		}
		return strings.Join(results, "; "), nil
	}
	return ddnsRFC2136(ctx, m.DDNS, vrf, host, v4, v6, st)
}

func ddnsDialer(vrf string) *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if vrf != "" {
		d.Control = bindToDevice(vrf)
	}
	return d
}

// ddnsURL fills in the placeholders of an IOS-style update URL.
func ddnsURL(raw, host string, v4, v6 netip.Addr) string {
	r := strings.NewReplacer("<h>", url.QueryEscape(host), "<a>", ddnsAddrString(v4), "<a6>", ddnsAddrString(v6))
	return r.Replace(raw)
}

func ddnsAddrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// ddnsHTTP sends a dyndns2-style update and interprets the answer.
func ddnsHTTP(ctx context.Context, raw, vrf, host string, v4, v6 netip.Addr) (string, error) {
	u := ddnsURL(raw, host, v4, v6)
	tr := &http.Transport{DialContext: ddnsDialer(vrf).DialContext, TLSHandshakeTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: ddnsHTTPTimeout}
	ctx, cancel := context.WithTimeout(ctx, ddnsHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "bgprouter-ddns/1")
	resp, err := cl.Do(req)
	if err != nil {
		return "", errors.New(redactURLError(err.Error(), raw))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	text := strings.TrimSpace(string(body))
	first := strings.ToLower(strings.Fields(text + " x")[0])
	for _, p := range ddnsPermanent {
		if first == p {
			return "", fmt.Errorf("%w: server answered %q", errDDNSPermanent, text)
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("%w: HTTP %s", errDDNSPermanent, resp.Status)
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("HTTP %s: %s", resp.Status, ddnsShort(text))
	}
	if first == "911" || first == "dnserr" || first == "ko" {
		return "", fmt.Errorf("server answered %q", ddnsShort(text))
	}
	return ddnsShort(text), nil
}

// redactURLError keeps a password in the update URL out of logs and status.
func redactURLError(msg, raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		if p, ok := u.User.Password(); ok && p != "" {
			msg = strings.ReplaceAll(msg, p, "xxxxx")
		}
	}
	return msg
}

func ddnsShort(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

// ddnsUpdateMsg builds an RFC 2136 update for a host's A and AAAA records:
// each family with an address has its RRset replaced; a family this client set
// before that has no address now has its RRset deleted.
func ddnsUpdateMsg(id uint16, zone, host string, ttl uint32, v4, v6 netip.Addr, del4, del6 bool) []byte {
	b := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(b, id)
	binary.BigEndian.PutUint16(b[2:], dnsOpUpdate<<11)
	binary.BigEndian.PutUint16(b[4:], 1) // ZOCOUNT
	b = append(b, mustNameWire(strings.ToLower(zone))...)
	b = binary.BigEndian.AppendUint16(b, dnsTypeSOA)
	b = binary.BigEndian.AppendUint16(b, dnsClassIN)
	n := 0
	owner := mustNameWire(strings.ToLower(host))
	rr := func(typ, class uint16, ttl uint32, data []byte) {
		b = append(b, owner...)
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, class)
		b = binary.BigEndian.AppendUint32(b, ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
		n++
	}
	for _, f := range []struct {
		typ uint16
		a   netip.Addr
		del bool
	}{{dnsTypeA, v4, del4}, {dnsTypeAAAA, v6, del6}} {
		if f.a.IsValid() || f.del {
			rr(f.typ, dnsClassANY, 0, nil) // delete the RRset (RFC 2136 2.5.2)
		}
		if f.a.IsValid() {
			rr(f.typ, dnsClassIN, ttl, f.a.AsSlice())
		}
	}
	binary.BigEndian.PutUint16(b[8:], uint16(n)) // UPCOUNT
	return b
}

// ddnsForgetMsg builds the update that deletes one record, and only that one (RFC 2136
// 2.5.4): what somebody else has put there since stays.
func ddnsForgetMsg(id uint16, zone, host string, a netip.Addr) []byte {
	b := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(b, id)
	binary.BigEndian.PutUint16(b[2:], dnsOpUpdate<<11)
	binary.BigEndian.PutUint16(b[4:], 1) // ZOCOUNT
	binary.BigEndian.PutUint16(b[8:], 1) // UPCOUNT
	b = append(b, mustNameWire(strings.ToLower(zone))...)
	b = binary.BigEndian.AppendUint16(b, dnsTypeSOA)
	b = binary.BigEndian.AppendUint16(b, dnsClassIN)
	b = append(b, mustNameWire(strings.ToLower(host))...)
	typ := uint16(dnsTypeA)
	if a.Is6() {
		typ = dnsTypeAAAA
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 254) // class NONE
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(a.BitLen()/8))
	return append(b, a.AsSlice()...)
}

func ddnsForget(ctx context.Context, l *ddnsLeft) error {
	id := newQueryID()
	return ddnsSend(ctx, &l.DDNSUpdate, l.vrf, id, ddnsForgetMsg(id, l.Zone, l.host, l.addr))
}

func ddnsRFC2136(ctx context.Context, u *DDNSUpdate, vrf, host string, v4, v6 netip.Addr, st *ddnsMethodState) (string, error) {
	if !nameUnder(strings.Trim(strings.ToLower(host), "."), strings.Trim(strings.ToLower(u.Zone), ".")) {
		return "", fmt.Errorf("%w: %s is not in zone %s", errDDNSPermanent, host, u.Zone)
	}
	ttl := uint32(300)
	if u.TTL > 0 {
		ttl = uint32(u.TTL)
	}
	id := newQueryID()
	msg := ddnsUpdateMsg(id, u.Zone, host, ttl, v4, v6, st.setV4 && !v4.IsValid(), st.setV6 && !v6.IsValid())
	if err := ddnsSend(ctx, u, vrf, id, msg); err != nil {
		return "", err
	}
	st.setV4, st.setV6 = v4.IsValid(), v6.IsValid()
	return "NOERROR", nil
}

// ddnsSend signs an update message, sends it and checks the answer. ACME's dns-01
// challenges (acme_solve.go) use it too.
func ddnsSend(ctx context.Context, u *DDNSUpdate, vrf string, id uint16, msg []byte) error {
	var mac, secret []byte
	if u.KeyName != "" {
		secret, _ = base64.StdEncoding.DecodeString(u.Secret)
		msg, mac = tsigSign(msg, u.KeyName, u.Algorithm, secret, time.Now())
	}
	port := u.Port
	if port == 0 {
		port = 53
	}
	server := netip.AddrPortFrom(netip.MustParseAddr(u.Server), uint16(port)).String()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := ddnsExchange(ctx, vrf, server, msg, id, "udp")
	if err == nil && len(resp) > 2 && resp[2]&0x02 != 0 {
		resp, err = ddnsExchange(ctx, vrf, server, msg, id, "tcp")
	}
	if err != nil {
		return err
	}
	rc := int(resp[3] & 0x0f)
	if u.KeyName != "" {
		if err := tsigVerify(resp, u.KeyName, u.Algorithm, secret, mac, time.Now()); err != nil {
			if rc == rcodeNotAuth {
				return fmt.Errorf("%w: NOTAUTH (%v)", errDDNSPermanent, err)
			}
			return err
		}
	}
	switch rc {
	case rcodeOK:
	case rcodeRefused, rcodeNotAuth, 10: // NOTZONE
		return fmt.Errorf("%w: server answered %s", errDDNSPermanent, dnsRcodeString(rc))
	default:
		return fmt.Errorf("server answered %s", dnsRcodeString(rc))
	}
	return nil
}

func ddnsExchange(ctx context.Context, vrf, server string, msg []byte, id uint16, network string) ([]byte, error) {
	c, err := ddnsDialer(vrf).DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if network == "tcp" {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
			return nil, err
		}
		b, err := readTCPMsg(c)
		if err == nil && (len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0) {
			err = errDNSNoAnswer
		}
		return b, err
	}
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && binary.BigEndian.Uint16(buf) == id && buf[2]&0x80 != 0 {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

// DDNSStatus is one interface in "show ip ddns update".
type DDNSStatus struct {
	Interface string             `json:"interface"`
	Hostname  string             `json:"hostname"`
	VRF       string             `json:"vrf,omitempty"`
	IPv4      string             `json:"ipv4,omitempty"`
	IPv6      string             `json:"ipv6,omitempty"`
	Methods   []DDNSMethodStatus `json:"methods"`
}

type DDNSMethodStatus struct {
	Method      string `json:"method"`
	Protocol    string `json:"protocol"` // http, ddns
	Published4  string `json:"published_ipv4,omitempty"`
	Published6  string `json:"published_ipv6,omitempty"`
	LastUpdate  string `json:"last_update,omitempty"`
	NextAttempt string `json:"next_attempt,omitempty"`
	Updates     uint64 `json:"updates"`
	Errors      uint64 `json:"errors"`
	Result      string `json:"result,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"`
}

func (c *DDNSClient) Status() []DDNSStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	var out []DDNSStatus
	for _, name := range sortedKeys(c.bindings) {
		b := c.bindings[name]
		s := DDNSStatus{Interface: name, Hostname: b.b.Hostname, VRF: b.vrf, IPv4: ddnsAddrString(b.v4), IPv6: ddnsAddrString(b.v6)}
		for _, mn := range b.b.Methods {
			st := b.methods[mn]
			m := c.method(mn)
			if st == nil || m == nil {
				continue
			}
			ms := DDNSMethodStatus{Method: mn, Protocol: "http", Published4: ddnsAddrString(st.v4), Published6: ddnsAddrString(st.v6),
				Updates: st.updates, Errors: st.errors, Result: st.result, Blocked: st.blocked != ""}
			if m.DDNS != nil {
				ms.Protocol = "ddns"
			}
			if !st.lastOK.IsZero() {
				ms.LastUpdate = now.Sub(st.lastOK).Round(time.Second).String() + " ago"
			}
			if now.Before(st.nextTry) {
				ms.NextAttempt = "in " + st.nextTry.Sub(now).Round(time.Second).String()
			}
			s.Methods = append(s.Methods, ms)
		}
		out = append(out, s)
	}
	return out
}

// ddnsIfVRF maps the bound interfaces to their VRFs.
func ddnsIfVRF(c *Config) map[string]string {
	out := map[string]string{}
	if c.DDNS != nil {
		for _, b := range c.DDNS.Interfaces {
			out[b.Interface] = c.vrfOf(b.Interface)
		}
	}
	return out
}
