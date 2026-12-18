package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Caching DNS forwarder for the LAN: answers names of DHCP clients and static
// hosts under the local domain (plus their reverse PTRs) and forwards
// everything else to the upstream servers (configured or learned on the WAN),
// over UDP and TCP, caching answers for their TTL.
// ============================================================================

type DNSConfig struct {
	Listen    []string          `json:"listen"`    // addresses ("10.50.0.1" or "10.50.0.1:53"); default: DHCP interfaces + 127.0.0.1
	Upstreams []string          `json:"upstreams"` // default: DNS servers learned on the WAN
	Domain    string            `json:"domain"`    // local domain for DHCP client names (default "lan")
	Hosts     map[string]string `json:"hosts"`     // static name -> address
	CacheSize int               `json:"cache_size"`
}

func (c *DNSConfig) validate() error {
	if c.Domain == "" {
		c.Domain = "lan"
	}
	c.Domain = strings.Trim(strings.ToLower(c.Domain), ".")
	if c.CacheSize == 0 {
		c.CacheSize = 2000
	}
	for _, l := range c.Listen {
		if _, err := dnsListenAddr(l); err != nil {
			return err
		}
	}
	for _, u := range c.Upstreams {
		if _, err := dnsUpstreamAddr(u); err != nil {
			return err
		}
	}
	for n, a := range c.Hosts {
		if _, err := netip.ParseAddr(a); err != nil {
			return fmt.Errorf("hosts[%s]: bad address %q", n, a)
		}
	}
	return nil
}

func dnsListenAddr(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad listen address %q", s)
	}
	return netip.AddrPortFrom(a, 53), nil
}

func dnsUpstreamAddr(s string) (netip.AddrPort, error) {
	ap, err := dnsListenAddr(s)
	if err != nil {
		return ap, fmt.Errorf("bad upstream %q", s)
	}
	return ap, nil
}

const (
	dnsTypeA    = 1
	dnsTypePTR  = 12
	dnsTypeAAAA = 28
	dnsTypeOPT  = 41

	rcodeServFail = 2
	rcodeNXDomain = 3
)

type dnsQuestion struct {
	Name  string // lower case, no trailing dot
	Type  uint16
	Class uint16
	end   int // offset just past the question
}

// readName decodes a (possibly compressed) domain name starting at off.
// It returns the name and the offset just past it in the original stream.
func readName(b []byte, off int) (string, int, error) {
	labels, end, err := readLabels(b, off)
	return strings.Join(labels, "."), end, err
}

// readLabels is readName keeping the labels apart, as a label may hold a dot.
func readLabels(b []byte, off int) ([]string, int, error) {
	var labels []string
	end, jumps, size := -1, 0, 0
	for {
		if off >= len(b) {
			return nil, 0, errors.New("name out of range")
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return labels, end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 20 {
				return nil, 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			jumps++
		default:
			if off+1+l > len(b) {
				return nil, 0, errors.New("label out of range")
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			if size += 1 + l; size > 255 {
				return nil, 0, errors.New("name too long")
			}
			off += 1 + l
		}
	}
}

func parseQuestion(b []byte) (_ *dnsQuestion, err error) {
	defer recoverInput("dns question", &err)
	if len(b) < 12 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, errors.New("expected exactly one question")
	}
	name, off, err := readName(b, 12)
	if err != nil || off+4 > len(b) {
		return nil, errors.New("bad question")
	}
	return &dnsQuestion{Name: strings.ToLower(name), Type: binary.BigEndian.Uint16(b[off:]),
		Class: binary.BigEndian.Uint16(b[off+2:]), end: off + 4}, nil
}

func appendName(b []byte, name string) []byte {
	for _, l := range strings.Split(strings.Trim(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// walkRRs calls f with the offset of each resource record's TTL field
// (answer, authority and additional sections; OPT records are skipped).
func walkRRs(b []byte, f func(ttlOff int)) (err error) {
	defer recoverInput("dns records", &err)
	if len(b) < 12 {
		return errors.New("short message")
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	n := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, end, err := readName(b, off)
		if err != nil {
			return err
		}
		off = end + 4
	}
	for i := 0; i < n; i++ {
		_, end, err := readName(b, off)
		if err != nil || end+10 > len(b) {
			return errors.New("bad resource record")
		}
		typ := binary.BigEndian.Uint16(b[end:])
		rdlen := int(binary.BigEndian.Uint16(b[end+8:]))
		if typ != dnsTypeOPT {
			f(end + 4)
		}
		off = end + 10 + rdlen
		if off > len(b) {
			return errors.New("rdata out of range")
		}
	}
	return nil
}

// cacheTTL is how long a response may be cached: the smallest record TTL,
// 60s for empty/negative answers, capped at a day.
func cacheTTL(b []byte) time.Duration {
	ttl := uint32(86400)
	seen := false
	if err := walkRRs(b, func(o int) {
		seen = true
		ttl = min(ttl, binary.BigEndian.Uint32(b[o:]))
	}); err != nil {
		return 0
	}
	if !seen {
		ttl = 60
	}
	return time.Duration(ttl) * time.Second
}

type dnsCacheEntry struct {
	msg     []byte
	stored  time.Time
	expires time.Time
}

type DNSServer struct {
	cfg  *DNSConfig
	log  *slog.Logger
	now  func() time.Time
	pick func() []netip.AddrPort

	mu        sync.Mutex
	upstreams []netip.AddrPort
	cache     map[string]*dnsCacheEntry
	leases    func() map[string]netip.Addr // DHCP client hostname -> address

	hits, misses, forwarded uint64
	// busy counts queries that arrived with every upstream slot taken: answered from
	// the cache or local names, or with SERVFAIL (TCP: connection closed)
	busy atomic.Uint64
}

func newDNSServer(cfg *DNSConfig) *DNSServer {
	d := &DNSServer{cfg: cfg, log: slog.With("svc", "dns"), now: time.Now, cache: map[string]*dnsCacheEntry{}}
	for _, u := range cfg.Upstreams {
		ap, _ := dnsUpstreamAddr(u)
		d.upstreams = append(d.upstreams, ap)
	}
	return d
}

// SetUpstreams installs servers learned dynamically (ignored if configured statically).
func (d *DNSServer) SetUpstreams(servers []netip.Addr) {
	if len(d.cfg.Upstreams) > 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.upstreams = nil
	for _, s := range servers {
		d.upstreams = append(d.upstreams, netip.AddrPortFrom(s, 53))
	}
	d.log.Info("upstreams", "servers", d.upstreams)
}

type DNSStatus struct {
	Listen    []string          `json:"listen"`
	Upstreams []string          `json:"upstreams"`
	Domain    string            `json:"domain"`
	Cached    int               `json:"cached"`
	Hits      uint64            `json:"cache_hits"`
	Misses    uint64            `json:"cache_misses"`
	Busy      uint64            `json:"busy,omitempty"` // queries met with every upstream slot taken
	Local     map[string]string `json:"local_names"`
}

func (d *DNSServer) Status(listen []string) DNSStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := DNSStatus{Listen: listen, Domain: d.cfg.Domain, Cached: len(d.cache), Hits: d.hits, Misses: d.misses, Busy: d.busy.Load(), Local: map[string]string{}}
	for _, u := range d.upstreams {
		s.Upstreams = append(s.Upstreams, u.String())
	}
	for n, a := range d.localNames() {
		s.Local[n] = a.String()
	}
	return s
}

// localNames is the table of local records, fully qualified (d.mu held).
func (d *DNSServer) localNames() map[string]netip.Addr {
	out := map[string]netip.Addr{}
	if d.leases != nil {
		for h, a := range d.leases() {
			if h = dnsLabel(h); h != "" {
				out[h+"."+d.cfg.Domain] = a
			}
		}
	}
	for n, a := range d.cfg.Hosts {
		n = strings.Trim(strings.ToLower(n), ".")
		if !strings.Contains(n, ".") {
			n += "." + d.cfg.Domain
		}
		out[n] = netip.MustParseAddr(a)
	}
	return out
}

// dnsLabel sanitises a DHCP hostname into a single DNS label.
func dnsLabel(h string) string {
	h = strings.ToLower(h)
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	var sb strings.Builder
	for _, r := range h {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			sb.WriteRune(r)
		}
	}
	return strings.Trim(sb.String(), "-")
}

func reverseName(a netip.Addr) string {
	if a.Is4() {
		x := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", x[3], x[2], x[1], x[0])
	}
	x := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", x[i]&0xf, x[i]>>4)
	}
	return sb.String() + "ip6.arpa"
}

// localAnswer answers queries we are authoritative for; ok=false means forward.
func (d *DNSServer) localAnswer(req []byte, q *dnsQuestion) ([]byte, bool) {
	d.mu.Lock()
	names := d.localNames()
	d.mu.Unlock()
	type rr struct {
		typ  uint16
		data []byte
	}
	var ans []rr
	handled := false
	if a, ok := names[q.Name]; ok || q.Name == d.cfg.Domain || strings.HasSuffix(q.Name, "."+d.cfg.Domain) {
		handled = true
		if ok && (q.Type == dnsTypeA && a.Is4() || q.Type == dnsTypeAAAA && a.Is6()) {
			ans = append(ans, rr{q.Type, a.AsSlice()})
		}
	}
	if q.Type == dnsTypePTR {
		for n, a := range names {
			if reverseName(a) == q.Name {
				handled = true
				ans = append(ans, rr{dnsTypePTR, appendName(nil, n)})
			}
		}
	}
	if !handled {
		return nil, false
	}
	b := make([]byte, 12, 512)
	copy(b, req[:4])
	b[2] = 0x84 | req[2]&0x01 // QR, AA, copy RD
	b[3] = 0x80               // RA
	if len(ans) == 0 {
		if _, exists := names[q.Name]; !exists && q.Type != dnsTypePTR {
			b[3] |= rcodeNXDomain
		}
	}
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[6:], uint16(len(ans)))
	b = append(b, req[12:q.end]...)
	for _, a := range ans {
		b = append(b, 0xc0, 12) // pointer to the question name
		b = binary.BigEndian.AppendUint16(b, a.typ)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = binary.BigEndian.AppendUint32(b, 60)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.data)))
		b = append(b, a.data...)
	}
	return b, true
}

func errorReply(req []byte, q *dnsQuestion, rcode byte) []byte {
	end := 12
	if q != nil {
		end = q.end
	}
	b := append([]byte(nil), req[:end]...)
	b[2] = 0x80 | req[2]&0x01
	b[3] = 0x80 | rcode
	for i := 6; i < 12; i++ {
		b[i] = 0
	}
	if q == nil {
		b[4], b[5] = 0, 0
	}
	return b
}

func cacheKey(q *dnsQuestion, req []byte) string {
	do := ""
	if len(req) > q.end { // EDNS present: keep DNSSEC-OK answers apart
		do = "+e"
	}
	return fmt.Sprintf("%s/%d/%d%s", q.Name, q.Type, q.Class, do)
}

// Resolve produces the response for one query message.
func (d *DNSServer) Resolve(ctx context.Context, req []byte, tcp bool) []byte {
	q, err := parseQuestion(req)
	if err != nil {
		if len(req) >= 12 {
			return errorReply(req, nil, 1) // FORMERR
		}
		return nil
	}
	if resp, ok := d.localAnswer(req, q); ok {
		return resp
	}
	key := cacheKey(q, req)
	now := d.now()
	d.mu.Lock()
	if e := d.cache[key]; e != nil && now.Before(e.expires) {
		d.hits++
		resp := append([]byte(nil), e.msg...)
		d.mu.Unlock()
		copy(resp[:2], req[:2])
		age := uint32(now.Sub(e.stored) / time.Second)
		_ = walkRRs(resp, func(o int) {
			binary.BigEndian.PutUint32(resp[o:], binary.BigEndian.Uint32(resp[o:])-min(age, binary.BigEndian.Uint32(resp[o:])))
		})
		return resp
	}
	d.misses++
	ups := append([]netip.AddrPort(nil), d.upstreams...)
	d.mu.Unlock()
	if len(ups) == 0 {
		return errorReply(req, q, rcodeServFail)
	}
	for _, u := range ups {
		resp, err := forwardDNS(ctx, u, req, tcp)
		if err != nil {
			d.log.Debug("upstream failed", "server", u, "err", err)
			continue
		}
		rcode := resp[3] & 0x0f
		if (rcode == 0 || rcode == rcodeNXDomain) && resp[2]&0x02 == 0 { // not truncated
			if ttl := cacheTTL(resp); ttl > 0 {
				d.store(key, resp, now, ttl)
			}
		}
		return resp
	}
	return errorReply(req, q, rcodeServFail)
}

func (d *DNSServer) store(key string, resp []byte, now time.Time, ttl time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cache) >= d.cfg.CacheSize {
		for k, e := range d.cache { // drop expired entries, then arbitrary ones
			if now.After(e.expires) || len(d.cache) >= d.cfg.CacheSize {
				delete(d.cache, k)
			}
			if len(d.cache) < d.cfg.CacheSize*9/10 {
				break
			}
		}
	}
	d.cache[key] = &dnsCacheEntry{msg: append([]byte(nil), resp...), stored: now, expires: now.Add(ttl)}
}

// forwardDNS asks one upstream server. The query goes out with a transaction ID of its
// own, from a fresh random port: the client's ID is whatever the client chose, often
// predictable, and an off-path attacker who guesses both could put a forged answer in
// the cache for every client. Only an answer with our ID, from the server, to the same
// question is taken; it gets the client's ID back.
func forwardDNS(ctx context.Context, server netip.AddrPort, req []byte, tcp bool) ([]byte, error) {
	q, err := parseQuestion(req)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), req...)
	if _, err := rand.Read(out[:2]); err != nil {
		return nil, err
	}
	resp, err := exchangeDNS(ctx, server, out, tcp, func(r []byte) bool {
		if len(r) < 12 || r[0] != out[0] || r[1] != out[1] || r[2]&0x80 == 0 {
			return false
		}
		rq, err := parseQuestion(r)
		return err == nil && strings.EqualFold(rq.Name, q.Name) && rq.Type == q.Type && rq.Class == q.Class
	})
	if err != nil {
		return nil, err
	}
	copy(resp[:2], req[:2])
	return resp, nil
}

// exchangeDNS sends one query and returns the first reply that ok accepts.
func exchangeDNS(ctx context.Context, server netip.AddrPort, req []byte, tcp bool, ok func([]byte) bool) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var dl net.Dialer
	c, err := dl.DialContext(dctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl2, _ := dctx.Deadline()
	_ = c.SetDeadline(dl2)
	if tcp {
		if _, err := c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(req)))); err != nil {
			return nil, err
		}
		if _, err := c.Write(req); err != nil {
			return nil, err
		}
		resp, err := readTCPMsg(c)
		if err == nil && !ok(resp) {
			err = errors.New("the answer does not match the question")
		}
		return resp, err
	}
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		// the socket is connected, so only the server's address gets here; anything
		// that does not match is a forgery attempt or a late answer, and is skipped
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if ok(buf[:n]) {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func readTCPMsg(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// Serve listens on the given addresses (UDP and TCP) until ctx ends.
func (d *DNSServer) Serve(ctx context.Context, addrs []netip.AddrPort) error {
	for _, a := range addrs {
		pc, err := net.ListenPacket("udp", a.String())
		if err != nil {
			return fmt.Errorf("dns: %w", err)
		}
		ln, err := net.Listen("tcp", a.String())
		if err != nil {
			pc.Close()
			return fmt.Errorf("dns: %w", err)
		}
		// closed before Serve returns: a restarted forwarder binds the same ports
		defer pc.Close()
		defer ln.Close()
		go d.serveUDP(ctx, pc)
		go d.serveTCP(ctx, ln)
	}
	d.log.Info("dns forwarder listening", "addrs", addrs, "domain", d.cfg.Domain)
	<-ctx.Done()
	return nil
}

// dnsMaxInFlight bounds the queries waiting for an upstream answer, per listener.
var dnsMaxInFlight = 256

// answeredLocally is an ended context: Resolve given it answers from local names and
// the cache, and with SERVFAIL anything that would need an upstream server.
var answeredLocally = func() context.Context {
	c, cancel := context.WithCancel(context.Background())
	cancel()
	return c
}()

func (d *DNSServer) serveUDP(ctx context.Context, pc net.PacketConn) {
	sem := make(chan struct{}, dnsMaxInFlight)
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			// Every slot waits on a slow or dead upstream. Blocking here would stop
			// the cache and local names from answering too; answer what needs no
			// upstream, and SERVFAIL the rest so the client tries its other server.
			d.busy.Add(1)
			if resp := d.Resolve(answeredLocally, buf[:n], false); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
			continue
		}
		go func() {
			defer func() { <-sem }()
			if resp := d.Resolve(ctx, buf[:n], false); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}()
	}
}

func (d *DNSServer) serveTCP(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, dnsMaxInFlight/4) // TCP clients are few: stub resolvers retrying
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			d.busy.Add(1)
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				req, err := readTCPMsg(c)
				if err != nil {
					return
				}
				resp := d.Resolve(ctx, req, true)
				if resp == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// sortedKeys is a small helper for stable output.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
