package main

// Dynamic authorization (RFC 5176): the RADIUS server ends a session or changes it.
// "aaa server radius dynamic-author" names the servers that may; requests of others are
// dropped without an answer, like those with a wrong key. The model and the requests are
// here, the sessions they act on in dot1x.go.

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RadiusDynAuthor is "aaa server radius dynamic-author".
type RadiusDynAuthor struct {
	Port    int               `json:"port,omitempty"` // default 1700, as on IOS (RFC 5176 has 3799)
	Key     string            `json:"key,omitempty"`  // of clients without their own
	Clients []RadiusDynClient `json:"clients,omitempty"`
}

type RadiusDynClient struct {
	Address string `json:"address"`
	VRF     string `json:"vrf,omitempty"`
	Key     string `json:"key,omitempty"`
}

const dynAuthorPort = 1700

func (d *RadiusDynAuthor) port() int { return orInt(d.Port, dynAuthorPort) }

func (d *RadiusDynAuthor) validate(c *Config) error {
	if d == nil {
		return nil
	}
	if d.Port == dynAuthorPort {
		d.Port = 0
	}
	if d.Port < 0 || d.Port > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	seen := map[string]bool{}
	for i := range d.Clients {
		x := &d.Clients[i]
		a, err := netip.ParseAddr(x.Address)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("client %q is not an address", x.Address)
		}
		x.Address = a.Unmap().String()
		if x.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == x.VRF }) {
			return fmt.Errorf("client %s: vrf %s is not defined", x.Address, x.VRF)
		}
		if seen[x.VRF+" "+x.Address] {
			return fmt.Errorf("client %s is there twice", x.Address)
		}
		seen[x.VRF+" "+x.Address] = true
		if x.Key == "" && d.Key == "" {
			return fmt.Errorf("client %s has no key (server-key)", x.Address)
		}
	}
	return nil
}

// bind are the tables the clients are in.
func (d *RadiusDynAuthor) bind() svcVRFs {
	if d == nil {
		return nil
	}
	var out svcVRFs
	for _, x := range d.Clients {
		out = appendUnique(out, orStr(x.VRF, svcVRFDefault))
	}
	return out
}

// dynAuthor is the setting that is in force; nil without clients.
func (c *Config) dynAuthor() *RadiusDynAuthor {
	if c.AAA == nil || !c.AAA.NewModel || c.AAA.DynAuthor == nil || len(c.AAA.DynAuthor.Clients) == 0 {
		return nil
	}
	return c.AAA.DynAuthor
}

func (d *RadiusDynAuthor) client(a netip.Addr, vrf string) (key string, ok bool) {
	for _, x := range d.Clients {
		if x.VRF == vrf && x.Address == a.Unmap().WithZone("").String() {
			return orStr(x.Key, d.Key), true
		}
	}
	return "", false
}

const (
	radDisconnectRequest = 40
	radDisconnectACK     = 41
	radDisconnectNAK     = 42
	radCoARequest        = 43
	radCoAACK            = 44
	radCoANAK            = 45

	// Error-Cause values
	radErrUnsupportedAttr = 401
	radErrMissingAttr     = 402
	radErrInvalidRequest  = 404
	radErrUnsupportedServ = 405
	radErrInvalidValue    = 407
	radErrProhibited      = 501
	radErrNoSession       = 503
	radErrResources       = 506
	radErrMultiple        = 508

	dynAuthorWindow = 300 * time.Second
)

// radiusDynRequest checks a request of a client. The error says why it is ignored.
func radiusDynRequest(b, secret []byte, now time.Time) (*radiusPacket, error) {
	p, err := parseRadius(b)
	if err != nil {
		return nil, err
	}
	b = slices.Clone(b[:binary.BigEndian.Uint16(b[2:4])])
	if p.Code != radDisconnectRequest && p.Code != radCoARequest {
		return nil, fmt.Errorf("radius code %d is no dynamic authorization request", p.Code)
	}
	if !hmac.Equal(radiusResponseAuth(b, [16]byte{}, secret), p.Auth[:]) {
		return nil, fmt.Errorf("the request authenticator is wrong (another key?)")
	}
	if off := radiusAttrOffset(b, radMessageAuth); off >= 0 {
		var zero [16]byte
		if b[off+1] != 18 || !hmac.Equal(radiusMessageAuth(b, secret, zero[:], off), b[off+2:off+18]) {
			return nil, fmt.Errorf("the Message-Authenticator is wrong")
		}
	}
	// an old request recorded on the way must not work again
	if v, ok := p.get(radEventTimestamp); ok && len(v) == 4 {
		if d := now.Sub(time.Unix(int64(binary.BigEndian.Uint32(v)), 0)); d > dynAuthorWindow || d < -dynAuthorWindow {
			return nil, fmt.Errorf("the Event-Timestamp is %v away from this router's clock", d.Round(time.Second))
		}
	}
	return p, nil
}

func radiusDynAnswer(req *radiusPacket, code byte, cause uint32, secret []byte) ([]byte, error) {
	p := &radiusPacket{Code: code, ID: req.ID}
	p.add(radMessageAuth, make([]byte, 16))
	if cause != 0 {
		p.addInt(radErrorCause, cause)
	}
	for _, a := range req.Attrs { // RFC 5176 section 2.3: Proxy-State goes back
		if a.Type == 33 {
			p.Attrs = append(p.Attrs, a)
		}
	}
	b, err := p.marshal()
	if err != nil {
		return nil, err
	}
	if err := radiusSetMessageAuth(b, secret, req.Auth[:]); err != nil {
		return nil, err
	}
	h := md5.New()
	h.Write(b[:4])
	h.Write(req.Auth[:])
	h.Write(b[20:])
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	return b, nil
}

// ---------------------------------------------------------------- acting on sessions

// dynRequest carries a request out and returns the answer's code and Error-Cause.
func (d *dot1xRuntime) dynRequest(p *radiusPacket) (code byte, cause uint32) {
	ack, nak := byte(radCoAACK), byte(radCoANAK)
	if p.Code == radDisconnectRequest {
		ack, nak = radDisconnectACK, radDisconnectNAK
	}
	refuse := func(cause uint32) (byte, uint32) { return nak, cause }
	var mac, acct, audit, user, port, command, reauthType string
	keys, change := 0, false
	for _, a := range p.Attrs {
		v := string(a.Value)
		switch a.Type {
		case radCallingStation:
			hw, err := net.ParseMAC(strings.ReplaceAll(v, "-", ":"))
			if err != nil {
				if hw, err = net.ParseMAC(ciscoMAC(v)); err != nil || len(hw) != 6 {
					return refuse(radErrInvalidValue)
				}
			}
			mac = ciscoMAC(hw.String())
			keys++
		case radAcctSessionID:
			acct = v
			keys++
		case radNASPortID:
			port = v
		case radUserName:
			user = v
		case radFilterID, radTunnelGroupID, radSessionTimeout, radIdleTimeout:
			change = true
		}
	}
	for _, av := range ciscoAVPairs(p) {
		k, v, _ := strings.Cut(av, "=")
		switch k = strings.ToLower(k); k {
		case "audit-session-id":
			audit = v
			keys++
		case "subscriber:command":
			command = strings.ToLower(v)
		case "subscriber:reauthenticate-type":
			reauthType = strings.ToLower(v)
		default:
			if strings.HasPrefix(k, "ip:inacl") || strings.HasPrefix(k, "ipv6:inacl") || strings.HasSuffix(k, dot1xDACLAttr) {
				change = true
			} else if strings.HasPrefix(k, "subscriber:") {
				return refuse(radErrUnsupportedAttr)
			}
		}
	}
	if keys == 0 {
		return refuse(radErrMissingAttr)
	}
	g, bad := dot1xParseGrant(p)
	if bad == nil && len(g.DACL) > 0 && command == "" && d.aaa.Authorizes() {
		bad = d.aaa.Download(&g) // without the lock: the hosts go on meanwhile
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var hit []*dot1xSession
	for _, q := range d.ports {
		for _, s := range q.hosts {
			if mac != "" && s.macText() != mac || acct != "" && s.acct != acct || audit != "" && !strings.EqualFold(s.id, audit) ||
				port != "" && q.name != port || user != "" && !strings.EqualFold(s.user, user) {
				continue
			}
			hit = append(hit, s)
		}
	}
	if len(hit) == 0 {
		return refuse(radErrNoSession)
	}
	if len(hit) > 1 {
		return refuse(radErrMultiple)
	}
	s := hit[0]
	slog.Info("dot1x: request of the RADIUS server", "interface", s.p.name, "mac", s.macText(), "session", s.id,
		"request", map[byte]string{radDisconnectRequest: "disconnect", radCoARequest: "change"}[p.Code], "command", command)
	if p.Code == radDisconnectRequest {
		d.end(s, radTermAdminReset)
		return ack, 0
	}
	switch command {
	case "reauthenticate":
		switch reauthType {
		case "", "last":
			d.reauthenticate(s)
		case "rerun":
			d.begin(s, 0)
		default:
			return refuse(radErrInvalidValue)
		}
		return ack, 0
	case "bounce-host-port":
		d.bounce(s.p)
		return ack, 0
	case "disable-host-port":
		q := s.p
		for _, o := range d.sorted(q) {
			d.end(o, radTermPortDisabled)
		}
		if err := d.disable(q, errCoA, "the RADIUS server asked for it"); err != nil {
			return refuse(radErrResources)
		}
		return ack, 0
	case "":
	default:
		return refuse(radErrUnsupportedServ)
	}
	if !change {
		return refuse(radErrMissingAttr)
	}
	if !s.authz || s.special != "" {
		return refuse(radErrNoSession)
	}
	if !d.aaa.Authorizes() {
		return refuse(radErrProhibited)
	}
	if bad != nil {
		slog.Warn("dot1x: change of authorization refused", "mac", s.macText(), "err", bad)
		return refuse(radErrInvalidValue)
	}
	// what the request does not name stays
	n := s.grant
	if g.VLAN != "" {
		n.VLAN = g.VLAN
	}
	if g.filtered() {
		n.Filter, n.ACL4, n.ACL6, n.DACL = g.Filter, g.ACL4, g.ACL6, g.DACL
	}
	if g.SessionTimeout != 0 {
		n.SessionTimeout, n.Reauth = g.SessionTimeout, g.Reauth
	}
	if g.IdleTimeout != 0 {
		n.IdleTimeout = g.IdleTimeout
	}
	method, mi := s.method, s.mi
	s.mi = max(0, slices.Index(s.methods, method))
	if why := d.authorize(s, n, ""); why != "" {
		s.mi = mi
		slog.Warn("dot1x: change of authorization refused", "mac", s.macText(), "err", why)
		return refuse(radErrInvalidRequest)
	}
	return ack, 0
}

// ---------------------------------------------------------------- the server

type DynAuthorStatus struct {
	Port       int           `json:"port"`
	Clients    []string      `json:"clients"`
	Listeners  []SvcListener `json:"listeners"`
	Requests   uint64        `json:"requests"`
	Accepted   uint64        `json:"accepted"`
	Refused    uint64        `json:"refused"`
	Dropped    uint64        `json:"dropped"` // unknown client, wrong key, bad packet
	Duplicates uint64        `json:"duplicates,omitempty"`
}

type dynAuthorDup struct {
	answer []byte
	at     time.Time
}

type dynAuthor struct {
	conf   atomic.Pointer[RadiusDynAuthor]
	bind   *vrfBinder
	act    func(*radiusPacket) (byte, uint32)
	mu     sync.Mutex
	dups   map[string]dynAuthorDup // answers sent lately, by client and authenticator
	warned time.Time
	st     struct{ requests, accepted, refused, dropped, dup atomic.Uint64 }
}

func newDynAuthor(c *RadiusDynAuthor, act func(*radiusPacket) (byte, uint32)) *dynAuthor {
	s := &dynAuthor{act: act, dups: map[string]dynAuthorDup{}}
	s.conf.Store(c)
	s.bind = newVRFBinder("radius dynamic-author", c.bind(), udpOpener(func(dev string) ([]net.PacketConn, error) {
		return listenSvc(dev, fmt.Sprintf(":%d", s.conf.Load().port()))
	}, s.receive))
	return s
}

func (s *dynAuthor) receive(conn net.PacketConn) error {
	buf := make([]byte, 65536)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		u, ok := udpSource(from)
		if !ok {
			continue
		}
		vrf := ""
		if x, ok := from.(*svcAddr); ok {
			vrf = x.vrf
		}
		a, _ := netip.AddrFromSlice(u.IP)
		if out := s.handle(buf[:n], a.Unmap(), u.Port, vrf, time.Now()); out != nil {
			if _, err := conn.WriteTo(out, from); err != nil {
				slog.Debug("radius dynamic-author: answer", "client", from, "err", err)
			}
		}
	}
}

func (s *dynAuthor) handle(b []byte, from netip.Addr, port int, vrf string, now time.Time) []byte {
	s.st.requests.Add(1)
	drop := func(why string) []byte {
		s.st.dropped.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.warned.IsZero() || now.Sub(s.warned) >= time.Minute {
			s.warned = now
			slog.Warn("radius dynamic-author: request dropped", "client", from, "vrf", vrf, "why", why)
		}
		return nil
	}
	key, ok := s.conf.Load().client(from, vrf)
	if !ok {
		return drop("not a configured client")
	}
	p, err := radiusDynRequest(b, []byte(key), now)
	if err != nil {
		return drop(err.Error())
	}
	// a client that heard no answer asks again with the same packet
	id := fmt.Sprintf("%s %s %d %d %x", vrf, from, port, p.ID, p.Auth)
	s.mu.Lock()
	for k, d := range s.dups {
		if now.Sub(d.at) > 2*dynAuthorWindow {
			delete(s.dups, k)
		}
	}
	d, dup := s.dups[id]
	s.mu.Unlock()
	if dup {
		s.st.dup.Add(1)
		return d.answer
	}
	code, cause := s.act(p)
	if cause == 0 {
		s.st.accepted.Add(1)
	} else {
		s.st.refused.Add(1)
	}
	out, err := radiusDynAnswer(p, code, cause, []byte(key))
	if err != nil {
		return drop(err.Error())
	}
	s.mu.Lock()
	s.dups[id] = dynAuthorDup{out, now}
	s.mu.Unlock()
	return out
}

func (s *dynAuthor) status() *DynAuthorStatus {
	c := s.conf.Load()
	out := &DynAuthorStatus{Port: c.port(), Clients: []string{}, Listeners: s.bind.listeners(c.bind()), Requests: s.st.requests.Load(),
		Accepted: s.st.accepted.Load(), Refused: s.st.refused.Load(), Dropped: s.st.dropped.Load(), Duplicates: s.st.dup.Load()}
	for _, x := range c.Clients {
		n := x.Address
		if x.VRF != "" {
			n += " vrf " + x.VRF
		}
		out.Clients = append(out.Clients, n)
	}
	return out
}

func (s *dynAuthor) Run(ctx context.Context) error {
	defer s.bind.closeAll()
	if err := s.bind.sync(); err != nil {
		return fmt.Errorf("radius dynamic-author: %w", err)
	}
	return s.bind.run(ctx)
}
