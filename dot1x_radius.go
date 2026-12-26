package main

// The RADIUS side of port access control: Access-Requests that carry EAP (RFC 3579) or
// a MAC address (Call-Check), what an Access-Accept grants (RFC 3580, RFC 4675 for the
// VLAN and Filter-Id, Cisco's attribute-value pairs), and the accounting of sessions.
// The exchange itself is the AAA engine's (aaa_radius.go).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	radFilterID          = 11
	radIdleTimeout       = 28
	radTerminationAction = 29
	radAcctInputOctets   = 42
	radAcctOutputOctets  = 43
	radAcctAuthentic     = 45
	radAcctInputPackets  = 47
	radAcctOutputPackets = 48
	radAcctInputGiga     = 52
	radAcctOutputGiga    = 53
	radEventTimestamp    = 55
	radTunnelType        = 64
	radTunnelMedium      = 65
	radTunnelGroupID     = 81
	radNASPortID         = 87
	radErrorCause        = 101

	radServiceCallCheck = 10
	radPortEthernet     = 15
	radAcctInterim      = 3
	radAuthenticRADIUS  = 1
	radTunnelVLAN       = 13
	radMedium802        = 6

	radTermLostCarrier  = 2
	radTermSessTimeout  = 5
	radTermAdminReboot  = 7
	radTermPortError    = 8
	radTermReauthFail   = 20
	radTermPortReinit   = 21
	radTermPortDisabled = 22

	// what a host's EAP method may put into one packet: an Ethernet frame less the
	// EAPOL header, with room for the tunnels between the router and the server
	dot1xFramedMTU = 1400
)

// dot1xAsk is one question to the servers.
type dot1xAsk struct {
	User    string
	Port    string
	NASPort int
	MAC     [6]byte // the host
	PortMAC [6]byte
	Session string // audit session ID
	EAP     []byte // nil: MAC authentication bypass
	State   []byte
	Server  string // the server that sent State; "" for the first question
	Timeout time.Duration
	Key     bool // a key for MACsec is wanted (macsec_eap.go)
}

// dot1xAnswer is what came back.
type dot1xAnswer struct {
	Dead   bool   // no server answered
	Code   byte   // Accept, Reject or Challenge
	Server string // "group/server", for the next round and the show commands
	EAP    []byte
	State  []byte
	Grant  dot1xGrant
	Err    string // why the answer cannot be used
	Msg    string // Reply-Message
	// Timeout is the Session-Timeout of a Challenge: how long to wait for the host
	Timeout int
	// the session key of an accepted login and its name, for MACsec, or why there is none.
	// They stay in memory
	MSK     secretBytes
	KeyName []byte
	KeyErr  string
}

// dot1xGrant is what an Access-Accept says about the session.
type dot1xGrant struct {
	User           string   `json:"user,omitempty"`
	Voice          bool     `json:"voice,omitempty"`
	VLAN           string   `json:"vlan,omitempty"` // number or name
	Filter         string   `json:"filter,omitempty"`
	ACL4           []string `json:"acl4,omitempty"` // entries of ip:inacl#N, in order
	ACL6           []string `json:"acl6,omitempty"`
	DACL           []string `json:"dacl,omitempty"` // downloadable lists, whose entries are in ACL4 and ACL6 (dot1x_dacl.go)
	SessionTimeout int      `json:"session_timeout,omitempty"`
	Reauth         bool     `json:"reauth,omitempty"` // Termination-Action RADIUS-Request
	IdleTimeout    int      `json:"idle_timeout,omitempty"`
	Class          [][]byte `json:"class,omitempty"`
}

func (g *dot1xGrant) empty() bool {
	return !g.Voice && g.VLAN == "" && !g.filtered()
}

// filtered tells whether the server gave the host an access list.
func (g *dot1xGrant) filtered() bool {
	return g.Filter != "" || len(g.ACL4)+len(g.ACL6)+len(g.DACL) > 0
}

func dot1xMACText(m [6]byte, sep string) string {
	var p []string
	for _, b := range m {
		p = append(p, fmt.Sprintf("%02X", b))
	}
	return strings.Join(p, sep)
}

// radiusSign encodes an Access-Request with a Message-Authenticator as its first
// attribute.
func radiusSign(p *radiusPacket, secret []byte) ([]byte, error) {
	q := *p
	q.Attrs = append([]radiusAttr{{radMessageAuth, make([]byte, 16)}}, p.Attrs...)
	b, err := q.marshal()
	if err != nil {
		return nil, err
	}
	return b, radiusSetMessageAuth(b, secret, p.Auth[:])
}

// dot1xAttrs are the attributes that tell a session apart, the same in authentication
// and accounting.
func dot1xAttrs(p *radiusPacket, port string, nasPort int, mac, portMAC [6]byte, session string) {
	p.addInt(radNASPortType, radPortEthernet)
	p.addInt(radNASPort, uint32(nasPort))
	p.addString(radNASPortID, port)
	p.addString(radCalledStation, dot1xMACText(portMAC, "-"))
	p.addString(radCallingStation, dot1xMACText(mac, "-"))
	p.add(radVendorSpecific, radiusCiscoAVPair("audit-session-id="+session))
}

// dot1xRequest builds an Access-Request.
func dot1xRequest(q dot1xAsk, nas string, local netip.Addr, secret []byte) ([]byte, *radiusPacket, error) {
	p, err := newRadiusRequest(radAccessRequest)
	if err != nil {
		return nil, nil, err
	}
	if len(q.User) > 253 {
		return nil, nil, errors.New("the user name is longer than 253 bytes")
	}
	p.addString(radUserName, q.User)
	radiusNAS(p, nas, local)
	dot1xAttrs(p, q.Port, q.NASPort, q.MAC, q.PortMAC, q.Session)
	if q.EAP == nil {
		p.add(radUserPassword, radiusHidePassword([]byte(q.User), secret, p.Auth))
		p.addInt(radServiceType, radServiceCallCheck)
		p.add(radVendorSpecific, radiusCiscoAVPair("service-type=Call Check"))
	} else {
		p.addInt(radServiceType, radServiceFramed)
		p.addInt(radFramedMTU, dot1xFramedMTU)
		for _, f := range eapFragments(q.EAP) {
			p.add(radEAPMessage, f)
		}
		if q.State != nil {
			p.add(radState, q.State)
		}
		if q.Key {
			p.add(radEAPKeyName, []byte{0}) // RFC 7268 section 2.2: a question for it
		}
	}
	b, err := radiusSign(p, secret)
	return b, p, err
}

// radiusTagged splits a tunnel attribute's tag (RFC 2868) from its string.
func radiusTagged(v []byte) (tag byte, s string) {
	if len(v) > 0 && v[0] <= 0x1f {
		return v[0], string(v[1:])
	}
	return 0, string(v)
}

// ciscoAVPairs are the attribute-value pairs of a packet.
func ciscoAVPairs(p *radiusPacket) (out []string) {
	for _, a := range p.Attrs {
		if a.Type != radVendorSpecific || len(a.Value) < 6 || binary.BigEndian.Uint32(a.Value) != radVendorCisco {
			continue
		}
		for v := a.Value[4:]; len(v) >= 2 && int(v[1]) >= 2 && int(v[1]) <= len(v); v = v[v[1]:] {
			if v[0] == radCiscoAVPair {
				out = append(out, string(v[2:v[1]]))
			}
		}
	}
	return out
}

// dot1xParseGrant reads what an Access-Accept or a CoA-Request grants. An attribute the
// router understands and cannot follow is an error: the host would get more than the
// server meant.
func dot1xParseGrant(p *radiusPacket) (g dot1xGrant, err error) {
	// tunnels by tag: the first with type VLAN and medium 802 names the VLAN
	type tunnel struct {
		typ, medium uint32
		group       string
		has         bool
	}
	tun := map[byte]*tunnel{}
	var tags []byte
	at := func(tag byte) *tunnel {
		if tun[tag] == nil {
			tun[tag] = &tunnel{}
			tags = append(tags, tag)
		}
		return tun[tag]
	}
	for _, a := range p.Attrs {
		u32 := uint32(0)
		if len(a.Value) == 4 {
			u32 = binary.BigEndian.Uint32(a.Value)
		}
		switch a.Type {
		case radUserName:
			g.User = string(a.Value)
		case radFilterID:
			f := string(a.Value)
			if out, ok := strings.CutSuffix(f, ".out"); ok {
				return g, fmt.Errorf("Filter-Id %q: access list %s would filter what the host receives, which port access lists cannot do", f, out)
			}
			f = strings.TrimSuffix(f, ".in")
			if g.Filter != "" && g.Filter != f {
				return g, errors.New("two Filter-Id attributes")
			}
			g.Filter = f
		case radClass:
			g.Class = append(g.Class, a.Value)
		case radSessionTimeout:
			g.SessionTimeout = int(min(u32, 1<<31-1))
		case radIdleTimeout:
			g.IdleTimeout = int(min(u32, 1<<31-1))
		case radTerminationAction:
			g.Reauth = u32 == 1
		case radTunnelType, radTunnelMedium:
			if len(a.Value) != 4 {
				return g, fmt.Errorf("radius attribute %d with %d bytes", a.Type, len(a.Value))
			}
			t := at(a.Value[0])
			if a.Type == radTunnelType {
				t.typ = u32 & 0xffffff
			} else {
				t.medium = u32 & 0xffffff
			}
		case radTunnelGroupID:
			tag, s := radiusTagged(a.Value)
			t := at(tag)
			t.group, t.has = s, true
		}
	}
	for _, tag := range tags {
		t := tun[tag]
		if t.typ == radTunnelVLAN && !t.has {
			// some servers tag the type and medium but not the group
			for _, o := range tags {
				if tun[o].has && tun[o].typ == 0 {
					t.group, t.has = tun[o].group, true
				}
			}
		}
		if t.typ == radTunnelVLAN && t.medium == radMedium802 && t.group != "" && g.VLAN == "" {
			g.VLAN = t.group
		}
	}
	if len(tags) > 0 && g.VLAN == "" {
		return g, errors.New("tunnel attributes that do not name a VLAN (Tunnel-Type VLAN, Tunnel-Medium-Type 802, Tunnel-Private-Group-ID)")
	}
	var acl dot1xACLLines
	for _, av := range ciscoAVPairs(p) {
		k, v, _ := strings.Cut(av, "=")
		l := strings.ToLower(k)
		switch {
		case l == "device-traffic-class":
			g.Voice = strings.EqualFold(v, "voice")
		case strings.HasSuffix(l, dot1xDACLAttr):
			if v == "" || len(v) > 253 {
				return g, fmt.Errorf("bad attribute-value pair %q", av)
			}
			if !slices.Contains(g.DACL, v) {
				g.DACL = append(g.DACL, v)
			}
		case strings.HasPrefix(l, "ip:outacl") || strings.HasPrefix(l, "ipv6:outacl"):
			return g, fmt.Errorf("%s: port access lists filter only what the host sends", k)
		default:
			if _, err := acl.read(av); err != nil {
				return g, err
			}
		}
	}
	g.ACL4, g.ACL6 = acl.sorted()
	switch {
	case len(g.DACL) > 0 && (g.Filter != "" || len(g.ACL4)+len(g.ACL6) > 0):
		return g, fmt.Errorf("the downloadable access list %s together with Filter-Id or inacl entries", g.DACL[0])
	case len(g.DACL) > 2:
		return g, fmt.Errorf("%d downloadable access lists: one for IPv4 and one for IPv6 are possible", len(g.DACL))
	}
	return g, nil
}

// dot1xReadAnswer turns a checked response into an answer.
func dot1xReadAnswer(p *radiusPacket) dot1xAnswer {
	r := dot1xAnswer{Code: p.Code}
	for _, a := range p.Attrs {
		switch a.Type {
		case radEAPMessage:
			r.EAP = append(r.EAP, a.Value...)
		case radState:
			r.State = a.Value
		case radReplyMessage:
			r.Msg += string(a.Value)
		}
	}
	switch p.Code {
	case radAccessChallenge:
		r.Timeout = int(radiusAttrUint(p, radSessionTimeout))
	case radAccessAccept:
		var err error
		if r.Grant, err = dot1xParseGrant(p); err != nil {
			r.Err = err.Error()
		}
	}
	return r
}

// dot1xAAA is what the state machines ask of AAA; tests replace it.
type dot1xAAA interface {
	// Ask sends a question; done is called once, from another goroutine
	Ask(q dot1xAsk, done func(dot1xAnswer))
	// Authorizes tells whether what the server grants applies ("aaa authorization
	// network default group ...")
	Authorizes() bool
	// Download gets the entries of the downloadable lists a grant names; it may take seconds
	Download(g *dot1xGrant) error
	Account(r dot1xRecord)
	// Update is "aaa accounting update": minutes between records (0: none), and whether
	// new information is sent at once
	Update() (minutes int, newInfo bool)
}

// dot1xRecord is an accounting record.
type dot1xRecord struct {
	Status     uint32 // radAcctStart, radAcctStop, radAcctInterim
	User       string
	Port       string
	NASPort    int
	MAC        [6]byte
	PortMAC    [6]byte
	Session    string // audit session ID
	AcctID     string
	Class      [][]byte
	Seconds    int
	InPackets  uint64
	InBytes    uint64
	OutPackets uint64
	OutBytes   uint64
	Cause      uint32
	At         time.Time
}

func dot1xAcctRequest(r dot1xRecord, nas string, local netip.Addr, secret []byte) ([]byte, *radiusPacket, error) {
	p, err := newRadiusRequest(radAccountingRequest)
	if err != nil {
		return nil, nil, err
	}
	p.addInt(radAcctStatusType, r.Status)
	p.addString(radAcctSessionID, r.AcctID)
	p.addString(radUserName, r.User)
	radiusNAS(p, nas, local)
	dot1xAttrs(p, r.Port, r.NASPort, r.MAC, r.PortMAC, r.Session)
	p.addInt(radServiceType, radServiceFramed)
	p.addInt(radAcctAuthentic, radAuthenticRADIUS)
	for _, c := range r.Class {
		p.add(radClass, c)
	}
	p.addInt(radEventTimestamp, uint32(r.At.Unix()))
	if r.Status != radAcctStart {
		p.addInt(radAcctSessionTime, uint32(r.Seconds))
		for _, x := range []struct {
			t byte
			v uint64
		}{{radAcctInputOctets, r.InBytes & 0xffffffff}, {radAcctInputGiga, r.InBytes >> 32}, {radAcctOutputOctets, r.OutBytes & 0xffffffff},
			{radAcctOutputGiga, r.OutBytes >> 32}, {radAcctInputPackets, r.InPackets}, {radAcctOutputPackets, r.OutPackets}} {
			p.addInt(x.t, uint32(x.v))
		}
	}
	if r.Status == radAcctStop {
		p.addInt(radAcctTermCause, r.Cause)
	}
	b, err := radiusAccountingRequest(p, secret)
	return b, p, err
}

// dot1xClient is the real dot1xAAA: the AAA engine in force at the time of each question.
type dot1xClient struct {
	engine func() *aaaEngine
	mu     sync.Mutex
	dead   map[string]time.Time // servers that did not answer, asked last for a while
	acct   chan dot1xRecord
	lists  map[string]*dot1xDACL // downloaded (dot1x_dacl.go)
}

// dot1xDeadTime is how long a server that did not answer is asked after the others.
const dot1xDeadTime = time.Minute

func newDot1xClient(engine func() *aaaEngine) *dot1xClient {
	return &dot1xClient{engine: engine, dead: map[string]time.Time{}}
}

func (c *dot1xClient) Authorizes() bool {
	e := c.engine()
	if e == nil {
		return false
	}
	l, ok := findAAAList(e.cfg.AuthorNetwork, "default", 0)
	// a list with the local methods only is for PPP users
	return ok && slices.ContainsFunc(l.Methods, func(m string) bool { return strings.HasPrefix(m, "group ") })
}

func (c *dot1xClient) Update() (int, bool) {
	if e := c.engine(); e != nil {
		return e.cfg.AcctUpdate, e.cfg.AcctNewInfo
	}
	return 0, false
}

type dot1xServer struct {
	key  string // "group/server"
	dead string // the key it is remembered by when it does not answer
	g    AAAGroup
	s    RadiusServer
}

// servers lists the RADIUS servers of a method list, those that did not answer lately
// last.
func (c *dot1xClient) servers(e *aaaEngine, lists []AAAList, use string) []dot1xServer {
	l, ok := findAAAList(lists, "default", 0)
	if !ok {
		return nil
	}
	return c.serversOf(e, l, use)
}

func (c *dot1xClient) serversOf(e *aaaEngine, l AAAList, use string) (out []dot1xServer) {
	for _, m := range l.Methods {
		n := strings.TrimPrefix(m, "group ")
		g, ok := e.cfg.group(n)
		if !ok || g.Type != "radius" {
			continue
		}
		for _, sn := range g.Servers {
			if s, ok := e.radiusServer(sn); ok {
				out = append(out, dot1xServer{n + "/" + sn, use + " " + sn, g, s})
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	late := func(x dot1xServer) int { return int(b2i(time.Since(c.dead[x.dead]) < dot1xDeadTime)) }
	slices.SortStableFunc(out, func(a, b dot1xServer) int { return late(a) - late(b) })
	return out
}

// isDead tells whether a server did not answer lately.
func (c *dot1xClient) isDead(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Since(c.dead[key]) < dot1xDeadTime
}

func (c *dot1xClient) mark(key string, dead bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if dead {
		c.dead[key] = time.Now()
	} else {
		delete(c.dead, key)
	}
}

func (c *dot1xClient) Ask(q dot1xAsk, done func(dot1xAnswer)) {
	go func() { done(c.ask(q)) }()
}

func (c *dot1xClient) ask(q dot1xAsk) dot1xAnswer {
	e := c.engine()
	if e == nil {
		return dot1xAnswer{Dead: true, Err: "AAA is off (aaa new-model)"}
	}
	list := c.servers(e, e.cfg.Dot1x, "auth")
	if q.Server != "" { // the conversation is with one server
		list = slices.DeleteFunc(list, func(x dot1xServer) bool { return x.key != q.Server })
	}
	if len(list) == 0 {
		return dot1xAnswer{Dead: true, Err: "no RADIUS server (aaa authentication dot1x default group radius)"}
	}
	ctx := context.Background()
	if q.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, q.Timeout)
		defer cancel()
	}
	var last error
	for _, x := range list {
		var auth [16]byte // of the request, which hides the keys in the answer
		resp, err := e.radiusExchange(ctx, x.g, x.s, x.s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
			b, p, err := dot1xRequest(q, e.nas, local, []byte(x.s.Key))
			if err == nil {
				auth = p.Auth
			}
			return b, p, err
		})
		if err != nil {
			last = fmt.Errorf("%s: %w", x.s.Name, err)
			c.mark(x.dead, true)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		c.mark(x.dead, false)
		r := dot1xReadAnswer(resp)
		r.Server = x.key
		if q.Key && r.Code == radAccessAccept {
			if r.MSK, r.KeyName, err = macsecReadKey(resp, auth, []byte(x.s.Key)); err != nil {
				r.KeyErr = err.Error()
			}
		}
		if r.Code == radAccessAccept && r.Err == "" && c.Authorizes() { // otherwise the lists are ignored
			if err := c.fill(ctx, e, x, &r.Grant); err != nil {
				r.Err = err.Error()
			}
		}
		return r
	}
	return dot1xAnswer{Dead: true, Err: last.Error()}
}

// Account sends records in order, from one goroutine that ends when there are none
// left: accounting never delays a host.
func (c *dot1xClient) Account(r dot1xRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.acct == nil {
		c.acct = make(chan dot1xRecord, 1024)
		go func(ch chan dot1xRecord) {
			for r := range ch {
				acctWait()
				c.account(r)
			}
		}(c.acct)
	}
	select {
	case c.acct <- r:
	default:
		slog.Warn("dot1x: accounting record dropped, the servers are too slow", "interface", r.Port, "user", r.User)
	}
}

func (c *dot1xClient) account(r dot1xRecord) {
	e := c.engine()
	if e == nil {
		return
	}
	if l, ok := findAAAList(e.cfg.AcctDot1x, "default", 0); !ok || l.Mode == "stop-only" && r.Status != radAcctStop {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, x := range c.servers(e, e.cfg.AcctDot1x, "acct") {
		_, err := e.radiusExchange(ctx, x.g, x.s, x.s.acctPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
			return dot1xAcctRequest(r, e.nas, local, []byte(x.s.Key))
		})
		c.mark(x.dead, err != nil)
		if err == nil {
			return
		}
	}
	slog.Warn("dot1x: accounting record lost: no server answered", "interface", r.Port, "user", r.User)
}
