package main

// UPnP events (GENA). A subscriber names the URL that gets the events; it must be on the
// address the subscription came from, by number, so that the router can only be made to
// send something to the host that asked for it.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	genaTimeout  = 1800
	genaMaxHost  = 8
	genaMaxTotal = 128
	genaMaxFails = 3
)

type genaSub struct {
	sid     string
	peer    pmPeer
	service *igdService
	to      netip.AddrPort
	uri     string
	expires time.Time
	first   bool

	mu    sync.Mutex // one event at a time, in order
	seq   uint32
	fails int
	last  string // the variables sent last
}

type genaTable struct {
	mu   sync.Mutex
	subs []*genaSub
	// dial connects to a subscriber through its interface; tests replace it
	dial func(ctx context.Context, iface string, to netip.AddrPort) (net.Conn, error)
	slot chan struct{} // events being sent
}

func newGENA(dial func(context.Context, string, netip.AddrPort) (net.Conn, error)) *genaTable {
	return &genaTable{dial: dial, slot: make(chan struct{}, 8)}
}

// parseCallback reads CALLBACK: the first URL that leads to the host itself.
func parseCallback(v string, host netip.Addr) (to netip.AddrPort, uri string, ok bool) {
	if len(v) > 1024 {
		return
	}
	for _, s := range strings.Split(v, "<")[1:] {
		s, _, closed := strings.Cut(s, ">")
		if !closed {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" {
			continue
		}
		a, err := netip.ParseAddr(u.Hostname())
		if err != nil || a.Unmap().WithZone("") != host {
			continue
		}
		port := 80
		if u.Port() != "" {
			port = atoi(u.Port())
		}
		if port < 1 || port > 65535 {
			continue
		}
		uri := u.RequestURI()
		if strings.ContainsFunc(uri, func(r rune) bool { return r <= ' ' || r >= 0x7f }) || !strings.HasPrefix(uri, "/") {
			continue
		}
		return netip.AddrPortFrom(host, uint16(port)), uri, true
	}
	return
}

// subscribe makes or renews a subscription; nil with an HTTP status when it is refused.
func (g *genaTable) subscribe(p pmPeer, s *igdService, h http.Header, now time.Time) (*genaSub, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expire(now)
	sid, cb, nt := h.Get("SID"), h.Get("CALLBACK"), h.Get("NT")
	until := now.Add(genaTimeout * time.Second)
	if sid != "" {
		if cb != "" || nt != "" {
			return nil, 400
		}
		for _, x := range g.subs {
			if "uuid:"+x.sid == sid && x.peer == p && x.service == s {
				x.expires = until
				return &genaSub{sid: x.sid}, 200
			}
		}
		return nil, 412
	}
	if nt != "upnp:event" {
		return nil, 412
	}
	to, uri, ok := parseCallback(cb, p.Host)
	if !ok {
		return nil, 412
	}
	n := 0
	for _, x := range g.subs {
		if x.peer.Host == p.Host && x.peer.VRF == p.VRF {
			if x.service == s && x.to == to && x.uri == uri { // it forgot the first one
				x.expires = until
				return &genaSub{sid: x.sid}, 200
			}
			n++
		}
	}
	if n >= genaMaxHost || len(g.subs) >= genaMaxTotal {
		return nil, 503
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	x := hex.EncodeToString(id[:])
	sub := &genaSub{sid: x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:], peer: p, service: s, to: to, uri: uri, expires: until, first: true}
	g.subs = append(g.subs, sub)
	return sub, 200
}

func (g *genaTable) unsubscribe(p pmPeer, h http.Header) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.subs, func(x *genaSub) bool { return "uuid:"+x.sid == h.Get("SID") && x.peer == p })
	if i < 0 {
		return 412
	}
	g.subs = slices.Delete(g.subs, i, i+1)
	return 200
}

// expire removes subscriptions that ended or whose host does not answer. mu is held.
func (g *genaTable) expire(now time.Time) {
	g.subs = slices.DeleteFunc(g.subs, func(x *genaSub) bool { return !now.Before(x.expires) })
}

func (g *genaTable) list(vrf string, now time.Time) []*genaSub {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expire(now)
	return slices.DeleteFunc(slices.Clone(g.subs), func(x *genaSub) bool { return x.peer.VRF != vrf })
}

// drop removes the subscriptions that f names.
func (g *genaTable) drop(f func(*genaSub) bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.subs = slices.DeleteFunc(g.subs, f)
}

func (g *genaTable) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.subs)
}

// send sends an event in the background: the variables that changed since the last one.
func (g *genaTable) send(x *genaSub, vars [][2]string) {
	go func() {
		g.slot <- struct{}{}
		defer func() { <-g.slot }()
		x.mu.Lock()
		defer x.mu.Unlock()
		if all := fmt.Sprint(vars); all == x.last {
			return
		} else {
			x.last = all
		}
		seq := x.seq
		if x.seq++; x.seq == 0 {
			x.seq = 1 // 0 is the first event only
		}
		if err := g.post(x, seq, vars); err == nil {
			x.fails = 0
		} else if x.fails++; x.fails >= genaMaxFails {
			g.drop(func(y *genaSub) bool { return y == x })
		}
	}()
}

func genaBody(vars [][2]string) string {
	var b strings.Builder
	b.WriteString(xmlHead + `<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">`)
	for _, v := range vars {
		fmt.Fprintf(&b, "<e:property><%s>%s</%s></e:property>", v[0], xmlText(v[1]), v[0])
	}
	b.WriteString("</e:propertyset>\r\n")
	return b.String()
}

// post is one NOTIFY: a connection of its own, no redirects, a few seconds, and the
// status line is all that is read of the answer.
func (g *genaTable) post(x *genaSub, seq uint32, vars [][2]string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := g.dial(ctx, x.peer.Iface, x.to)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	body := genaBody(vars)
	_, err = io.WriteString(c, "NOTIFY "+x.uri+" HTTP/1.1\r\nHOST: "+x.to.String()+"\r\nCONTENT-TYPE: text/xml; charset=\"utf-8\"\r\nCONTENT-LENGTH: "+strconv.Itoa(len(body))+
		"\r\nNT: upnp:event\r\nNTS: upnp:propchange\r\nSID: uuid:"+x.sid+"\r\nSEQ: "+strconv.FormatUint(uint64(seq), 10)+"\r\nCONNECTION: close\r\n\r\n"+body)
	if err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(c, 256)).ReadString('\n')
	if err != nil {
		return err
	}
	if f := strings.Fields(line); len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/1.") || f[1] != "200" {
		return fmt.Errorf("the subscriber answered %q", strings.TrimSpace(line))
	}
	return nil
}
