package main

import (
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Notifications of NETCONF (RFC 5277): the stream NETCONF with the events of RFC 6470
// about sessions, changes of the configuration and confirmed commits.

const ncNotifSchema = `
ietf-netconf-notifications
 container netconf-config-change
  container changed-by
   leaf server empty
   leaf username string
   leaf session-id uint32
   leaf source-host string
  leaf datastore enumeration=running|startup
 container netconf-session-start
  leaf username string
  leaf session-id uint32
  leaf source-host string
 container netconf-session-end
  leaf username string
  leaf session-id uint32
  leaf source-host string
  leaf killed-by uint32
  leaf termination-reason enumeration=closed|killed|dropped|timeout|bad-hello|other
 container netconf-confirmed-commit
  leaf username string
  leaf session-id uint32
  leaf source-host string
  leaf confirm-event enumeration=start|cancel|timeout|extend|complete
  leaf timeout uint32
`

var ncNotifications = sync.OnceValue(func() *yNode {
	root := &yNode{Name: "notification"}
	yParseSchema(root, ncNotifSchema)
	return root
})

// ncSubscription is a session's <create-subscription>. Its own goroutine sends, so that a
// client that does not read holds up nobody.
type ncSubscription struct {
	filter []*ncElem // nil: everything
	ch     chan *yData
}

func (s *ncSession) subscribe(_ *Router, rpc *ncRPC) (string, error) {
	p := rpc.params
	if st := p.text("stream"); st != "" && st != "NETCONF" {
		e := yErr(400, "invalid-value", "", "there is no stream %.80q, only NETCONF", st)
		e.Elem, e.App = "stream", true
		return "", e
	}
	for _, k := range []string{"startTime", "stopTime"} {
		if p.kid(k) != nil {
			e := yErr(400, "operation-not-supported", "", "the stream keeps no old notifications: no <%s>", k)
			e.Elem = k
			return "", e
		}
	}
	sub := &ncSubscription{ch: make(chan *yData, ncMaxQueue)}
	if f := p.kid("filter"); f != nil {
		if t := f.attr("type"); t != "" && t != "subtree" {
			e := yErr(400, "operation-not-supported", "", "filter: type=%.40q is not supported, use a subtree filter", t)
			e.Elem, e.Attr = "filter", "type"
			return "", e
		}
		sub.filter = append([]*ncElem{}, f.Kids...)
	}
	if !s.notify.CompareAndSwap(nil, sub) {
		e := yErr(409, "operation-failed", "", "this session has a subscription already")
		e.App = true
		return "", e
	}
	go func() {
		mods := yangSchemaOf().mods
		for {
			select {
			case <-s.ctx.Done():
				return
			case d := <-sub.ch:
				var b strings.Builder
				b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<notification xmlns=\"" + ncNotifNS + "\">\n<eventTime>" + d.V + "</eventTime>\n")
				writeYXML(&b, d.Kids, "", mods, "")
				b.WriteString("</notification>\n")
				if s.send(b.String()) != nil {
					s.end("connection lost")
					return
				}
				atomic.AddUint32(&s.stat.OutNotifications, 1)
			}
		}
	}()
	return "", nil
}

// event tells the subscribers. It never waits.
func (rt *ncRuntime) event(name string, s *ncSession, more map[string]string) {
	who := map[string]string{}
	if s != nil {
		who = map[string]string{"username": s.User, "session-id": strconv.Itoa(int(s.ID)), "source-host": ncHost(s.From)}
	}
	rt.post(name, "", who, more)
}

// ncHost: only an address is a source-host.
func ncHost(from string) string {
	if from == "local" {
		return ""
	}
	return from
}

// changed is called for every change of a datastore, whoever made it (cfgmgmt.go).
func (rt *ncRuntime) changed(ds string, m changeMeta) {
	who := map[string]string{"username": m.User, "session-id": "0"}
	if m.Internal || m.User == "" {
		who = map[string]string{"server": ""}
	} else if id, ok := strings.CutPrefix(m.Session, ncSessionPrefix); ok {
		rt.mu.Lock()
		if n, err := strconv.ParseUint(id, 10, 32); err == nil && rt.sessions[uint32(n)] != nil {
			o := rt.sessions[uint32(n)]
			who = map[string]string{"username": o.User, "session-id": id, "source-host": ncHost(o.From)}
		}
		rt.mu.Unlock()
	}
	rt.post("netconf-config-change", "changed-by", who, map[string]string{"datastore": ds})
}

// post builds a notification; the leafs who go into the container in, if it has a name.
func (rt *ncRuntime) post(name, in string, who, more map[string]string) {
	rt.mu.Lock()
	var to []*ncSession
	for _, s := range rt.sessions {
		if s.notify.Load() != nil {
			to = append(to, s)
		}
	}
	rt.mu.Unlock()
	if len(to) == 0 {
		return
	}
	root := &yData{N: ncNotifications(), V: time.Now().UTC().Format(time.RFC3339Nano)}
	d := root.new(name)
	fill := func(d *yData, leafs map[string]string) {
		for _, n := range d.N.Kids {
			if v, ok := leafs[n.Name]; ok && (v != "" || n.Type.Base == "empty") {
				d.Kids = append(d.Kids, &yData{N: n, V: v})
			}
		}
	}
	at := d
	if in != "" {
		at = d.new(in)
	}
	fill(at, who)
	fill(d, more)
	mods := yangSchemaOf().mods
	for _, s := range to {
		sub := s.notify.Load()
		out := root
		if sub.filter != nil {
			out = ncFilter(sub.filter, root, mods)
			out.V = root.V
			if len(out.Kids) == 0 {
				continue
			}
		}
		select {
		case sub.ch <- out:
		default: // a gap must not go unnoticed: the client connects again
			slog.Warn("netconf: a client does not read its notifications, session ended", "session", s.ID, "user", s.User)
			s.end("notifications not read")
		}
	}
}

// trialTimeout is called when nobody confirmed a commit in time (cfgmgmt.go).
func (rt *ncRuntime) trialTimeout(t *cfgTrial) {
	if strings.HasPrefix(t.Session, ncSessionPrefix) {
		rt.post("netconf-confirmed-commit", "", map[string]string{"username": strings.TrimPrefix(t.User, "netconf:")}, map[string]string{"confirm-event": "timeout"})
	}
}
