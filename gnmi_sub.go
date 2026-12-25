package main

import (
	"io"
	"log/slog"
	"time"
)

// Subscribe of gNMI. One goroutine serves a call: it builds the data, compares and sends,
// and does not build again before the client has taken what was sent. So a slow client
// gets fewer updates, each of them true, and nothing waits in memory for it. A client that
// takes nothing for gnmiSendTime is given up.
//
// On change works as in telemetry.go: by looking once a second.

func (c *gnmiCall) subscribe() error {
	b, err := c.read(gnmiMaxRequest)
	if err != nil {
		return err
	}
	q, err := decodeGNMISubscribe(b)
	if err != nil {
		return err
	}
	switch {
	case q.Poll:
		return grpcErr(grpcInvalid, "a poll before the subscription list")
	case len(q.Subs) == 0:
		return grpcErr(grpcInvalid, "the subscription list is empty")
	}
	subs := make([]*gnmiSub, len(q.Subs))
	var names []string
	for i, u := range q.Subs {
		if subs[i], err = newGNMISub(q, u); err != nil {
			g := grpcStatus(err)
			return grpcErr(g.Code, "subscription %d: %s", i+1, g.Msg)
		}
		names = append(names, gnmiPathNames(subs[i].path))
	}
	s := c.s
	s.mu.Lock()
	if len(s.subs) >= gnmiMaxSubs {
		s.mu.Unlock()
		return grpcErr(grpcExhausted, "%d subscriptions are open, which is the most", gnmiMaxSubs)
	}
	c.since, c.mode, c.format, c.paths = time.Now(), q.Mode, q.Encoding, names
	s.subs[c] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, c)
		s.mu.Unlock()
	}()

	x := &gnmiFeed{c: c, enc: q.Encoding, prefix: gnmiOwnPrefix(q.Prefix)}
	if err := x.round(subs, time.Now(), true, q.UpdatesOnly); err != nil {
		return err
	}
	if err := x.sync(); err != nil || q.Mode == gnmiOnce {
		return err // after ONCE the server ends the call
	}
	// what the client sends from now on: polls, or the end of its side
	type request struct {
		poll bool
		err  error
	}
	asked := make(chan request)
	go func() {
		defer func() { // what arrives is outside data, and this is not the call's goroutine
			if p := recover(); p != nil {
				c.panicked("Subscribe", p)
			}
		}()
		for {
			var r request
			b, err := grpcRead(c.body, c.enc, gnmiMaxRequest)
			if err == nil {
				var q gnmiSubscribe
				q, err = decodeGNMISubscribe(b)
				r.poll = q.Poll
			}
			r.err = err
			select {
			case asked <- r:
			case <-c.ctx.Done(): // also when the call has ended
				return
			}
			if err != nil {
				return
			}
		}
	}()
	watch := time.NewTicker(gnmiMinInterval)
	defer watch.Stop()
	in := asked
	for {
		select {
		case <-c.ctx.Done():
			return c.dead()
		case <-s.ctx.Done():
			return grpcErr(grpcUnavailable, "gNMI was turned off or restarts")
		case r := <-in:
			switch {
			case r.err == io.EOF && q.Mode == gnmiPoll:
				return nil
			case r.err == io.EOF: // it has nothing more to say, and still listens
				in = nil
				continue
			case r.err != nil:
				return r.err
			case !r.poll || q.Mode != gnmiPoll:
				return grpcErr(grpcInvalid, "only a poll can follow the subscription list, and only in the mode POLL")
			}
			if err := c.check(); err != nil {
				return err
			}
			if err := x.round(subs, time.Now(), true, q.UpdatesOnly); err != nil {
				return err
			}
			if err := x.sync(); err != nil {
				return err
			}
		case <-watch.C:
			if err := c.check(); err != nil {
				return err
			}
			if q.Mode == gnmiPoll {
				continue
			}
			now := time.Now()
			var due []*gnmiSub
			for _, u := range subs {
				if u.onChange || !now.Before(u.due) || u.beat > 0 && !now.Before(u.beatDue) {
					due = append(due, u)
				}
			}
			if len(due) > 0 {
				if err := x.round(due, now, false, false); err != nil {
					return err
				}
			}
		}
	}
}

func newGNMISub(q gnmiSubscribe, u gnmiSubscription) (*gnmiSub, error) {
	p, err := gnmiJoin(q.Prefix, u.Path)
	if err != nil {
		return nil, err
	}
	s := &gnmiSub{path: p, suppress: u.Suppress, every: u.Interval, beat: u.Heartbeat}
	if s.steps, err = gnmiResolve(p, true); err != nil || q.Mode != gnmiStream {
		return s, err
	}
	if s.beat > 0 && s.beat < gnmiMinInterval || s.every > 0 && s.every < gnmiMinInterval {
		return nil, grpcErr(grpcInvalid, "an interval must be at least %s", gnmiMinInterval)
	}
	switch u.Mode {
	case gnmiOnChange:
		s.onChange = true
	case gnmiSample:
		if s.every == 0 {
			s.every = gnmiMinInterval
		}
	default: // the router chooses: what is only configuration, when it changes
		s.onChange = len(s.steps) > 0 && !s.steps[len(s.steps)-1].deep
		if s.onChange {
			for n := range s.steps[len(s.steps)-1].at {
				s.onChange = s.onChange && !n.hasState()
			}
		}
		if s.every == 0 {
			s.every = gnmiDefInterval
		}
	}
	return s, nil
}

// gnmiPathNames is a path for the status: without its keys, which may be secrets.
func gnmiPathNames(p gnmiPath) string {
	out := ""
	for _, e := range p.Elem {
		out += "/" + e.Name
	}
	return orStr(out, "/")
}

// gnmiFeed sends notifications of one call.
type gnmiFeed struct {
	c      *gnmiCall
	enc    int
	prefix []byte
}

func (x *gnmiFeed) sync() error {
	var w pbWriter
	w.uint(3, 1)
	return x.c.send(w.b)
}

// round reads the data for subs and sends what each of them has to send now. first: the
// start of a subscription, or a poll. quiet: only remember, unless there is a last time.
func (x *gnmiFeed) round(subs []*gnmiSub, at time.Time, first, quiet bool) error {
	var roots []*yData
	if err := x.c.work(func() (err error) {
		roots, err = x.c.build(subs, true)
		return err
	}); err != nil {
		if first || x.c.ctx.Err() != nil {
			return err
		}
		slog.Debug("gnmi: the data could not be read", "user", x.c.who.user)
		return nil // the next time
	}
	for i, u := range subs {
		now := gnmiSelect(roots[i], u.steps, nil)
		was := u.last
		all := first && !quiet || !first && !u.onChange && !u.suppress
		if u.beat > 0 && !first && !at.Before(u.beatDue) {
			all = true
		}
		if u.beat > 0 && (first || all) {
			u.beatDue = at.Add(u.beat)
		}
		if first {
			u.due = at.Add(u.every)
		} else if !u.onChange && !at.Before(u.due) {
			if u.due = u.due.Add(u.every); u.due.Before(at) { // it could not keep up
				u.due = at.Add(u.every)
			}
		}
		u.last = now
		n := &gnmiNotice{x: x, at: at}
		if was != nil {
			update := n.update
			if all {
				update = func(gnmiUnit) {}
			}
			gnmiDiff(was, now, nil, n.remove, update)
		}
		if all {
			now.leaves(nil, n.update)
		}
		if err := n.flush(); err != nil {
			return err
		}
	}
	return nil
}

// gnmiNotice collects a Notification and sends it in parts that clients take.
type gnmiNotice struct {
	x   *gnmiFeed
	at  time.Time
	w   pbWriter
	n   uint64
	err error
}

func (n *gnmiNotice) remove(path []*yData) {
	d := path[len(path)-1]
	n.add(5, encodeGNMIData(path, gnmiGrouped(d.N)))
}

func (n *gnmiNotice) update(u gnmiUnit) { n.add(4, encodeGNMIUpdate(u.path, u.ds, n.x.enc)) }

func (n *gnmiNotice) add(field int, b []byte) {
	if n.err != nil {
		return
	}
	n.w.bytes(field, b)
	if n.n++; len(n.w.b) > gnmiChunk {
		n.err = n.flush()
	}
}

func (n *gnmiNotice) flush() error {
	if n.err != nil || n.n == 0 {
		return n.err
	}
	var w, out pbWriter
	w.uint(1, uint64(n.at.UnixNano()))
	w.bytes(2, n.x.prefix)
	w.b = append(w.b, n.w.b...)
	out.bytes(1, w.b)
	c := n.x.c
	if err := c.send(out.b); err != nil {
		return err
	}
	c.s.mu.Lock()
	c.updates += n.n
	c.bytes += uint64(len(out.b))
	c.s.mu.Unlock()
	n.w, n.n = pbWriter{}, 0
	return nil
}
