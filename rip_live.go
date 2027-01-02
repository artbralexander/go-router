package main

// RIP and RIPng across a live upgrade (dv_live.go): the learned routes with the time since each
// was heard, the dead ones with their holddown, and what was advertised on each interface, so
// that a prefix that goes away later is still withdrawn.

import (
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"
)

type liveRIP struct {
	NextUpdate time.Time    `json:"next_update"`
	NextFlash  time.Time    `json:"next_flash,omitzero"`
	Flash      bool         `json:"flash,omitempty"`
	MD5Seq     uint32       `json:"md5_seq,omitempty"`
	Ifs        []liveRIf    `json:"ifs"`
	Nbrs       []liveRNbr   `json:"nbrs,omitempty"`
	Table      []liveREntry `json:"table"`
}

type liveRIf struct {
	If   dvIface    `json:"if"`
	Outs []liveROut `json:"outs,omitempty"`
}

type liveROut struct {
	Src     netip.Prefix `json:"src"`
	Version int          `json:"version"`
	Sent    []liveRSent  `json:"sent,omitempty"`
}

type liveRSent struct {
	P      netip.Prefix `json:"p"`
	NH     netip.Addr   `json:"nh,omitzero"`
	Metric uint32       `json:"m"`
	Tag    uint16       `json:"tag,omitempty"`
	Gone   int          `json:"gone,omitempty"`
}

type liveRNbr struct {
	If      string     `json:"if"`
	Addr    netip.Addr `json:"addr"`
	Heard   time.Time  `json:"heard"`
	Version int        `json:"version"`
	Seq     uint32     `json:"seq,omitempty"`
}

type liveREntry struct {
	P         netip.Prefix `json:"p"`
	Local     *ripLocal    `json:"local,omitempty"`
	Paths     []ripPath    `json:"paths,omitempty"`
	Metric    uint32       `json:"m"`
	Dead      bool         `json:"dead,omitempty"`
	Was       []netip.Addr `json:"was,omitempty"`
	WasMetric uint32       `json:"was_m,omitempty"`
	HoldUntil time.Time    `json:"hold,omitzero"`
	DieAt     time.Time    `json:"die,omitzero"`
	Since     time.Time    `json:"since"`
}

// handOver ends the instance without a word to the neighbors, and returns its state.
// The BFD sessions stay: BFD hands them over itself, after the protocols.
func (r *RIP) handOver() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started {
		return nil
	}
	r.started = false
	s := &liveRIP{NextUpdate: r.nextUpdate, NextFlash: r.nextFlash, Flash: r.flash, MD5Seq: r.md5Seq}
	for _, n := range slices.Sorted(maps.Keys(r.ifs)) {
		i := r.ifs[n]
		l := liveRIf{If: i.dvIface}
		for _, o := range i.outs {
			x := liveROut{Src: o.src, Version: o.version}
			for p, v := range o.sent {
				x.Sent = append(x.Sent, liveRSent{p, v.NextHop, v.Metric, v.Tag, v.gone})
			}
			l.Outs = append(l.Outs, x)
		}
		s.Ifs = append(s.Ifs, l)
		i.stopped.Store(true)
		i.conn = nil // it ends with the process; nothing leaves any more, whatever happens
	}
	for k, n := range r.nbrs {
		s.Nbrs = append(s.Nbrs, liveRNbr{k.ifn, k.addr, n.heard, n.version, n.seq})
	}
	for p, e := range r.table {
		s.Table = append(s.Table, liveREntry{p, e.local, e.paths, e.metric, e.dead, e.was, e.wasMetric, e.holdUntil, e.dieAt, e.since})
	}
	return s
}

// takeOver goes on with the state of the previous process. It reports whether it could.
func (r *RIP) takeOver() bool {
	return r.live.restore(r.now(), r.log, r.setLive, func() {
		clear(r.ifs)
		clear(r.nbrs)
		clear(r.table)
		r.flash = false
	})
}

func (r *RIP) setLive(raw []byte) error {
	s := &liveRIP{}
	if err := json.Unmarshal(raw, s); err != nil {
		return err
	}
	now, t := r.now(), r.cfg.timers()
	at := func(x time.Time) time.Time { return liveTime(now, x) }
	// An update may have been lost meanwhile: a route lives until the one after it, at least.
	oldest := now.Add(t.update + 2*ripTick - t.invalid)
	heard := func(x time.Time) time.Time {
		if x = at(x); x.Before(oldest) {
			return oldest
		}
		return x
	}
	for _, l := range s.Ifs {
		conf, passive, ok := r.cfg.iface(&l.If)
		if !ok {
			return errors.New("interface " + l.If.Name + " does not run the protocol any more")
		}
		i := &ripIf{dvIface: l.If, conf: conf, passive: passive, outs: map[ripOutKey]*ripOut{}}
		for _, x := range l.Outs {
			o := &ripOut{src: x.Src, version: x.Version, sent: map[netip.Prefix]ripSent{}}
			for _, v := range x.Sent {
				o.sent[v.P] = ripSent{ripRTE{Prefix: v.P, NextHop: v.NH, Metric: v.Metric, Tag: v.Tag}, v.Gone}
			}
			i.outs[ripOutKey{x.Src, x.Version}] = o
		}
		r.ifs[l.If.Name] = i
	}
	for _, l := range s.Table {
		e := &ripEntry{local: l.Local, paths: l.Paths, metric: l.Metric, dead: l.Dead, was: l.Was, wasMetric: l.WasMetric,
			holdUntil: at(l.HoldUntil), dieAt: at(l.DieAt), since: at(l.Since)}
		for k := range e.paths {
			if r.ifs[e.paths[k].If] == nil {
				return errors.New("a route leads over " + e.paths[k].If + ", which is not there")
			}
			e.paths[k].Heard = heard(e.paths[k].Heard)
		}
		if !e.dead && e.local == nil && len(e.paths) == 0 {
			return errors.New("prefix " + l.P.String() + " leads nowhere")
		}
		r.table[l.P] = e
	}
	// From here on nothing fails.
	r.nextUpdate, r.nextFlash, r.flash, r.md5Seq = at(s.NextUpdate), at(s.NextFlash), s.Flash, s.MD5Seq
	for p, e := range r.table {
		if len(e.paths) > 0 {
			r.install(p, e)
		}
	}
	for _, l := range s.Nbrs {
		if i := r.ifs[l.If]; i != nil {
			n := &ripNbr{heard: heard(l.Heard), version: l.Version, seq: l.Seq}
			r.nbrs[ripNbrKey{l.Addr, l.If}] = n
			r.watchBFD(i, l.Addr, n)
		}
	}
	r.log.Info("live upgrade: going on", "neighbors", len(s.Nbrs), "prefixes", len(s.Table))
	return nil
}

// liveTick ends the takeover.
func (r *RIP) liveTick(now time.Time) {
	if r.live == nil {
		return
	}
	waiting := false
	for _, i := range r.ifs {
		waiting = waiting || i.conn == nil && !i.Loop
	}
	if r.live.over(now, waiting) {
		r.live.done(r.mrib)
		r.live = nil
	}
}
