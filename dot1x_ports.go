package main

// Port access control, the ports: putting the configuration and the sessions into the
// kernel, following links, the VLAN overlay, saved sessions, and the unit.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

var dot1xStateFile = "/run/bgprouter/dot1x-sessions.json"

// ---------------------------------------------------------------- what others see

// dot1xL2 keeps the layer 2 planner apart from a change of a port's VLAN here and of its
// link by the registry of err-disabled ports (errdisable.go). It is taken with the
// runtime's lock held, so its holder must never want that lock.
var dot1xL2 sync.Mutex

// dot1xOverlay is the configuration with the VLANs of the authorized hosts in it.
func dot1xOverlay(c *Config) *Config {
	v := dot1xRT.view.Load()
	if c.Dot1x == nil || c.L2 == nil || len(v.vlans) == 0 {
		return c
	}
	out, l := *c, *c.L2
	l.Ports = slices.Clone(l.Ports)
	for i := range l.Ports {
		p := &l.Ports[i]
		if id := v.vlans[p.Name]; id != 0 && dot1xSwitched(c, p.Name) {
			p.AccessVLAN = id
		}
	}
	out.L2 = &l
	return &out
}

// dot1xHeld are the ports the layer 2 unit must keep down: enforced ones that are not
// closed yet. The runtime brings them up when they are. index tells an interface's index,
// 0 without one: a device that was recreated is another one, and open.
func dot1xHeld(c *Config, index func(string) int, held map[string]bool) map[string]bool {
	v := dot1xRT.view.Load()
	for _, p := range dot1xEnforced(c) {
		if idx := index(p); idx != 0 && v.gated[p] != idx {
			if held == nil {
				held = map[string]bool{}
			}
			held[p] = true
		}
	}
	return subHeld(c, index, macsecHeld(c, index, held)) // ports with MACsec or subscribers, likewise (macsec.go, subscriber.go)
}

// dot1xAdmits tells whether a host may use a port now. Packet sockets see the frames of
// a closed port too; who learns from them must ask first.
func dot1xAdmits(port string, mac [6]byte) bool {
	v := dot1xRT.view.Load()
	hosts, closed := v.closed[port]
	return !closed || v.open[port] || hosts[mac]
}

// dot1xAdmitsFrame is dot1xAdmits for the source of an Ethernet frame.
func dot1xAdmitsFrame(port string, frame []byte) bool {
	return len(frame) >= 12 && dot1xAdmits(port, [6]byte(frame[6:12]))
}

func (d *dot1xRuntime) publish() {
	v := &dot1xView{vlans: map[string]int{}, closed: map[string]map[[6]byte]bool{}, open: map[string]bool{}, gated: map[string]int{},
		macsec: map[string]macsecEAPPort{}}
	for n, p := range d.ports {
		if p.vlan != 0 {
			v.vlans[n] = p.vlan
		}
		m := map[[6]byte]bool{}
		for mac, s := range p.hosts {
			if s.authz {
				m[mac] = true
			}
		}
		v.closed[n] = m
		if macsecEAP(d.cfg, n) {
			v.macsec[n] = p.macsecKeys()
		}
		v.open[n] = p.conf.Control == dot1xAuto && (p.conf.Open || p.conf.hostMode() == dot1xMultiHost && len(m) > 0)
		if p.attached {
			v.gated[n] = p.idx
		}
	}
	d.view.Store(v)
}

// ---------------------------------------------------------------- the kernel

// putPort writes a port's entry.
func (d *dot1xRuntime) putPort(p *dot1xPortRT) {
	if d.be == nil || p.idx == 0 {
		return
	}
	flags, until := uint32(0), d.be.Now()+uint64(dot1xLease)
	hosts := 0
	for _, s := range p.hosts {
		if s.authz {
			hosts++
		}
	}
	if p.errdis.IsZero() {
		if p.conf.ControlIn {
			flags |= dfOut
		}
		if p.conf.Control == dot1xAuto {
			if hosts > 0 {
				flags |= dfOut
				if p.conf.hostMode() == dot1xMultiHost {
					flags |= dfIn
				}
			}
			if p.conf.Open {
				flags |= dfIn | dfOut | dfWatch
			}
		}
		if hosts == 0 || p.conf.Open { // open by configuration: not a matter of the daemon
			until = dot1xForever
		}
	}
	if err := d.be.Put(dmPort, dot1xPortKey(p.idx), dot1xPortVal(flags, until)); err != nil {
		p.err = err.Error()
	}
}

// putHost writes an authorized host's entry, and the port's.
func (d *dot1xRuntime) putHost(s *dot1xSession) error {
	p := s.p
	if d.be == nil || p.idx == 0 {
		return errors.New("the port is not there")
	}
	key := dot1xHostKey(p.idx, s.mac)
	if d.be.Get(dmCount, key) == nil {
		s.count = dot1xCounters{}
		if err := d.be.Put(dmCount, key, make([]byte, 32)); err != nil {
			return err
		}
	}
	tag := uint32(dot1xUntagged)
	switch {
	case !p.switched:
		tag = dot1xAnyTag // the whole port: routed, or a bridge group that ignores tags
	case s.domain == dot1xVoice && p.voice != 0:
		tag = uint32(p.voice)
	}
	if err := d.be.Put(dmHost, key, dot1xHostVal(d.be.Now()+uint64(dot1xLease), tag)); err != nil {
		return err
	}
	d.putPort(p)
	return nil
}

func (d *dot1xRuntime) readCounters(s *dot1xSession) {
	if d.be == nil || s.p.idx == 0 {
		return
	}
	if v := d.be.Get(dmCount, dot1xHostKey(s.p.idx, s.mac)); v != nil {
		c := parseDot1xCounters(v)
		if c.InPackets != s.count.InPackets {
			s.active = d.now()
		}
		s.count = c
	}
}

// syncACLs loads the access lists of the authorized hosts when they changed.
func (d *dot1xRuntime) syncACLs() error {
	var hosts []dot1xACLHost
	var own [2][]string
	for _, p := range d.ports {
		for _, s := range p.hosts {
			if g := &s.grant; s.authz && p.idx != 0 && g.filtered() {
				progs, err := dot1xACLProgs(d.cfg, *g)
				if err != nil {
					return err
				}
				hosts = append(hosts, dot1xACLHost{p.name, s.mac, progs})
				for i := range progs {
					if progs[i] != nil && p.conf.Open {
						own[i] = append(own[i], dot1xOwnElement(p.name, s.mac))
					}
				}
			}
		}
	}
	var groups *ogSet
	if d.cfg != nil && d.cfg.Firewall != nil {
		groups = d.cfg.Firewall.objGroups()
	}
	script := dot1xACLScript(hosts, groups)
	if d.be == nil {
		return nil
	}
	return d.loadACLs(script, own)
}

// moveVLAN gives the port the VLAN of its hosts; 0 returns it to the configured one.
func (d *dot1xRuntime) moveVLAN(p *dot1xPortRT, vlan int) error {
	if vlan == p.base {
		vlan = 0
	}
	if vlan == p.vlan || !p.switched {
		return nil
	}
	old := p.vlan
	dot1xL2.Lock()
	p.vlan = vlan
	d.publish()
	err := error(nil)
	if d.be != nil {
		err = d.be.SetVLAN(p.name, orInt(vlan, p.base), p.voice)
	}
	if err != nil {
		p.vlan = old
		d.publish()
	}
	dot1xL2.Unlock()
	if err != nil {
		return fmt.Errorf("VLAN %d: %w", orInt(vlan, p.base), err)
	}
	d.relearn()
	return nil
}

// ---------------------------------------------------------------- configuration

func (d *dot1xRuntime) configure(c *Config) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cfg = c
	names := dot1xEnforced(c)
	for _, w := range dot1xWarnings(c) {
		slog.Warn("dot1x: " + w)
	}
	if len(names) == 0 {
		d.clearKernel()
		d.err = ""
		return nil
	}
	system := c.Dot1x.SystemAuthControl
	for n, p := range d.ports {
		if !slices.Contains(names, n) {
			d.drop(p)
		}
	}
	for _, n := range names {
		conf := *c.Dot1x.port(n)
		p := d.ports[n]
		if p == nil {
			p = &dot1xPortRT{name: n, hosts: map[[6]byte]*dot1xSession{}}
			if d.be != nil && d.fresh {
				p.idx = d.be.Index(n) // it is there already: not one that came back
			}
			d.ports[n] = p
		}
		base, voice, private, bridged := 0, 0, 0, false
		if l := c.L2.port(n); l != nil {
			base, voice, bridged = l.access(), l.voiceID(), l.isSwitchport() || l.BridgeGroup != 0
			if l.pvlan() {
				private = orInt(l.PVHostSecondary, -1)
			}
		}
		switched := dot1xSwitched(c, n)
		p.shut = slices.ContainsFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == n && ic.Shutdown })
		if p.known && (!reflect.DeepEqual(p.conf, conf) || p.switched != switched || p.bridged != bridged || p.voice != voice || p.private != private || system != d.system) {
			// other rules: every host starts again
			for _, s := range d.sorted(p) {
				d.end(s, radTermPortReinit)
			}
			d.recover(p)
		}
		p.known, p.conf, p.switched, p.bridged, p.voice, p.private = true, conf, switched, bridged, voice, private
		if p.base != base {
			p.base = base
			if p.vlan == base {
				p.vlan = 0
			}
		}
	}
	d.system = system
	if d.be == nil {
		be, err := d.open()
		if err == nil {
			err = be.Load()
		}
		if err != nil {
			// a port that cannot be controlled stays closed: its link goes down
			d.err = err.Error()
			for _, p := range d.ports {
				d.hang(p, err)
			}
			d.publish()
			return fmt.Errorf("dot1x: %w", err)
		}
		d.be = be
	}
	d.err = ""
	for _, p := range d.ports {
		for _, s := range d.sorted(p) {
			if g := &s.grant; s.authz && g.filtered() {
				if _, err := dot1xACLProgs(c, *g); err != nil {
					slog.Warn("dot1x: a host's access list is gone", "interface", p.name, "mac", s.macText(), "err", err)
					d.end(s, radTermAdminReset)
				}
			}
			if s.authz && s.vlan != 0 {
				if _, err := dot1xVLANID(c, fmt.Sprint(s.vlan)); err != nil {
					slog.Warn("dot1x: a host's VLAN is gone", "interface", p.name, "mac", s.macText(), "err", err)
					d.end(s, radTermAdminReset)
				}
			}
		}
	}
	if !d.fresh {
		d.fresh = true
		for _, p := range d.ports {
			p.idx = d.be.Index(p.name)
			p.link = d.be.Link(p.name)
		}
		d.restore()
		for _, p := range d.ports {
			d.probe(p)
		}
		d.be.Sweep(func() map[string]bool {
			keep := map[string]bool{}
			for n := range d.ports {
				keep[n] = true
			}
			return keep
		}())
	}
	if err := d.syncACLs(); err != nil {
		slog.Warn("dot1x: access lists", "err", err)
	}
	err := d.sync(true)
	d.publish()
	d.dirty = true
	return err
}

// hang keeps a port down that cannot be closed.
func (d *dot1xRuntime) hang(p *dot1xPortRT, why error) {
	p.err = why.Error()
	if !p.down {
		slog.Error("dot1x: the port cannot be controlled and is kept down", "interface", p.name, "err", why)
	}
	p.down = true
	d.publish() // nobody may raise it from here on
	dot1xL2.Lock()
	defer dot1xL2.Unlock()
	if err := d.setLink(p.name, false); err != nil {
		slog.Debug("dot1x: link", "interface", p.name, "err", err)
	}
}

// raise brings a port up that is closed, unless another feature err-disabled it. The layer
// 2 unit and its keeper plan a port that is not closed yet as down (dot1xHeld): the port is
// published as closed first, and a plan from before that has run when dot1xL2 is free, so
// that its "down" cannot come after the "up" here.
func (d *dot1xRuntime) raise(name string) error {
	d.publish()
	return d.errs.raise(name)
}

// mayUp answers the registry of err-disabled ports: a port that should be closed and is
// not must not come up. sync raises it when it is.
func (d *dot1xRuntime) mayUp(name string, index int) bool {
	v := d.view.Load()
	_, closed := v.closed[name]
	return !closed || v.gated[name] == index
}

// disable err-disables a port whose sessions have ended.
func (d *dot1xRuntime) disable(p *dot1xPortRT, cause, why string) error {
	p.errdis, p.errCause, p.probing = d.now(), cause, false
	d.dirty = true
	d.save() // at once: ending the sessions has saved the port without it
	err := d.errs.disable(p.name, cause, why)
	if err != nil {
		slog.Warn("dot1x: cannot shut the port down", "interface", p.name, "err", err)
	}
	return err
}

// recover ends an err-disabled state from here.
func (d *dot1xRuntime) recover(p *dot1xPortRT) {
	if p.errdis.IsZero() {
		return
	}
	cause := p.errCause
	d.enabled(p)
	d.publish()
	if p.shut {
		return // "shutdown" ends it in the registry, and the port stays down
	}
	if err := d.errs.clear(p.name, cause); err != nil {
		slog.Warn("dot1x: cannot bring the port up", "interface", p.name, "err", err)
	}
}

// recovered is told by the registry that the timer, "clear errdisable" or "shutdown" ended
// it. The registry has raised the port.
func (d *dot1xRuntime) recovered(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// the server or a further violation may have shut it down again meanwhile
	if p := d.ports[name]; p != nil && !p.errdis.IsZero() && !d.errs.has(name, p.errCause) {
		d.enabled(p)
		d.probe(p)
	}
}

func (d *dot1xRuntime) enabled(p *dot1xPortRT) {
	p.errdis, p.errCause = time.Time{}, ""
	d.dirty = true
	d.save()
	d.putPort(p)
}

// drop takes a port out of access control.
func (d *dot1xRuntime) drop(p *dot1xPortRT) {
	for _, s := range d.sorted(p) {
		d.end(s, radTermPortReinit)
	}
	if err := d.moveVLAN(p, 0); err != nil {
		slog.Warn("dot1x: VLAN", "interface", p.name, "err", err)
	}
	if p.sock != nil {
		_ = p.sock.Close()
		p.sock = nil
	}
	if d.be != nil {
		d.be.Detach(p.name)
	}
	p.attached = false
	if d.be != nil && p.idx != 0 {
		_ = d.be.Del(dmPort, dot1xPortKey(p.idx))
	}
	delete(d.ports, p.name) // no longer ours to keep down
	down := p.down && !p.shut && p.errdis.IsZero()
	p.idx = 0
	d.recover(p)
	if down {
		if err := d.raise(p.name); err != nil {
			slog.Warn("dot1x: cannot bring the port up", "interface", p.name, "err", err)
		}
	}
}

func (d *dot1xRuntime) clearKernel() {
	for _, p := range d.ports {
		d.drop(p)
	}
	d.publish()
	if d.be != nil {
		if err := d.be.OwnLists([2][]string{}); err != nil {
			slog.Warn("dot1x: access lists", "err", err)
		}
		if d.acls != "" {
			if err := d.be.LoadACLs(""); err != nil {
				slog.Warn("dot1x: access lists", "err", err)
			}
		}
		d.be.Close()
	}
	d.be, d.acls, d.own, d.fresh = nil, "", [2][]string{}, false
	_ = os.Remove(d.file)
}

// ---------------------------------------------------------------- ports

// sync follows interfaces and links; full also looks whether the programs are in place.
func (d *dot1xRuntime) sync(full bool) error {
	if d.be == nil {
		return nil
	}
	var errs []error
	changed := false
	for _, name := range slices.Sorted(maps.Keys(d.ports)) {
		p := d.ports[name]
		if idx := d.be.Index(name); idx != p.idx {
			// the interface came, went or is another one of that name
			for _, s := range d.sorted(p) {
				d.end(s, radTermLostCarrier)
			}
			if p.idx != 0 {
				_ = d.be.Del(dmPort, dot1xPortKey(p.idx))
			}
			p.down = idx != 0 // the keepers leave a new device down until it is closed (dot1xHeld)
			if p.sock != nil {
				_ = p.sock.Close()
				p.sock = nil
			}
			p.idx, p.attached, p.link, changed = idx, false, dot1xLink{}, true
			if d.acls != "" {
				d.acls = "?" // the chains of the old interface are gone
				if err := d.syncACLs(); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if p.idx == 0 {
			continue
		}
		if !p.attached || full && !d.be.Attached(name) {
			d.putPort(p) // the entry first: the program refuses everything without one
			for _, s := range p.hosts {
				if s.authz {
					if err := d.putHost(s); err != nil {
						errs = append(errs, err)
					}
				}
			}
			if err := d.be.Attach(name); err != nil {
				p.attached, changed = false, true
				d.hang(p, err)
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			p.attached, p.err, changed = true, "", true
		}
		if p.down {
			p.down = false
			if !p.shut && p.errdis.IsZero() {
				if err := d.raise(p.name); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if p.sock == nil && p.conf.Control == dot1xAuto && p.conf.PAE && d.system {
			s, err := d.be.Listen(name, func(src [6]byte, pdu []byte) { d.eapolIn(name, src, pdu) })
			if err != nil {
				p.err = err.Error()
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
			p.sock = s
		} else if p.sock != nil && (p.conf.Control != dot1xAuto || !p.conf.PAE || !d.system) {
			_ = p.sock.Close()
			p.sock = nil
		}
		l := d.be.Link(name)
		was := p.link
		p.link = l
		if was.Changes != l.Changes || was.Up != l.Up { // a short flap counts too: the host may be another
			for _, s := range d.sorted(p) {
				d.end(s, radTermLostCarrier)
			}
			p.probing, p.silent = false, false
			d.probe(p)
		}
	}
	if changed {
		d.publish()
	}
	return errors.Join(errs...)
}

// probe asks who is there when a port has no host yet.
func (d *dot1xRuntime) probe(p *dot1xPortRT) {
	if p.link.Up && len(p.hosts) == 0 && p.errdis.IsZero() && p.conf.Control == dot1xAuto && slices.Contains(p.conf.methods(d.system), dot1xMethod) {
		p.probing, p.probes, p.probeAt = true, 0, d.now()
	}
}

// tick runs twice a second.
func (d *dot1xRuntime) tick() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ports) == 0 {
		return
	}
	now := d.now()
	d.ticks++
	if d.be == nil {
		if d.ticks%20 == 0 { // the kernel refused at first: try again
			c := d.cfg
			d.mu.Unlock()
			err := d.configure(c)
			d.mu.Lock()
			if err != nil {
				slog.Debug("dot1x", "err", err)
			}
		}
		return
	}
	if err := d.sync(d.ticks%10 == 0); err != nil && d.err != err.Error() {
		d.err = err.Error()
		slog.Warn("dot1x: not fully in effect", "err", err)
	} else if err == nil {
		d.err = ""
	}
	d.newHosts()
	if d.ticks%10 == 0 {
		for _, p := range d.ports {
			for _, s := range p.hosts {
				if s.authz {
					d.readCounters(s)
				}
			}
		}
	}
	for _, n := range slices.Sorted(maps.Keys(d.ports)) {
		if p := d.ports[n]; p != nil {
			d.step(p, now)
		}
	}
	if now.Sub(d.renew) >= dot1xRenew {
		d.renew = now
		for _, p := range d.ports {
			d.putPort(p)
			for _, s := range p.hosts {
				if s.authz {
					if err := d.putHost(s); err != nil {
						slog.Warn("dot1x: host entry", "interface", p.name, "err", err)
					}
				}
			}
		}
		d.dirty = true
	}
	d.save()
}

// newHosts takes the addresses the programs did not know.
func (d *dot1xRuntime) newHosts() {
	kvs, err := d.be.Dump(dmSeen)
	if err != nil {
		return
	}
	byIdx := map[int]*dot1xPortRT{}
	for _, p := range d.ports {
		if p.idx != 0 {
			byIdx[p.idx] = p
		}
	}
	for _, kv := range kvs {
		_ = d.be.Del(dmSeen, kv.Key)
		idx, mac, tag, ok := parseDot1xSeen(kv.Key)
		if p := byIdx[idx]; ok && p != nil && p.link.Up {
			d.host(p, mac, tag, false)
		}
	}
}

func (d *dot1xRuntime) start() {
	d.mu.Lock()
	d.running, d.early = true, false
	for _, r := range d.pending {
		d.aaa.Account(r)
	}
	d.pending = nil
	for _, p := range d.ports {
		if p.probing {
			p.probeAt = d.now()
		}
	}
	d.mu.Unlock()
	d.stop, d.done = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				d.tick()
			}
		}
	}(d.stop, d.done)
}

// halt stops the conversation with hosts and servers. The ports stay as they are.
func (d *dot1xRuntime) halt() {
	if d.stop != nil {
		close(d.stop)
		<-d.done
		d.stop = nil
	}
	d.mu.Lock()
	d.running = false
	d.mu.Unlock()
}

// shutdown stops the runtime. With keep (the router stops or restarts) the ports stay as
// they are: closed for new hosts, and open for the authorized ones until their time
// ends or the next start takes the sessions over.
func (d *dot1xRuntime) shutdown(keep bool) {
	d.halt()
	d.mu.Lock()
	defer d.mu.Unlock()
	if !keep {
		d.clearKernel()
		return
	}
	if d.be != nil {
		for _, p := range d.ports {
			d.putPort(p)
			for _, s := range p.hosts {
				if s.authz {
					_ = d.putHost(s)
				}
			}
		}
		d.dirty = true
		d.save()
		for _, p := range d.ports {
			if p.sock != nil {
				_ = p.sock.Close()
			}
			for _, s := range p.hosts {
				s.gen = -1 // an answer still to come changes nothing
			}
		}
		d.be.Close()
	}
	d.be, d.ports, d.acls, d.fresh = nil, map[string]*dot1xPortRT{}, "", false
}

// ---------------------------------------------------------------- saved sessions

type dot1xSaved struct {
	Boot   string           `json:"boot"`
	At     uint64           `json:"at"` // kernel clock
	System bool             `json:"system"`
	Ports  []dot1xSavedPort `json:"ports"`
}

type dot1xSavedPort struct {
	Name     string             `json:"name"`
	Index    int                `json:"index"`
	Changes  uint64             `json:"changes"`
	Conf     Dot1xPort          `json:"conf"`
	Switched bool               `json:"switched,omitempty"`
	Voice    int                `json:"voice,omitempty"`
	EAPOL    bool               `json:"eapol,omitempty"`
	Private  int                `json:"private,omitempty"`
	ErrDis   string             `json:"err_disabled,omitempty"` // the cause
	Violator string             `json:"violator,omitempty"`
	Sessions []dot1xSavedClient `json:"sessions"`
}

type dot1xSavedClient struct {
	MAC     [6]byte       `json:"mac"`
	Tag     uint32        `json:"tag"`
	ID      string        `json:"id"`
	Acct    string        `json:"acct,omitempty"`
	User    string        `json:"user"`
	Method  string        `json:"method"`
	Special string        `json:"special,omitempty"`
	EAPOL   bool          `json:"eapol,omitempty"`
	Grant   dot1xGrant    `json:"grant"`
	Age     time.Duration `json:"age"`
	Reauth  time.Duration `json:"reauth,omitempty"` // left; 0: none
	Count   dot1xCounters `json:"count"`
	Base    dot1xCounters `json:"base"`
}

func (d *dot1xRuntime) save() {
	if !d.dirty || d.be == nil || !d.fresh {
		return
	}
	d.dirty = false
	now := d.now()
	f := dot1xSaved{Boot: d.be.Boot(), At: d.be.Now(), System: d.system, Ports: []dot1xSavedPort{}}
	for _, n := range slices.Sorted(maps.Keys(d.ports)) {
		p := d.ports[n]
		sp := dot1xSavedPort{Name: n, Index: p.idx, Changes: p.link.Changes, Conf: p.conf, Switched: p.switched, Voice: p.voice, EAPOL: p.eapol,
			Private: p.private, ErrDis: p.errCause, Violator: p.violator}
		for _, s := range d.sorted(p) {
			if !s.authz {
				continue
			}
			c := dot1xSavedClient{MAC: s.mac, Tag: s.tag, ID: s.id, Acct: s.acct, User: s.user, Method: s.method, Special: s.special,
				EAPOL: s.eapol, Grant: s.grant, Age: now.Sub(s.since), Count: s.count, Base: s.base}
			if !s.reauthAt.IsZero() {
				c.Reauth = max(1, s.reauthAt.Sub(now))
			}
			sp.Sessions = append(sp.Sessions, c)
		}
		f.Ports = append(f.Ports, sp)
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(d.file), 0o755)
	}
	if err == nil {
		err = dot1xWriteState(d.file, b)
	}
	if err != nil {
		slog.Warn("dot1x: saving the sessions failed", "err", err)
	}
}

// dot1xWriteState replaces the file in one step, but does not wait for the disk: the file
// is for the next start under the same boot, which reads it from memory in any case. On a
// busy disk that wait took seconds, in which no host and no server got an answer.
func dot1xWriteState(path string, b []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp) // its permissions would stay
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// restore takes over the sessions of the previous run: those on links that have not
// changed since, under the same settings. The others are over, which accounting is told.
func (d *dot1xRuntime) restore() {
	b, err := os.ReadFile(d.file)
	if err != nil {
		return
	}
	var f dot1xSaved
	if err := json.Unmarshal(b, &f); err != nil {
		slog.Warn("dot1x: saved sessions", "err", err)
		return
	}
	now, kernel := d.now(), d.be.Now()
	same := f.Boot == d.be.Boot() && f.At <= kernel
	gone := time.Duration(0)
	if same {
		gone = time.Duration(kernel - f.At)
	}
	n := 0
	for _, sp := range f.Ports {
		p := d.ports[sp.Name]
		ok := same && p != nil && p.idx != 0 && p.idx == sp.Index && p.switched == sp.Switched && p.voice == sp.Voice && p.private == sp.Private &&
			f.System == d.system && reflect.DeepEqual(p.conf, sp.Conf)
		if ok && sp.ErrDis != "" {
			p.violator = sp.Violator
			_ = d.disable(p, sp.ErrDis, "still down since the previous run")
			continue
		}
		ok = ok && p.link.Up && p.link.Changes == sp.Changes
		if ok {
			p.eapol = sp.EAPOL
		}
		for _, c := range sp.Sessions {
			s := &dot1xSession{p: p, mac: c.MAC, tag: c.Tag, id: c.ID, acct: c.Acct, user: c.User, count: c.Count, base: c.Base,
				eapol: c.EAPOL, status: map[string]string{}}
			s.since, s.active, s.interim, s.domain = now.Add(-c.Age-gone), now, now, dot1xData
			if ok {
				s.methods = p.conf.methods(d.system)
				s.mi = max(0, slices.Index(s.methods, c.Method))
				p.hosts[s.mac] = s
				d.gen++
				s.gen = d.gen
				// the counters continue where they were: the new maps start at zero
				_ = d.be.Put(dmCount, dot1xHostKey(p.idx, s.mac), c.Count.marshal())
				if why := d.authorize(s, c.Grant, c.Special); why == "" {
					s.since = now.Add(-c.Age - gone)
					s.user, s.reauthAt = c.User, time.Time{}
					s.status[c.Method] = "Authc Success"
					if c.Reauth > 0 {
						s.reauthAt = now.Add(max(0, c.Reauth-gone))
					}
					if c.Special == dot1xCritical {
						s.probe = now.Add(dot1xProbe)
					}
					n++
					continue
				}
				delete(p.hosts, s.mac)
			}
			if s.acct != "" {
				cause := uint32(radTermLostCarrier)
				if !same {
					cause = radTermAdminReboot
				}
				r := dot1xRecord{Status: radAcctStop, User: c.User, Port: sp.Name, NASPort: sp.Index, MAC: c.MAC, Session: c.ID, AcctID: c.Acct, Class: c.Grant.Class,
					Seconds: int((c.Age + gone) / time.Second), InPackets: c.Count.InPackets - c.Base.InPackets, InBytes: c.Count.InBytes - c.Base.InBytes,
					OutPackets: c.Count.OutPackets - c.Base.OutPackets, OutBytes: c.Count.OutBytes - c.Base.OutBytes, Cause: cause, At: now}
				if p != nil {
					r.PortMAC = p.link.MAC
				}
				d.record(r)
			}
		}
	}
	if n > 0 {
		slog.Info("dot1x: sessions of the previous run continue", "sessions", n)
	}
}

// ---------------------------------------------------------------- operator and server

// clear ends sessions, or starts them again without closing the port (reauth): of one
// port, one host, or all. It brings err-disabled ports back.
func (d *dot1xRuntime) clear(iface, mac string, reauth bool) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if iface != "" && d.ports[iface] == nil {
		return 0, fmt.Errorf("port access control is not in effect on %s", iface)
	}
	n := 0
	for _, name := range slices.Sorted(maps.Keys(d.ports)) {
		p := d.ports[name]
		if iface != "" && iface != name {
			continue
		}
		if mac == "" && !reauth && !p.errdis.IsZero() {
			d.recover(p)
			slog.Info("dot1x: port recovered", "interface", name)
			n++
		}
		for _, s := range d.sorted(p) {
			if mac != "" && !strings.EqualFold(mac, s.macText()) {
				continue
			}
			n++
			if reauth {
				d.begin(s, 0)
				continue
			}
			d.end(s, radTermAdminReset)
		}
		if mac == "" && !reauth && p.link.Up && len(p.hosts) == 0 && p.conf.Control == dot1xAuto {
			p.viols, p.violator, p.silent = 0, "", false
			d.probe(p)
		}
	}
	if n == 0 && mac != "" {
		return 0, fmt.Errorf("no session of %s", mac)
	}
	return n, nil
}

// bounce takes the link of a port down and up again, so that its host asks for a new
// address; for CoA.
func (d *dot1xRuntime) bounce(p *dot1xPortRT) {
	for _, s := range d.sorted(p) {
		d.end(s, radTermPortReinit)
	}
	name := p.name
	if err := d.setLink(name, false); err != nil {
		slog.Warn("dot1x: bounce", "interface", name, "err", err)
		return
	}
	time.AfterFunc(dot1xBounceTime, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if q := d.ports[name]; q != nil && (q.shut || q.down || !q.errdis.IsZero()) {
			return
		}
		if err := d.raise(name); err != nil {
			slog.Warn("dot1x: bounce", "interface", name, "err", err)
		}
	})
}

var dot1xBounceTime = 10 * time.Second

// ---------------------------------------------------------------- status

// Dot1xStatus is /api/dot1x.
type Dot1xStatus struct {
	Configured        bool              `json:"configured"`
	SystemAuthControl bool              `json:"system_auth_control"`
	CriticalEAPOL     bool              `json:"critical_eapol,omitempty"`
	Error             string            `json:"error,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
	Ports             []Dot1xPortStatus `json:"ports"`
	DynAuthor         *DynAuthorStatus  `json:"dynamic_author,omitempty"`
}

type Dot1xPortStatus struct {
	Interface   string         `json:"interface"`
	PortControl string         `json:"port_control"`
	Enforced    bool           `json:"enforced"`
	Active      bool           `json:"active"` // the programs are on the port
	LinkUp      bool           `json:"link_up"`
	Error       string         `json:"error,omitempty"`
	HostMode    string         `json:"host_mode"`
	VLAN        int            `json:"vlan,omitempty"` // in effect
	Violation   string         `json:"violation"`
	Violations  uint64         `json:"violations,omitempty"`
	Violator    string         `json:"last_violator,omitempty"`
	ErrDisabled string         `json:"err_disabled,omitempty"`
	RxEAPOL     uint64         `json:"eapol_received"`
	TxEAPOL     uint64         `json:"eapol_sent"`
	BadEAPOL    uint64         `json:"eapol_invalid,omitempty"`
	Config      Dot1xPort      `json:"config"`
	Sessions    []Dot1xSession `json:"sessions"`
}

type Dot1xSession struct {
	MAC        string            `json:"mac"`
	User       string            `json:"user,omitempty"`
	Domain     string            `json:"domain"`
	Status     string            `json:"status"` // authorized, authenticating, held
	Authorized bool              `json:"authorized"`
	Method     string            `json:"method,omitempty"`
	Special    string            `json:"special,omitempty"` // guest, auth-fail, critical
	VLAN       int               `json:"vlan,omitempty"`
	ACL        string            `json:"access_list,omitempty"`
	SessionID  string            `json:"session_id"`
	AcctID     string            `json:"accounting_id,omitempty"`
	Server     string            `json:"server,omitempty"`
	Seconds    int64             `json:"seconds"`
	Reauth     int64             `json:"reauthenticate_in,omitempty"`
	Reason     string            `json:"reason,omitempty"` // why it is held
	Retry      int64             `json:"retry_in,omitempty"`
	Methods    []Dot1xMethodStat `json:"methods,omitempty"`
	InPackets  uint64            `json:"in_packets,omitempty"`
	InBytes    uint64            `json:"in_bytes,omitempty"`
	OutPackets uint64            `json:"out_packets,omitempty"`
	OutBytes   uint64            `json:"out_bytes,omitempty"`
	MACsec     string            `json:"macsec,omitempty"` // whether the login gave a key
}

type Dot1xMethodStat struct {
	Method string `json:"method"`
	State  string `json:"state"`
}

func (d *dot1xRuntime) status() Dot1xStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Dot1xStatus{Error: d.err, Ports: []Dot1xPortStatus{}}
	if d.cfg == nil || d.cfg.Dot1x == nil {
		return st
	}
	now, c := d.now(), d.cfg.Dot1x
	st.Configured, st.SystemAuthControl, st.CriticalEAPOL, st.Warnings = true, c.SystemAuthControl, c.CriticalEAPOL, dot1xWarnings(d.cfg)
	for _, conf := range c.Ports {
		ps := Dot1xPortStatus{Interface: conf.Interface, PortControl: conf.control(), Enforced: c.enforced(&conf), HostMode: conf.hostMode(),
			Violation: conf.violation(), Config: conf, Sessions: []Dot1xSession{}}
		p := d.ports[conf.Interface]
		if p == nil {
			st.Ports = append(st.Ports, ps)
			continue
		}
		ps.Active, ps.LinkUp, ps.Error, ps.Violations, ps.Violator = p.attached, p.link.Up, p.err, p.viols, p.violator
		ps.RxEAPOL, ps.TxEAPOL, ps.BadEAPOL = p.rxEAPOL, p.txEAPOL, p.badEAPOL
		if p.switched {
			ps.VLAN = orInt(p.vlan, p.base)
		}
		if !p.errdis.IsZero() {
			ps.ErrDisabled = p.errdis.UTC().Format(time.RFC3339)
		}
		for _, s := range d.sorted(p) {
			d.readCounters(s)
			x := Dot1xSession{MAC: s.macText(), User: s.user, Domain: s.domain, Status: "authenticating", Authorized: s.authz, Method: s.method, Special: s.special,
				ACL: s.grant.Filter, SessionID: s.id, AcctID: s.acct, Server: s.server, Seconds: int64(now.Sub(s.since) / time.Second),
				InPackets: s.count.InPackets, InBytes: s.count.InBytes, OutPackets: s.count.OutPackets, OutBytes: s.count.OutBytes}
			if len(s.grant.ACL4)+len(s.grant.ACL6) > 0 {
				x.ACL = "from the server"
			}
			if len(s.grant.DACL) > 0 {
				x.ACL = chPrintable(strings.Join(s.grant.DACL, ", ")) + " (downloaded)"
			}
			switch {
			case s.authz:
				x.Status, x.VLAN = "authorized", ps.VLAN
				if s.domain == dot1xVoice {
					x.VLAN = orInt(p.voice, ps.VLAN)
				}
				if len(s.keys) > 0 {
					x.MACsec = "key from this login"
				} else if s.keyWhy != "" {
					x.MACsec = "no key: " + s.keyWhy
				}
				if !s.reauthAt.IsZero() {
					x.Reauth = max(1, int64(s.reauthAt.Sub(now)/time.Second))
				}
			case s.state == dsHeld:
				x.Status, x.Reason, x.Retry = "held", s.held, max(1, int64(s.next.Sub(now)/time.Second))
			}
			for _, m := range s.methods {
				x.Methods = append(x.Methods, Dot1xMethodStat{m, orStr(s.status[m], "Not run")})
			}
			ps.Sessions = append(ps.Sessions, x)
		}
		st.Ports = append(st.Ports, ps)
	}
	return st
}
