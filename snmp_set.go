package main

// SNMP write access (docs/monitoring.md#snmp-write-access): SET for a small set of
// objects that the running configuration has a line for, so that a change through SNMP
// is a configuration change like any other: checked, applied by the reconciler,
// recorded in the archive with its author, subject to the lock and to confirmed
// commits, and not saved until "write memory".
//
//	sysContact.0, sysName.0, sysLocation.0   snmp-server contact, hostname, location
//	ifAdminStatus.N                          shutdown, no shutdown
//	ifAlias.N                                description
//
// All variables of a request take effect together or not at all (RFC 3416 4.2.5).

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// Further error-status values (RFC 3416), and SNMPv1's badValue.
const (
	snmpBadValue            = 3
	snmpWrongType           = 7
	snmpWrongLength         = 8
	snmpWrongValue          = 10
	snmpNoCreation          = 11
	snmpInconsistentValue   = 12
	snmpResourceUnavailable = 13
	snmpCommitFailed        = 14
)

// v1Error maps an SNMPv2 error-status to SNMPv1 (RFC 3584 section 4.4).
func v1Error(e int) int {
	switch e {
	case snmpNoError, snmpTooBig, snmpNoSuchName, snmpBadValue, snmpGenErr:
		return e
	case snmpNoAccess, snmpNoCreation, snmpNotWritable, snmpAuthorization:
		return snmpNoSuchName
	case snmpWrongType, snmpWrongLength, snmpWrongValue, snmpInconsistentValue:
		return snmpBadValue
	}
	return snmpGenErr
}

// snmpEdit is what a SET asks for, checked and ready to go into the configuration.
type snmpEdit struct {
	Contact, Name, Location *string
	Admin                   map[string]bool   // interface -> up
	Alias                   map[string]string // interface -> description
}

func (e *snmpEdit) String() string {
	var out []string
	for _, x := range []struct {
		n string
		v *string
	}{{"sysContact", e.Contact}, {"sysName", e.Name}, {"sysLocation", e.Location}} {
		if x.v != nil {
			out = append(out, x.n)
		}
	}
	for i := range e.Admin {
		out = append(out, "ifAdminStatus "+i)
	}
	for i := range e.Alias {
		out = append(out, "ifAlias "+i)
	}
	return strings.Join(out, ", ")
}

var (
	oidSysContact = oidSystem.add(4, 0)
	oidSysName    = oidSystem.add(5, 0)
	oidSysLoc     = oidSystem.add(6, 0)
	oidIfAdmin    = oidIfEntry.add(7)
	oidIfAlias    = oidIfXEntry.add(18)
)

// snmpText accepts what a configuration line can hold unchanged: printable ASCII
// (DisplayString allows more, but a line break would start another command), without
// blanks that the configuration would drop.
func snmpText(v snmpValue, limit int) (string, int) {
	if v.Type != berOctets {
		return "", snmpWrongType
	}
	if len(v.Bytes) > limit {
		return "", snmpWrongLength
	}
	for _, b := range v.Bytes {
		if b < 0x20 || b > 0x7e {
			return "", snmpWrongValue
		}
	}
	s := string(v.Bytes)
	if s != strings.Join(strings.Fields(s), " ") {
		return "", snmpWrongValue
	}
	return s, 0
}

// planSet checks a SET against the view and the snapshot of its context. On an error
// index names the variable, from 1.
func planSet(vbs []varBind, write snmpView, snap mibView) (e snmpEdit, status, index int) {
	e.Admin, e.Alias = map[string]bool{}, map[string]string{}
	text := func(p **string, s string) int {
		if *p != nil && **p != s {
			return snmpInconsistentValue
		}
		*p = &s
		return 0
	}
	one := func(vb varBind) int {
		o, v := vb.Name, vb.Value
		if !write.includes(o) {
			return snmpNoAccess
		}
		switch {
		case o.cmp(oidSysContact) == 0, o.cmp(oidSysLoc) == 0:
			s, bad := snmpText(v, 255)
			if bad != 0 {
				return bad
			}
			if o.cmp(oidSysContact) == 0 {
				return text(&e.Contact, s)
			}
			return text(&e.Location, s)
		case o.cmp(oidSysName) == 0:
			s, bad := snmpText(v, 255)
			if bad != 0 {
				return bad
			}
			if validHostname(s) != nil {
				return snmpWrongValue
			}
			return text(&e.Name, s)
		case o.hasPrefix(oidIfAdmin), o.hasPrefix(oidIfAlias):
			col := oidIfAdmin
			if o.hasPrefix(oidIfAlias) {
				col = oidIfAlias
			}
			if len(o) != len(col)+1 {
				return snmpNoCreation
			}
			name := snap.get(oidIfXEntry.add(1, o[len(o)-1]))
			if name.isException() {
				return snmpNoCreation // no such interface in this context
			}
			ifn := string(name.Bytes)
			if col.cmp(oidIfAlias) == 0 {
				s, bad := snmpText(v, 64)
				if bad != 0 {
					return bad
				}
				if old, dup := e.Alias[ifn]; dup && old != s {
					return snmpInconsistentValue
				}
				e.Alias[ifn] = s
				return 0
			}
			if v.Type != berInteger {
				return snmpWrongType
			}
			if v.Int != 1 && v.Int != 2 { // testing(3) has no configuration
				return snmpWrongValue
			}
			if old, dup := e.Admin[ifn]; dup && old != (v.Int == 1) {
				return snmpInconsistentValue
			}
			e.Admin[ifn] = v.Int == 1
			return 0
		}
		return snmpNotWritable
	}
	for i, vb := range vbs {
		if status := one(vb); status != 0 {
			return e, status, i + 1
		}
	}
	return e, 0, 0
}

// apply puts the edit into a configuration. physical tells which interfaces that the
// configuration does not name are ports of the router.
func (e *snmpEdit) apply(c *Config, physical func(name string) bool) error {
	if e.Contact != nil || e.Location != nil {
		if c.SNMP == nil {
			c.SNMP = &SNMPConfig{}
		}
		if e.Contact != nil {
			c.SNMP.Contact = *e.Contact
		}
		if e.Location != nil {
			c.SNMP.Location = *e.Location
		}
	}
	if e.Name != nil {
		c.Hostname = *e.Name
	}
	iface := func(name string) (*InterfaceConf, error) {
		if ic := c.ifaceByName(name); ic != nil {
			return ic, nil
		}
		if !physical(name) {
			return nil, fmt.Errorf("interface %s is not in the configuration", name)
		}
		c.Interfaces = append(c.Interfaces, InterfaceConf{Name: name})
		return &c.Interfaces[len(c.Interfaces)-1], nil
	}
	for name, up := range e.Admin {
		if ic := c.ifaceByName(name); up && (ic == nil || !ic.Shutdown) {
			continue // up already
		}
		ic, err := iface(name)
		if err != nil {
			return err
		}
		ic.Shutdown = !up
	}
	for name, s := range e.Alias {
		if c.ifaceByName(name) == nil && s == "" {
			continue
		}
		ic, err := iface(name)
		if err != nil {
			return err
		}
		ic.Description = s
	}
	return nil
}

// holds reports whether a configuration read back from text says what the edit asked
// for: the last line of defence against text that means something else as a command.
func (e *snmpEdit) holds(c *Config) bool {
	str := func(want *string, have string) bool { return want == nil || *want == have }
	contact, location := "", ""
	if c.SNMP != nil {
		contact, location = c.SNMP.Contact, c.SNMP.Location
	}
	if !str(e.Contact, contact) || !str(e.Location, location) || !str(e.Name, c.Hostname) {
		return false
	}
	for name, up := range e.Admin {
		if c.ifaceShutdown(name) == up {
			return false
		}
	}
	for name, s := range e.Alias {
		have := ""
		if ic := c.ifaceByName(name); ic != nil {
			have = ic.Description
		}
		if have != s {
			return false
		}
	}
	return true
}

// snmpEditConfig is the configuration after an edit, with its text.
func snmpEditConfig(run *Config, e *snmpEdit, physical func(string) bool) (*Config, string, error) {
	cfg, err := parseIOS(renderIOS(run))
	if err != nil {
		return nil, "", err
	}
	if err := e.apply(cfg, physical); err != nil {
		return nil, "", err
	}
	if cfg, err = parseIOS(renderIOS(cfg)); err != nil {
		return nil, "", err
	}
	if !e.holds(cfg) {
		return nil, "", errors.New("the value cannot be written as a configuration line")
	}
	return cfg, renderIOS(cfg), nil // read back once: an interface left without a setting has no lines
}

// snmpSet commits an edit. It runs outside the agent's receive loop: the change waits
// for others, and one of them may be stopping the agent.
func (r *Router) snmpSet(e snmpEdit, user string, from netip.Addr) int {
	if r.ctx != nil && r.ctx.Err() != nil {
		return snmpResourceUnavailable
	}
	physical := func(name string) bool {
		views, err := r.allInterfaceViews()
		if err != nil {
			return false
		}
		for _, v := range views {
			if v.Name == name {
				return v.Physical
			}
		}
		return false
	}
	for try := 0; ; try++ {
		run := r.config()
		before := runningText(run)
		cfg, text, err := snmpEditConfig(run, &e, physical)
		if err != nil {
			slog.Warn("snmp: set refused", "user", user, "from", from, "objects", e.String(), "err", err)
			return snmpInconsistentValue
		}
		if text == before {
			return snmpNoError // nothing to change, nothing to record
		}
		_, err = r.changeConfig(cfg, []byte(text), changeMeta{Source: "snmp", User: user, Base: configHash(before),
			Comment: "SNMP set from " + from.String() + ": " + e.String()})
		if err == nil {
			return snmpNoError
		}
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict && try < 3 {
			continue // changed meanwhile: apply the edit to the new configuration
		}
		slog.Warn("snmp: set failed", "user", user, "from", from, "objects", e.String(), "err", err)
		if ce != nil && (ce.code == http.StatusLocked || ce.code == http.StatusConflict) {
			return snmpResourceUnavailable // locked, or a confirmed commit is on trial
		}
		return snmpCommitFailed
	}
}

// set answers a SetRequest.
func (a *snmpAgent) set(p snmpPDU, v1 bool, acc snmpAccess, from netip.Addr) snmpPDU {
	r := snmpPDU{Type: pduResponse, RequestID: p.RequestID, VarBinds: p.VarBinds}
	fail := func(status, index int) snmpPDU {
		if v1 {
			status = v1Error(status)
		}
		r.ErrorStatus, r.ErrorIndex = status, index
		return r
	}
	if len(p.VarBinds) == 0 {
		return r
	}
	// what is writable: the interfaces are those of the request's context, whatever the
	// read view hides
	e, status, index := planSet(p.VarBinds, acc.write, a.contextView(acc.context))
	if status != 0 {
		return fail(status, index)
	}
	if acc.context != "" && (e.Contact != nil || e.Name != nil || e.Location != nil) {
		// the system group is the whole router's: a VRF's manager does not write it
		for i, vb := range p.VarBinds {
			if vb.Name.hasPrefix(oidSystem) {
				return fail(snmpNoAccess, i+1)
			}
		}
	}
	a.mu.Lock()
	commit := a.commit
	a.mu.Unlock()
	if commit == nil {
		return fail(snmpResourceUnavailable, 1)
	}
	if status := commit(e, acc.user, from); status != snmpNoError {
		return fail(status, 1)
	}
	a.mu.Lock()
	a.snaps = nil // the next request reads the new value
	a.mu.Unlock()
	return r
}

// snmpSets are the SETs of one socket that are being committed.
type snmpSets struct {
	mu   sync.Mutex
	busy map[string]bool
}

const snmpMaxSets = 4

// begin claims a request; nil when the same one is at work or too many are.
func (s *snmpSets) begin(from string, raw []byte) (done func()) {
	key := from + "\x00" + string(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[key] || len(s.busy) >= snmpMaxSets {
		return nil
	}
	if s.busy == nil {
		s.busy = map[string]bool{}
	}
	s.busy[key] = true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.busy, key)
	}
}
