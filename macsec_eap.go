package main

// MACsec keys from 802.1X (IEEE 802.1X-2020 clause 6.2.2): on a port with "macsec", port
// access control and no key chain, the host and the RADIUS server make a key while the host
// logs in. The server hands it to the router with its answer (RFC 2548: MS-MPPE keys) next
// to the name of the login (RFC 7268: EAP-Key-Name), and both ends derive the key of the
// key agreement from them.
//
// The keys are in memory only: after a restart the hosts log in again (macsecKeyless).
// Port access control publishes them (dot1xView.macsec); the MACsec runtime follows that
// without a lock between the two.

import (
	"errors"
	"log/slog"
	"slices"
	"time"
)

const (
	radEAPKeyName = 102

	macsecEAPKeySize = 16 // the hosts' implementations use 128-bit keys
	// macsecEAPOverlap is how long the key of the login before stays when it is not in use
	macsecEAPOverlap = 30 * time.Second
	// a host that does not use the key of its login within the first of these is asked to
	// log in again, and then once in the second
	macsecEAPUnused = 20 * time.Second
	macsecEAPAgain  = time.Minute
)

// macsecEAPPort is what port access control has for a port: the key of its host's last
// login, or why there is none.
type macsecEAPPort struct {
	keys []mkaCA
	why  string
}

// macsecEAP tells whether a port gets its keys from 802.1X.
func macsecEAP(c *Config, port string) bool {
	if c == nil || c.Dot1x == nil {
		return false
	}
	p := c.MACsec.port(port)
	if p == nil || !p.Enabled || p.KeyChain != "" {
		return false
	}
	for i := range c.Dot1x.Ports {
		if d := &c.Dot1x.Ports[i]; d.Interface == port {
			return c.Dot1x.enforced(d) && d.Control == dot1xAuto && slices.Contains(d.methods(c.Dot1x.SystemAuthControl), dot1xMethod)
		}
	}
	return false
}

// macsecEAPPorts are those of a configuration, sorted.
func macsecEAPPorts(c *Config) (out []string) {
	for _, n := range macsecPorts(c) {
		if macsecEAP(c, n) {
			out = append(out, n)
		}
	}
	return out
}

// macsecEAPMode says why a host mode cannot have MACsec with keys from 802.1X.
func macsecEAPMode(mode string) string {
	if mode == dot1xSingleHost || mode == dot1xMultiHost {
		return ""
	}
	return "host mode " + mode + " cannot have MACsec: the link has one key, of one host (use single-host or multi-host)"
}

// macsecReadKey takes the session key and its name out of an Access-Accept.
func macsecReadKey(p *radiusPacket, auth [16]byte, secret []byte) (msk, name []byte, err error) {
	if msk, err = radiusMSK(p, auth, secret); err != nil {
		return nil, nil, err
	}
	for _, a := range p.Attrs {
		if a.Type == radEAPKeyName {
			name = append(name, a.Value...)
		}
	}
	if len(name) < 2 { // a single zero octet is the question
		return nil, nil, errors.New("the RADIUS server did not name the login's session (EAP-Key-Name)")
	}
	return msk, name, nil
}

// macsecLogin takes the key of a login that was accepted.
func (d *dot1xRuntime) macsecLogin(s *dot1xSession, a dot1xAnswer) {
	if !macsecEAP(d.cfg, s.p.name) || s.special != "" {
		return
	}
	if s.current() != dot1xMethod {
		s.keys, s.keyWhy = nil, "the host did not log in with 802.1X"
		d.publish()
		return
	}
	why := macsecEAPMode(s.p.conf.hostMode())
	if why == "" {
		why = a.KeyErr
	}
	if why == "" {
		cak, ckn, err := mkaEAPKeys(a.MSK, a.KeyName, s.p.link.MAC, s.mac, macsecEAPKeySize)
		if err != nil {
			why = err.Error()
		} else {
			k := mkaCA{CKN: ckn, CAK: cak, EAP: true, Login: s.id, Start: d.now(), Name: "802.1X"}
			s.keys = []mkaCA{k} // the runtime keeps the one before while it needs it (eapKeys)
		}
	}
	if why != "" {
		s.keys = nil
		slog.Warn("dot1x: no key for MACsec", "interface", s.p.name, "mac", s.macText(), "why", why)
	}
	s.keyWhy = why
	d.publish()
}

// macsecKeyless tells whether an authorized host must log in again to have a key: MACsec
// was configured after its login, or the router started again.
func (d *dot1xRuntime) macsecKeyless(s *dot1xSession) bool {
	if !macsecEAP(d.cfg, s.p.name) {
		if len(s.keys) > 0 || s.keyWhy != "" {
			s.keys, s.keyWhy = nil, ""
			d.publish()
		}
		return false
	}
	return s.method == dot1xMethod && s.special == "" && len(s.keys) == 0 && s.keyWhy == ""
}

// macsecKeys is a port's part of the view.
func (p *dot1xPortRT) macsecKeys() (out macsecEAPPort) {
	for _, s := range p.hosts {
		if !s.authz {
			continue
		}
		if s.keyWhy != "" && out.why == "" {
			out.why = s.keyWhy
		}
		out.keys = append(out.keys, s.keys...)
	}
	return out
}

// eapKeys are the keys a port has from 802.1X now: that of the last login, and the one the
// host works with, if it is of the same session. The host may not change to the new key at
// all: wpa_supplicant runs both at once on one device, where the new one fails as long as
// the old one lives. Dropping the old key then would cut off a host that did nothing wrong.
func (p *macsecPortRT) eapKeys(now time.Time) (out []mkaCA, why string) {
	e := p.rt.logins().macsec[p.name]
	out = append(out, e.keys...)
	if p.mka != nil && len(e.keys) > 0 {
		for _, x := range p.mka.parts {
			used := p.mka.latest != nil && p.mka.latest.part == x
			if x.ca.EAP && x.ca.Login == e.keys[0].Login && !slices.ContainsFunc(e.keys, x.ca.same) && x.sure() > 0 &&
				(used || now.Sub(e.keys[0].Start) < macsecEAPOverlap) {
				out = append(out, x.ca)
			}
		}
	}
	if len(out) == 0 {
		why = orStr(e.why, "no host has logged in with 802.1X")
	}
	return out, why
}

// unusedKey tells whether it is time to ask a port's host for another login, because it does
// not use the key it has: its side of the key agreement failed or is gone, and it will not
// begin again by itself. A host that goes on with the key of its login before is fine. A port
// that also passes unencrypted frames can do without.
func (p *macsecPortRT) unusedKey(now time.Time) bool {
	if p.mka == nil || !p.up || p.conf.Access == macsecShould || !macsecEAP(p.rt.cfg, p.name) {
		return false
	}
	keys := p.rt.logins().macsec[p.name].keys
	if len(keys) == 0 {
		return false
	}
	if slices.ContainsFunc(p.mka.parts, func(x *mkaPart) bool { return x.ca.EAP && x.sure() > 0 }) {
		p.askAt = time.Time{}
		return false
	}
	if now.Sub(keys[0].Start) < macsecEAPUnused || now.Before(p.askAt) {
		return false
	}
	p.askAt = now.Add(macsecEAPAgain)
	return true
}
