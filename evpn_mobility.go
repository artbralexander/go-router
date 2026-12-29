package main

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// What an operator decides about MAC mobility (RFC 7432 section 15): when a MAC or IP
// address that keeps moving is a duplicate, and which MACs never move.
//
// A static MAC ("mac-address static" in a VNI) is on one access port of this VTEP. The
// dataplane has it as a static entry, so that a frame with its address from elsewhere does
// not move it, and its type 2 route is marked sticky, so that no other VTEP takes it. It is
// advertised without having been heard, while its port is up.

// EVPNDuplication is "mac|ip duplication limit N time S [freeze S|permanent]".
type EVPNDuplication struct {
	Limit  int `json:"limit"`            // more moves than this
	Time   int `json:"time"`             // within this many seconds
	Freeze int `json:"freeze,omitempty"` // for how long the address is left alone: 0 as Time, -1 until cleared
}

// EVPNStaticMAC is "mac-address static H.H.H interface IF" of a VNI.
type EVPNStaticMAC struct {
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
}

type dupLimit struct {
	Limit  int
	Window time.Duration
	Freeze time.Duration // -1: until cleared
}

type mobilityPlan struct {
	MAC, IP dupLimit
	Static  map[uint32][]EVPNStaticMAC
}

const (
	evpnMaxMoves   = 5
	evpnMoveWindow = 180 * time.Second
	evpnNeverThaws = 100 * 365 * 24 * time.Hour
)

func (d *EVPNDuplication) plan() dupLimit {
	if d == nil {
		return dupLimit{evpnMaxMoves, evpnMoveWindow, evpnMoveWindow}
	}
	p := dupLimit{d.Limit, time.Duration(d.Time) * time.Second, time.Duration(d.Freeze) * time.Second}
	switch d.Freeze {
	case 0:
		p.Freeze = p.Window
	case -1:
		p.Freeze = -1
	}
	return p
}

func (d dupLimit) freeze() time.Duration {
	if d.Freeze < 0 {
		return evpnNeverThaws
	}
	return d.Freeze
}

func (d dupLimit) forHowLong() string {
	if d.Freeze < 0 {
		return "until cleared"
	}
	return d.Freeze.String()
}

func planMobility(c *Config) mobilityPlan {
	p := mobilityPlan{MAC: c.EVPN.MACDuplication.plan(), IP: c.EVPN.IPDuplication.plan(), Static: map[uint32][]EVPNStaticMAC{}}
	for _, v := range c.EVPN.VNIs {
		if len(v.StaticMACs) > 0 {
			p.Static[v.VNI] = v.StaticMACs
		}
	}
	return p
}

func (p mobilityPlan) limitOf(addr string) dupLimit {
	if _, err := netip.ParseAddr(addr); err == nil {
		return p.IP
	}
	return p.MAC
}

// evpnStaticDataplane is a dataplane that can hold static MACs on access ports.
type evpnStaticDataplane interface {
	// AccessPort tells whether a port of the VNI can carry traffic, and a number that
	// changes when the port has been made again.
	AccessPort(v *evpnVNI, port string) (id int, up bool)
	AddStaticMAC(v *evpnVNI, port string, mac net.HardwareAddr) error
	DelStaticMAC(v *evpnVNI, port string, mac net.HardwareAddr) error
}

// evpnStatic is a static entry in the dataplane.
type evpnStatic struct {
	port string
	id   int
}

// limits is the plan without static MACs, for the instance that runs over MPLS: those of a
// VNI in its bridge domain stay with the VNI (staticsAt).
func (p mobilityPlan) limits() mobilityPlan { p.Static = nil; return p }

// SetMobility gives a running instance changed limits and static MACs.
func (e *EVPN) SetMobility(p mobilityPlan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mobil = p
	if e.far != nil {
		e.far.mobil = p.limits()
	}
	for _, v := range e.sortedVNIs() {
		for mac, s := range v.statics {
			if !slices.Contains(p.Static[v.vni], EVPNStaticMAC{mac, s.port}) {
				e.dropStatic(v, mac)
			}
		}
	}
}

// staticsAt is who has the static MACs of a bridge: the VNI, also where the instance over
// MPLS of the same bridge domain reads the bridge's table (evpn_multisite.go).
func (e *EVPN) staticsAt(v *evpnVNI) (*EVPN, *evpnVNI) {
	if g := v.gw; g != nil {
		if g.stitched() && g.mv != nil {
			return g.m, g.mv // the ports are of the VNI of our fabric
		}
		return g.x, g.xv
	}
	return e, v
}

// dropStatic removes the dataplane's entry of a static MAC.
func (e *EVPN) dropStatic(v *evpnVNI, mac string) {
	e, v = e.staticsAt(v)
	s, ok := v.statics[mac]
	if !ok {
		return
	}
	delete(v.statics, mac)
	m, _ := net.ParseMAC(mac)
	e.warn("static mac del", e.dp.(evpnStaticDataplane).DelStaticMAC(v, s.port, m))
}

// withStatics replaces what the dataplane has learned about static MACs by where they are.
func (e *EVPN) withStatics(v *evpnVNI, macs []localMAC) []localMAC {
	e, v = e.staticsAt(v)
	dp, ok := e.dp.(evpnStaticDataplane)
	want := e.mobil.Static[v.vni]
	if !ok || len(want) == 0 {
		return macs
	}
	heard := map[string]bool{}
	macs = slices.DeleteFunc(slices.Clone(macs), func(m localMAC) bool {
		k := m.MAC.String()
		if m.Ext || !slices.ContainsFunc(want, func(s EVPNStaticMAC) bool { return s.MAC == k }) {
			return false
		}
		heard[k] = true
		return true
	})
	for _, s := range want {
		id, up := dp.AccessPort(v, s.Interface)
		if have, ok := v.statics[s.MAC]; ok && have.id != id {
			delete(v.statics, s.MAC) // the entry went with the port
		}
		if !up {
			continue
		}
		mac, err := net.ParseMAC(s.MAC)
		if err != nil {
			continue
		}
		macs = append(macs, localMAC{MAC: mac, Port: s.Interface, Static: true, heard: heard[s.MAC], portID: id})
	}
	return macs
}

// placeStatics makes the dataplane hold the static MACs that are here, and no others.
func (e *EVPN) placeStatics(v *evpnVNI, macs []localMAC) {
	local := v.local // of the instance that reads the bridge's table
	e, v = e.staticsAt(v)
	for mac := range v.statics {
		if l := local[mac]; l == nil || !l.static {
			e.dropStatic(v, mac)
		}
	}
	for _, m := range macs {
		k, s := m.MAC.String(), evpnStatic{m.Port, m.portID}
		if !m.Static || v.statics[k] == s || local[k] == nil || !local[k].static {
			continue
		}
		e.dropStatic(v, k)
		if err := e.dp.(evpnStaticDataplane).AddStaticMAC(v, m.Port, m.MAC); err != nil {
			e.log.Warn("static mac", "vni", v.vni, "mac", k, "port", m.Port, "err", err)
			continue
		}
		v.statics[k] = s
	}
}

// beats reports whether the route of another VTEP wins over a MAC of this one: a static MAC
// over one that was learned, then the latest move, then the lowest VTEP address.
func (r *evpnProg) beats(seq uint32, sticky bool, self netip.Addr) bool {
	if r.sticky != sticky {
		return r.sticky
	}
	return r.seq > seq || r.seq == seq && r.vtep.Less(self)
}

const (
	claimedThere = "another vtep has learned a static mac of this one: two hosts with one address, or a loop"
	claimedTwice = "a static mac is configured at two vteps: only one of them has it"
	claimedHere  = "a mac that is static at another vtep was heard here, and is not followed: two hosts with one address, or a loop"
)

// claimed warns, once, about a static MAC that is in two places.
func (e *EVPN) claimed(v *evpnVNI, mac, what string, vtep netip.Addr) {
	if v.claims[mac] != what {
		v.claims[mac] = what
		e.log.Warn(what, "vni", v.vni, "mac", mac, "vtep", vtep)
	}
}

// ---------------------------------------------------------------- configuration

func (d *EVPNDuplication) validate(what string) error {
	switch {
	case d == nil:
	case d.Limit < 2 || d.Limit > 1000:
		return fmt.Errorf("evpn %s duplication: limit must be 2-1000", what)
	case d.Time < 2 || d.Time > 36000:
		return fmt.Errorf("evpn %s duplication: time must be 2-36000 seconds", what)
	case d.Freeze < -1 || d.Freeze > 86400:
		return fmt.Errorf("evpn %s duplication: freeze must be 1-86400 seconds or permanent", what)
	}
	return nil
}

func (c *Config) validateMobility() error {
	if c.EVPN == nil {
		return nil
	}
	if err := c.EVPN.MACDuplication.validate("mac"); err != nil {
		return err
	}
	if err := c.EVPN.IPDuplication.validate("ip"); err != nil {
		return err
	}
	for i := range c.EVPN.VNIs {
		v := &c.EVPN.VNIs[i]
		seen := map[string]bool{}
		for j, s := range v.StaticMACs {
			where := fmt.Sprintf("evpn vni %d: mac-address static %s", v.VNI, s.MAC)
			if err := unicastMAC(s.MAC); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			m, _ := net.ParseMAC(s.MAC)
			v.StaticMACs[j].MAC = m.String()
			if seen[m.String()] {
				return fmt.Errorf("%s: configured twice", where)
			}
			seen[m.String()] = true
			if s.Interface == "" {
				return fmt.Errorf("%s: needs an interface", where)
			}
		}
	}
	return nil
}

func duplicationNodes() []*cliNode {
	node := func(word, help string, at func(e *EVPNConfig) **EVPNDuplication) *cliNode {
		set := func(freeze func(t []string) int) func(b *iosB, t []string) error {
			return func(b *iosB, t []string) error {
				*at(b.c.EVPN) = &EVPNDuplication{Limit: atoi(t[3]), Time: atoi(t[5]), Freeze: freeze(t)}
				return nil
			}
		}
		return kw(word, help,
			kw("duplication", "When an address that keeps moving between VTEPs is a duplicate",
				kw("limit", "Moves that are still accepted", param("<2-1000>", "Number of moves (default 5)",
					kw("time", "Within this time", param("<2-36000>", "Seconds (default 180)").
						set(set(func([]string) int { return 0 })).key(2).
						with(kw("freeze", "How long a duplicate stays where the other VTEPs say it is (default: the same time)",
							param("<1-86400>", "Seconds").set(set(func(t []string) int { return atoi(t[7]) })).key(2),
							kw("permanent", "Until clear evpn dup-addr").set(set(func([]string) int { return -1 })).key(2))))))))
	}
	return []*cliNode{
		node("mac", "MAC addresses", func(e *EVPNConfig) **EVPNDuplication { return &e.MACDuplication }),
		node("ip", "IP addresses", func(e *EVPNConfig) **EVPNDuplication { return &e.IPDuplication }),
	}
}

func (d *EVPNDuplication) line(what string) string {
	l := fmt.Sprintf("%s duplication limit %d time %d", what, d.Limit, d.Time)
	switch {
	case d.Freeze < 0:
		l += " freeze permanent"
	case d.Freeze > 0:
		l += fmt.Sprintf(" freeze %d", d.Freeze)
	}
	return l
}

func staticMACNode() *cliNode {
	return kw("mac-address", "MAC addresses of the VNI",
		kw("static", "A MAC address that never moves", param("H.H.H", "MAC address",
			kw("interface", "Access port it is on", interfaceParam("Interface name").set(func(b *iosB, t []string) error {
				if err := unicastMAC(t[2]); err != nil {
					return err
				}
				m, _ := net.ParseMAC(t[2])
				v, s := b.evpnVNI(), EVPNStaticMAC{m.String(), t[4]}
				if i := slices.IndexFunc(v.StaticMACs, func(x EVPNStaticMAC) bool { return x.MAC == s.MAC }); i >= 0 {
					v.StaticMACs[i] = s
				} else {
					v.StaticMACs = append(v.StaticMACs, s)
				}
				return nil
			}).many().key(3)))))
}

func staticMACLines(v EVPNVNIConf) (out []string) {
	for _, s := range v.StaticMACs {
		out = append(out, fmt.Sprintf("mac-address static %s interface %s", ciscoMAC(s.MAC), ifLabel(s.Interface, "")))
	}
	return out
}
